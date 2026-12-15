//! The vulnerability check behind the Security page's Vulnerabilities tab.
//!
//! Works from each host's latest ABOM scan:
//! - Fedora: the scan already collected Fedora's pending security advisories
//!   (Critical and Important); each becomes a finding.
//! - Debian and Ubuntu: every installed source package and version goes to
//!   OSV.dev's batch API (names and versions only: no hostnames or IPs). The
//!   records it matches are fetched once and cached in the `osv` table,
//!   refetched only when OSV says they changed.
//!
//! Kernel packages count only for the kernel that's running, never in
//! containers. Only Critical and High are kept (`ygg_core::vuln::rate`).

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};
use tracing::{info, warn};
use ygg_core::Host;
use ygg_core::abom::{Abom, Port};
use ygg_core::health::now_unix;
use ygg_core::run::{HostRecap, Outcome, RunEvent, RunKind, RunRecord, RunStatus};
use ygg_core::vuln::{
    Exposure, Finding, Fix, HostVulns, OsvAffected, OsvRecord, Severity, cvss3_score, dpkg_cmp, is_deb_kernel,
    is_rpm_kernel, is_running_kernel, osv_ecosystem, rate, rpm_cmp, rpm_running_kernel, split_nevra, tier,
};

use crate::State;

/// Where a check reports what it's doing (the run's log), or nowhere.
pub type Progress<'a> = &'a (dyn Fn(RunEvent) + Send + Sync);

fn step(progress: Progress, text: String) {
    progress(RunEvent::TaskStart { name: text });
}

/// A `Progress` that drops everything (checks after a scan aren't runs).
pub fn quiet(_: RunEvent) {}

const OSV_BATCH: &str = "https://api.osv.dev/v1/querybatch";
const OSV_VULN: &str = "https://api.osv.dev/v1/vulns/";
/// OSV.dev takes at most this many queries per batch.
const BATCH_SIZE: usize = 1000;
/// Record fetches at once.
const FETCHERS: usize = 16;

/// A full check, recorded as a run: ABOM-scan the host(s) first (Fedora's
/// advisories and the package lists come from the scan), then evaluate.
/// Checks these hosts (`None`: every host), recorded as one run.
pub async fn check(state: &Arc<State>, only: Option<Vec<IpAddr>>) -> Result<Vec<HostVulns>> {
    let store = state.store.clone();
    let id = tokio::task::spawn_blocking(move || store.next_run_id()).await??;
    let mut record = RunRecord {
        id,
        kind: {
            let (ip, ips) = ygg_core::run::scan_fields(only.as_deref());
            RunKind::VulnCheck { ip, ips }
        },
        options: Default::default(),
        started_at: now_unix(),
        finished_at: None,
        status: RunStatus::Running,
        exit_code: None,
        hosts: Default::default(),
        used_password: false,
        used_become_password: false,
        retry_of: None,
        schedule: None,
        error: None,
        not_monitored: Vec::new(),
        started_by: None,
    };
    save(state, &record).await?;
    let live = state.runner.begin(id);
    let log = std::sync::Mutex::new(Vec::<RunEvent>::new());
    let progress = |ev: RunEvent| {
        live.publish(ev.clone());
        log.lock().unwrap().push(ev);
    };
    progress(RunEvent::PlayStart { name: record.kind.label() });
    let which = match only.as_deref() {
        None => "every host".to_owned(),
        Some(ips) => ips.iter().map(ToString::to_string).collect::<Vec<_>>().join(", "),
    };
    step(&progress, format!("Scanning {which} first (an ABOM scan, listed as its own run)"));

    let result = async {
        crate::abom::scan(state, only.clone(), Some(id)).await?;
        refresh(state, only.clone(), true, &progress).await
    }
    .await;
    let mut events = std::mem::take(&mut *log.lock().unwrap());
    step_into(&mut events, &live, "Results by host");

    // Every host: one not monitored that couldn't be checked isn't counted.
    let not_counted: Vec<(IpAddr, String)> = if only.is_none() {
        let store = state.store.clone();
        tokio::task::spawn_blocking(move || store.hosts()).await??.into_iter().filter(|h| !h.monitored()).map(|h| (h.ip, h.to_string())).collect()
    } else {
        Vec::new()
    };
    record.not_monitored = not_counted.iter().map(|(_, name)| name.clone()).collect();
    if let Ok(results) = &result {
        for v in results {
            let (outcome, msg) = match describe(v) {
                (Outcome::Failed, msg) if not_counted.iter().any(|(ip, _)| *ip == v.ip) => (Outcome::Skipped, format!("Not monitored, so not counted: {msg}")),
                other => other,
            };
            let ev = RunEvent::HostResult {
                host: v.ip.to_string(),
                task: "Vulnerabilities".into(),
                outcome,
                msg: Some(msg),
                output: None,
                action: Some(ygg_core::run::ABOM_SCAN_ACTION.into()),
            };
            live.publish(ev.clone());
            events.push(ev);
            let (failed, skipped) = (u32::from(outcome == Outcome::Failed), u32::from(outcome == Outcome::Skipped));
            record.hosts.insert(v.ip.to_string(), HostRecap { ok: 1 - failed - skipped, failed, skipped, ..Default::default() });
        }
        if !record.not_monitored.is_empty() {
            let ev = RunEvent::Output { line: format!("Not monitored, so not counted: {}.", record.not_monitored.join(", ")) };
            live.publish(ev.clone());
            events.push(ev);
        }
    }
    record.finished_at = Some(now_unix());
    record.status = match &result {
        Err(e) => {
            record.error = Some(format!("{e:#}"));
            RunStatus::Error
        }
        Ok(_) if record.hosts.values().any(|h| h.failed > 0) => {
            if record.hosts.values().all(|h| h.failed > 0) { RunStatus::Failed } else { RunStatus::Partial }
        }
        Ok(_) => RunStatus::Succeeded,
    };
    let (store, rec, evs) = (state.store.clone(), record.clone(), events);
    let saved = tokio::task::spawn_blocking(move || -> Result<()> {
        store.append_run_events(rec.id, 0, &evs)?;
        store.put_run(&rec)?;
        Ok(())
    })
    .await?;
    live.publish(RunEvent::Finished { record });
    state.runner.end(id);
    saved?;
    result
}

/// One line for the run log: "2 Critical, 1 High with a fix; 40 with no fix yet".
fn describe(v: &HostVulns) -> (Outcome, String) {
    if let Some(e) = &v.error {
        return (Outcome::Failed, e.clone());
    }
    let Some(source) = &v.source else {
        return (Outcome::Skipped, v.notes.first().cloned().unwrap_or_else(|| "Not checked".into()));
    };
    let counted: Vec<&Finding> = v.findings.iter().filter(|f| f.counts()).collect();
    let crit = counted.iter().filter(|f| f.severity == Severity::Critical).count();
    let high = counted.len() - crit;
    let nofix = v.findings.len() - counted.len();
    let mut msg = if counted.is_empty() {
        "No Critical or High with a fix".to_owned()
    } else {
        format!("{crit} Critical, {high} High with a fix")
    };
    if nofix > 0 {
        msg.push_str(&format!("; {nofix} more listed that don't count"));
    }
    msg.push_str(&format!(" ({source})."));
    (if counted.is_empty() { Outcome::Ok } else { Outcome::Changed }, msg)
}

fn step_into(events: &mut Vec<RunEvent>, live: &crate::runner::Live, name: &str) {
    let ev = RunEvent::TaskStart { name: name.into() };
    live.publish(ev.clone());
    events.push(ev);
}

async fn save(state: &Arc<State>, record: &RunRecord) -> Result<()> {
    let (store, record) = (state.store.clone(), record.clone());
    tokio::task::spawn_blocking(move || store.put_run(&record)).await??;
    Ok(())
}

/// What a check depends on, as a fingerprint: when a scan leaves it
/// unchanged, there's nothing new to ask OSV.dev about.
fn digest(host: &Host, a: &Abom) -> String {
    use std::hash::{Hash, Hasher};
    let mut h = std::collections::hash_map::DefaultHasher::new();
    for p in &a.packages {
        (&p.name, &p.version, &p.source_version).hash(&mut h);
    }
    (&a.kernel, &a.running_kernel_package, &a.os_id, &a.os_version_id).hash(&mut h);
    if let Some(adv) = &a.advisories {
        for x in adv {
            (&x.id, &x.packages).hash(&mut h);
        }
    }
    for p in a.ports.iter().filter(|p| !p.local_only()) {
        (p.port, &p.owner_source).hash(&mut h);
    }
    format!("{:?}", Exposure::of(host)).hash(&mut h);
    format!("{:016x}", h.finish())
}

/// Re-evaluates these hosts (every host when `None`) from their latest ABOM
/// and stores the results. Quiet: no run. After an ABOM scan it's called with
/// `force: false`, so only hosts whose packages, ports or exposure changed are
/// checked again (e.g. after updates); the rest keep their last result.
pub async fn refresh(state: &Arc<State>, only: Option<Vec<IpAddr>>, force: bool, progress: Progress<'_>) -> Result<Vec<HostVulns>> {
    let _guard = state.vuln_lock.lock().await;
    let only_all = only.is_none();
    let store = state.store.clone();
    let (hosts, aboms, previous) = tokio::task::spawn_blocking(move || -> Result<_> {
        let hosts: Vec<Host> =
            store.hosts()?.into_iter().filter(|h| only.as_ref().is_none_or(|ips| ips.contains(&h.ip))).collect();
        let mut aboms = HashMap::new();
        let mut previous = HashMap::new();
        for h in &hosts {
            if let Some(a) = store.abom(h.ip)? {
                aboms.insert(h.ip, a);
            }
            if let Some(v) = store.vulns(h.ip)? {
                previous.insert(h.ip, v);
            }
        }
        Ok((hosts, aboms, previous))
    })
    .await??;

    // Unforced: leave hosts alone whose fingerprint hasn't changed.
    let hosts: Vec<Host> = hosts
        .into_iter()
        .filter(|h| {
            force || match (aboms.get(&h.ip), previous.get(&h.ip)) {
                (Some(a), Some(p)) => p.checked_digest != digest(h, a) || p.error.is_some(),
                _ => true,
            }
        })
        .collect();
    if hosts.is_empty() && !(force && only_all) {
        return Ok(Vec::new());
    }
    let aboms: HashMap<IpAddr, Abom> = aboms.into_iter().filter(|(ip, _)| hosts.iter().any(|h| h.ip == *ip)).collect();
    let osv_hosts = aboms.values().filter(|a| ecosystem(a).is_some()).count();
    let fedora_hosts = aboms.values().filter(|a| ecosystem(a).is_none() && (a.os_id.as_deref() == Some("fedora") || a.advisories.is_some())).count();
    step(
        progress,
        format!(
            "Checking {} host{}: {fedora_hosts} by Fedora's advisories, {osv_hosts} by OSV.dev, {} not covered",
            hosts.len(),
            if hosts.len() == 1 { "" } else { "s" },
            hosts.len() - fedora_hosts - osv_hosts
        ),
    );

    // Yggdrasil's own libraries too, on full checks of everything.
    let check_app = force && only_all;
    // Everything Debian/Ubuntu hosts need from OSV.dev, asked once.
    let mut wanted: BTreeSet<(String, String, String)> = BTreeSet::new();
    if check_app {
        for c in ygg_core::appbom::crates().into_iter().filter(|c| c.source == "crates.io") {
            wanted.insert(("crates.io".to_owned(), c.name, c.version));
        }
        step(progress, format!("Including Yggdrasil's own {} crates.io libraries", wanted.len()));
    }
    let mut asked = 0;
    for a in aboms.values() {
        if let Some(eco) = ecosystem(a) {
            for (name, version) in deb_sources(a) {
                asked += 1;
                wanted.insert((eco.clone(), name, version));
            }
        }
    }
    let (matches, records, osv_error) = if wanted.is_empty() {
        (HashMap::new(), HashMap::new(), None)
    } else {
        step(
            progress,
            format!("Asking OSV.dev about {} packages ({asked} from {osv_hosts} hosts, duplicates merged)", wanted.len()),
        );
        match osv(state, wanted.into_iter().collect(), progress).await {
            Ok((m, r)) => (m, r, None),
            Err(e) => {
                warn!("OSV.dev: {e:#}");
                progress(RunEvent::Output { line: format!("Couldn't reach OSV.dev: {e:#}") });
                (HashMap::new(), HashMap::new(), Some(format!("Couldn't reach OSV.dev: {e:#}")))
            }
        }
    };
    if fedora_hosts > 0 {
        let pending: usize = aboms.values().filter_map(|a| a.advisories.as_ref()).map(Vec::len).sum();
        step(progress, format!("Reading Fedora's advisories from the scan: {pending} Critical or Important pending across {fedora_hosts} hosts"));
    }

    let now = now_unix();
    let mut results = Vec::new();
    for host in &hosts {
        let mut v = match aboms.get(&host.ip) {
            None => HostVulns {
                ip: host.ip,
                checked_at: now,
                source: None,
                error: None,
                notes: vec!["No ABOM scan yet".into()],
                findings: vec![],
                checked_digest: String::new(),
            },
            Some(a) => {
                let mut v = evaluate(host, a, &matches, &records, osv_error.as_deref(), now);
                v.checked_digest = digest(host, a);
                v
            }
        };
        if let Some(prev) = previous.get(&host.ip) {
            if v.error.is_some() && v.findings.is_empty() {
                // Couldn't check this time: keep showing what was found before.
                v.findings = prev.findings.clone();
            }
            v.carry_first_seen(prev);
        }
        v.findings.sort_by(|a, b| (a.tier, a.severity, a.fix, &a.id).cmp(&(b.tier, b.severity, b.fix, &b.id)));
        results.push(v);
    }
    if check_app {
        let store = state.store.clone();
        let prev = tokio::task::spawn_blocking(move || store.vulns(ygg_core::appbom::APP_IP)).await??;
        let mut v = HostVulns {
            ip: ygg_core::appbom::APP_IP,
            checked_at: now,
            source: Some("OSV.dev (crates.io)".into()),
            error: osv_error.clone(),
            notes: vec![],
            findings: if osv_error.is_some() { vec![] } else { crate_findings(&matches, &records, now) },
            checked_digest: String::new(),
        };
        if let Some(p) = &prev {
            if v.error.is_some() {
                v.findings = p.findings.clone();
            }
            v.carry_first_seen(p);
        }
        results.push(v);
    }

    let store = state.store.clone();
    let to_save = results.clone();
    tokio::task::spawn_blocking(move || to_save.iter().try_for_each(|v| store.put_vulns(v))).await??;
    // Saved as found; the log and the answer leave out accepted risks, like everything else.
    let store = state.store.clone();
    let (accepted, hosts) = tokio::task::spawn_blocking(move || Ok::<_, anyhow::Error>((crate::server::accepted_list(&store), store.hosts()?))).await??;
    let acc = ygg_core::accept::Accepted::new(&accepted, now, &hosts);
    results.iter_mut().for_each(|v| ygg_core::accept::apply_vulns(v, &acc));
    let counted: usize = results.iter().map(|v| v.findings.iter().filter(|f| f.counts()).count()).sum();
    let all: Vec<&Finding> = results.iter().flat_map(|v| &v.findings).collect();
    let n = |sev: Severity| all.iter().filter(|f| f.counts() && f.severity == sev).count();
    let alerts = all.iter().filter(|f| f.alerts(now)).count();
    step(progress, "Totals".into());
    progress(RunEvent::Output {
        line: format!(
            "{} Critical and {} High with a fix ({alerts} alert{}); {} more listed that don't count (no fix yet, or waiting on a vendor release).",
            n(Severity::Critical),
            n(Severity::High),
            if alerts == 1 { "" } else { "s" },
            all.len() - counted
        ),
    });
    info!(hosts = results.len(), counted, "vulnerability check finished");
    Ok(results)
}

/// TrueNAS SCALE: Debian underneath, but an appliance (its kernel says so).
fn is_truenas(a: &Abom) -> bool {
    a.kernel.as_deref().is_some_and(|k| k.contains("truenas"))
}

/// OSV.dev's ecosystem for a dpkg host, if it has one.
fn ecosystem(a: &Abom) -> Option<String> {
    if a.package_manager.as_deref() != Some("dpkg") {
        return None;
    }
    osv_ecosystem(a.os_id.as_deref()?, a.os_version_id.as_deref()?)
}

/// The source packages (name, version) to ask about: kernel ones only for
/// the running kernel, and none in containers.
fn deb_sources(a: &Abom) -> BTreeSet<(String, String)> {
    let container = a.is_container();
    a.packages
        .iter()
        .filter_map(|p| Some((p.source.clone()?, p.source_version.clone()?)))
        .filter(|(name, version)| {
            !is_deb_kernel(name)
                || (!container && a.running_kernel_package.as_deref().is_some_and(|r| is_running_kernel(version, r)))
        })
        .collect()
}

type Query = (String, String, String);

/// Asks OSV.dev which records match each (ecosystem, package, version), and
/// returns them with every matched record (from the cache, or fetched).
async fn osv(state: &Arc<State>, queries: Vec<Query>, progress: Progress<'_>) -> Result<(HashMap<Query, Vec<String>>, HashMap<String, OsvRecord>)> {
    let qs = queries.clone();
    let found: Vec<Vec<(String, String)>> = tokio::task::spawn_blocking(move || batch(&qs)).await??;
    let mut matches = HashMap::new();
    let mut modified: BTreeMap<String, String> = BTreeMap::new();
    for (q, hits) in queries.into_iter().zip(found) {
        for (id, m) in &hits {
            modified.insert(id.clone(), m.clone());
        }
        matches.insert(q, hits.into_iter().map(|(id, _)| id).collect::<Vec<_>>());
    }

    let ids: Vec<String> = modified.keys().cloned().collect();
    let store = state.store.clone();
    let cached = tokio::task::spawn_blocking(move || store.osv_records(&ids)).await??;
    let mut records: HashMap<String, OsvRecord> = cached.into_iter().map(|r| (r.id.clone(), r)).collect();
    let stale: Vec<String> =
        modified.iter().filter(|(id, m)| records.get(*id).is_none_or(|r| &r.modified != *m)).map(|(id, _)| id.clone()).collect();
    let hit = matches.values().filter(|v: &&Vec<String>| !v.is_empty()).count();
    step(
        progress,
        format!(
            "OSV.dev: {hit} packages have records ({} records); {} already stored, fetching {}",
            modified.len(),
            modified.len() - stale.len(),
            stale.len()
        ),
    );
    if !stale.is_empty() {
        info!(fetching = stale.len(), cached = records.len(), "OSV.dev records");
        let wanted = stale.len();
        let mut fetched = tokio::task::spawn_blocking(move || fetch_all(&stale)).await??;
        // Remember the batch's `modified` (its format can differ from the record's),
        // so the next check compares like with like.
        for r in &mut fetched {
            if let Some(m) = modified.get(&r.id) {
                r.modified = m.clone();
            }
        }
        let store = state.store.clone();
        let to_save = fetched.clone();
        tokio::task::spawn_blocking(move || store.put_osv_records(&to_save)).await??;
        progress(RunEvent::Output { line: format!("Fetched {} of {wanted} records", fetched.len()) });
        for r in fetched {
            records.insert(r.id.clone(), r);
        }
    }
    Ok((matches, records))
}

fn agent() -> ureq::Agent {
    ureq::Agent::config_builder()
        .timeout_global(Some(Duration::from_secs(60)))
        // Generic on purpose: nothing about who's asking.
        .user_agent("yggdrasil-homelab")
        .build()
        .into()
}

/// `querybatch`: for each query, the ids (and `modified`) of matching records.
fn batch(queries: &[Query]) -> Result<Vec<Vec<(String, String)>>> {
    let agent = agent();
    let mut out = Vec::with_capacity(queries.len());
    for chunk in queries.chunks(BATCH_SIZE) {
        let body = serde_json::json!({
            "queries": chunk.iter().map(|(eco, name, version)| serde_json::json!({
                "package": {"name": name, "ecosystem": eco},
                "version": version,
            })).collect::<Vec<_>>()
        });
        let resp: serde_json::Value = agent
            .post(OSV_BATCH)
            .send_json(&body)
            .context("querybatch")?
            .body_mut()
            .with_config()
            .limit(64 * 1024 * 1024)
            .read_json()
            .context("reading querybatch")?;
        let results = resp.get("results").and_then(|r| r.as_array()).context("querybatch: no results")?;
        for r in results {
            let hits = r
                .get("vulns")
                .and_then(|v| v.as_array())
                .map(|vs| {
                    vs.iter()
                        .filter_map(|v| Some((v.get("id")?.as_str()?.to_owned(), v.get("modified")?.as_str().unwrap_or("").to_owned())))
                        .collect()
                })
                .unwrap_or_default();
            out.push(hits);
        }
    }
    anyhow::ensure!(out.len() == queries.len(), "querybatch answered {} of {} queries", out.len(), queries.len());
    Ok(out)
}

/// Fetches records, `FETCHERS` at a time. One that fails is left out (and
/// retried next time); all failing is an error.
fn fetch_all(ids: &[String]) -> Result<Vec<OsvRecord>> {
    let agent = agent();
    let per = ids.len().div_ceil(FETCHERS).max(1);
    let (records, errors): (Vec<_>, Vec<_>) = std::thread::scope(|s| {
        let handles: Vec<_> = ids
            .chunks(per)
            .map(|chunk| {
                let agent = agent.clone();
                s.spawn(move || chunk.iter().map(|id| fetch(&agent, id)).collect::<Vec<_>>())
            })
            .collect();
        handles.into_iter().flat_map(|h| h.join().unwrap_or_default()).partition(Result::is_ok)
    });
    if records.is_empty() && !errors.is_empty() {
        return Err(errors.into_iter().find_map(Result::err).unwrap_or_else(|| anyhow::anyhow!("no records")));
    }
    if !errors.is_empty() {
        warn!(failed = errors.len(), "some OSV.dev records couldn't be fetched");
    }
    Ok(records.into_iter().filter_map(Result::ok).collect())
}

fn fetch(agent: &ureq::Agent, id: &str) -> Result<OsvRecord> {
    let v: serde_json::Value = agent
        .get(&format!("{OSV_VULN}{id}"))
        .call()
        .with_context(|| format!("fetching {id}"))?
        .body_mut()
        .with_config()
        .limit(64 * 1024 * 1024)
        .read_json()
        .with_context(|| format!("reading {id}"))?;
    Ok(trim(&v))
}

/// Keeps what the check needs from a full OSV record.
pub fn trim(v: &serde_json::Value) -> OsvRecord {
    let s = |k: &str| v.get(k).and_then(|x| x.as_str()).unwrap_or("").to_owned();
    let strings = |k: &str| -> Vec<String> {
        v.get(k).and_then(|x| x.as_array()).map(|a| a.iter().filter_map(|x| x.as_str().map(str::to_owned)).collect()).unwrap_or_default()
    };
    let mut cves: Vec<String> = strings("upstream").into_iter().chain(strings("aliases")).filter(|c| c.starts_with("CVE-")).collect();
    cves.dedup();
    let severities = v.get("severity").and_then(|x| x.as_array()).cloned().unwrap_or_default();
    let vendor_rating = severities
        .iter()
        .filter(|x| x.get("type").and_then(|y| y.as_str()) == Some("Ubuntu"))
        .find_map(|x| x.get("score")?.as_str().map(str::to_owned));
    let score = severities
        .iter()
        .filter_map(|x| cvss3_score(x.get("score")?.as_str()?))
        .fold(None, |best: Option<f32>, s| Some(best.map_or(s, |b| b.max(s))));
    let summary = {
        let sum = s("summary");
        let text = if sum.is_empty() { s("details") } else { sum };
        let line = text.lines().find(|l| !l.trim().is_empty()).unwrap_or("").trim();
        if line.chars().count() > 240 { format!("{}…", line.chars().take(240).collect::<String>()) } else { line.to_owned() }
    };
    let affected = v
        .get("affected")
        .and_then(|x| x.as_array())
        .map(|list| {
            list.iter()
                .filter_map(|a| {
                    let pkg = a.get("package")?;
                    let fixed = a
                        .get("ranges")
                        .and_then(|r| r.as_array())
                        .into_iter()
                        .flatten()
                        .filter(|r| matches!(r.get("type").and_then(|t| t.as_str()), Some("ECOSYSTEM" | "SEMVER")))
                        .flat_map(|r| r.get("events").and_then(|e| e.as_array()).cloned().unwrap_or_default())
                        .filter_map(|e| e.get("fixed")?.as_str().map(str::to_owned))
                        .next_back();
                    Some(OsvAffected {
                        ecosystem: pkg.get("ecosystem")?.as_str()?.to_owned(),
                        package: pkg.get("name")?.as_str()?.to_owned(),
                        fixed,
                        urgency: a.get("ecosystem_specific").and_then(|e| e.get("urgency")).and_then(|u| u.as_str()).map(str::to_owned),
                    })
                })
                .collect()
        })
        .unwrap_or_default();
    OsvRecord { id: s("id"), modified: s("modified"), cves, summary, vendor_rating, score, affected }
}

/// One host's findings from its ABOM (and OSV's answers for its packages).
fn evaluate(
    host: &Host,
    a: &Abom,
    matches: &HashMap<Query, Vec<String>>,
    records: &HashMap<String, OsvRecord>,
    osv_error: Option<&str>,
    now: u64,
) -> HostVulns {
    let mut v = HostVulns { ip: host.ip, checked_at: now, source: None, error: None, notes: vec![], findings: vec![], checked_digest: String::new() };
    if a.error.is_some() && a.packages.is_empty() {
        v.error = Some(format!("The last ABOM scan failed: {}", a.error.as_deref().unwrap_or("")));
        return v;
    }
    let exposure = Exposure::of(host);
    if let Some(eco) = ecosystem(a) {
        v.source = Some(format!("OSV.dev ({eco})"));
        if let Some(e) = osv_error {
            v.error = Some(e.to_owned());
            return v;
        }
        v.findings = deb_findings(a, &eco, &exposure, matches, records, now);
        let kernel = a.kernel.as_deref().unwrap_or("");
        if is_truenas(a) {
            v.source = Some(format!("OSV.dev ({eco}), TrueNAS"));
            v.notes.push("TrueNAS: its packages only change with TrueNAS releases, so fixes Debian has released wait for the next TrueNAS update (listed, not counted)".into());
            for f in &mut v.findings {
                if f.fix == Fix::UpdateReady {
                    f.fix = Fix::VendorRelease;
                }
            }
        }
        if a.is_container() {
            v.notes.push("A container: kernel packages aren't checked (it runs its host's kernel)".into());
        } else if kernel.contains("-pve") || kernel.contains("truenas") {
            v.notes.push(format!("Its kernel ({kernel}) is built by its vendor, which OSV.dev doesn't cover"));
        } else if a.running_kernel_package.is_none() {
            v.notes.push("The running kernel's package wasn't found, so the kernel wasn't checked".into());
        }
        if a.ports.iter().any(|p| p.process.is_some()) && a.ports.iter().all(|p| p.owner.is_none()) {
            v.notes.push("Which package each listening program comes from wasn't found (needs root)".into());
        }
    } else if a.os_id.as_deref() == Some("fedora") || a.advisories.is_some() {
        v.source = Some("Fedora advisories".into());
        match &a.advisories {
            Some(list) => v.findings = fedora_findings(a, list, &exposure, now),
            None => v.notes.push("Fedora's security advisories weren't read (the scan needs root and dnf5)".into()),
        }
    } else {
        let os = a.os.clone().unwrap_or_else(|| "this system".into());
        v.notes.push(format!("No vulnerability data for {os}: the check covers Fedora, Debian and Ubuntu"));
    }
    v
}

fn deb_findings(
    a: &Abom,
    eco: &str,
    exposure: &Exposure,
    matches: &HashMap<Query, Vec<String>>,
    records: &HashMap<String, OsvRecord>,
    now: u64,
) -> Vec<Finding> {
    let mut out: Vec<Finding> = Vec::new();
    for (name, version) in deb_sources(a) {
        let Some(ids) = matches.get(&(eco.to_owned(), name.clone(), version.clone())) else { continue };
        for id in ids {
            let Some(r) = records.get(id) else { continue };
            let aff = r.affected(eco, &name);
            let vendor = r.vendor_rating.as_deref().or_else(|| aff.and_then(|x| x.urgency.as_deref()));
            let Some(severity) = rate(vendor, r.score) else { continue };
            let fixed = aff.and_then(|x| x.fixed.clone());
            let fix = match &fixed {
                None => Fix::NoFix,
                // A kernel fix may already be installed, waiting for a reboot.
                Some(f) if is_deb_kernel(&name) => {
                    let newest = a
                        .packages
                        .iter()
                        .filter(|p| p.source.as_deref() == Some(name.as_str()))
                        .filter_map(|p| p.source_version.as_deref())
                        .max_by(|x, y| dpkg_cmp(x, y));
                    if newest.is_some_and(|n| dpkg_cmp(n, f).is_ge()) { Fix::NeedsReboot } else { Fix::UpdateReady }
                }
                Some(_) => Fix::UpdateReady,
            };
            let (t, ports) = tier(exposure, &a.ports, |p: &Port| p.owner_source.as_deref() == Some(name.as_str()));
            let rated_by = if r.vendor_rating.is_some() {
                "Ubuntu"
            } else if aff.and_then(|x| x.urgency.as_deref()).is_some_and(|u| rate(Some(u), None).is_some()) {
                "Debian"
            } else {
                "CVSS"
            };
            let finding = Finding {
                id: r.display_id().to_owned(),
                aliases: std::iter::once(r.id.clone()).chain(r.cves.iter().skip(1).cloned()).collect(),
                severity,
                score: r.score,
                rated_by: rated_by.into(),
                summary: r.summary.clone(),
                package: name.clone(),
                installed: version.clone(),
                fixed,
                fix,
                tier: t,
                ports,
                first_seen: now,
                url: format!("https://osv.dev/vulnerability/{}", r.id),
                accepted: false,
            };
            if !out.iter().any(|f| f.key() == finding.key()) {
                out.push(finding);
            }
        }
    }
    out
}

fn fedora_findings(a: &Abom, advisories: &[ygg_core::abom::Advisory], exposure: &Exposure, now: u64) -> Vec<Finding> {
    let running = a.kernel.as_deref().map(rpm_running_kernel);
    let newest_kernel = a.kernel_installed.as_deref().map(rpm_running_kernel);
    let mut out = Vec::new();
    for adv in advisories {
        let Some(severity) = rate(Some(&adv.severity), None) else { continue };
        let affected: Vec<(&str, &str)> = adv.packages.iter().filter_map(|n| split_nevra(n)).collect();
        if affected.is_empty() {
            continue;
        }
        // The kernel: only if the running one is older than the fix.
        let kernel_fix = affected.iter().find(|(n, _)| is_rpm_kernel(n)).map(|(_, v)| *v);
        let fix = match kernel_fix {
            Some(fixed) if a.is_container() => {
                let _ = fixed;
                continue;
            }
            Some(fixed) if running.is_some_and(|r| rpm_cmp(r, fixed).is_ge()) => {
                if affected.iter().all(|(n, _)| is_rpm_kernel(n)) {
                    continue;
                }
                Fix::UpdateReady
            }
            Some(fixed) if newest_kernel.is_some_and(|n| rpm_cmp(n, fixed).is_ge()) => Fix::NeedsReboot,
            _ => Fix::UpdateReady,
        };
        // The build it comes from ("openssh-9.9p1-5.fc43", the title's first word).
        let (source, fixed) = adv
            .title
            .split_whitespace()
            .next()
            .and_then(|b| {
                let (rest, release) = b.rsplit_once('-')?;
                let (name, version) = rest.rsplit_once('-')?;
                Some((name.to_owned(), format!("{version}-{release}")))
            })
            .unwrap_or_else(|| (affected[0].0.to_owned(), affected[0].1.to_owned()));
        let main = affected.iter().find(|(n, _)| *n == source).unwrap_or(&affected[0]).0;
        let installed = a
            .packages
            .iter()
            .filter(|p| p.name == main)
            .map(|p| p.version.as_str())
            .max_by(|x, y| rpm_cmp(x, y))
            .unwrap_or("?")
            .to_owned();
        let binaries: Vec<&str> = affected.iter().map(|(n, _)| *n).collect();
        let (t, ports) = tier(exposure, &a.ports, |p: &Port| {
            p.owner_source.as_deref() == Some(source.as_str()) || p.owner.as_deref().is_some_and(|o| binaries.contains(&o))
        });
        let id = adv.cves.first().cloned().unwrap_or_else(|| adv.id.clone());
        out.push(Finding {
            aliases: std::iter::once(adv.id.clone()).chain(adv.cves.iter().skip(1).cloned()).filter(|x| *x != id).collect(),
            id,
            severity,
            score: None,
            rated_by: "Fedora".into(),
            summary: if adv.title.is_empty() { adv.id.clone() } else { adv.title.clone() },
            package: source,
            installed,
            fixed: Some(fixed),
            fix,
            tier: t,
            ports,
            first_seen: now,
            url: format!("https://bodhi.fedoraproject.org/updates/{}", adv.id),
            accepted: false,
        });
    }
    out
}

/// Yggdrasil's own bill of materials, as running now.
pub async fn app_bom(state: &Arc<State>) -> ygg_core::appbom::AppBom {
    let (core, posix) = state.ansible.0.lock().unwrap().clone();
    let mut tools = Vec::new();
    tools.push(("ansible-core".to_owned(), core.unwrap_or_else(|| "not found".into())));
    tools.push(("ansible.posix".to_owned(), posix.unwrap_or_else(|| "not found".into())));
    // `ssh -V` answers on stderr: "OpenSSH_10.0p2, OpenSSL 3.5.1 1 Jul 2025".
    let ssh = tokio::process::Command::new("ssh")
        .arg("-V")
        .output()
        .await
        .ok()
        .map(|o| String::from_utf8_lossy(&o.stderr).trim().to_owned())
        .unwrap_or_default();
    if let Some(v) = ssh.split([',', ' ']).next().and_then(|s| s.strip_prefix("OpenSSH_")) {
        tools.push(("openssh".to_owned(), v.to_owned()));
    }
    let system = std::fs::read_to_string("/etc/os-release")
        .ok()
        .and_then(|t| t.lines().find_map(|l| l.strip_prefix("PRETTY_NAME=").map(|v| v.trim_matches('"').to_owned())))
        .unwrap_or_else(|| "unknown".into());
    let kernel = std::fs::read_to_string("/proc/sys/kernel/osrelease").map(|k| k.trim().to_owned()).unwrap_or_default();
    ygg_core::appbom::AppBom {
        version: env!("CARGO_PKG_VERSION").to_owned(),
        build: ygg_core::BUILD_ID.to_owned(),
        crates: ygg_core::appbom::crates(),
        tools,
        system,
        kernel,
    }
}

/// Yggdrasil's own crates.io libraries against OSV.dev's `crates.io` (RustSec).
fn crate_findings(matches: &HashMap<Query, Vec<String>>, records: &HashMap<String, OsvRecord>, now: u64) -> Vec<Finding> {
    let mut out: Vec<Finding> = Vec::new();
    for c in ygg_core::appbom::crates().into_iter().filter(|c| c.source == "crates.io") {
        let Some(ids) = matches.get(&("crates.io".to_owned(), c.name.clone(), c.version.clone())) else { continue };
        for id in ids {
            let Some(r) = records.get(id) else { continue };
            let Some(severity) = rate(None, r.score) else { continue };
            let fixed = r.affected("crates.io", &c.name).and_then(|a| a.fixed.clone());
            let f = Finding {
                id: r.display_id().to_owned(),
                aliases: std::iter::once(r.id.clone()).chain(r.cves.iter().skip(1).cloned()).filter(|a| *a != r.display_id()).collect(),
                severity,
                score: r.score,
                rated_by: "CVSS".into(),
                summary: r.summary.clone(),
                package: c.name.clone(),
                installed: c.version.clone(),
                fix: if fixed.is_some() { Fix::UpdateReady } else { Fix::NoFix },
                fixed,
                tier: ygg_core::vuln::Tier::Internal,
                ports: vec![],
                first_seen: now,
                url: format!("https://osv.dev/vulnerability/{}", r.id),
                accepted: false,
            };
            if !out.iter().any(|x| x.key() == f.key()) {
                out.push(f);
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use ygg_core::abom::{Advisory, Package};

    fn abom(os: &str, version: &str, pm: &str) -> Abom {
        Abom {
            ip: "10.0.0.1".parse().unwrap(),
            scanned_at: 0,
            error: None,
            hostname: None,
            os: None,
            kernel: Some("7.2.15-100.fc43.x86_64".into()),
            arch: None,
            virtualization: Some("kvm".into()),
            package_manager: Some(pm.into()),
            packages: vec![],
            ports: vec![],
            kernel_installed: Some("7.3.4-100.fc43.x86_64".into()),
            ssh: None,
            firewall: None,
            certs: vec![],
            notes: vec![],
            docker: None,
            os_id: Some(os.into()),
            os_version_id: Some(version.into()),
            advisories: None,
            running_kernel_package: None,
            unreached: None,
        }
    }

    fn pkg(name: &str, version: &str, source: &str, sv: &str) -> Package {
        Package { name: name.into(), version: version.into(), arch: "amd64".into(), source: Some(source.into()), source_version: Some(sv.into()) }
    }

    fn port(n: u16, owner: &str, source: &str) -> Port {
        Port { proto: "tcp".into(), port: n, address: "0.0.0.0".into(), process: None, owner: Some(owner.into()), owner_source: Some(source.into()) }
    }

    #[test]
    fn trims_an_osv_record() {
        let v = serde_json::json!({
            "id": "UBUNTU-CVE-2026-1", "modified": "2026-11-01T00:00:00Z", "upstream": ["CVE-2026-1"],
            "details": "\nA heap overflow in nginx.\nMore text.",
            "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}, {"type": "Ubuntu", "score": "high"}],
            "affected": [{"package": {"ecosystem": "Ubuntu:24.04:LTS", "name": "nginx"},
                          "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "1.24.0-2ubuntu7.2"}]}]}]
        });
        let r = trim(&v);
        assert_eq!(r.cves, ["CVE-2026-1"]);
        assert_eq!(r.summary, "A heap overflow in nginx.");
        assert_eq!((r.vendor_rating.as_deref(), r.score), (Some("high"), Some(9.8)));
        assert_eq!(r.affected("Ubuntu:24.04:LTS", "nginx").unwrap().fixed.as_deref(), Some("1.24.0-2ubuntu7.2"));
    }

    #[test]
    fn debian_and_ubuntu_findings_follow_the_rules() {
        let eco = "Ubuntu:24.04:LTS";
        let mut a = abom("ubuntu", "24.04", "dpkg");
        a.running_kernel_package = Some("6.8.0-151.151".into());
        a.packages = vec![
            pkg("nginx-core", "1.24.0-2ubuntu7", "nginx", "1.24.0-2ubuntu7"),
            pkg("linux-modules-6.8.0-149-generic", "6.8.0-149.149", "linux", "6.8.0-149.149"),
            pkg("linux-modules-6.8.0-151-generic", "6.8.0-151.151", "linux", "6.8.0-151.151"),
            pkg("libfoo", "1.0-1", "foo", "1.0-1"),
        ];
        a.ports = vec![port(443, "nginx-core", "nginx")];
        let rec = |id: &str, pkg: &str, rating: &str, fixed: Option<&str>| OsvRecord {
            id: id.into(),
            modified: "m".into(),
            cves: vec![id.trim_start_matches("UBUNTU-").into()],
            summary: "s".into(),
            vendor_rating: Some(rating.into()),
            score: None,
            affected: vec![OsvAffected { ecosystem: eco.into(), package: pkg.into(), fixed: fixed.map(Into::into), urgency: None }],
        };
        let records: HashMap<String, OsvRecord> = [
            rec("UBUNTU-CVE-1", "nginx", "high", Some("1.24.0-2ubuntu7.2")),
            rec("UBUNTU-CVE-2", "linux", "critical", None),
            rec("UBUNTU-CVE-3", "linux", "critical", Some("6.8.0-150.150")),
            rec("UBUNTU-CVE-4", "foo", "medium", Some("1.0-2")),
        ]
        .into_iter()
        .map(|r| (r.id.clone(), r))
        .collect();
        let q = |n: &str, v: &str| (eco.to_owned(), n.to_owned(), v.to_owned());
        let matches: HashMap<Query, Vec<String>> = [
            (q("nginx", "1.24.0-2ubuntu7"), vec!["UBUNTU-CVE-1".into()]),
            (q("linux", "6.8.0-149.149"), vec!["UBUNTU-CVE-3".into()]),
            (q("linux", "6.8.0-151.151"), vec!["UBUNTU-CVE-2".into()]),
            (q("foo", "1.0-1"), vec!["UBUNTU-CVE-4".into()]),
        ]
        .into_iter()
        .collect();
        assert_eq!(deb_sources(&a).len(), 3, "the old kernel isn't asked about");

        let public = Exposure::Public;
        let mut f = deb_findings(&a, eco, &public, &matches, &records, 5);
        f.sort_by(|x, y| x.id.cmp(&y.id));
        let ids: Vec<&str> = f.iter().map(|x| x.id.as_str()).collect();
        assert_eq!(ids, ["CVE-1", "CVE-2"], "medium is dropped; the old kernel's CVE-3 isn't asked about");
        let nginx = &f[0];
        assert_eq!((nginx.severity, nginx.fix, nginx.tier, nginx.ports.as_slice()), (Severity::High, Fix::UpdateReady, ygg_core::vuln::Tier::ExposedService, &[443][..]));
        assert_eq!(nginx.rated_by, "Ubuntu");
        let kernel = &f[1];
        assert_eq!((kernel.fix, kernel.tier), (Fix::NoFix, ygg_core::vuln::Tier::ExposedHost));

        // In a container the kernel isn't asked about at all.
        a.virtualization = Some("lxc".into());
        assert!(deb_sources(&a).iter().all(|(n, _)| n != "linux"));
    }

    #[test]
    fn fedora_advisories_and_the_kernel() {
        let mut a = abom("fedora", "43", "rpm");
        a.packages = vec![
            Package { name: "openssh-server".into(), version: "9.9p1-3.fc43".into(), arch: "x86_64".into(), source: None, source_version: None },
        ];
        a.ports = vec![port(22, "openssh-server", "openssh")];
        let adv = |id: &str, sev: &str, title: &str, pkgs: &[&str], cves: &[&str]| Advisory {
            id: id.into(),
            severity: sev.into(),
            title: title.into(),
            issued: String::new(),
            cves: cves.iter().map(|c| (*c).to_owned()).collect(),
            packages: pkgs.iter().map(|p| (*p).to_owned()).collect(),
        };
        let list = vec![
            adv("FEDORA-1", "Critical", "openssh-9.9p1-5.fc43", &["openssh-server-9.9p1-5.fc43.x86_64"], &["CVE-2026-1111", "CVE-2026-2222"]),
            // Running 7.2.15, 7.3.4 installed: a 7.3.3 fix is installed but not running.
            adv("FEDORA-2", "Important", "kernel-7.3.3-100.fc43", &["kernel-core-7.3.3-100.fc43.x86_64"], &[]),
            // Older than what's running: doesn't apply.
            adv("FEDORA-3", "Critical", "kernel-7.1.0-100.fc43", &["kernel-core-7.1.0-100.fc43.x86_64"], &[]),
        ];
        let f = fedora_findings(&a, &list, &Exposure::Ports(vec![22]), 5);
        assert_eq!(f.len(), 2);
        assert_eq!((f[0].id.as_str(), f[0].aliases.as_slice()), ("CVE-2026-1111", &["FEDORA-1".to_owned(), "CVE-2026-2222".to_owned()][..]));
        assert_eq!((f[0].package.as_str(), f[0].installed.as_str(), f[0].fixed.as_deref()), ("openssh", "9.9p1-3.fc43", Some("9.9p1-5.fc43")));
        assert_eq!((f[0].tier, f[0].ports.as_slice()), (ygg_core::vuln::Tier::ExposedService, &[22][..]));
        assert_eq!((f[1].id.as_str(), f[1].severity, f[1].fix), ("FEDORA-2", Severity::High, Fix::NeedsReboot));
    }
}
