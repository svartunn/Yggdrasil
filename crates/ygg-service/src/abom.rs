//! ABOM scans: kernel, OS, every installed package, the open ports and a few
//! security settings (SSH server, firewall, installed kernel, certificates) and
//! Docker containers, over
//! the same SSH login as health checks (your key, strict host keys; Yggdrasil
//! never reads the key). Read-only on the host.
//!
//! The script below is sent on stdin to `sh -s`, so it needs no quoting
//! gymnastics. Each section starts with an `@@name` line.

use std::collections::BTreeSet;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use anyhow::Result;
use tokio::sync::Semaphore;
use tokio::task::JoinSet;
use tracing::info;
use ygg_core::Host;
use ygg_core::abom::{Abom, AbomSummary, Advisory, Cert, Firewall, Package, Port, SshConfig};
use ygg_core::docker::{ComposeProject, Container, Docker};
use ygg_core::health::now_unix;
use ygg_core::run::{ABOM_SCAN_ACTION, HostRecap, Outcome, RunEvent, RunId, RunKind, RunRecord, RunStatus, ScanParent};

use crate::State;
use crate::reach::{Reach, Stopped};

/// The most a scan may print: far more than any host's packages and settings.
const SCAN_MOST: usize = 64 * 1024 * 1024;

/// dnf may refresh its metadata for the advisories, so allow for a slow mirror.
const SCAN_TIMEOUT: Duration = Duration::from_secs(240);
const PARALLEL: usize = 8;

/// What runs on the host. Read-only. Port owners (-p), `sshd -T` and firewall
/// rules need root, so they're only asked for when the login is root.
///
/// Certificates: the host opens a TLS connection to each of its own listening
/// TCP ports (all at once, 3 seconds each) and reports what it was handed.
/// Each result is printed as one short line, so parallel jobs can't interleave.
pub(crate) const SCRIPT: &str = r#"
echo "@@system"
uname -r; uname -m; hostname; id -u
echo "@@virt"
systemd-detect-virt 2>/dev/null || true
echo "@@os"
cat /etc/os-release 2>/dev/null
echo "@@packages"
if command -v dpkg-query >/dev/null 2>&1; then
  echo dpkg
  # Installed ones only (not removed-but-configured), with their source package:
  # Debian and Ubuntu file vulnerabilities under source packages.
  dpkg-query -W -f='${db:Status-Abbrev} ${Package} ${Version} ${Architecture} ${source:Package} ${source:Version}\n' 2>/dev/null \
    | awk '$1 ~ /^[ih]i$/ { print $2, $3, $4, $5, $6 }'
elif command -v rpm >/dev/null 2>&1; then
  echo rpm
  rpm -qa --qf '%{NAME} %{VERSION}-%{RELEASE} %{ARCH}\n' 2>/dev/null
else
  echo none
fi
echo "@@ports"
if [ "$(id -u)" = 0 ]; then ss -tulnpH 2>/dev/null; else ss -tulnH 2>/dev/null; fi
echo "@@portowners"
# Which package each listening program comes from: "proto port package source".
if [ "$(id -u)" = 0 ]; then
  ss -tulnpH 2>/dev/null | while read -r proto state rq sq local peer rest; do
    pid=$(printf '%s\n' "$rest" | sed -n 's/.*pid=\([0-9][0-9]*\).*/\1/p')
    [ -n "$pid" ] || continue
    exe=$(readlink "/proc/$pid/exe" 2>/dev/null) || continue
    exe=${exe% (deleted)}
    own=""
    if command -v dpkg-query >/dev/null 2>&1; then
      p=$(dpkg -S "$exe" 2>/dev/null | head -n1 | cut -d: -f1)
      [ -n "$p" ] || p=$(dpkg -S "${exe#/usr}" 2>/dev/null | head -n1 | cut -d: -f1)
      [ -n "$p" ] && own="$p $(dpkg-query -W -f='${source:Package}\n' "$p" 2>/dev/null | head -n1)"
    elif command -v rpm >/dev/null 2>&1; then
      own=$(rpm -qf --qf '%{NAME} %{SOURCERPM}\n' "$exe" 2>/dev/null | head -n1)
      case "$own" in *" "*) ;; *) own="" ;; esac
      case "$own" in *"not owned"*) own="" ;; esac
    fi
    [ -n "$own" ] && echo "$proto ${local##*:} $own"
  done | sort -u
fi
echo "@@kernels"
ls -1 /boot 2>/dev/null | sed -n 's/^vmlinuz-//p'
echo "@@kernelpkg"
command -v dpkg-query >/dev/null 2>&1 && dpkg-query -W -f='${source:Version}\n' "linux-image-$(uname -r)" 2>/dev/null
echo "@@sshd"
S=$(command -v sshd 2>/dev/null || echo /usr/sbin/sshd)
T=$( [ "$(id -u)" = 0 ] && [ -x "$S" ] && "$S" -T 2>/dev/null )
if [ -n "$T" ]; then
  echo "source sshd -T"; echo "$T"
else
  echo "source config files"
  for f in /etc/ssh/sshd_config.d/*.conf /etc/ssh/sshd_config; do [ -r "$f" ] && { echo "@file $f"; cat "$f"; }; done
fi
# Where PasswordAuthentication comes from: each file read, in sshd's order, and
# its first line that sets it outside a Match block (commented-out lines set nothing).
echo "@@sshd-lines"
for f in /etc/ssh/sshd_config.d/*.conf /etc/ssh/sshd_config; do
  [ -r "$f" ] || continue
  echo "read $f"
  awk -v f="$f" '{ l = tolower($0) } l ~ /^[ \t]*match([ \t]|$)/ { m = 1 } !m && l ~ /^[ \t]*passwordauthentication([ \t]|=)/ { print "set " f ":" FNR ":" $0; exit }' "$f"
done
echo "@@firewall"
for s in firewalld ufw nftables pve-firewall iptables; do echo "$s $(systemctl is-active "$s" 2>/dev/null)"; done
grep -qs '^ENABLED=yes' /etc/ufw/ufw.conf && echo "ufw-enabled"
if [ "$(systemctl is-active firewalld 2>/dev/null)" = active ] && command -v firewall-cmd >/dev/null 2>&1; then
  v=$(timeout 5 firewall-cmd --get-default-zone 2>/dev/null) && echo "detail Zone: $v"
  v=$(timeout 5 firewall-cmd --list-services 2>/dev/null) && echo "detail Allowed services: ${v:-none}"
  v=$(timeout 5 firewall-cmd --list-ports 2>/dev/null) && [ -n "$v" ] && echo "detail Allowed ports: $v"
fi
if [ "$(id -u)" = 0 ]; then
  if [ "$(systemctl is-active pve-firewall 2>/dev/null)" = active ]; then
    pve-firewall status 2>/dev/null | sed -n 's/^Status: /pve-status /p'
  fi
  if grep -qs '^ENABLED=yes' /etc/ufw/ufw.conf; then
    ufw status 2>/dev/null | sed -n '/^--/,$p' | sed '1d;/^ *$/d' | head -20 | sed 's/^/detail /'
  fi
  if [ "$(systemctl is-active nftables 2>/dev/null)" = active ]; then
    nft list ruleset 2>/dev/null | sed -n 's/.*hook input.*policy \([a-z]*\).*/nft-policy \1/p' | head -1
  fi
else
  echo "not-root"
fi
echo "@@certs"
if command -v openssl >/dev/null 2>&1 && command -v timeout >/dev/null 2>&1; then
  h=$(hostname)
  ss -tlnH 2>/dev/null | awk '{print $4}' | awk -F: '!seen[$NF]++' | {
    while read -r a; do
      p=${a##*:}; addr=${a%:*}
      case "$p" in 22|53) continue;; esac
      case "$addr" in '*'|0.0.0.0) addr=127.0.0.1;; '[::]') addr='[::1]';; esac
      addr=${addr%%[%]*}
      (
        c=$(timeout 3 openssl s_client -connect "$addr:$p" -servername "$h" </dev/null 2>/dev/null | openssl x509 -noout -enddate -subject -issuer 2>/dev/null)
        e=$(echo "$c" | sed -n 's/^notAfter=//p')
        s=$(echo "$c" | sed -n 's/^subject= *//p')
        i=$(echo "$c" | sed -n 's/^issuer= *//p')
        [ -n "$e" ] && printf 'cert %s|%s|%s|%s\n' "$p" "$e" "$s" "$i"
      ) &
    done
    wait
  }
else
  echo "no-openssl"
fi
echo "@@docker"
if command -v docker >/dev/null 2>&1; then
  t=""; command -v timeout >/dev/null 2>&1 && t="timeout 20"
  echo "version $($t docker version --format '{{.Server.Version}}' 2>/dev/null)"
  echo "compose $($t docker compose version --short 2>/dev/null)"
  $t docker ps -a --format 'c|@|{{.ID}}|@|{{.Names}}|@|{{.Image}}|@|{{.State}}|@|{{.Status}}|@|{{.Ports}}|@|{{.Label "com.docker.compose.project"}}|@|{{.Label "com.docker.compose.service"}}|@|{{.Label "com.docker.compose.project.working_dir"}}|@|{{.Label "com.docker.compose.project.config_files"}}' 2>&1 | head -500
fi
echo "@@advisories"
# Fedora's pending security advisories (dnf5, as root): what an update would fix.
if command -v dnf >/dev/null 2>&1; then
  if [ "$(id -u)" = 0 ] && dnf --version 2>/dev/null | head -n1 | grep -q dnf5; then
    timeout 90 dnf -q advisory list --security --json 2>/dev/null
    echo "@@advisory_info"
    timeout 90 dnf -q advisory info --security --json 2>/dev/null
  else
    echo "skipped"
  fi
fi
echo "@@end"
"#;

/// Scans one host or all of them, stores the results, and returns every
/// host's latest summary. Each scan is recorded as a run (kind `AbomScan`)
/// with a result per host, so it shows on the Runs page with a log.
/// Scans these hosts (`None`: every host), recorded as one run.
pub async fn scan(state: &Arc<State>, only: Option<Vec<IpAddr>>, parent: Option<RunId>) -> Result<Vec<AbomSummary>> {
    let _guard = state.abom_lock.lock().await;

    let store = state.store.clone();
    let (id, parent) = tokio::task::spawn_blocking(move || -> Result<_> {
        let parent = match parent {
            Some(p) => store.run(p)?.map(|r| ScanParent { run: p, playbook: r.kind.label() }),
            None => None,
        };
        Ok((store.next_run_id()?, parent))
    })
    .await??;
    let mut record = RunRecord {
        id,
        kind: {
            let (ip, ips) = ygg_core::run::scan_fields(only.as_deref());
            RunKind::AbomScan { ip, parent, ips }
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
    let mut events = vec![RunEvent::PlayStart { name: record.kind.label() }, RunEvent::TaskStart { name: "Scan".into() }];
    for ev in &events {
        live.publish(ev.clone());
    }

    let result = scan_hosts(state, only, &live, &mut record, &mut events).await;
    record.finished_at = Some(now_unix());
    let (ok, bad) = record.hosts.values().fold((0, 0), |(o, b), h| if h.failed + h.unreachable > 0 { (o, b + 1) } else { (o + 1, b) });
    record.status = match (&result, ok, bad) {
        (Err(e), _, _) => {
            record.error = Some(format!("{e:#}"));
            RunStatus::Error
        }
        (_, _, 0) => RunStatus::Succeeded,
        (_, 0, _) => RunStatus::Failed,
        _ => RunStatus::Partial,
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

async fn save(state: &Arc<State>, record: &RunRecord) -> Result<()> {
    let (store, record) = (state.store.clone(), record.clone());
    tokio::task::spawn_blocking(move || store.put_run(&record)).await??;
    Ok(())
}

async fn scan_hosts(
    state: &Arc<State>,
    only: Option<Vec<IpAddr>>,
    live: &crate::runner::Live,
    record: &mut RunRecord,
    events: &mut Vec<RunEvent>,
) -> Result<Vec<AbomSummary>> {
    let store = state.store.clone();
    let hosts: Vec<Host> = tokio::task::spawn_blocking(move || store.hosts())
        .await??
        .into_iter()
        .filter(|h| only.as_ref().is_none_or(|ips| ips.contains(&h.ip)))
        .collect();
    if let Some(ips) = &only {
        let missing: Vec<String> = ips.iter().filter(|ip| !hosts.iter().any(|h| h.ip == **ip)).map(ToString::to_string).collect();
        if !missing.is_empty() {
            anyhow::bail!("no host {}", missing.join(", "));
        }
    }
    // Every host: the ones not monitored are still scanned (their data stays
    // fresh when they're up), but one that doesn't answer isn't counted.
    let not_counted: BTreeSet<IpAddr> = if only.is_none() { hosts.iter().filter(|h| !h.monitored()).map(|h| h.ip).collect() } else { BTreeSet::new() };
    record.not_monitored = hosts.iter().filter(|h| not_counted.contains(&h.ip)).map(ToString::to_string).collect();

    let limit = Arc::new(Semaphore::new(PARALLEL));
    let reach = state.reach;
    let mut tasks = JoinSet::new();
    for host in hosts {
        let limit = limit.clone();
        tasks.spawn(async move {
            let _permit = limit.acquire_owned().await;
            scan_host(reach, &host).await
        });
    }
    let mut results = Vec::new();
    while let Some(r) = tasks.join_next().await {
        let a = r?;
        // Each host's result goes to the log as soon as it's in.
        let (outcome, recap, msg) = match &a.error {
            None => (Outcome::Ok, HostRecap { ok: 1, ..Default::default() }, describe(&a)),
            // Not monitored: a problem is shown, quietly, and doesn't count against the scan.
            Some(e) if not_counted.contains(&a.ip) => (
                Outcome::Skipped,
                HostRecap { skipped: 1, last_error: Some(e.clone()), ..Default::default() },
                format!("Not monitored, so not counted: {}", describe(&a)),
            ),
            Some(e) if a.hostname.is_none() => {
                (Outcome::Unreachable, HostRecap { unreachable: 1, last_error: Some(e.clone()), ..Default::default() }, describe(&a))
            }
            Some(e) => (Outcome::Failed, HostRecap { failed: 1, last_error: Some(e.clone()), ..Default::default() }, describe(&a)),
        };
        let ev = RunEvent::HostResult {
            host: a.ip.to_string(),
            task: "Scan".into(),
            outcome,
            msg: Some(msg),
            output: None,
            action: Some(ABOM_SCAN_ACTION.into()),
        };
        live.publish(ev.clone());
        events.push(ev);
        record.hosts.insert(a.ip.to_string(), recap);
        results.push(a);
    }
    if !record.not_monitored.is_empty() {
        let ev = RunEvent::Output { line: format!("Not monitored, so not counted: {}.", record.not_monitored.join(", ")) };
        live.publish(ev.clone());
        events.push(ev);
    }
    let failed = results.iter().filter(|a| a.error.is_some()).count();
    // A scan that didn't reach its host keeps the last one that did. Compose
    // projects taken down since an earlier scan are still remembered; a scan
    // that failed partway keeps showing what Docker had before.
    let store = state.store.clone();
    let results = tokio::task::spawn_blocking(move || -> Result<Vec<Abom>> {
        let mut kept = Vec::with_capacity(results.len());
        for a in results {
            let earlier = store.abom(a.ip)?;
            let earlier_docker = earlier.as_ref().and_then(|e| e.docker.clone());
            let mut a = a.or_earlier(earlier);
            if a.unreached.is_none()
                && let Some(earlier) = earlier_docker
            {
                match &mut a.docker {
                    Some(d) => d.remember(&earlier),
                    None if a.error.is_some() => a.docker = Some(earlier),
                    None => {}
                }
            }
            kept.push(a);
        }
        Ok(kept)
    })
    .await??;
    info!(hosts = results.len(), failed, "ABOM scan finished");

    let store = state.store.clone();
    tokio::task::spawn_blocking(move || -> Result<Vec<AbomSummary>> {
        for a in &results {
            store.put_abom(a)?;
        }
        Ok(store.abom_summaries()?)
    })
    .await?
}

async fn scan_host(reach: Reach, host: &Host) -> Abom {
    let mut abom = Abom {
        ip: host.ip,
        scanned_at: now_unix(),
        error: None,
        hostname: None,
        os: None,
        kernel: None,
        arch: None,
        virtualization: None,
        package_manager: None,
        packages: Vec::new(),
        ports: Vec::new(),
        kernel_installed: None,
        ssh: None,
        firewall: None,
        certs: Vec::new(),
        notes: Vec::new(),
        docker: None,
        os_id: None,
        os_version_id: None,
        advisories: None,
        running_kernel_package: None,
        unreached: None,
    };

    let output = match reach.stream(host, "sh -s", SCRIPT.as_bytes(), SCAN_TIMEOUT, SCAN_MOST).await {
        Ok(output) => output,
        Err(Stopped::Io(e)) => {
            abom.error = Some(format!("running ssh: {e}"));
            return abom;
        }
        Err(Stopped::TimedOut) => {
            abom.error = Some("the scan took longer than 2 minutes".into());
            return abom;
        }
    };
    if output.status.code() == Some(255) {
        let (_, msg) = ygg_core::health::classify_ssh_error(&String::from_utf8_lossy(&output.stderr));
        abom.error = Some(msg);
        return abom;
    }
    let stdout = String::from_utf8_lossy(&output.stdout);
    parse(&stdout, &mut abom);
    if !stdout.contains("@@end") {
        abom.error = Some("the scan stopped partway; what it got is shown".into());
    }
    abom
}

/// One host's scan in a sentence or two, for the run log.
fn describe(a: &Abom) -> String {
    if let Some(e) = &a.error
        && a.hostname.is_none()
    {
        return e.clone();
    }
    let s = a.summary();
    let mut parts = Vec::new();
    if let Some(e) = &a.error {
        parts.push(format!("{e}."));
    }
    let kernel = a.kernel.as_deref().map(|k| format!(", kernel {k}")).unwrap_or_default();
    parts.push(format!("{}{kernel}.", a.os.as_deref().unwrap_or("Unknown OS")));
    parts.push(format!(
        "{} packages. Ports: {} open to the network, {} local only.",
        a.packages.len(),
        s.exposed(),
        a.ports.len() - s.exposed()
    ));
    if let Some(d) = &a.docker {
        parts.push(format!("Docker: {} of {} containers running.", d.running(), d.containers.len()));
    }
    let warnings: Vec<String> = a.findings(now_unix()).into_iter().filter(|f| f.warn).map(|f| f.text).collect();
    if warnings.is_empty() {
        parts.push("No findings.".into());
    } else {
        parts.push(format!("Findings: {}.", warnings.join("; ")));
    }
    parts.join(" ")
}

/// Fills `abom` from the script's output.
fn parse(out: &str, abom: &mut Abom) {
    let mut section = "";
    let mut system = Vec::new();
    let mut packages = BTreeSet::new();
    let mut ports = BTreeSet::new();
    let mut kernels = Vec::new();
    let mut sshd = Vec::new();
    let mut sshd_lines = Vec::new();
    let mut firewall = Vec::new();
    let mut certs = Vec::new();
    let mut docker = Vec::new();
    let mut owners = Vec::new();
    let mut advisories = String::new();
    let mut advisory_info = String::new();
    for line in out.lines() {
        if let Some(name) = line.strip_prefix("@@") {
            section = match name {
                "system" => "system",
                "virt" => "virt",
                "os" => "os",
                "packages" => "packages",
                "ports" => "ports",
                "kernels" => "kernels",
                "sshd" => "sshd",
                "sshd-lines" => "sshd-lines",
                "firewall" => "firewall",
                "certs" => "certs",
                "docker" => "docker",
                "portowners" => "portowners",
                "kernelpkg" => "kernelpkg",
                "advisories" => "advisories",
                "advisory_info" => "advisory_info",
                _ => "",
            };
            continue;
        }
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        match section {
            "system" => system.push(line.to_owned()),
            "virt" if abom.virtualization.is_none() => {
                if line.chars().all(|c| c.is_ascii_alphanumeric() || c == '-') {
                    abom.virtualization = Some(line.to_owned());
                }
            }
            "os" => {
                let value = |v: &str| v.trim_matches(['"', '\'']).to_owned();
                if let Some(v) = line.strip_prefix("PRETTY_NAME=") {
                    abom.os = Some(value(v));
                } else if let Some(v) = line.strip_prefix("ID=") {
                    abom.os_id = Some(value(v));
                } else if let Some(v) = line.strip_prefix("VERSION_ID=") {
                    abom.os_version_id = Some(value(v));
                }
            }
            "packages" if abom.package_manager.is_none() => {
                abom.package_manager = (line != "none").then(|| line.to_owned());
            }
            "packages" => {
                let mut f = line.split_whitespace();
                if let (Some(name), Some(version)) = (f.next(), f.next()) {
                    let arch = f.next().unwrap_or("").to_owned();
                    let (source, source_version) = (f.next().map(str::to_owned), f.next().map(str::to_owned));
                    packages.insert(Package { name: name.to_owned(), version: version.to_owned(), arch, source, source_version });
                }
            }
            "ports" => {
                if let Some(p) = parse_port(line) {
                    ports.insert(p);
                }
            }
            "kernels" => kernels.push(line),
            "sshd" => sshd.push(line),
            "sshd-lines" => sshd_lines.push(line),
            "firewall" => firewall.push(line),
            "certs" => certs.push(line),
            "docker" => docker.push(line),
            "portowners" => owners.push(line),
            "kernelpkg" if abom.running_kernel_package.is_none() => abom.running_kernel_package = Some(line.to_owned()),
            "advisories" => {
                advisories.push_str(line);
                advisories.push('\n');
            }
            "advisory_info" => {
                advisory_info.push_str(line);
                advisory_info.push('\n');
            }
            _ => {}
        }
    }
    abom.kernel = system.first().cloned();
    abom.arch = system.get(1).cloned();
    abom.hostname = system.get(2).cloned();
    abom.packages = packages.into_iter().collect();
    abom.ports = ports.into_iter().collect();
    for line in &owners {
        // "tcp 22 openssh-server openssh-9.9p1-3.fc43.src.rpm" (rpm) or "tcp 22 openssh-server openssh" (dpkg)
        let f: Vec<&str> = line.split_whitespace().collect();
        let (Some(proto), Some(Ok(port)), Some(owner)) = (f.first(), f.get(1).map(|p| p.parse::<u16>()), f.get(2)) else { continue };
        let source = f.get(3).map(|s| source_rpm_name(s).unwrap_or(s).to_owned());
        for p in abom.ports.iter_mut().filter(|p| p.proto == *proto && p.port == port) {
            p.owner = Some((*owner).to_owned());
            p.owner_source = source.clone();
        }
    }
    match advisories.trim() {
        "" => {}
        "skipped" => abom.notes.push("Fedora's security advisories weren't read (needs root and dnf5)".into()),
        list => match parse_advisories(list, &advisory_info) {
            Some(a) => abom.advisories = Some(a),
            None => abom.notes.push("Fedora's security advisories couldn't be read (dnf gave something unexpected)".into()),
        },
    }

    abom.kernel_installed = newest_kernel(&kernels);
    abom.ssh = parse_sshd(&sshd);
    if let Some(ssh) = &mut abom.ssh {
        ssh.password_set_by = password_set_by(&sshd_lines, ssh.password_authentication.as_deref());
    }
    match &abom.ssh {
        None if !sshd.is_empty() => abom.notes.push("SSH server settings weren't readable without root".into()),
        Some(s) if s.source != "sshd -T" => {
            abom.notes.push("SSH settings were read from the config files (without root), so they may miss some details".into())
        }
        _ => {}
    }
    if !firewall.is_empty() {
        let (fw, readable) = parse_firewall(&firewall);
        if !readable && fw.kind != "none" && fw.details.is_empty() {
            abom.notes.push(format!("Not root, so {}'s rules weren't read", fw.kind));
        }
        abom.firewall = Some(fw);
    }
    if certs.contains(&"no-openssl") {
        abom.notes.push("openssl isn't installed on this host, so certificates weren't checked".into());
    }
    let mut seen = BTreeSet::new();
    abom.certs = certs.iter().filter_map(|l| parse_cert(l)).filter(|c| seen.insert(c.port)).collect();
    if !docker.is_empty() {
        abom.docker = Some(parse_docker(&docker, abom.scanned_at));
    }
}

/// `version 28.5.1`, `compose 2.40.0`, then one `c|@|`-separated line per
/// container. Anything else is docker complaining (no permission, daemon down).
fn parse_docker(lines: &[&str], now: u64) -> Docker {
    let mut d = Docker::default();
    let some = |v: &str| (!v.trim().is_empty()).then(|| v.trim().to_owned());
    for line in lines {
        if let Some(v) = line.strip_prefix("version") {
            d.version = some(v);
        } else if let Some(v) = line.strip_prefix("compose") {
            d.compose_version = some(v);
        } else if let Some(rest) = line.strip_prefix("c|@|") {
            let f: Vec<&str> = rest.split("|@|").collect();
            if f.len() < 10 {
                continue;
            }
            let project = some(f[6]);
            d.containers.push(Container {
                id: f[0].to_owned(),
                name: f[1].to_owned(),
                image: f[2].to_owned(),
                state: f[3].to_owned(),
                status: f[4].to_owned(),
                ports: f[5].to_owned(),
                project: project.clone(),
                service: some(f[7]),
            });
            if let (Some(name), Some(dir)) = (project, some(f[8]))
                && d.project(&name).is_none()
            {
                let files = f[9].split(',').map(str::trim).filter(|f| !f.is_empty()).map(str::to_owned).collect();
                d.projects.push(ComposeProject { name, working_dir: dir, config_files: files, last_seen: now });
            }
        } else if d.error.is_none() {
            d.error = Some((*line).to_owned());
        }
    }
    d.containers.sort_by(|a, b| (&a.project, &a.name).cmp(&(&b.project, &b.name)));
    d.projects.sort_by(|a, b| a.name.cmp(&b.name));
    d
}

/// The newest kernel in /boot ("7.3.4-200.fc44.x86_64"), ignoring rescue images.
fn newest_kernel(names: &[&str]) -> Option<String> {
    names
        .iter()
        .filter(|n| !n.contains("rescue") && n.chars().next().is_some_and(|c| c.is_ascii_digit()))
        .max_by(|a, b| version_cmp(a, b))
        .map(|s| (*s).to_owned())
}

/// Compares versions with numbers compared as numbers: "6.8.0-100" > "6.8.0-45".
fn version_cmp(a: &str, b: &str) -> std::cmp::Ordering {
    fn chunks(s: &str) -> Vec<(bool, &str)> {
        let mut out = Vec::new();
        let mut start = 0;
        let bytes = s.as_bytes();
        for i in 1..=bytes.len() {
            if i == bytes.len() || bytes[i].is_ascii_digit() != bytes[start].is_ascii_digit() {
                out.push((bytes[start].is_ascii_digit(), &s[start..i]));
                start = i;
            }
        }
        out
    }
    let (ca, cb) = (chunks(a), chunks(b));
    for (x, y) in ca.iter().zip(&cb) {
        let o = match (x, y) {
            ((true, x), (true, y)) => x.parse::<u64>().unwrap_or(0).cmp(&y.parse::<u64>().unwrap_or(0)),
            ((_, x), (_, y)) => x.cmp(y),
        };
        if o.is_ne() {
            return o;
        }
    }
    ca.len().cmp(&cb.len())
}

/// `sshd -T` output or the raw config files. With config files, the first
/// value wins (as in sshd), `Match` blocks are skipped (each ends with its
/// file, `@file` marking where one starts), and settings left out get
/// OpenSSH's defaults.
fn parse_sshd(lines: &[&str]) -> Option<SshConfig> {
    let source = lines.first()?.strip_prefix("source ")?.to_owned();
    let effective = source == "sshd -T";
    let mut values: std::collections::BTreeMap<String, String> = Default::default();
    let mut ports = Vec::new();
    let mut in_match = false;
    for line in &lines[1..] {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if line.starts_with("@file ") {
            in_match = false;
            continue;
        }
        let mut f = line.splitn(2, |c: char| c.is_whitespace() || c == '=');
        let (Some(key), Some(value)) = (f.next(), f.next()) else { continue };
        let key = key.to_ascii_lowercase();
        let value = value.trim().trim_start_matches('=').trim().to_owned();
        if !effective && (in_match || key == "match") {
            in_match = true;
            continue;
        }
        if key == "port" {
            if let Ok(p) = value.parse() {
                ports.push(p);
            }
            continue;
        }
        // Older OpenSSH calls it this.
        let key = if key == "challengeresponseauthentication" { "kbdinteractiveauthentication".to_owned() } else { key };
        values.entry(key).or_insert(value);
    }
    if values.is_empty() && ports.is_empty() {
        return None;
    }
    let mut get = |k: &str, default: &str| {
        values.remove(k).or_else(|| (!effective && !default.is_empty()).then(|| default.to_owned()))
    };
    if ports.is_empty() && !effective {
        ports.push(22);
    }
    Some(SshConfig {
        password_set_by: None,
        source,
        permit_root_login: get("permitrootlogin", "prohibit-password"),
        password_authentication: get("passwordauthentication", "yes"),
        kbd_interactive_authentication: get("kbdinteractiveauthentication", "yes"),
        pubkey_authentication: get("pubkeyauthentication", "yes"),
        permit_empty_passwords: get("permitemptypasswords", "no"),
        x11_forwarding: get("x11forwarding", "no"),
        use_pam: get("usepam", "no"),
        ports,
    })
}

/// Where PasswordAuthentication's value comes from, from the scan's `read
/// <file>` and `set <file>:<number>:<line>` lines: "file, line N" when the first
/// line that sets it says what sshd uses, "" when the files were read and none
/// sets it (OpenSSH's default, yes), and `None` when it can't be told (nothing
/// readable, or the lines and sshd disagree).
fn password_set_by(lines: &[&str], uses: Option<&str>) -> Option<String> {
    if !lines.iter().any(|l| l.starts_with("read ")) {
        return None;
    }
    let uses = uses?.to_ascii_lowercase();
    let Some(set) = lines.iter().find_map(|l| l.strip_prefix("set ")) else {
        return (uses == "yes").then(String::new);
    };
    let (file, rest) = set.split_once(':')?;
    let (number, line) = rest.split_once(':')?;
    let says = line.trim().split_once(|c: char| c.is_whitespace() || c == '=')?.1.trim().trim_start_matches('=').trim().to_ascii_lowercase();
    (says == uses).then(|| format!("{file}, line {number}"))
}

/// Picks the firewall that's actually filtering. Returns whether the login
/// could read its rules (root).
fn parse_firewall(lines: &[&str]) -> (Firewall, bool) {
    let active = |s: &str| lines.iter().any(|l| l.split_whitespace().collect::<Vec<_>>() == [s, "active"]);
    let ufw_on = lines.contains(&"ufw-enabled");
    let pve = lines.iter().find_map(|l| l.strip_prefix("pve-status "));
    let pve_on = pve.is_none_or(|s| !s.starts_with("disabled"));
    let mut details: Vec<String> =
        lines.iter().filter_map(|l| l.strip_prefix("detail ")).map(|d| d.split_whitespace().collect::<Vec<_>>().join(" ")).collect();
    let kind = if active("firewalld") {
        "firewalld"
    } else if active("ufw") && ufw_on {
        "ufw"
    } else if active("pve-firewall") && pve_on {
        "pve-firewall"
    } else if active("nftables") {
        "nftables"
    } else if active("iptables") {
        "iptables"
    } else {
        "none"
    };
    match lines.iter().find_map(|l| l.strip_prefix("nft-policy ")) {
        Some("drop") => details.push("Incoming traffic is blocked unless a rule allows it".into()),
        Some("accept") => details.push("Incoming traffic is allowed unless a rule blocks it".into()),
        _ => {}
    }
    if active("pve-firewall") && !pve_on {
        details.push("Proxmox's firewall is installed but turned off".into());
    }
    if active("ufw") && !ufw_on && kind == "none" {
        details.push("ufw is installed but turned off".into());
    }
    let root = !lines.contains(&"not-root");
    (Firewall { kind: kind.to_owned(), details }, root)
}

/// `cert PORT|Jan  1 00:00:00 2026 GMT|CN = nas|CN = My CA`
pub(crate) fn parse_cert(line: &str) -> Option<Cert> {
    let mut f = line.strip_prefix("cert ")?.splitn(4, '|');
    let port = f.next()?.parse().ok()?;
    let date = f.next()?.split_whitespace().collect::<Vec<_>>().join(" ");
    let not_after = chrono::NaiveDateTime::parse_from_str(&date, "%b %d %H:%M:%S %Y GMT").ok()?.and_utc().timestamp();
    Some(Cert {
        port,
        subject: f.next().unwrap_or("").trim().to_owned(),
        issuer: f.next().unwrap_or("").trim().to_owned(),
        not_after: not_after.max(0) as u64,
    })
}

/// One `ss -tulnH[p]` line:
/// `tcp LISTEN 0 4096 0.0.0.0:22 0.0.0.0:* users:(("sshd",pid=812,fd=3))`
/// `openssh-9.9p1-3.fc43.src.rpm` → `openssh`.
fn source_rpm_name(s: &str) -> Option<&str> {
    let base = s.strip_suffix(".src.rpm")?;
    let (rest, _release) = base.rsplit_once('-')?;
    Some(rest.rsplit_once('-')?.0)
}

/// `dnf advisory list --security --json` (what applies here) and `advisory
/// info` (titles, references): the Critical and Important ones.
fn parse_advisories(list: &str, info: &str) -> Option<Vec<Advisory>> {
    #[derive(serde::Deserialize)]
    struct Entry {
        name: String,
        #[serde(default)]
        severity: String,
        nevra: String,
    }
    let list: Vec<Entry> = serde_json::from_str(list).ok()?;
    let info: serde_json::Map<String, serde_json::Value> = serde_json::from_str(info).unwrap_or_default();
    let mut out: Vec<Advisory> = Vec::new();
    for e in list.into_iter().filter(|e| matches!(e.severity.as_str(), "Critical" | "Important")) {
        if let Some(a) = out.iter_mut().find(|a| a.id == e.name) {
            if !a.packages.contains(&e.nevra) {
                a.packages.push(e.nevra);
            }
            continue;
        }
        let details = info.get(&e.name);
        let text = |k: &str| details.and_then(|d| d.get(k)).and_then(|v| v.as_str()).unwrap_or("").to_owned();
        let refs = details.and_then(|d| d.get("references")).map(ToString::to_string).unwrap_or_default();
        let mut cves: Vec<String> = cve_ids(&refs);
        cves.sort();
        cves.dedup();
        out.push(Advisory { id: e.name, severity: e.severity, title: text("Title"), issued: text("Issued"), cves, packages: vec![e.nevra] });
    }
    Some(out)
}

/// Every `CVE-YYYY-NNNN…` in some text.
fn cve_ids(text: &str) -> Vec<String> {
    let b = text.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while let Some(off) = text[i..].find("CVE-") {
        let start = i + off;
        let mut j = start + 4;
        let year = b[j..].iter().take_while(|c| c.is_ascii_digit()).count();
        j += year;
        if year == 4 && b.get(j) == Some(&b'-') {
            let n = b[j + 1..].iter().take_while(|c| c.is_ascii_digit()).count();
            if n >= 4 {
                out.push(text[start..j + 1 + n].to_owned());
                i = j + 1 + n;
                continue;
            }
        }
        i = start + 4;
    }
    out
}

fn parse_port(line: &str) -> Option<Port> {
    let cols: Vec<&str> = line.split_whitespace().collect();
    let proto = *cols.first()?;
    if proto != "tcp" && proto != "udp" {
        return None;
    }
    let (address, port) = cols.get(4)?.rsplit_once(':')?;
    // The process column can contain spaces ("Plex Media Serv"), so take the rest of the line.
    let rest = cols.get(6..).map(|c| c.join(" ")).unwrap_or_default();
    let process = rest.find("((\"").and_then(|i| {
        let start = i + 3;
        let end = rest[start..].find('"')? + start;
        Some(rest[start..end].to_owned())
    });
    Some(Port { proto: proto.to_owned(), port: port.parse().ok()?, address: address.to_owned(), process, owner: None, owner_source: None })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_a_scan() {
        let out = r#"@@system
6.17.7-300.fc43.x86_64
x86_64
plex
@@virt
kvm
@@os
NAME="Fedora Linux"
ID=fedora
VERSION_ID=43
PRETTY_NAME="Fedora Linux 43 (Server Edition)"
@@packages
rpm
openssl-libs 3.5.1-3.fc43 x86_64
bash 5.3.0-2.fc43 x86_64
@@ports
tcp   LISTEN 0      4096         0.0.0.0:22         0.0.0.0:*    users:(("sshd",pid=812,fd=3))
tcp   LISTEN 0      4096       127.0.0.1:631        0.0.0.0:*    users:(("cupsd",pid=900,fd=7))
tcp   LISTEN 0      4096            [::]:32400         [::]:*    users:(("Plex Media Serv",pid=1,fd=3))
udp   UNCONN 0      0      127.0.0.53%lo:53         0.0.0.0:*
@@kernels
0-rescue-6c2f1e
6.17.7-300.fc43.x86_64
6.17.10-300.fc43.x86_64
@@sshd
source sshd -T
port 22
permitrootlogin without-password
passwordauthentication no
kbdinteractiveauthentication no
pubkeyauthentication yes
permitemptypasswords no
x11forwarding no
@@firewall
firewalld active
ufw inactive
nftables inactive
pve-firewall inactive
iptables inactive
detail Zone: FedoraServer
detail Allowed services: cockpit  dhcpv6-client ssh
@@certs
cert 9090|Mar  4 12:00:00 2027 GMT|CN = plex|CN = Local CA
cert 9090|Mar  4 12:00:00 2027 GMT|CN = plex|CN = Local CA
@@portowners
tcp 22 openssh-server openssh-9.9p1-3.fc43.src.rpm
tcp 32400 plexmediaserver plexmediaserver-1.42.1.10060-4e8b05daf.src.rpm
@@advisories
[
  {"name":"FEDORA-2026-aaa","type":"security","severity":"Critical","nevra":"openssh-server-9.9p1-5.fc43.x86_64","buildtime":"x"},
  {"name":"FEDORA-2026-aaa","type":"security","severity":"Critical","nevra":"openssh-clients-9.9p1-5.fc43.x86_64","buildtime":"x"},
  {"name":"FEDORA-2026-bbb","type":"security","severity":"Moderate","nevra":"kernel-7.3.3-100.fc43.x86_64","buildtime":"x"}
]
@@advisory_info
{"FEDORA-2026-aaa":{"Name":"FEDORA-2026-aaa","Title":"openssh-9.9p1-5.fc43","Severity":"Critical","Issued":"2026-11-19 10:00:00",
 "references":[{"Title":"CVE-2026-1111 openssh: remote code execution [fedora-all]","Id":"1","Type":"bugzilla"},
               {"Title":"CVE-2026-22222 openssh: and another","Id":"2","Type":"bugzilla"}]}}
@@end
"#;
        let mut a = Abom {
            ip: "198.51.100.110".parse().unwrap(),
            scanned_at: 0,
            error: None,
            hostname: None,
            os: None,
            kernel: None,
            arch: None,
            virtualization: None,
            package_manager: None,
            packages: vec![],
            ports: vec![],
            kernel_installed: None,
            ssh: None,
            firewall: None,
            certs: vec![],
            notes: vec![],
            docker: None,
            os_id: None,
            os_version_id: None,
            advisories: None,
            running_kernel_package: None,
            unreached: None,
        };
        parse(out, &mut a);
        assert_eq!(a.kernel.as_deref(), Some("6.17.7-300.fc43.x86_64"));
        assert_eq!(a.arch.as_deref(), Some("x86_64"));
        assert_eq!(a.hostname.as_deref(), Some("plex"));
        assert_eq!(a.virtualization.as_deref(), Some("kvm"));
        assert_eq!(a.os.as_deref(), Some("Fedora Linux 43 (Server Edition)"));
        assert_eq!(a.package_manager.as_deref(), Some("rpm"));
        assert_eq!(a.packages.iter().map(|p| p.name.as_str()).collect::<Vec<_>>(), ["bash", "openssl-libs"]);
        assert_eq!(a.ports.len(), 4);
        let ssh = a.ports.iter().find(|p| p.port == 22).unwrap();
        assert_eq!((ssh.address.as_str(), ssh.process.as_deref(), ssh.local_only()), ("0.0.0.0", Some("sshd"), false));
        assert!(a.ports.iter().find(|p| p.port == 631).unwrap().local_only());
        let plex = a.ports.iter().find(|p| p.port == 32400).unwrap();
        assert_eq!((plex.address.as_str(), plex.process.as_deref()), ("[::]", Some("Plex Media Serv")), "names with spaces");
        let ssh_owner = a.ports.iter().find(|p| p.port == 22).unwrap();
        assert_eq!((ssh_owner.owner.as_deref(), ssh_owner.owner_source.as_deref()), (Some("openssh-server"), Some("openssh")));
        assert_eq!(plex.owner_source.as_deref(), Some("plexmediaserver"));
        let adv = a.advisories.as_ref().expect("advisories read");
        assert_eq!(adv.len(), 1, "only Critical and Important");
        assert_eq!(adv[0].id, "FEDORA-2026-aaa");
        assert_eq!(adv[0].packages.len(), 2);
        assert_eq!(adv[0].cves, ["CVE-2026-1111", "CVE-2026-22222"]);
        assert_eq!(a.os_id.as_deref(), Some("fedora"));
        assert!(a.ports.iter().find(|p| p.port == 53).unwrap().local_only(), "systemd-resolved stub");

        assert_eq!(a.kernel_installed.as_deref(), Some("6.17.10-300.fc43.x86_64"), "10 > 7, rescue ignored");
        let ssh = a.ssh.as_ref().unwrap();
        assert_eq!(ssh.password_authentication.as_deref(), Some("no"));
        assert_eq!(ssh.ports, [22]);
        let fw = a.firewall.as_ref().unwrap();
        assert_eq!(fw.kind, "firewalld");
        assert_eq!(fw.details[1], "Allowed services: cockpit dhcpv6-client ssh");
        assert_eq!(a.certs.len(), 1, "deduplicated by port");
        assert_eq!((a.certs[0].subject.as_str(), a.certs[0].not_after), ("CN = plex", 1_804_161_600));
        assert!(a.notes.is_empty(), "{:?}", a.notes);
    }

    #[test]
    fn docker_containers_and_projects() {
        let lines = [
            "version 28.5.1",
            "compose 2.40.0",
            "c|@|a1|@|zomboid|@|danixu86/project-zomboid-dedicated-server|@|exited|@|Exited (0) 3 weeks ago|@||@|zomboid|@|server|@|/opt/zomboid|@|/opt/zomboid/docker-compose.yml",
            "c|@|b2|@|sonarr|@|lscr.io/linuxserver/sonarr|@|running|@|Up 2 days|@|0.0.0.0:8989->8989/tcp, [::]:8989->8989/tcp|@|arr|@|sonarr|@|/opt/arr|@|/opt/arr/compose.yml,/opt/arr/override.yml",
            "c|@|c3|@|loose|@|alpine|@|created|@|Created|@||@||@||@||@|",
        ];
        let d = parse_docker(&lines, 7);
        assert_eq!((d.version.as_deref(), d.compose_version.as_deref()), (Some("28.5.1"), Some("2.40.0")));
        assert_eq!(d.containers.iter().map(|c| c.name.as_str()).collect::<Vec<_>>(), ["loose", "sonarr", "zomboid"]);
        assert_eq!(d.container("zomboid").unwrap().state, "exited", "stopped containers are listed");
        assert_eq!(d.container("loose").unwrap().project, None);
        assert_eq!(d.project("arr").unwrap().config_files, ["/opt/arr/compose.yml", "/opt/arr/override.yml"]);
        assert_eq!(d.project("zomboid").unwrap().working_dir, "/opt/zomboid");
        assert!(d.error.is_none());

        let denied = parse_docker(&["version ", "compose 2.40.0", "permission denied while trying to connect to the Docker daemon socket"], 0);
        assert_eq!(denied.version, None);
        assert!(denied.error.unwrap().starts_with("permission denied"));
    }

    #[test]
    fn sshd_config_files_get_defaults() {
        let lines = ["source config files", "# comment", "Include /etc/ssh/sshd_config.d/*.conf", "PermitRootLogin yes",
            "PermitRootLogin no", "Match User backup", "PasswordAuthentication no"];
        let s = parse_sshd(&lines).unwrap();
        assert_eq!(s.permit_root_login.as_deref(), Some("yes"), "first value wins");
        assert_eq!(s.password_authentication.as_deref(), Some("yes"), "Match blocks skipped; OpenSSH default");
        assert_eq!(s.ports, [22]);
        assert!(parse_sshd(&["source config files"]).is_none(), "nothing readable");

        // A Match block in a drop-in ends with its file; indented lines count; comments don't.
        let lines = ["source config files", "@file /etc/ssh/sshd_config.d/45-backup.conf", "Match User backup",
            "    PasswordAuthentication yes", "@file /etc/ssh/sshd_config", "  #PasswordAuthentication yes",
            "  PasswordAuthentication no", "KbdInteractiveAuthentication no", "UsePAM yes"];
        let s = parse_sshd(&lines).unwrap();
        assert_eq!(s.password_authentication.as_deref(), Some("no"), "the main file after a drop-in's Match block");
        assert_eq!(s.kbd_interactive_authentication.as_deref(), Some("no"));
        assert_eq!(s.use_pam.as_deref(), Some("yes"));
    }

    #[test]
    fn a_scan_says_where_password_logins_come_from() {
        let scan = |lines: &str| {
            let mut a = Abom {
                ip: "192.0.2.10".parse().unwrap(),
                scanned_at: 0,
                error: None,
                hostname: None,
                os: None,
                kernel: None,
                arch: None,
                virtualization: None,
                package_manager: None,
                packages: vec![],
                ports: vec![],
                kernel_installed: None,
                ssh: None,
                firewall: None,
                certs: vec![],
                notes: vec![],
                docker: None,
                os_id: None,
                os_version_id: None,
                advisories: None,
                running_kernel_package: None,
                unreached: None,
            };
            parse(&format!("@@sshd\nsource sshd -T\npasswordauthentication yes\nkbdinteractiveauthentication no\n@@sshd-lines\n{lines}"), &mut a);
            a.ssh.and_then(|s| s.password_set_by)
        };
        let cloud = "/etc/ssh/sshd_config.d/50-cloud-init.conf";
        // The first line that sets it, as sshd reads the files.
        let lines = format!("read {cloud}\nset {cloud}:3:PasswordAuthentication yes\nread /etc/ssh/sshd_config\nset /etc/ssh/sshd_config:12:PasswordAuthentication no");
        assert_eq!(scan(&lines).as_deref(), Some("/etc/ssh/sshd_config.d/50-cloud-init.conf, line 3"));
        // No line sets it (a commented-out one isn't listed): OpenSSH's default.
        assert_eq!(scan("read /etc/ssh/sshd_config").as_deref(), Some(""));
        // Nothing readable, or a line that isn't what sshd uses: it can't tell.
        assert_eq!(scan(""), None);
        assert_eq!(scan("read /etc/ssh/sshd_config\nset /etc/ssh/sshd_config:5:PasswordAuthentication=no"), None);
    }

    #[test]
    fn firewall_choice() {
        let fw = |l: &[&str]| parse_firewall(l).0;
        assert_eq!(fw(&["firewalld inactive", "ufw active", "not-root"]).kind, "none", "ufw installed but off");
        assert_eq!(fw(&["ufw active", "ufw-enabled"]).kind, "ufw");
        let pve = fw(&["pve-firewall active", "pve-status disabled/running"]);
        assert_eq!(pve.kind, "none");
        assert_eq!(pve.details, ["Proxmox's firewall is installed but turned off"]);
        assert_eq!(fw(&["pve-firewall active", "not-root"]).kind, "pve-firewall");
        assert_eq!(fw(&["nftables active", "nft-policy drop"]).details, ["Incoming traffic is blocked unless a rule allows it"]);
    }
}
