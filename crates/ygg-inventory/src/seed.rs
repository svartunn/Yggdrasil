//! Inventory YAML ("seed" files): what `yggdrasil inventory import` reads and
//! `inventory export` writes. The format is documented in docs/workflows/hosts.md ("Inventory files").
//!
//! Import is an upsert: running it again updates hosts rather than duplicating
//! them, and never removes anything that isn't in the file.

use std::collections::btree_map::Entry;
use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use ygg_core::{Group, Host, Vars, validate_group_name};
use ygg_store::Store;

use crate::{Error, Result};

#[derive(Debug, Default, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Seed {
    /// Appended to names without a dot: `plex` becomes `plex.<domain>`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub domain: Option<String>,
    /// Applied to every host that doesn't set the field itself.
    #[serde(default, skip_serializing_if = "HostSeed::is_empty")]
    pub defaults: HostSeed,
    /// Hosts that aren't in any group.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub hosts: BTreeMap<String, HostSeed>,
    #[serde(default)]
    pub groups: BTreeMap<String, GroupSeed>,
}

#[derive(Debug, Default, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct GroupSeed {
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub hosts: BTreeMap<String, HostSeed>,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub children: BTreeSet<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub vars: Vars,
}

#[derive(Debug, Default, Clone, PartialEq, Deserialize, Serialize)]
pub struct HostSeed {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ansible_user: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ssh_key: Option<PathBuf>,
    /// Any other key becomes a host variable.
    #[serde(flatten)]
    pub vars: Vars,
}

impl Seed {
    pub fn load(path: &Path) -> Result<Self> {
        Ok(serde_yaml_ng::from_str(&std::fs::read_to_string(path)?)?)
    }

    pub fn parse(yaml: &str) -> Result<Self> {
        Ok(serde_yaml_ng::from_str(yaml)?)
    }

    fn full_name(&self, raw: Option<&str>) -> Option<String> {
        let raw = raw.map(str::trim).filter(|n| !n.is_empty() && !n.eq_ignore_ascii_case("todo"))?;
        match &self.domain {
            Some(domain) if !raw.contains('.') => Some(format!("{raw}.{domain}")),
            _ => Some(raw.to_owned()),
        }
    }
}

#[derive(Debug, Default, PartialEq)]
pub struct ImportReport {
    pub hosts_added: usize,
    pub hosts_updated: usize,
    pub groups: usize,
    /// IPs that still have no display name.
    pub unnamed: Vec<IpAddr>,
}

/// Merges the seed into the store.
pub fn import(seed: &Seed, store: &Store) -> Result<ImportReport> {
    let mut report = ImportReport::default();

    // Build every host in memory first so a host listed in two groups is
    // merged once, and a bad entry aborts before anything is written.
    for (group_name, group_seed) in &seed.groups {
        validate_group_name(group_name).map_err(Error::BadGroup)?;
        for child in &group_seed.children {
            validate_group_name(child).map_err(Error::BadGroup)?;
        }
    }
    let entries = seed.hosts.iter().map(|(ip, h)| (None, ip, h)).chain(
        seed.groups.iter().flat_map(|(g, gs)| gs.hosts.iter().map(move |(ip, h)| (Some(g), ip, h))),
    );
    // Each host with whether it's new and whether it was monitored before.
    let mut hosts: BTreeMap<IpAddr, (Host, bool, bool)> = BTreeMap::new();
    for (group_name, ip_text, host_seed) in entries {
        let ip: IpAddr = ip_text.parse().map_err(|_| Error::BadIp(ip_text.clone()))?;
        let (host, _, _) = match hosts.entry(ip) {
            Entry::Occupied(e) => e.into_mut(),
            Entry::Vacant(e) => {
                let existing = store.host(ip)?;
                let is_new = existing.is_none();
                let was = existing.as_ref().is_none_or(Host::monitored);
                e.insert((existing.unwrap_or_else(|| Host::new(ip)), is_new, was))
            }
        };
        apply(seed, &seed.defaults, host, false);
        apply(seed, host_seed, host, true);
        if let Some(g) = group_name {
            host.groups.insert(g.clone());
        }
    }

    for (group_name, group_seed) in &seed.groups {
        let mut group = store
            .group(group_name)?
            .unwrap_or_else(|| Group { name: group_name.clone(), ..Default::default() });
        group.children.extend(group_seed.children.iter().cloned());
        group.vars.extend(group_seed.vars.clone());
        store.put_group(&group)?;
        report.groups += 1;
    }

    for (mut host, is_new, was) in hosts.into_values() {
        // Turned back on by the file: its checks count from now.
        host.note_monitoring(was, ygg_core::health::now_unix());
        if is_new {
            report.hosts_added += 1;
        } else {
            report.hosts_updated += 1;
        }
        if host.name.is_none() {
            report.unnamed.push(host.ip);
        }
        store.put_host(&host)?;
    }
    Ok(report)
}

impl HostSeed {
    fn is_empty(&self) -> bool {
        self.name.is_none() && self.ansible_user.is_none() && self.ssh_key.is_none() && self.vars.is_empty()
    }

    fn of(h: &Host) -> Self {
        HostSeed { name: h.name.clone(), ansible_user: h.ansible_user.clone(), ssh_key: h.ssh_key.clone(), vars: h.vars.clone() }
    }
}

/// The whole inventory as a seed: importing it into an empty database gives
/// back the same hosts and groups. Every field is written out on each host (no
/// `domain` or `defaults`), so nothing depends on shorthand. A host in several
/// groups is listed in full under each; import merges them.
pub fn export(hosts: &[Host], groups: &[Group]) -> Seed {
    let mut seed = Seed::default();
    for g in groups {
        seed.groups.insert(
            g.name.clone(),
            GroupSeed { hosts: BTreeMap::new(), children: g.children.clone(), vars: g.vars.clone() },
        );
    }
    for h in hosts {
        if h.groups.is_empty() {
            seed.hosts.insert(h.ip.to_string(), HostSeed::of(h));
        }
        for g in &h.groups {
            seed.groups.entry(g.clone()).or_default().hosts.insert(h.ip.to_string(), HostSeed::of(h));
        }
    }
    seed
}

impl Seed {
    /// YAML for `yggdrasil inventory export`, with a header saying how it re-imports.
    pub fn to_yaml(&self, when: &str) -> Result<String> {
        Ok(format!(
            "# Yggdrasil inventory, exported {when} (`yggdrasil inventory export`).\n\
             #\n\
             # Each host is keyed by its IP; `name` is the display name shown as `name (ip)`.\n\
             # Edit, then load it back with:  yggdrasil inventory import <this file>\n\
             #\n\
             # Import adds hosts and updates the fields written here. It never deletes: a host\n\
             # taken out of this file stays (remove it with `yggdrasil inventory rm <ip>`), a\n\
             # field taken out keeps its value, and a group taken off a host stays on it.\n\n{}",
            serde_yaml_ng::to_string(self)?
        ))
    }
}

/// Copies fields from `src` onto `host`. Defaults (`overwrite == false`) only
/// fill gaps; host entries overwrite.
fn apply(seed: &Seed, src: &HostSeed, host: &mut Host, overwrite: bool) {
    fn set<T: Clone>(dst: &mut Option<T>, src: &Option<T>, overwrite: bool) {
        if src.is_some() && (overwrite || dst.is_none()) {
            *dst = src.clone();
        }
    }
    set(&mut host.name, &seed.full_name(src.name.as_deref()), overwrite);
    set(&mut host.ansible_user, &src.ansible_user, overwrite);
    set(&mut host.ssh_key, &src.ssh_key, overwrite);
    for (k, v) in &src.vars {
        if overwrite || !host.vars.contains_key(k) {
            host.vars.insert(k.clone(), v.clone());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SEED: &str = r#"
domain: example.com
defaults:
  ansible_user: root
  ssh_key: ~/.ssh/lab_key
groups:
  lan:
    hosts:
      198.51.100.41:  { name: truenas, ssh_key: ~/.ssh/truenas }
      198.51.100.50:  { name: TODO }
      198.51.100.200: { name: nas.example.org, ansible_user: ops, http_port: 8080 }
  media:
    hosts:
      198.51.100.41: {}
"#;

    fn store() -> (tempfile::TempDir, Store) {
        let tmp = tempfile::tempdir().unwrap();
        let store = Store::open(&tmp.path().join("db.redb")).unwrap();
        (tmp, store)
    }

    #[test]
    fn a_file_that_turns_monitoring_back_on_records_when() {
        let (_tmp, store) = store();
        let mut h = Host::new("198.51.100.42".parse().unwrap());
        h.set_monitored(false);
        store.put_host(&h).unwrap();
        import(&Seed::parse("hosts:\n  198.51.100.42: { name: back }\n").unwrap(), &store).unwrap();
        assert_eq!(store.host(h.ip).unwrap().unwrap().monitored_since(), None, "still off: the file didn't say");
        import(&Seed::parse("hosts:\n  198.51.100.42: { monitor: true }\n").unwrap(), &store).unwrap();
        let back = store.host(h.ip).unwrap().unwrap();
        assert!(back.monitored() && back.monitored_since().is_some(), "turned back on by the file");
    }

    #[test]
    fn imports_and_merges() {
        let (_tmp, store) = store();
        let report = import(&Seed::parse(SEED).unwrap(), &store).unwrap();
        assert_eq!(report.hosts_added, 3);
        assert_eq!(report.groups, 2);
        assert_eq!(report.unnamed, ["198.51.100.50".parse::<IpAddr>().unwrap()]);

        let truenas = store.host("198.51.100.41".parse().unwrap()).unwrap().unwrap();
        assert_eq!(truenas.to_string(), "truenas.example.com (198.51.100.41)");
        assert_eq!(truenas.ssh_key.unwrap(), PathBuf::from("~/.ssh/truenas"));
        assert_eq!(truenas.ansible_user.as_deref(), Some("root"));
        assert_eq!(truenas.groups.into_iter().collect::<Vec<_>>(), ["lan", "media"]);

        let nas = store.host("198.51.100.200".parse().unwrap()).unwrap().unwrap();
        assert_eq!(nas.name.as_deref(), Some("nas.example.org"));
        assert_eq!(nas.ansible_user.as_deref(), Some("ops"));
        assert_eq!(nas.vars["http_port"], 8080);
    }

    #[test]
    fn reimport_is_idempotent() {
        let (_tmp, store) = store();
        let seed = Seed::parse(SEED).unwrap();
        import(&seed, &store).unwrap();
        let before = store.hosts().unwrap();
        let report = import(&seed, &store).unwrap();
        assert_eq!((report.hosts_added, report.hosts_updated), (0, 3));
        assert_eq!(store.hosts().unwrap(), before);
    }

    #[test]
    fn export_imports_back_to_the_same_inventory() {
        let (_tmp, store) = store();
        import(&Seed::parse(SEED).unwrap(), &store).unwrap();
        let mut loner = Host::new("10.0.0.9".parse().unwrap());
        loner.name = Some("loner.example.org".into());
        store.put_host(&loner).unwrap();
        store.put_group(&Group { name: "media".into(), children: ["lan".into()].into(), vars: [("tier".into(), "gold".into())].into() }).unwrap();

        let yaml = export(&store.hosts().unwrap(), &store.groups().unwrap()).to_yaml("today").unwrap();
        assert!(yaml.contains("\nhosts:\n  10.0.0.9:"), "a host in no group is listed at the top: {yaml}");

        let (_tmp2, fresh) = super::tests::store();
        import(&Seed::parse(&yaml).unwrap(), &fresh).unwrap();
        assert_eq!(fresh.hosts().unwrap(), store.hosts().unwrap());
        assert_eq!(fresh.groups().unwrap(), store.groups().unwrap());

        // Importing it over the database it came from changes nothing.
        let report = import(&Seed::parse(&yaml).unwrap(), &store).unwrap();
        assert_eq!((report.hosts_added, report.hosts_updated), (0, 4));
    }

    /// The complete example in docs/workflows/hosts.md ("Inventory files"), read
    /// from the page itself: if the page changes, this checks the new text.
    fn documented() -> String {
        let doc = include_str!("../../../docs/workflows/hosts.md");
        let section = &doc[doc.find("## Inventory files").expect("the Inventory files section")..];
        let start = section.find("```yaml\n").expect("its YAML example") + "```yaml\n".len();
        let len = section[start..].find("```").expect("the example's end");
        section[start..start + len].to_owned()
    }

    #[test]
    fn the_documented_example_imports_as_documented() {
        let (_tmp, store) = store();
        let report = import(&Seed::parse(&documented()).unwrap(), &store).unwrap();
        assert_eq!((report.hosts_added, report.groups), (4, 3));
        let host = |ip: &str| store.host(ip.parse().unwrap()).unwrap().unwrap();

        let router = host("192.168.1.5");
        assert_eq!(router.name.as_deref(), Some("router.home.arpa"), "domain added");
        assert!(router.groups.is_empty(), "top-level hosts are in no group");
        assert_eq!(router.ansible_user.as_deref(), Some("root"), "from defaults");

        let nas = host("192.168.1.10");
        assert_eq!(nas.ssh_key.unwrap(), PathBuf::from("~/.ssh/nas"), "its own key beats defaults");

        let media = host("192.168.1.20");
        assert_eq!(media.name.as_deref(), Some("media.home.arpa"), "has a dot: as written");
        assert_eq!(media.ansible_user.as_deref(), Some("admin"));
        assert_eq!(media.vars["http_port"], 8080);
        assert_eq!(media.groups.into_iter().collect::<Vec<_>>(), ["lan", "media"]);

        assert_eq!(host("192.168.1.30").name, None, "TODO leaves it unnamed");
        assert_eq!(store.group("media").unwrap().unwrap().vars["backup_window"], "02:00");
        assert!(store.group("servers").unwrap().unwrap().children.contains("lan"));
    }

    #[test]
    fn bad_input_writes_nothing() {
        let (_tmp, store) = store();
        let bad = "groups:\n  lan:\n    hosts:\n      198.51.100.509: {}\n";
        assert!(matches!(import(&Seed::parse(bad).unwrap(), &store), Err(Error::BadIp(_))));
        assert!(store.hosts().unwrap().is_empty());

        assert!(Seed::parse("grups: {}").is_err(), "typos in top-level keys are caught");
    }
}
