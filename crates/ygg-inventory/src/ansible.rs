//! Ansible's dynamic inventory JSON (what an inventory script prints for `--list` / `--host`).
//! See <https://docs.ansible.com/ansible/latest/dev_guide/developing_inventory.html>.

use std::collections::{BTreeMap, BTreeSet};

use serde_json::{Map, Value, json};
use ygg_core::paths::expand_tilde;
use ygg_core::{Group, Host};

/// Variables Ansible sees for one host. `ygg_name` carries the display name
/// so playbooks can use it (e.g. for setting hostnames).
pub fn host_vars(host: &Host) -> Value {
    let mut vars: Map<String, Value> = host.vars.clone().into_iter().collect();
    if let Some(user) = &host.ansible_user {
        vars.insert("ansible_user".into(), user.clone().into());
    }
    if let Some(key) = &host.ssh_key {
        vars.insert(
            "ansible_ssh_private_key_file".into(),
            expand_tilde(key).to_string_lossy().into_owned().into(),
        );
    }
    if let Some(name) = &host.name {
        vars.insert("ygg_name".into(), name.clone().into());
    }
    Value::Object(vars)
}

/// The full `--list` output. Includes `_meta.hostvars` so Ansible doesn't
/// call us again once per host.
pub fn dynamic_inventory(hosts: &[Host], groups: &[Group]) -> Value {
    let mut members: BTreeMap<&str, Vec<String>> = BTreeMap::new();
    let mut ungrouped = Vec::new();
    for host in hosts {
        if host.groups.is_empty() {
            ungrouped.push(host.inventory_name());
        }
        for g in &host.groups {
            members.entry(g.as_str()).or_default().push(host.inventory_name());
        }
    }

    let defined: BTreeMap<&str, &Group> = groups.iter().map(|g| (g.name.as_str(), g)).collect();
    // A group can be referenced by a host or as a child without having its own record.
    let mut names: BTreeSet<&str> = defined.keys().copied().collect();
    names.extend(members.keys().copied());
    names.extend(groups.iter().flat_map(|g| g.children.iter().map(String::as_str)));

    let is_child: BTreeSet<&str> =
        groups.iter().flat_map(|g| g.children.iter().map(String::as_str)).collect();

    let mut out = Map::new();
    for name in &names {
        let group = defined.get(name);
        out.insert(
            (*name).to_owned(),
            json!({
                "hosts": members.get(name).cloned().unwrap_or_default(),
                "children": group.map(|g| g.children.iter().collect::<Vec<_>>()).unwrap_or_default(),
                "vars": group.map(|g| g.vars.clone()).unwrap_or_default(),
            }),
        );
    }

    let mut top: Vec<&str> = names.iter().copied().filter(|n| !is_child.contains(n)).collect();
    top.push("ungrouped");
    out.insert("all".into(), json!({ "children": top }));
    out.insert("ungrouped".into(), json!({ "hosts": ungrouped }));

    let hostvars: Map<String, Value> =
        hosts.iter().map(|h| (h.inventory_name(), host_vars(h))).collect();
    out.insert("_meta".into(), json!({ "hostvars": hostvars }));

    Value::Object(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn list_output_shape() {
        let mut plex = Host::new("198.51.100.110".parse().unwrap());
        plex.name = Some("plex.example.com".into());
        plex.ansible_user = Some("root".into());
        plex.groups.insert("media".into());
        let lonely = Host::new("10.0.0.5".parse().unwrap());

        let lan = Group {
            name: "lan".into(),
            children: ["media".to_string()].into(),
            vars: [("ntp".to_string(), json!("pool.ntp.org"))].into(),
        };

        let inv = dynamic_inventory(&[plex, lonely], &[lan]);

        assert_eq!(inv["all"]["children"], json!(["lan", "ungrouped"]));
        assert_eq!(inv["lan"]["children"], json!(["media"]));
        assert_eq!(inv["lan"]["vars"]["ntp"], "pool.ntp.org");
        assert_eq!(inv["media"]["hosts"], json!(["198.51.100.110"]));
        assert_eq!(inv["ungrouped"]["hosts"], json!(["10.0.0.5"]));
        let hv = &inv["_meta"]["hostvars"]["198.51.100.110"];
        assert_eq!(hv["ygg_name"], "plex.example.com");
        assert_eq!(hv["ansible_user"], "root");
    }
}
