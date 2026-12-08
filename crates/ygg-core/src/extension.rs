//! Extensions (ADR 0010): a folder on the server that gives the window a page of
//! its own. This is its manifest, `extension.yaml`:
//!
//! ```yaml
//! yggdrasil_extension: 1
//! id: minecraft              # the folder's name
//! name: Minecraft
//! version: 0.1.0
//! author: Someone
//! about: Players, tick time and everyday commands for a Minecraft server.
//! icon: icon.svg             # 16×16, plain shapes drawn in currentColor
//! hosts:                     # its hosts, which every extension has: suggest those
//!   listening: [25575]       # whose latest scan found one of these ports listening
//! settings:                  # besides its hosts
//!   - { name: server_folder, label: Server folder, required: true, suggest: find-server.folder }
//! page:                      # top to bottom
//!   - tiles: [{ label: Players online, value: players.online, of: players.max }]
//!   - notice: { when: players.broadcast, text: Ops see every RCON command in chat. }
//! actions:                   # buttons: its playbooks, with their own run forms
//!   - { label: Say, playbook: say.yaml, role: operator }
//! ```
//!
//! A value is named `<probe>.<value>`: one of its probes, and one of the named
//! values that probe prints.

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;

use serde::{Deserialize, Serialize};

use crate::Host;
use crate::device::Role;

/// The extension format this build reads (`yggdrasil_extension:`).
pub const FORMAT: u32 = 1;

/// The manifest's file in an extension's folder.
pub const MANIFEST: &str = "extension.yaml";

/// The setting that holds every extension's hosts and settings, by its id:
/// `{id: ExtensionSettings}`.
pub const SETTINGS_SETTING: &str = "extension_settings";

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Manifest {
    pub yggdrasil_extension: u32,
    /// Its folder's name: lowercase letters, digits, `-` and `_`.
    pub id: String,
    pub name: String,
    pub version: String,
    #[serde(default)]
    pub author: String,
    /// What it's for, in a sentence.
    pub about: String,
    /// Its icon's file in the folder.
    #[serde(default = "icon_file")]
    pub icon: String,
    #[serde(default)]
    pub hosts: HostsSetting,
    #[serde(default)]
    pub settings: Vec<Setting>,
    #[serde(default)]
    pub page: Vec<Widget>,
    #[serde(default)]
    pub actions: Vec<Action>,
}

fn icon_file() -> String {
    "icon.svg".into()
}

/// Its hosts, which every extension has: where its probes run.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostsSetting {
    /// Suggest the hosts whose latest scan found one of these TCP ports listening.
    #[serde(default)]
    pub listening: Vec<u16>,
}

/// A value an admin sets for it (besides its hosts, which every extension has).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Setting {
    /// What its probes get it as: `YGG_<NAME>` in shell, `YGG["<name>"]` in Python.
    pub name: String,
    pub label: String,
    #[serde(default)]
    pub help: String,
    #[serde(default)]
    pub required: bool,
    /// The values it may take, when it's a choice (otherwise it's text).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub choices: Vec<String>,
    /// A value one of its probes suggests: `<probe>.<value>`. That probe runs
    /// when an admin opens the extension's Settings.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub suggest: Option<String>,
}

/// What an admin set for an extension: its hosts and its settings' values.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct ExtensionSettings {
    #[serde(default)]
    pub hosts: BTreeSet<IpAddr>,
    #[serde(default)]
    pub groups: BTreeSet<String>,
    /// Each setting's value, by its name.
    #[serde(default)]
    pub values: BTreeMap<String, String>,
}

impl ExtensionSettings {
    /// Its hosts: those picked, and the members of the groups picked.
    pub fn members<'a>(&self, hosts: &'a [Host]) -> Vec<&'a Host> {
        hosts.iter().filter(|h| self.hosts.contains(&h.ip) || h.groups.iter().any(|g| self.groups.contains(g))).collect()
    }
}

/// One part of its page, top to bottom. Every value is shown as plain text.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum Widget {
    /// Figures side by side.
    Tiles(Vec<Tile>),
    /// One probe's named values (all of them when `values` is empty), as a list.
    Details {
        probe: String,
        #[serde(default)]
        values: Vec<String>,
    },
    /// A line shown while a value is true, or a number other than 0.
    Notice { when: String, text: String },
    /// Rows from a list in a reading: of objects (a column per key) or of plain values.
    Table {
        label: String,
        rows: String,
        #[serde(default)]
        columns: Vec<Column>,
    },
    /// A number's history over the last `days`.
    Chart {
        label: String,
        value: String,
        #[serde(default = "week")]
        days: u32,
    },
}

fn week() -> u32 {
    7
}

/// A figure: a value, and optionally the most it can be ("4 of 10").
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Tile {
    pub label: String,
    pub value: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub of: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Column {
    pub label: String,
    /// The key in each row's object.
    pub key: String,
}

/// A button: one of its playbooks, with that playbook's own run form.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Action {
    pub label: String,
    /// Its file in the extension's `playbooks` folder.
    pub playbook: String,
    /// The least role that may use it.
    #[serde(default = "operator")]
    pub role: Role,
}

fn operator() -> Role {
    Role::Operator
}

impl Manifest {
    /// Every `<probe>.<value>` its page and settings name.
    pub fn values(&self) -> Vec<&str> {
        let mut out: Vec<&str> = self.settings.iter().filter_map(|s| s.suggest.as_deref()).collect();
        out.extend(self.page_values());
        out
    }

    /// Every `<probe>.<value>` its page names.
    fn page_values(&self) -> Vec<&str> {
        let mut out = Vec::new();
        for w in &self.page {
            match w {
                Widget::Tiles(tiles) => out.extend(tiles.iter().flat_map(|t| std::iter::once(t.value.as_str()).chain(t.of.as_deref()))),
                Widget::Notice { when, .. } => out.push(when.as_str()),
                Widget::Table { rows, .. } => out.push(rows.as_str()),
                Widget::Chart { value, .. } => out.push(value.as_str()),
                Widget::Details { .. } => {}
            }
        }
        out
    }

    /// The probes its page names.
    fn page_probes(&self) -> Vec<&str> {
        let mut out: Vec<&str> = self.page_values().into_iter().filter_map(|v| split(v).map(|(probe, _)| probe)).collect();
        out.extend(self.page.iter().filter_map(|w| if let Widget::Details { probe, .. } = w { Some(probe.as_str()) } else { None }));
        out.sort_unstable();
        out.dedup();
        out
    }

    /// The probes its settings name for suggestions.
    fn suggesting(&self) -> impl Iterator<Item = &str> {
        self.settings.iter().filter_map(|s| s.suggest.as_deref().and_then(split).map(|(probe, _)| probe))
    }

    /// Every probe its page and settings name.
    pub fn probes(&self) -> Vec<&str> {
        let mut out = self.page_probes();
        out.extend(self.suggesting());
        out.sort_unstable();
        out.dedup();
        out
    }

    /// The probes its settings name for suggestions and its page doesn't: they
    /// run when an admin opens its Settings, never on a schedule.
    pub fn settings_only(&self) -> Vec<&str> {
        let shown = self.page_probes();
        let mut out: Vec<&str> = self.suggesting().filter(|p| !shown.contains(p)).collect();
        out.sort_unstable();
        out.dedup();
        out
    }
}

/// `players.online` → (`players`, `online`).
pub fn split(value: &str) -> Option<(&str, &str)> {
    value.split_once('.').filter(|(p, v)| !p.is_empty() && !v.is_empty())
}

/// A name for a folder or file of ours: lowercase letters, digits, `-` and `_`,
/// starting with a letter or digit.
pub fn valid_name(name: &str) -> bool {
    name.chars().next().is_some_and(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
        && name.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-' || c == '_')
}
