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
//! settings:                  # besides its hosts, which every extension has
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

use serde::{Deserialize, Serialize};

use crate::device::Role;

/// The extension format this build reads (`yggdrasil_extension:`).
pub const FORMAT: u32 = 1;

/// The manifest's file in an extension's folder.
pub const MANIFEST: &str = "extension.yaml";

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
    pub settings: Vec<Setting>,
    #[serde(default)]
    pub page: Vec<Widget>,
    #[serde(default)]
    pub actions: Vec<Action>,
}

fn icon_file() -> String {
    "icon.svg".into()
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
    /// A value one of its probes suggests: `<probe>.<value>`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub suggest: Option<String>,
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
        for w in &self.page {
            match w {
                Widget::Tiles(tiles) => out.extend(tiles.iter().flat_map(|t| std::iter::once(t.value.as_str()).chain(t.of.as_deref()))),
                Widget::Notice { when, .. } => out.push(when),
                Widget::Table { rows, .. } => out.push(rows),
                Widget::Chart { value, .. } => out.push(value),
                Widget::Details { .. } => {}
            }
        }
        out
    }

    /// Every probe its page and settings name.
    pub fn probes(&self) -> Vec<&str> {
        let mut out: Vec<&str> = self.values().into_iter().filter_map(|v| split(v).map(|(probe, _)| probe)).collect();
        out.extend(self.page.iter().filter_map(|w| if let Widget::Details { probe, .. } = w { Some(probe.as_str()) } else { None }));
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
