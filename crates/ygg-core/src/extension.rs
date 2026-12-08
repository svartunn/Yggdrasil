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

use crate::history::HOUR;
use crate::probe::{Point, Sum};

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

/// How many days a chart may cover: history is kept for a year.
pub const CHART_DAYS: std::ops::RangeInclusive<u32> = 1..=365;

/// How long each point of a chart over `days` covers, for a probe that runs
/// every `every` seconds: an hour, or a few, so that a chart has at most a
/// week's worth of hours and every point holds a reading even when a round
/// runs late.
pub fn chart_step(days: u32, every: u64) -> u64 {
    HOUR * u64::from(days.div_ceil(7)).max((2 * every).div_ceil(HOUR)).max(1)
}

/// Each host's line on a chart: the average of its points over each `step`
/// seconds, at the step's start, oldest first. A step with nothing in it is
/// left out, so the chart shows a gap there.
pub fn chart_lines(points: &[Point], step: u64) -> BTreeMap<IpAddr, Vec<(u64, f64)>> {
    let mut sums: BTreeMap<(IpAddr, u64), Sum> = BTreeMap::new();
    for p in points {
        let s = sums.entry((p.ip, p.at - p.at % step)).or_default();
        s.sum += p.value;
        s.count += 1;
    }
    let mut lines: BTreeMap<IpAddr, Vec<(u64, f64)>> = BTreeMap::new();
    for ((ip, at), s) in sums {
        lines.entry(ip).or_default().push((at, s.sum / f64::from(s.count)));
    }
    lines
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_chart_has_at_most_a_weeks_worth_of_hours() {
        let every_15m = 15 * 60;
        assert_eq!(chart_step(7, every_15m), HOUR);
        assert_eq!(chart_step(1, every_15m), HOUR);
        assert_eq!(chart_step(8, every_15m), 2 * HOUR);
        assert_eq!(chart_step(30, every_15m), 5 * HOUR);
        assert_eq!(chart_step(365, every_15m), 53 * HOUR);
        // Each point holds a reading of a probe that runs less often, late or not.
        assert_eq!(chart_step(7, HOUR), 2 * HOUR);
        assert_eq!(chart_step(7, 24 * HOUR), 48 * HOUR);
    }

    #[test]
    fn a_charts_line_averages_each_step_and_leaves_out_empty_ones() {
        let (a, b): (IpAddr, IpAddr) = ("192.0.2.10".parse().unwrap(), "192.0.2.11".parse().unwrap());
        let at = |ip, at, value| Point { at, ip, value };
        let hour = 1_000 * HOUR;
        // Two readings in one hour, none in the next, one after; another host's own.
        let points = [at(a, hour + 60, 2.0), at(b, hour + 90, 7.0), at(a, hour + 120, 4.0), at(a, hour + 2 * HOUR + 5, 5.0)];
        let lines = chart_lines(&points, HOUR);
        assert_eq!(lines[&a], [(hour, 3.0), (hour + 2 * HOUR, 5.0)]);
        assert_eq!(lines[&b], [(hour, 7.0)]);
        assert_eq!(chart_lines(&points, 4 * HOUR)[&a], [(hour, 11.0 / 3.0)], "longer steps take in more");
    }
}
