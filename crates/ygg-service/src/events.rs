//! Turns `ansible.posix.jsonl` output into [`RunEvent`]s.
//!
//! Each stdout line is one JSON object with an `_event` name. Results are keyed
//! by host under `hosts`. Anything that isn't JSON (warnings and the like) is
//! passed through as [`RunEvent::Output`].

use std::collections::BTreeMap;

use serde_json::Value;
use ygg_core::run::{HostRecap, Outcome, RunEvent};

/// Longest msg/output excerpt kept per result.
const MAX_TEXT: usize = 4000;

pub enum Parsed {
    Events(Vec<RunEvent>),
    /// The final PLAY RECAP counts, per host.
    Stats(BTreeMap<String, HostRecap>),
    Nothing,
}

pub struct Parser {
    task: String,
    /// Strings that must never appear in events (prompted passwords).
    redact: Vec<String>,
    /// An ad-hoc run: what a module returned is its output (facts, a ping).
    adhoc: bool,
}

impl Parser {
    pub fn new(redact: Vec<String>) -> Self {
        Self { task: String::new(), redact: redact.into_iter().filter(|s| !s.is_empty()).collect(), adhoc: false }
    }

    /// For an ad-hoc run: a module's result is shown when it printed nothing.
    pub fn adhoc(mut self, adhoc: bool) -> Self {
        self.adhoc = adhoc;
        self
    }

    /// Replaces any redacted string with `********`.
    pub fn clean(&self, s: &str) -> String {
        let mut out = s.to_owned();
        for secret in &self.redact {
            if out.contains(secret.as_str()) {
                out = out.replace(secret.as_str(), "********");
            }
        }
        out
    }

    fn text(&self, s: &str) -> String {
        let cleaned = self.clean(s.trim_end());
        if cleaned.chars().count() > MAX_TEXT {
            let cut: String = cleaned.chars().take(MAX_TEXT).collect();
            format!("{cut}\n… (truncated)")
        } else {
            cleaned
        }
    }

    pub fn stderr_line(&self, line: &str) -> Option<RunEvent> {
        let line = line.trim_end();
        (!line.is_empty()).then(|| RunEvent::Output { line: self.clean(line) })
    }

    pub fn stdout_line(&mut self, line: &str) -> Parsed {
        let line = line.trim();
        if line.is_empty() {
            return Parsed::Nothing;
        }
        let Ok(v) = serde_json::from_str::<Value>(line) else {
            return Parsed::Events(vec![RunEvent::Output { line: self.clean(line) }]);
        };
        let name = |obj: &str| v[obj]["name"].as_str().unwrap_or("").to_owned();

        match v["_event"].as_str().unwrap_or("") {
            "v2_playbook_on_play_start" => {
                Parsed::Events(vec![RunEvent::PlayStart { name: self.clean(&name("play")) }])
            }
            "v2_playbook_on_task_start" | "v2_playbook_on_handler_task_start" => {
                self.task = self.clean(&name("task"));
                Parsed::Events(vec![RunEvent::TaskStart { name: self.task.clone() }])
            }
            ev @ ("v2_runner_on_ok" | "v2_runner_on_failed" | "v2_runner_on_unreachable"
            | "v2_runner_on_skipped") => {
                let task = match name("task") {
                    t if t.is_empty() => self.task.clone(),
                    t => self.clean(&t),
                };
                let Some(hosts) = v["hosts"].as_object() else { return Parsed::Nothing };
                let events = hosts
                    .iter()
                    .map(|(host, r)| {
                        let outcome = match ev {
                            "v2_runner_on_failed" => Outcome::Failed,
                            "v2_runner_on_unreachable" => Outcome::Unreachable,
                            "v2_runner_on_skipped" => Outcome::Skipped,
                            _ if r["changed"].as_bool() == Some(true) => Outcome::Changed,
                            _ => Outcome::Ok,
                        };
                        RunEvent::HostResult {
                            host: host.clone(),
                            task: task.clone(),
                            outcome,
                            msg: self.msg(r),
                            output: self.output(r, outcome),
                            action: r["action"].as_str().map(str::to_owned),
                        }
                    })
                    .collect();
                Parsed::Events(events)
            }
            "v2_playbook_on_stats" => {
                let Some(stats) = v["stats"].as_object() else { return Parsed::Nothing };
                let n = |s: &Value, k: &str| s[k].as_u64().unwrap_or(0) as u32;
                Parsed::Stats(
                    stats
                        .iter()
                        .map(|(host, s)| {
                            (
                                host.clone(),
                                HostRecap {
                                    ok: n(s, "ok"),
                                    changed: n(s, "changed"),
                                    failed: n(s, "failures"),
                                    unreachable: n(s, "unreachable"),
                                    skipped: n(s, "skipped"),
                                    rescued: n(s, "rescued"),
                                    ignored: n(s, "ignored"),
                                    ..Default::default()
                                },
                            )
                        })
                        .collect(),
                )
            }
            _ => Parsed::Nothing,
        }
    }

    fn msg(&self, r: &Value) -> Option<String> {
        match &r["msg"] {
            Value::Null => None,
            Value::String(s) if s.is_empty() => None,
            Value::String(s) => Some(self.text(s)),
            other => Some(self.text(&other.to_string())),
        }
    }

    /// stdout/stderr of command-style modules; failures prefer stderr. A
    /// failed command that printed nothing gives its exit code; in an ad-hoc
    /// run, another module gives what it returned.
    fn output(&self, r: &Value, outcome: Outcome) -> Option<String> {
        let get = |k: &str| r[k].as_str().filter(|s| !s.trim().is_empty());
        let picked = if outcome == Outcome::Failed {
            get("stderr").or_else(|| get("stdout"))
        } else {
            get("stdout").or_else(|| get("stderr"))
        };
        if let Some(s) = picked {
            return Some(self.text(s));
        }
        match (outcome, r["rc"].as_i64()) {
            (Outcome::Failed, Some(rc)) if rc != 0 => Some(format!("exit code {rc}")),
            (Outcome::Ok | Outcome::Changed, _) if self.adhoc => self.returned(r),
            _ => None,
        }
    }

    /// What a module returned, without Ansible's own bookkeeping, as JSON.
    fn returned(&self, r: &Value) -> Option<String> {
        const ANSIBLES: [&str; 10] = ["invocation", "changed", "failed", "action", "msg", "warnings", "deprecations", "stdout_lines", "stderr_lines", "rc"];
        let mut shown: serde_json::Map<String, Value> =
            r.as_object()?.iter().filter(|(k, _)| !k.starts_with('_') && !ANSIBLES.contains(&k.as_str())).map(|(k, v)| (k.clone(), v.clone())).collect();
        // Which Python Ansible found is its own note, not the module's answer.
        if let Some(Value::Object(facts)) = shown.get_mut("ansible_facts") {
            facts.remove("discovered_interpreter_python");
            if facts.is_empty() {
                shown.remove("ansible_facts");
            }
        }
        if shown.is_empty() {
            return None;
        }
        Some(self.text(&serde_json::to_string_pretty(&Value::Object(shown)).ok()?))
    }
}

/// Why an unreachable host was unreachable, from SSH's message.
pub fn classify_unreachable(msg: &str) -> (bool, bool) {
    let host_key = ["REMOTE HOST IDENTIFICATION HAS CHANGED", "Host key verification failed", "host key is known"]
        .iter()
        .any(|s| msg.contains(s));
    let auth = !host_key && msg.contains("Permission denied");
    (auth, host_key)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn events(p: &mut Parser, line: &str) -> Vec<RunEvent> {
        match p.stdout_line(line) {
            Parsed::Events(e) => e,
            _ => panic!("expected events"),
        }
    }

    #[test]
    fn parses_real_shapes() {
        let mut p = Parser::new(vec!["hunter2".into()]);
        assert_eq!(
            events(&mut p, r#"{"_event":"v2_playbook_on_play_start","play":{"name":"Probe play"}}"#),
            [RunEvent::PlayStart { name: "Probe play".into() }]
        );
        events(&mut p, r#"{"_event":"v2_playbook_on_task_start","hosts":{},"task":{"name":"uptime"}}"#);

        let ok = events(
            &mut p,
            r#"{"_event":"v2_runner_on_ok","task":{"name":"uptime"},"hosts":{"198.51.100.110":{"changed":true,"stdout":" 01:07:54 up 6:12","stderr":"","rc":0}}}"#,
        );
        assert_eq!(
            ok,
            [RunEvent::HostResult {
                host: "198.51.100.110".into(),
                task: "uptime".into(),
                outcome: Outcome::Changed,
                msg: None,
                output: Some(" 01:07:54 up 6:12".into()),
                action: None,
            }]
        );

        let failed = events(
            &mut p,
            r#"{"_event":"v2_runner_on_failed","task":{"name":"x"},"hosts":{"h":{"msg":"non-zero return code","stderr":"oops hunter2","rc":1}}}"#,
        );
        let RunEvent::HostResult { outcome, msg, output, .. } = &failed[0] else { panic!() };
        assert_eq!(*outcome, Outcome::Failed);
        assert_eq!(msg.as_deref(), Some("non-zero return code"));
        assert_eq!(output.as_deref(), Some("oops ********"), "passwords are redacted");

        // A command that failed silently: its exit code.
        let silent = events(&mut p, r#"{"_event":"v2_runner_on_failed","task":{"name":"x"},"hosts":{"h":{"msg":"non-zero return code","stdout":"","stderr":"","rc":3}}}"#);
        let RunEvent::HostResult { output, .. } = &silent[0] else { panic!() };
        assert_eq!(output.as_deref(), Some("exit code 3"));

        // What a module returned: shown in an ad-hoc run, not in a playbook's.
        let facts = r#"{"_event":"v2_runner_on_ok","task":{"name":"setup"},"hosts":{"h":{"ansible_facts":{"ansible_distribution":"Fedora"},"changed":false,"invocation":{"module_args":{}},"_ansible_no_log":false}}}"#;
        let RunEvent::HostResult { output, .. } = &events(&mut p, facts)[0] else { panic!() };
        assert_eq!(*output, None, "a playbook's log stays small");
        let mut adhoc = Parser::new(vec![]).adhoc(true);
        let RunEvent::HostResult { output, .. } = &events(&mut adhoc, facts)[0] else { panic!() };
        assert_eq!(output.as_deref(), Some("{\n  \"ansible_facts\": {\n    \"ansible_distribution\": \"Fedora\"\n  }\n}"));

        let Parsed::Stats(stats) = p.stdout_line(
            r#"{"_event":"v2_playbook_on_stats","stats":{"h":{"changed":2,"failures":0,"ignored":1,"ok":3,"rescued":0,"skipped":1,"unreachable":0}}}"#,
        ) else {
            panic!()
        };
        assert_eq!((stats["h"].ok, stats["h"].changed, stats["h"].ignored), (3, 2, 1));

        assert_eq!(
            events(&mut p, "[WARNING]: something"),
            [RunEvent::Output { line: "[WARNING]: something".into() }]
        );
    }

    #[test]
    fn classifies_unreachable() {
        assert_eq!(classify_unreachable("root@h: Permission denied (publickey,password)."), (true, false));
        assert_eq!(
            classify_unreachable("WARNING: REMOTE HOST IDENTIFICATION HAS CHANGED! ... Permission denied"),
            (false, true)
        );
        assert_eq!(classify_unreachable("connect to host h port 22: No route to host"), (false, false));
    }
}
