//! Yggdrasil's own SSH key, the one the service logs in to hosts with
//! (docs/adr/0006). It's made on the server and never leaves it. Rotating it
//! puts the next key on each host and checks it works before the old one is
//! taken off; a host that's off keeps the old key until it next answers.

use serde::{Deserialize, Serialize};

/// The `settings` key it's kept under.
pub const SETTING: &str = "fleet_key";

/// What the server keeps about its key. Which hosts are on it isn't kept here:
/// a host's own `ssh_key` says.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FleetKey {
    pub current: Key,
    /// While a rotation is under way: the key it replaces. Kept until no host
    /// logs in with it, then deleted.
    #[serde(default)]
    pub previous: Option<Key>,
}

/// One key Yggdrasil made.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Key {
    /// Its file name in the service account's `~/.ssh`.
    pub name: String,
    /// Unix seconds.
    pub created_at: u64,
}

/// A name for a key made at `when` (`20261124-174455`, UTC):
/// `yggdrasil-20261124-174455`, then `-2`, `-3`… while `taken` says the name
/// is used.
pub fn new_name(when: &str, taken: impl Fn(&str) -> bool) -> String {
    let base = format!("yggdrasil-{when}");
    let mut name = base.clone();
    let mut n = 2;
    while taken(&name) {
        name = format!("{base}-{n}");
        n += 1;
    }
    name
}

/// A name this module could have made: it goes into a path and a comment.
pub fn valid_name(name: &str) -> bool {
    name.strip_prefix("yggdrasil-").is_some_and(|rest| !rest.is_empty() && rest.chars().all(|c| c.is_ascii_alphanumeric() || c == '-'))
}

/// An account name to sign in to a host as: letters, digits, `_ . -`, not
/// starting with `-` or `.`, up to 32. It goes on ssh's command line.
pub fn valid_account(name: &str) -> Result<(), String> {
    let ok = !name.is_empty()
        && name.len() <= 32
        && !name.starts_with(['-', '.'])
        && name.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-'));
    if ok { Ok(()) } else { Err(format!("`{name}` isn't an account name: letters, digits, _ . and -")) }
}

/// The comment the key carries, so its line on a host says whose it is.
pub fn comment(name: &str) -> String {
    format!("yggdrasil-key:{name}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_are_dated_and_never_reused() {
        assert_eq!(new_name("20261124-174455", |_| false), "yggdrasil-20261124-174455");
        let taken = ["yggdrasil-20261124-174455", "yggdrasil-20261124-174455-2"];
        assert_eq!(new_name("20261124-174455", |n| taken.contains(&n)), "yggdrasil-20261124-174455-3");
        assert!(valid_name("yggdrasil-20261124-174455-3"));
        for bad in ["yggdrasil-", "id_ed25519", "yggdrasil-a b", "yggdrasil-../x", "yggdrasil-x'y"] {
            assert!(!valid_name(bad), "{bad}");
        }
        assert_eq!(comment("yggdrasil-20261124"), "yggdrasil-key:yggdrasil-20261124");
    }
}
