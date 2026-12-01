//! Devices: the computers allowed to manage Yggdrasil from elsewhere (docs/adr/0001).
//!
//! A device reaches the service through `ssh` with its own key; on the server that
//! key can only run `yggdrasil bridge`. The bridge reads which key sshd accepted
//! (`ExposeAuthInfo`'s `SSH_USER_AUTH` file) and the service looks the key up in
//! its device list, which says the device's name and role. Nothing the client
//! sends can choose either.

use serde::{Deserialize, Serialize};

/// Where the device list is kept (the settings table).
pub const SETTING: &str = "devices";
/// Marks the `authorized_keys` lines Yggdrasil manages (the line's comment).
pub const KEY_COMMENT_PREFIX: &str = "yggdrasil-device:";

/// What a device may do. Each step includes the one before it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Role {
    /// Sees everything: hosts, health, runs (live too), Security, Docker, schedules.
    Viewer,
    /// Also runs the playbooks that are there, health checks, scans and
    /// schedules, and cancels runs.
    Operator,
    /// Also changes the inventory, schedules, playbooks, settings and accepted
    /// risks, and runs ad-hoc commands.
    Admin,
}

impl Role {
    pub const ALL: [Role; 3] = [Role::Viewer, Role::Operator, Role::Admin];

    pub fn label(self) -> &'static str {
        match self {
            Role::Viewer => "viewer",
            Role::Operator => "operator",
            Role::Admin => "admin",
        }
    }

    pub fn parse(s: &str) -> Result<Role, String> {
        Role::ALL
            .into_iter()
            .find(|r| r.label().eq_ignore_ascii_case(s.trim()))
            .ok_or_else(|| format!("`{s}` isn't a role: viewer, operator or admin"))
    }
}

/// One device allowed to connect.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Device {
    /// A short name for people and the logs: `laptop`, `desktop`.
    pub name: String,
    pub role: Role,
    /// Its SSH public key as `TYPE BASE64` (no options, no comment).
    pub key: String,
    /// Unix seconds.
    pub added_at: u64,
}

/// `laptop`, `desktop-2`: lower-case letters, digits and dashes, up to 32.
pub fn validate_name(name: &str) -> Result<(), String> {
    let ok = !name.is_empty()
        && name.len() <= 32
        && name.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
        && !name.starts_with('-');
    if ok { Ok(()) } else { Err(format!("`{name}` isn't a device name: lower-case letters, digits and dashes, up to 32")) }
}

/// Key types a device may use: Ed25519 and ECDSA, including the FIDO2
/// hardware (`sk-`) kinds. RSA isn't taken.
const KEY_TYPES: [&str; 6] = [
    "ssh-ed25519",
    "sk-ssh-ed25519@openssh.com",
    "ecdsa-sha2-nistp256",
    "ecdsa-sha2-nistp384",
    "ecdsa-sha2-nistp521",
    "sk-ecdsa-sha2-nistp256@openssh.com",
];

/// Reads an OpenSSH public key (`ssh-ed25519 AAAA… comment`, as in a `.pub`
/// file) into `TYPE BASE64`, checking the type is one we take and that the key
/// data names the same type.
pub fn parse_public_key(line: &str) -> Result<String, String> {
    let mut parts = line.split_whitespace();
    let (Some(kind), Some(blob)) = (parts.next(), parts.next()) else {
        return Err("a public key is `TYPE KEY [comment]`, as in a .pub file".into());
    };
    if !KEY_TYPES.contains(&kind) {
        return Err(format!(
            "`{kind}` keys aren't taken; use ssh-ed25519 (or an ed25519-sk hardware key): ssh-keygen -t ed25519"
        ));
    }
    let data = base64_decode(blob).ok_or("the key isn't valid base64")?;
    if !(32..=4096).contains(&data.len()) {
        return Err("the key data is the wrong size".into());
    }
    // The data starts with its own type, as a length-prefixed string.
    let len = u32::from_be_bytes(data[..4].try_into().unwrap_or_default()) as usize;
    if data.get(4..4 + len) != Some(kind.as_bytes()) {
        return Err(format!("the key data isn't a {kind} key"));
    }
    Ok(format!("{kind} {blob}"))
}

/// The keys sshd accepted, from the file `SSH_USER_AUTH` names (`ExposeAuthInfo`):
/// one `publickey TYPE BASE64` line per key, as `TYPE BASE64`. Other methods
/// (and certificates) are left out.
pub fn keys_from_ssh_user_auth(text: &str) -> Vec<String> {
    text.lines()
        .filter_map(|l| l.strip_prefix("publickey "))
        .filter_map(|k| parse_public_key(k).ok())
        .collect()
}

/// The `authorized_keys` line for a device: its key may only run the bridge,
/// with no terminal, forwarding or agent (`restrict`). `bridge` is the command,
/// e.g. `/usr/local/bin/yggdrasil bridge --socket /run/ratatoskr/yggdrasil.sock`.
pub fn authorized_keys_line(d: &Device, bridge: &str) -> Result<String, String> {
    if bridge.contains(['"', '\n', '\r', '\\']) {
        return Err("the bridge command can't contain quotes, backslashes or line breaks".into());
    }
    validate_name(&d.name)?;
    Ok(format!("restrict,command=\"{bridge}\" {} {KEY_COMMENT_PREFIX}{}", d.key, d.name))
}

/// Standard base64 (with or without padding); `None` if it isn't.
/// `SHA256:…` for a key given as `TYPE BASE64` (or just the base64), the way
/// `ssh-keygen -l` writes it: so a fingerprint shown here can be compared with
/// one shown on the host.
pub fn fingerprint(key: &str) -> Option<String> {
    use sha2::Digest;
    let mut parts = key.split_whitespace();
    let first = parts.next()?;
    let blob = parts.next().unwrap_or(first);
    let data = base64_decode(blob)?;
    Some(format!("SHA256:{}", base64_encode(&sha2::Sha256::digest(&data))))
}

/// Standard base64, without the `=` padding (as fingerprints are written).
fn base64_encode(data: &[u8]) -> String {
    const ABC: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let n = chunk.iter().enumerate().fold(0u32, |n, (i, b)| n | (u32::from(*b) << (16 - 8 * i)));
        for i in 0..=chunk.len() {
            out.push(char::from(ABC[(n >> (18 - 6 * i) & 63) as usize]));
        }
    }
    out
}

pub fn base64_decode(s: &str) -> Option<Vec<u8>> {
    let val = |c: u8| -> Option<u32> {
        Some(match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => return None,
        } as u32)
    };
    let s = s.trim_end_matches('=').as_bytes();
    if s.len() % 4 == 1 {
        return None;
    }
    let mut out = Vec::with_capacity(s.len() * 3 / 4);
    for chunk in s.chunks(4) {
        let mut n = 0u32;
        for (i, &c) in chunk.iter().enumerate() {
            n |= val(c)? << (18 - 6 * i);
        }
        out.push((n >> 16) as u8);
        if chunk.len() > 2 {
            out.push((n >> 8) as u8);
        }
        if chunk.len() > 3 {
            out.push(n as u8);
        }
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A real ed25519 public key (generated for this test; no private half kept).
    const ED: &str = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGwNdHnI7wKxDKcuK3T3nKt8m9yL0sMrAXRr2Nc8ZdYr laptop@example";

    #[test]
    fn fingerprints_match_ssh_keygen() {
        // `ssh-keygen -lf` on the same key says exactly this.
        assert_eq!(fingerprint(ED).as_deref(), Some("SHA256:Ez1t/4nJMvaLAERRS1XYnCl7vzA/gp/AA5i8A2AhpPM"));
        assert_eq!(fingerprint("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGwNdHnI7wKxDKcuK3T3nKt8m9yL0sMrAXRr2Nc8ZdYr"), fingerprint(ED));
        assert_eq!(fingerprint("ssh-ed25519 not*base64"), None);
        assert_eq!(base64_encode(b"Ma"), "TWE");
        assert_eq!(base64_encode(b"Man"), "TWFu");
    }

    #[test]
    fn roles_include_the_ones_below() {
        assert!(Role::Admin > Role::Operator && Role::Operator > Role::Viewer);
        assert_eq!(Role::parse(" Operator "), Ok(Role::Operator));
        assert!(Role::parse("root").is_err());
    }

    #[test]
    fn names_are_short_and_plain() {
        assert!(validate_name("laptop").is_ok());
        assert!(validate_name("desktop-2").is_ok());
        for bad in ["", "-x", "Laptop", "my laptop", "a/b", &"x".repeat(33)] {
            assert!(validate_name(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn public_keys_are_checked_and_normalised() {
        let k = parse_public_key(ED).unwrap();
        assert!(k.starts_with("ssh-ed25519 AAAAC3") && !k.contains("laptop@"), "the comment is dropped");
        assert!(parse_public_key("ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQC7").unwrap_err().contains("aren't taken"));
        assert!(parse_public_key("ssh-ed25519 not*base64").is_err());
        // The data names a different type than the line says.
        assert!(parse_public_key("ecdsa-sha2-nistp256 AAAAC3NzaC1lZDI1NTE5AAAAIGwNdHnI7wKxDKcuK3T3nKt8m9yL0sMrAXRr2Nc8ZdYr").is_err());
        assert!(parse_public_key("command=\"sh\" ssh-ed25519 AAAA").is_err(), "options aren't a key type");
    }

    #[test]
    fn the_authenticated_key_is_read_from_sshd() {
        let text = format!("publickey {}\nkeyboard-interactive\n", &ED[..ED.rfind(' ').unwrap()]);
        assert_eq!(keys_from_ssh_user_auth(&text), vec![parse_public_key(ED).unwrap()]);
        assert!(keys_from_ssh_user_auth("password\n").is_empty());
    }

    #[test]
    fn the_authorized_keys_line_only_allows_the_bridge() {
        let d = Device { name: "laptop".into(), role: Role::Viewer, key: parse_public_key(ED).unwrap(), added_at: 0 };
        let line = authorized_keys_line(&d, "/usr/local/bin/yggdrasil bridge --socket /run/ratatoskr/yggdrasil.sock").unwrap();
        assert!(line.starts_with("restrict,command=\"/usr/local/bin/yggdrasil bridge --socket /run/ratatoskr/yggdrasil.sock\" ssh-ed25519 "));
        assert!(line.ends_with(" yggdrasil-device:laptop"));
        assert!(authorized_keys_line(&d, "x\" ; sh").is_err(), "no way out of the quotes");
    }
}
