//! Your own certificate authority (docs/workflows/certificates.md): what it
//! is, what it issued, and what it may sign for. The service makes and uses
//! it with openssl (`ygg-service/src/ca.rs`).

use serde::{Deserialize, Serialize};

use crate::cert::is_dns_name;

/// How long the CA's own certificate lasts: 10 years.
pub const CA_DAYS: u32 = 3650;

/// How long a certificate it signs lasts: the longest browsers accept.
pub const CERT_DAYS: u32 = 397;

/// The most names one certificate may carry.
pub const MAX_NAMES: usize = 100;

/// The CA: its name, the domains it may sign for, and its certificate.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Ca {
    pub name: String,
    pub domains: Vec<String>,
    /// Unix seconds.
    pub created_at: u64,
    pub not_after: u64,
    /// SHA-256 of its certificate, `AB:CD:…`: what to compare before trusting it.
    pub fingerprint: String,
    /// Its certificate (PEM): what hosts and devices trust. Never its key.
    pub pem: String,
}

/// One certificate it signed.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Issued {
    pub names: Vec<String>,
    /// Hex.
    pub serial: String,
    pub issued_at: u64,
    pub not_after: u64,
    /// The device that asked; none for the server itself (a playbook's run).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub by: Option<String>,
}

/// A CA's name, as devices show it ("Home Lab CA").
pub fn check_name(name: &str) -> Result<String, String> {
    let name = name.trim();
    if name.is_empty() || name.len() > 64 {
        return Err("a CA's name is 1 to 64 characters, like \"Home Lab CA\"".into());
    }
    if !name.chars().all(|c| c.is_ascii_alphanumeric() || " -_.()'".contains(c)) {
        return Err(format!("{name:?}: a CA's name is letters, digits, spaces and - _ . ( ) '"));
    }
    Ok(name.to_owned())
}

/// The domains it may sign for, lowercase and without repeats: at least one,
/// each a DNS name ("example.lan", "home.arpa").
pub fn check_domains(given: &[String]) -> Result<Vec<String>, String> {
    let mut out: Vec<String> = Vec::new();
    for d in given {
        let d = d.trim().trim_end_matches('.').to_ascii_lowercase();
        if !is_dns_name(&d) || d.parse::<std::net::IpAddr>().is_ok() {
            return Err(format!("{d:?} isn't a domain (like example.lan)"));
        }
        if !out.contains(&d) {
            out.push(d);
        }
    }
    if out.is_empty() {
        return Err("name at least one domain it may sign for (--domain example.lan)".into());
    }
    Ok(out)
}

/// Whether a name is one of the domains or under one: "nas.example.lan" and
/// "*.nas.example.lan" are within "example.lan".
pub fn within(name: &str, domains: &[String]) -> bool {
    let n = name.strip_prefix("*.").unwrap_or(name);
    domains.iter().any(|d| n == d || n.strip_suffix(d.as_str()).is_some_and(|rest| rest.ends_with('.')))
}

/// What `openssl req -noout -subject -nameopt RFC2253 -text` says a request
/// asks for: its subject's CN, and its alternative names as openssl writes
/// them ("DNS:nas.example.lan", "IP Address:192.0.2.5").
pub fn requested(text: &str) -> (Option<String>, Vec<String>) {
    let cn = text
        .lines()
        .find_map(|l| l.strip_prefix("subject="))
        .map(|s| crate::abom::common_name(s).to_owned())
        .filter(|cn| !cn.is_empty() && !cn.contains('='));
    let mut lines = text.lines();
    let mut sans = Vec::new();
    while let Some(l) = lines.next() {
        if l.trim_start().starts_with("X509v3 Subject Alternative Name:") {
            if let Some(list) = lines.next() {
                sans = list.split(", ").map(|s| s.trim().to_owned()).filter(|s| !s.is_empty()).collect();
            }
            break;
        }
    }
    (cn, sans)
}

/// The names to sign for: the request's alternative names, or its CN when it
/// has none. Each must be a DNS name (or a wildcard, `*.nas.example.lan`)
/// within the domains; anything else is refused, naming it.
pub fn names_to_sign(cn: Option<&str>, sans: &[String], domains: &[String]) -> Result<Vec<String>, String> {
    let mut names: Vec<String> = Vec::new();
    for s in sans {
        match s.strip_prefix("DNS:") {
            Some(n) => names.push(n.trim().trim_end_matches('.').to_ascii_lowercase()),
            None => return Err(format!("only DNS names are signed, and the request has {s}")),
        }
    }
    if names.is_empty() {
        names.extend(cn.map(|c| c.trim().trim_end_matches('.').to_ascii_lowercase()));
    }
    if names.is_empty() {
        return Err("the request names nothing to sign for: give it a subjectAltName, or a CN".into());
    }
    if names.len() > MAX_NAMES {
        return Err(format!("the request has {} names; at most {MAX_NAMES}", names.len()));
    }
    let mut out: Vec<String> = Vec::new();
    for n in names {
        if !is_dns_name(n.strip_prefix("*.").unwrap_or(&n)) || n.parse::<std::net::IpAddr>().is_ok() {
            return Err(format!("{n:?} isn't a DNS name"));
        }
        if !within(&n, domains) {
            return Err(format!("{n} isn't within this CA's domains ({})", domains.join(", ")));
        }
        if !out.contains(&n) {
            out.push(n);
        }
    }
    Ok(out)
}

/// openssl's settings for the CA's own certificate: a CA for certificates
/// only (no CAs under it), whose name constraints permit only its domains and
/// no IP addresses, so whatever it signs is limited to them.
pub fn ca_config(name: &str, domains: &[String]) -> String {
    let permitted: Vec<String> = domains.iter().map(|d| format!("permitted;DNS:{d}")).collect();
    format!(
        "[req]\ndistinguished_name = dn\nprompt = no\n[dn]\nCN = {name}\n[v3_ca]\n\
         basicConstraints = critical,CA:TRUE,pathlen:0\n\
         keyUsage = critical,keyCertSign,cRLSign\n\
         subjectKeyIdentifier = hash\n\
         nameConstraints = critical,{},excluded;IP:0.0.0.0/0.0.0.0,excluded;IP:0:0:0:0:0:0:0:0/0:0:0:0:0:0:0:0\n",
        permitted.join(",")
    )
}

/// openssl's settings for a certificate it signs: a server's (and client's),
/// for these names.
pub fn leaf_extensions(names: &[String]) -> String {
    let sans: Vec<String> = names.iter().map(|n| format!("DNS:{n}")).collect();
    format!(
        "basicConstraints = critical,CA:FALSE\n\
         keyUsage = critical,digitalSignature,keyEncipherment\n\
         extendedKeyUsage = serverAuth,clientAuth\n\
         subjectKeyIdentifier = hash\n\
         authorityKeyIdentifier = keyid,issuer\n\
         subjectAltName = {}\n",
        sans.join(",")
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_ca_needs_a_plain_name_and_at_least_one_domain() {
        assert_eq!(check_name(" Home Lab CA "), Ok("Home Lab CA".into()));
        for bad in ["", "a/b", "CN=x", "x$HOME", &"x".repeat(65)] {
            assert!(check_name(bad).is_err(), "{bad}");
        }
        assert_eq!(check_domains(&["Example.LAN.".into(), "home.arpa".into(), "example.lan".into()]), Ok(vec!["example.lan".into(), "home.arpa".into()]));
        assert!(check_domains(&[]).unwrap_err().contains("at least one domain"));
        for bad in ["*.example.lan", "192.0.2.1", "a b", "-x.lan", ""] {
            assert!(check_domains(&[bad.into()]).is_err(), "{bad}");
        }
    }

    #[test]
    fn only_dns_names_within_the_domains_are_signed() {
        let domains = vec!["example.lan".to_owned(), "home.arpa".to_owned()];
        assert!(within("example.lan", &domains) && within("nas.example.lan", &domains) && within("*.nas.home.arpa", &domains));
        assert!(!within("badexample.lan", &domains) && !within("example.lan.evil.com", &domains) && !within("lan", &domains));

        let text = "Certificate request self-signature verify OK\nCertificate Request:\n    Data:\n        Subject: CN=nas.example.lan\n            Requested Extensions:\n                X509v3 Subject Alternative Name: \n                    DNS:nas.example.lan, DNS:*.nas.example.lan\n    Signature Algorithm: ecdsa-with-SHA256\nsubject=CN=nas.example.lan\n";
        let (cn, sans) = requested(text);
        assert_eq!(cn.as_deref(), Some("nas.example.lan"));
        assert_eq!(names_to_sign(cn.as_deref(), &sans, &domains), Ok(vec!["nas.example.lan".into(), "*.nas.example.lan".into()]));
        // No alternative names: the CN.
        assert_eq!(requested("subject=O=Home, CN=Wiki.example.lan\n"), (Some("Wiki.example.lan".into()), vec![]));
        assert_eq!(names_to_sign(Some("Wiki.example.lan"), &[], &domains), Ok(vec!["wiki.example.lan".into()]));

        let refused = |sans: &[&str]| names_to_sign(None, &sans.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>(), &domains).unwrap_err();
        assert_eq!(refused(&["DNS:nas.example.lan", "DNS:evil.example.com"]), "evil.example.com isn't within this CA's domains (example.lan, home.arpa)");
        assert_eq!(refused(&["DNS:nas.example.lan", "IP Address:192.0.2.5"]), "only DNS names are signed, and the request has IP Address:192.0.2.5");
        assert!(refused(&["DNS:a b.example.lan"]).contains("isn't a DNS name"));
        assert!(names_to_sign(None, &[], &domains).unwrap_err().contains("names nothing"));
    }

    #[test]
    fn the_ca_is_limited_to_its_domains() {
        let c = ca_config("Home Lab CA", &["example.lan".into(), "home.arpa".into()]);
        assert!(c.contains("CN = Home Lab CA\n"));
        assert!(c.contains("nameConstraints = critical,permitted;DNS:example.lan,permitted;DNS:home.arpa,excluded;IP:"), "{c}");
        assert!(c.contains("basicConstraints = critical,CA:TRUE,pathlen:0"));
        assert!(leaf_extensions(&["nas.example.lan".into(), "*.nas.example.lan".into()]).contains("subjectAltName = DNS:nas.example.lan,DNS:*.nas.example.lan\n"));
    }
}
