//! Certificates the server watches by name (docs/workflows/certificates.md):
//! the list, kept in settings, and each name checked from here with openssl,
//! as the security scan checks the hosts' own ports.

use std::path::Path;
use std::process::Stdio;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Result, bail};
use tokio::io::AsyncWriteExt;
use tokio::process::Command;
use tokio::task::JoinSet;
use ygg_core::abom::Cert;
use ygg_core::cert::{Checked, RESULTS_SETTING, WATCH_SETTING, Watched};
use ygg_core::health::now_unix;
use ygg_ipc::{CertList, HostCert, WatchedCert};

use crate::State;

/// How long one check may take: the connection and the handshake.
const LIMIT: Duration = Duration::from_secs(10);

/// Every certificate: the watched names with their latest checks, and what
/// the hosts' latest scans found on their own ports.
pub async fn list(state: &State) -> Result<CertList> {
    let store = state.store.clone();
    tokio::task::spawn_blocking(move || -> Result<CertList> {
        let watched: Vec<Watched> = store.setting(WATCH_SETTING)?.unwrap_or_default();
        let results: Vec<Checked> = store.setting(RESULTS_SETTING)?.unwrap_or_default();
        let watched = watched
            .into_iter()
            .map(|watch| {
                let check = results.iter().find(|c| c.watched() == watch).cloned();
                WatchedCert { watch, check }
            })
            .collect();
        let mut hosts = Vec::new();
        for h in store.hosts()? {
            if let Some(a) = store.abom(h.ip)? {
                hosts.extend(a.certs.into_iter().map(|cert| HostCert { ip: h.ip, scanned_at: a.scanned_at, cert }));
            }
        }
        Ok(CertList { watched, hosts })
    })
    .await?
}

/// Watches a name's certificate; it's checked with the next round.
pub async fn watch(state: &State, name: &str, port: u16) -> Result<()> {
    let w = Watched::new(name, port).map_err(anyhow::Error::msg)?;
    let store = state.store.clone();
    tokio::task::spawn_blocking(move || -> Result<()> {
        let mut watched: Vec<Watched> = store.setting(WATCH_SETTING)?.unwrap_or_default();
        if watched.contains(&w) {
            bail!("{} is watched already", w.label());
        }
        watched.push(w);
        watched.sort();
        Ok(store.put_setting(WATCH_SETTING, &watched)?)
    })
    .await?
}

/// Stops watching one, and forgets its checks.
pub async fn unwatch(state: &State, name: &str, port: u16) -> Result<()> {
    let w = Watched::new(name, port).map_err(anyhow::Error::msg)?;
    let store = state.store.clone();
    tokio::task::spawn_blocking(move || -> Result<()> {
        let mut watched: Vec<Watched> = store.setting(WATCH_SETTING)?.unwrap_or_default();
        let before = watched.len();
        watched.retain(|x| *x != w);
        if watched.len() == before {
            bail!("{} isn't watched", w.label());
        }
        let mut results: Vec<Checked> = store.setting(RESULTS_SETTING)?.unwrap_or_default();
        results.retain(|c| c.watched() != w);
        store.put_setting(WATCH_SETTING, &watched)?;
        Ok(store.put_setting(RESULTS_SETTING, &results)?)
    })
    .await?
}

/// Checks every watched name now, side by side, keeps the results, and
/// answers the list.
pub async fn check(state: &Arc<State>) -> Result<CertList> {
    let store = state.store.clone();
    let watched: Vec<Watched> = tokio::task::spawn_blocking(move || store.setting(WATCH_SETTING)).await??.unwrap_or_default();
    let mut checks = JoinSet::new();
    for w in watched {
        checks.spawn(async move { check_one(&w, None).await });
    }
    let mut results = Vec::new();
    while let Some(r) = checks.join_next().await {
        results.push(r?);
    }
    results.sort_by(|a, b| (&a.name, a.port).cmp(&(&b.name, b.port)));
    let store = state.store.clone();
    tokio::task::spawn_blocking(move || store.put_setting(RESULTS_SETTING, &results)).await??;
    list(state).await
}

/// One name's certificate, from here: `openssl s_client` trusting the
/// system's CAs (or `ca_file`, for tests), then `openssl x509` to read it.
pub(crate) async fn check_one(w: &Watched, ca_file: Option<&Path>) -> Checked {
    let mut checked = Checked { name: w.name.clone(), port: w.port, checked_at: now_unix(), cert: None, untrusted: None, error: None };
    let mut s_client = Command::new("openssl");
    s_client.arg("s_client").arg("-connect").arg(w.label());
    if w.is_ip() {
        s_client.arg("-verify_ip").arg(&w.name);
    } else {
        s_client.arg("-servername").arg(&w.name).arg("-verify_hostname").arg(&w.name);
    }
    if let Some(f) = ca_file {
        s_client.arg("-CAfile").arg(f);
    }
    s_client.stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped()).kill_on_drop(true);
    let out = match tokio::time::timeout(LIMIT, s_client.output()).await {
        Err(_) => {
            checked.error = Some(format!("no answer within {} seconds", LIMIT.as_secs()));
            return checked;
        }
        Ok(Err(e)) => {
            checked.error = Some(format!("openssl couldn't run: {e}"));
            return checked;
        }
        Ok(Ok(out)) => out,
    };
    let stdout = String::from_utf8_lossy(&out.stdout);
    let Some(pem) = pem_block(&stdout) else {
        checked.error = Some(connect_error(&String::from_utf8_lossy(&out.stderr)));
        return checked;
    };
    if let Some((code, why)) = verify_result(&stdout)
        && code != 0
    {
        checked.untrusted = Some(why);
    }
    checked.cert = read_cert(pem, w.port).await;
    if checked.cert.is_none() {
        checked.error = Some("its certificate couldn't be read".into());
    }
    checked
}

/// The certificate's expiry, subject and issuer, read by `openssl x509`.
async fn read_cert(pem: &str, port: u16) -> Option<Cert> {
    let mut x509 = Command::new("openssl");
    x509.args(["x509", "-noout", "-enddate", "-subject", "-issuer"]).stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::null()).kill_on_drop(true);
    let mut child = x509.spawn().ok()?;
    let mut stdin = child.stdin.take()?;
    stdin.write_all(pem.as_bytes()).await.ok()?;
    drop(stdin);
    let out = tokio::time::timeout(LIMIT, child.wait_with_output()).await.ok()?.ok()?;
    let text = String::from_utf8_lossy(&out.stdout);
    let field = |key: &str| text.lines().find_map(|l| l.strip_prefix(key)).map(str::trim).unwrap_or_default();
    crate::abom::parse_cert(&format!("cert {port}|{}|{}|{}", field("notAfter="), field("subject="), field("issuer=")))
}

/// The server's certificate, as `s_client` prints it.
fn pem_block(out: &str) -> Option<&str> {
    const END: &str = "-----END CERTIFICATE-----";
    let start = out.find("-----BEGIN CERTIFICATE-----")?;
    let end = out[start..].find(END)? + start + END.len();
    Some(&out[start..end])
}

/// `Verify return code: 18 (self-signed certificate)` → (18, "self-signed certificate").
fn verify_result(out: &str) -> Option<(i32, String)> {
    let rest = out.lines().find_map(|l| l.trim().strip_prefix("Verify return code: "))?;
    let (code, why) = rest.split_once(' ')?;
    Some((code.parse().ok()?, why.trim().trim_start_matches('(').trim_end_matches(')').to_owned()))
}

/// Why `s_client` couldn't connect, in its own words where it has them.
fn connect_error(stderr: &str) -> String {
    const KNOWN: &[&str] = &[
        "Connection refused",
        "No route to host",
        "Network is unreachable",
        "Connection timed out",
        "Name or service not known",
        "Temporary failure in name resolution",
        "Connection reset by peer",
    ];
    if let Some(known) = KNOWN.iter().find(|k| stderr.contains(*k)) {
        return (*known).to_owned();
    }
    let last = stderr.lines().map(str::trim).rfind(|l| !l.is_empty()).unwrap_or("it gave no reason");
    format!("no certificate: {}", last.chars().take(200).collect::<String>())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A TLS server on this machine, made with openssl: a self-signed
    /// certificate for `localhost` valid for `days`, on a free port.
    struct TlsServer {
        dir: tempfile::TempDir,
        port: u16,
        child: std::process::Child,
    }

    impl TlsServer {
        fn start(days: u32) -> TlsServer {
            let dir = tempfile::tempdir().unwrap();
            let made = std::process::Command::new("openssl")
                .args(["req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-subj", "/CN=localhost", "-addext", "subjectAltName=DNS:localhost"])
                .arg("-days")
                .arg(days.to_string())
                .arg("-keyout")
                .arg(dir.path().join("key.pem"))
                .arg("-out")
                .arg(dir.path().join("cert.pem"))
                .output()
                .unwrap();
            assert!(made.status.success(), "{}", String::from_utf8_lossy(&made.stderr));
            let port = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
            let child = std::process::Command::new("openssl")
                .arg("s_server")
                .arg("-accept")
                .arg(format!("127.0.0.1:{port}"))
                .arg("-cert")
                .arg(dir.path().join("cert.pem"))
                .arg("-key")
                .arg(dir.path().join("key.pem"))
                .arg("-quiet")
                .stdin(Stdio::piped())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .unwrap();
            let started = std::time::Instant::now();
            while std::net::TcpStream::connect(("127.0.0.1", port)).is_err() {
                assert!(started.elapsed() < Duration::from_secs(10), "openssl s_server didn't start");
                std::thread::yield_now();
            }
            TlsServer { dir, port, child }
        }

        fn ca(&self) -> std::path::PathBuf {
            self.dir.path().join("cert.pem")
        }
    }

    impl Drop for TlsServer {
        fn drop(&mut self) {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }

    #[tokio::test]
    async fn a_watched_name_is_checked_from_here() {
        let server = TlsServer::start(400);
        let by_name = Watched::new("localhost", server.port).unwrap();
        let now = now_unix();

        // Self-signed: read, but not trusted.
        let c = check_one(&by_name, None).await;
        let cert = c.cert.as_ref().expect("its certificate");
        assert_eq!((cert.name(), cert.port, c.error.as_deref()), ("localhost", server.port, None));
        assert!(cert.not_after > now + 399 * 86_400 && cert.not_after < now + 401 * 86_400, "{cert:?}");
        assert_eq!(c.untrusted.as_deref(), Some("self-signed certificate"));
        assert_eq!(c.problem(now).as_deref(), Some("isn't trusted: self-signed certificate"));

        // Trusted (its own CA here): nothing to look at; by an IP it isn't for, a mismatch.
        let c = check_one(&by_name, Some(&server.ca())).await;
        assert_eq!((c.untrusted.as_deref(), c.problem(now)), (None, None));
        let by_ip = Watched::new("127.0.0.1", server.port).unwrap();
        assert_eq!(check_one(&by_ip, Some(&server.ca())).await.untrusted.as_deref(), Some("IP address mismatch"));
    }

    #[tokio::test]
    async fn a_certificate_close_to_expiry_or_out_of_reach_says_so() {
        let server = TlsServer::start(20);
        let c = check_one(&Watched::new("localhost", server.port).unwrap(), Some(&server.ca())).await;
        assert!(c.problem(now_unix()).is_some_and(|p| p.starts_with("expires in 19 days") || p.starts_with("expires in 20 days")), "{c:?}");

        let free = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
        let c = check_one(&Watched::new("127.0.0.1", free).unwrap(), None).await;
        assert_eq!((c.cert.as_ref(), c.error.as_deref()), (None, Some("Connection refused")));
        assert_eq!(c.problem(now_unix()).as_deref(), Some("can't be checked: Connection refused"));
    }

    #[test]
    fn what_s_client_says_is_read() {
        assert_eq!(verify_result("x\n    Verify return code: 18 (self-signed certificate)\n"), Some((18, "self-signed certificate".into())));
        assert_eq!(verify_result("Verify return code: 0 (ok)"), Some((0, "ok".into())));
        let lookup = "00537918A47F0000:error:10080002:BIO routines:BIO_lookup_ex:system lib:crypto/bio/bio_addr.c:772:Name or service not known\nconnect:errno=22";
        assert_eq!(connect_error(lookup), "Name or service not known");
        assert_eq!(connect_error("something new\n"), "no certificate: something new");
    }
}
