//! Your certificate authority (docs/workflows/certificates.md), made and used
//! with openssl in the CA folder (`YGG_CA`), private to the service account:
//! `ca.key` (never sent anywhere), `ca.crt`, `ca.json` (its name and domains)
//! and `issued.json` (what it signed).

use std::io::{Read, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::Stdio;

use anyhow::{Context, Result, bail};
use tokio::io::AsyncWriteExt;
use tokio::process::Command;
use tokio::sync::Mutex;
use ygg_core::ca::{CA_DAYS, CERT_DAYS, Ca, Issued, ca_config, check_domains, check_name, leaf_extensions, names_to_sign, requested};
use ygg_core::health::now_unix;
use ygg_ipc::{CaStatus, SignedCert};

const KEY: &str = "ca.key";
const CERT: &str = "ca.crt";
const INFO: &str = "ca.json";
const ISSUED: &str = "issued.json";

/// The largest certificate request taken.
const MAX_CSR: usize = 64 * 1024;

/// One change at a time: creating, or adding to what it issued.
static LOCK: Mutex<()> = Mutex::const_new(());

/// Its name and domains, and when it was made (`ca.json`).
#[derive(serde::Serialize, serde::Deserialize)]
struct Info {
    name: String,
    domains: Vec<String>,
    created_at: u64,
    not_after: u64,
    fingerprint: String,
}

/// The CA in `dir` (the CA folder), if one was made, and what it signed.
pub async fn status(dir: &Path) -> Result<CaStatus> {
    let dir = dir.to_path_buf();
    tokio::task::spawn_blocking(move || read_status(&dir)).await?
}

fn read_status(dir: &Path) -> Result<CaStatus> {
    let Some(info) = read_json::<Info>(&dir.join(INFO))? else { return Ok(CaStatus::default()) };
    let pem = std::fs::read_to_string(dir.join(CERT)).with_context(|| format!("reading {}", dir.join(CERT).display()))?;
    let issued = read_json::<Vec<Issued>>(&dir.join(ISSUED))?.unwrap_or_default();
    let ca = Ca { name: info.name, domains: info.domains, created_at: info.created_at, not_after: info.not_after, fingerprint: info.fingerprint, pem };
    Ok(CaStatus { ca: Some(ca), issued })
}

fn read_json<T: serde::de::DeserializeOwned>(path: &Path) -> Result<Option<T>> {
    match std::fs::read(path) {
        Ok(bytes) => Ok(Some(serde_json::from_slice(&bytes).with_context(|| format!("reading {}", path.display()))?)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e).with_context(|| format!("reading {}", path.display())),
    }
}

/// Writes a file only the service account can read, whole or not at all.
fn write_private(path: &Path, bytes: &[u8]) -> Result<()> {
    let tmp = path.with_extension("new");
    let _ = std::fs::remove_file(&tmp);
    let mut f = std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(&tmp).with_context(|| format!("writing {}", tmp.display()))?;
    f.write_all(bytes)?;
    f.sync_all()?;
    std::fs::rename(&tmp, path).with_context(|| format!("writing {}", path.display()))?;
    Ok(())
}

/// Runs openssl with `input` on its standard input: what it printed, or why it failed.
async fn openssl(args: &[&str], input: Option<&[u8]>, dir: &Path) -> Result<String> {
    let mut child = Command::new("openssl")
        .args(args)
        .current_dir(dir)
        .stdin(if input.is_some() { Stdio::piped() } else { Stdio::null() })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .context("running openssl (the server package requires it)")?;
    if let (Some(bytes), Some(mut stdin)) = (input, child.stdin.take()) {
        stdin.write_all(bytes).await?;
    }
    let out = child.wait_with_output().await?;
    let text = |b: &[u8]| String::from_utf8_lossy(b).into_owned();
    if !out.status.success() {
        let err = text(&out.stderr);
        bail!("openssl {}: {}", args[0], err.lines().rev().find(|l| !l.trim().is_empty()).unwrap_or("failed").trim());
    }
    // Some answers (a request's check) come on standard error.
    Ok(text(&out.stdout) + &text(&out.stderr))
}

/// "notAfter=Dec 12 06:20:56 2036 GMT" → Unix seconds.
fn not_after(text: &str) -> Option<u64> {
    let date = text.lines().find_map(|l| l.strip_prefix("notAfter="))?;
    let date = date.split_whitespace().collect::<Vec<_>>().join(" ");
    let t = chrono::NaiveDateTime::parse_from_str(&date, "%b %d %H:%M:%S %Y GMT").ok()?.and_utc().timestamp();
    u64::try_from(t).ok()
}

/// Makes the CA: an ECDSA P-256 key and a 10-year certificate whose name
/// constraints permit only these domains. Refused when there's one already.
pub async fn create(dir: &Path, name: &str, domains: &[String]) -> Result<CaStatus> {
    let name = check_name(name).map_err(anyhow::Error::msg)?;
    let domains = check_domains(domains).map_err(anyhow::Error::msg)?;
    let dir: PathBuf = dir.to_path_buf();
    let _held = LOCK.lock().await;
    std::fs::DirBuilder::new().recursive(true).mode(0o700).create(&dir).with_context(|| format!("making {}", dir.display()))?;
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700))?;
    if let Some(ca) = read_status(&dir)?.ca {
        bail!("there's a CA already: {} (for {}). It's made once; its certificates and the hosts that trust it depend on it", ca.name, ca.domains.join(", "));
    }
    for leftover in [KEY, CERT] {
        let _ = std::fs::remove_file(dir.join(leftover));
    }

    let made = async {
        let key = openssl(&["genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256"], None, &dir).await?;
        write_private(&dir.join(KEY), key.as_bytes())?;
        let config = dir.join(".ca.cnf");
        write_private(&config, ca_config(&name, &domains).as_bytes())?;
        let days = CA_DAYS.to_string();
        let made = openssl(&["req", "-x509", "-new", "-key", KEY, "-sha256", "-days", &days, "-config", ".ca.cnf", "-extensions", "v3_ca", "-out", "ca.crt.new"], None, &dir).await;
        let _ = std::fs::remove_file(&config);
        made?;
        std::fs::rename(dir.join("ca.crt.new"), dir.join(CERT))?;
        let read = openssl(&["x509", "-in", CERT, "-noout", "-fingerprint", "-sha256", "-enddate"], None, &dir).await?;
        let fingerprint = read.lines().find_map(|l| l.split_once("Fingerprint=").map(|(_, f)| f.trim().to_owned())).context("openssl didn't give the fingerprint")?;
        let info = Info { name: name.clone(), domains: domains.clone(), created_at: now_unix(), not_after: not_after(&read).context("openssl didn't give the expiry")?, fingerprint };
        write_private(&dir.join(INFO), &serde_json::to_vec_pretty(&info)?)
    }
    .await;
    if let Err(e) = made {
        // Nothing half-made stays behind.
        for f in [KEY, CERT, "ca.crt.new", INFO] {
            let _ = std::fs::remove_file(dir.join(f));
        }
        return Err(e);
    }
    tracing::info!(name = %name, domains = %domains.join(","), "made the CA");
    read_status(&dir)
}

/// A random serial, positive, 128 bits (hex).
fn serial() -> Result<String> {
    let mut b = [0u8; 16];
    std::fs::File::open("/dev/urandom")?.read_exact(&mut b)?;
    b[0] = (b[0] & 0x7f).max(1);
    Ok(b.iter().map(|x| format!("{x:02x}")).collect())
}

/// Signs a certificate request with the CA, for the names it asks for (each
/// within the CA's domains), for 397 days. The key stays where the request was
/// made; the subject is the first name, whatever the request said.
pub async fn sign(dir: &Path, csr: &str, by: Option<&str>) -> Result<SignedCert> {
    let dir = dir.to_path_buf();
    let Some(ca) = read_status(&dir)?.ca else { bail!("there's no CA yet: an admin makes one with yggdrasil ca create") };
    if csr.len() > MAX_CSR || !csr.contains("-----BEGIN CERTIFICATE REQUEST-----") {
        bail!("that isn't a certificate request (PEM, -----BEGIN CERTIFICATE REQUEST-----)");
    }
    let read = openssl(&["req", "-noout", "-verify", "-subject", "-nameopt", "RFC2253", "-text"], Some(csr.as_bytes()), &dir)
        .await
        .map_err(|e| anyhow::anyhow!("the request can't be read: {e}"))?;
    let (cn, sans) = requested(&read);
    let names = names_to_sign(cn.as_deref(), &sans, &ca.domains).map_err(anyhow::Error::msg)?;

    let serial = serial()?;
    let ext = dir.join(format!(".{serial}.ext"));
    write_private(&ext, leaf_extensions(&names).as_bytes())?;
    let (set_serial, days, subject) = (format!("0x{serial}"), CERT_DAYS.to_string(), format!("/CN={}", names[0]));
    let ext_name = format!(".{serial}.ext");
    let signed = openssl(
        &["x509", "-req", "-CA", CERT, "-CAkey", KEY, "-set_serial", &set_serial, "-days", &days, "-sha256", "-extfile", &ext_name, "-subj", &subject],
        Some(csr.as_bytes()),
        &dir,
    )
    .await;
    let _ = std::fs::remove_file(&ext);
    let out = signed?;
    let cert = out.find("-----BEGIN CERTIFICATE-----").and_then(|i| out[i..].find("-----END CERTIFICATE-----").map(|j| format!("{}\n", &out[i..i + j + 25]))).context("openssl gave no certificate")?;
    let until = not_after(&openssl(&["x509", "-noout", "-enddate"], Some(cert.as_bytes()), &dir).await?).context("openssl didn't give the expiry")?;

    let _held = LOCK.lock().await;
    let mut issued = read_json::<Vec<Issued>>(&dir.join(ISSUED))?.unwrap_or_default();
    issued.push(Issued { names: names.clone(), serial: serial.clone(), issued_at: now_unix(), not_after: until, by: by.map(str::to_owned) });
    write_private(&dir.join(ISSUED), &serde_json::to_vec_pretty(&issued)?)?;
    tracing::info!(names = %names.join(","), serial = %serial, by = by.unwrap_or("the server"), "the CA signed a certificate");
    Ok(SignedCert { cert, ca: ca.pem })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn csr(dir: &Path, subj: &str, sans: Option<&str>) -> String {
        let mut cmd = std::process::Command::new("openssl");
        cmd.args(["req", "-new", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-keyout"]).arg(dir.join("host.key")).args(["-subj", subj]);
        if let Some(s) = sans {
            cmd.args(["-addext", &format!("subjectAltName={s}")]);
        }
        let out = cmd.output().unwrap();
        assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
        String::from_utf8(out.stdout).unwrap()
    }

    fn openssl_says(dir: &Path, args: &[&str]) -> (bool, String) {
        let out = std::process::Command::new("openssl").args(args).current_dir(dir).output().unwrap();
        (out.status.success(), format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr)))
    }

    #[tokio::test]
    async fn a_ca_is_made_once_for_its_domains_and_signs_only_within_them() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("ca");
        assert_eq!(status(&dir).await.unwrap(), CaStatus::default(), "none yet");
        assert!(create(&dir, "Home Lab CA", &[]).await.unwrap_err().to_string().contains("at least one domain"));
        assert!(sign(&dir, "x", None).await.unwrap_err().to_string().contains("no CA yet"));

        let made = create(&dir, "Home Lab CA", &["example.lan".into()]).await.unwrap();
        let ca = made.ca.expect("made");
        assert_eq!((ca.name.as_str(), ca.domains.as_slice()), ("Home Lab CA", &["example.lan".to_owned()][..]));
        assert!(ca.pem.starts_with("-----BEGIN CERTIFICATE-----") && ca.fingerprint.len() == 95, "{}", ca.fingerprint);
        assert!(ca.not_after > now_unix() + 3640 * 86_400);
        let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
        assert_eq!((mode(&dir), mode(&dir.join(KEY))), (0o700, 0o600), "private to the service account");
        let (_, text) = openssl_says(&dir, &["x509", "-in", CERT, "-noout", "-ext", "nameConstraints,basicConstraints"]);
        assert!(text.contains("Permitted:") && text.contains("DNS:example.lan") && text.contains("Excluded:") && text.contains("CA:TRUE, pathlen:0"), "{text}");
        assert!(create(&dir, "Another", &["example.lan".into()]).await.unwrap_err().to_string().contains("there's a CA already: Home Lab CA"));

        // Within its domains: signed for those names, and it verifies.
        let work = tmp.path();
        let request = csr(work, "/CN=ignored.example.com", Some("DNS:nas.example.lan,DNS:*.nas.example.lan"));
        let signed = sign(&dir, &request, Some("laptop")).await.unwrap();
        assert_eq!(signed.ca, ca.pem);
        std::fs::write(work.join("host.crt"), &signed.cert).unwrap();
        let ca_file = dir.join(CERT).display().to_string();
        let (ok, said) = openssl_says(work, &["verify", "-CAfile", &ca_file, "host.crt"]);
        assert!(ok, "{said}");
        let (_, text) = openssl_says(work, &["x509", "-in", "host.crt", "-noout", "-subject", "-ext", "subjectAltName", "-enddate"]);
        assert!(text.contains("subject=CN=nas.example.lan") && text.contains("DNS:nas.example.lan, DNS:*.nas.example.lan"), "the subject is the first name, not the request's: {text}");
        // No alternative names: its CN.
        let signed = sign(&dir, &csr(work, "/CN=wiki.example.lan", None), None).await.unwrap();
        assert!(signed.cert.contains("BEGIN CERTIFICATE"));

        // Outside its domains, or an address: refused, naming it.
        let outside = sign(&dir, &csr(work, "/CN=nas.example.lan", Some("DNS:nas.example.lan,DNS:evil.example.com")), None).await.unwrap_err().to_string();
        assert_eq!(outside, "evil.example.com isn't within this CA's domains (example.lan)");
        let ip = sign(&dir, &csr(work, "/CN=nas.example.lan", Some("DNS:nas.example.lan,IP:192.0.2.5")), None).await.unwrap_err().to_string();
        assert!(ip.contains("only DNS names are signed"), "{ip}");
        assert!(sign(&dir, "-----BEGIN CERTIFICATE REQUEST-----\nnot base64\n-----END CERTIFICATE REQUEST-----\n", None).await.unwrap_err().to_string().contains("can't be read"));

        // What it issued is kept: names, serial, expiry and who asked.
        let issued = status(&dir).await.unwrap().issued;
        assert_eq!(issued.len(), 2);
        assert_eq!((issued[0].names.clone(), issued[0].by.as_deref()), (vec!["nas.example.lan".to_owned(), "*.nas.example.lan".to_owned()], Some("laptop")));
        assert!(issued[0].not_after > now_unix() + 396 * 86_400 && issued[0].not_after < now_unix() + 398 * 86_400);
        assert_ne!(issued[0].serial, issued[1].serial);
        assert!(!std::fs::read_dir(&dir).unwrap().any(|e| e.unwrap().file_name().to_string_lossy().ends_with(".ext")), "no settings files left");
    }
}
