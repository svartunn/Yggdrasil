//! Secret storage.
//!
//! * The master key ("heartwood") is an age X25519 identity in `~/.treeroot/heartwood.key`,
//!   written in the standard age identity format so `age -d -i` / `rage -d -i` can read it too.
//! * Each secret ("sapling") is `<name>.age` in `/opt/yggdrasil/.saplings`, encrypted to that key.
//! * Both directories must be `0700` and both kinds of file `0600`, all owned by the current
//!   user; anything looser is refused rather than silently "fixed".
//! * Plaintext only ever lives in [`SecretBox`]/[`SecretString`], which redact on `Debug` and
//!   zero their memory on drop.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::str::FromStr;

use age::x25519;
pub use secrecy::{ExposeSecret, SecretBox, SecretString};
use ygg_core::paths::Paths;
use zeroize::Zeroizing;

const SECRET_EXT: &str = "age";
const MAX_NAME_LEN: usize = 128;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("{path}")]
    Io { path: PathBuf, source: io::Error },
    #[error("{path} has mode {mode:o}; expected {expected:o} or stricter (fix: chmod {expected:o} {path})")]
    LoosePermissions { path: PathBuf, mode: u32, expected: u32 },
    #[error("{path} is owned by uid {owner}, not the current user (uid {me})")]
    WrongOwner { path: PathBuf, owner: u32, me: u32 },
    #[error("{0} is not a directory")]
    NotADirectory(PathBuf),
    #[error("master key {0} already exists; refusing to overwrite it")]
    KeyExists(PathBuf),
    #[error("there's no master key yet ({0}): make it with `yggdrasil init` (on a server from the packages, `sudo yggdrasil-admin init`)")]
    KeyMissing(PathBuf),
    #[error("master key {0} is not a valid age identity")]
    BadKey(PathBuf),
    #[error("invalid secret name `{0}`: use 1-128 of a-z 0-9 _ - . and don't start with `.`")]
    BadName(String),
    #[error("secret `{0}` does not exist")]
    NotFound(String),
    #[error("encrypting secret `{name}`: {reason}")]
    Encrypt { name: String, reason: String },
    #[error("decrypting secret `{name}`: {reason}")]
    Decrypt { name: String, reason: String },
}

pub type Result<T> = std::result::Result<T, Error>;

fn io_err(path: &Path) -> impl FnOnce(io::Error) -> Error + '_ {
    move |source| Error::Io { path: path.to_path_buf(), source }
}

/// Checks that `path` is owned by us and grants nothing to group/other.
fn check_private(path: &Path, expected: u32) -> Result<()> {
    let meta = fs::metadata(path).map_err(io_err(path))?;
    let me = rustix::process::getuid().as_raw();
    if meta.uid() != me {
        return Err(Error::WrongOwner { path: path.into(), owner: meta.uid(), me });
    }
    let mode = meta.mode() & 0o7777;
    if mode & 0o077 != 0 {
        return Err(Error::LoosePermissions { path: path.into(), mode, expected });
    }
    Ok(())
}

fn check_private_dir(path: &Path) -> Result<()> {
    let meta = fs::metadata(path).map_err(io_err(path))?;
    if !meta.is_dir() {
        return Err(Error::NotADirectory(path.into()));
    }
    check_private(path, 0o700)
}

/// Creates `dir` as `0700` if missing, then verifies it.
fn ensure_private_dir(dir: &Path) -> Result<()> {
    if !dir.exists() {
        fs::create_dir_all(dir).map_err(io_err(dir))?;
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700)).map_err(io_err(dir))?;
    }
    check_private_dir(dir)
}

/// Writes `bytes` to `path` atomically (temp file + fsync + rename), mode `0600`.
fn write_private(path: &Path, bytes: &[u8]) -> Result<()> {
    let tmp = path.with_extension("tmp");
    let mut f = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&tmp)
        .map_err(io_err(&tmp))?;
    let written = f.write_all(bytes).and_then(|()| f.sync_all());
    drop(f);
    if let Err(e) = written.and_then(|()| fs::rename(&tmp, path)) {
        let _ = fs::remove_file(&tmp);
        return Err(io_err(path)(e));
    }
    // Make the rename itself durable.
    if let Some(dir) = path.parent() {
        File::open(dir).and_then(|d| d.sync_all()).map_err(io_err(dir))?;
    }
    Ok(())
}

/// Secret names become file names, so keep them boring.
pub fn validate_name(name: &str) -> Result<()> {
    let ok = !name.is_empty()
        && name.len() <= MAX_NAME_LEN
        && !name.starts_with('.')
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"_-.".contains(&b));
    if ok { Ok(()) } else { Err(Error::BadName(name.into())) }
}

/// Generates the master key. Fails if one already exists.
/// Returns the public key (`age1...`), which is safe to print.
pub fn init(paths: &Paths) -> Result<String> {
    ensure_private_dir(&paths.treeroot)?;
    ensure_private_dir(&paths.saplings)?;

    let key_path = paths.heartwood();
    if key_path.exists() {
        return Err(Error::KeyExists(key_path));
    }

    let identity = x25519::Identity::generate();
    let public = identity.to_public().to_string();
    let secret = identity.to_string();
    let contents = Zeroizing::new(format!(
        "# Yggdrasil master key (heartwood). Losing this means losing every secret.\n\
         # public key: {public}\n\
         {}\n",
        secret.expose_secret()
    ));
    write_private(&key_path, contents.as_bytes())?;
    Ok(public)
}

/// An opened secret store: the master key is loaded and the directories verified.
pub struct Vault {
    identity: x25519::Identity,
    saplings: PathBuf,
}

impl std::fmt::Debug for Vault {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Vault")
            .field("saplings", &self.saplings)
            .field("public_key", &self.public_key())
            .finish_non_exhaustive()
    }
}

impl Vault {
    pub fn open(paths: &Paths) -> Result<Self> {
        // No master key folder yet: no master key, said as such.
        if !paths.treeroot.exists() {
            return Err(Error::KeyMissing(paths.heartwood()));
        }
        check_private_dir(&paths.treeroot)?;
        check_private_dir(&paths.saplings)?;

        let key_path = paths.heartwood();
        if !key_path.exists() {
            return Err(Error::KeyMissing(key_path));
        }
        check_private(&key_path, 0o600)?;

        let contents = Zeroizing::new(fs::read_to_string(&key_path).map_err(io_err(&key_path))?);
        let key_line = contents
            .lines()
            .map(str::trim)
            .find(|l| !l.is_empty() && !l.starts_with('#'))
            .ok_or_else(|| Error::BadKey(key_path.clone()))?;
        let identity =
            x25519::Identity::from_str(key_line).map_err(|_| Error::BadKey(key_path.clone()))?;

        Ok(Self { identity, saplings: paths.saplings.clone() })
    }

    pub fn public_key(&self) -> String {
        self.identity.to_public().to_string()
    }

    fn path_for(&self, name: &str) -> Result<PathBuf> {
        validate_name(name)?;
        Ok(self.saplings.join(format!("{name}.{SECRET_EXT}")))
    }

    /// Stores (or replaces) a secret.
    pub fn set(&self, name: &str, value: &SecretBox<[u8]>) -> Result<()> {
        let path = self.path_for(name)?;
        let recipient = self.identity.to_public();
        let ciphertext = age::encrypt(&recipient, value.expose_secret())
            .map_err(|e| Error::Encrypt { name: name.into(), reason: e.to_string() })?;
        write_private(&path, &ciphertext)
    }

    /// Reads a secret as raw bytes.
    pub fn get(&self, name: &str) -> Result<SecretBox<[u8]>> {
        let path = self.path_for(name)?;
        if !path.exists() {
            return Err(Error::NotFound(name.into()));
        }
        check_private(&path, 0o600)?;
        let ciphertext = fs::read(&path).map_err(io_err(&path))?;
        let plaintext = age::decrypt(&self.identity, &ciphertext)
            .map_err(|e| Error::Decrypt { name: name.into(), reason: e.to_string() })?;
        Ok(SecretBox::new(plaintext.into_boxed_slice()))
    }

    /// Reads a secret that must be UTF-8 text (passwords, API tokens).
    pub fn get_string(&self, name: &str) -> Result<SecretString> {
        let bytes = self.get(name)?;
        let text = std::str::from_utf8(bytes.expose_secret()).map_err(|_| Error::Decrypt {
            name: name.into(),
            reason: "value is not valid UTF-8".into(),
        })?;
        Ok(SecretString::from(text.to_owned()))
    }

    /// Names of all stored secrets, sorted. Never touches the contents.
    pub fn list(&self) -> Result<Vec<String>> {
        let mut names: Vec<String> = fs::read_dir(&self.saplings)
            .map_err(io_err(&self.saplings))?
            .filter_map(|entry| {
                let path = entry.ok()?.path();
                if path.extension()? != SECRET_EXT {
                    return None;
                }
                let name = path.file_stem()?.to_str()?.to_owned();
                validate_name(&name).ok().map(|()| name)
            })
            .collect();
        names.sort();
        Ok(names)
    }

    pub fn remove(&self, name: &str) -> Result<()> {
        let path = self.path_for(name)?;
        match fs::remove_file(&path) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => Err(Error::NotFound(name.into())),
            other => other.map_err(io_err(&path)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_paths(root: &Path) -> Paths {
        Paths {
            treeroot: root.join("treeroot"),
            saplings: root.join("saplings"),
            database: root.join("db.redb"),
            socket: root.join("ygg.sock"),
            probes: root.join("probes"),
            extensions: root.join("extensions"),
            ca: root.join("ca"),
        }
    }

    fn secret(s: &str) -> SecretBox<[u8]> {
        SecretBox::new(s.as_bytes().into())
    }

    #[test]
    fn roundtrip_list_remove() {
        let tmp = tempfile::tempdir().unwrap();
        let paths = test_paths(tmp.path());
        let public = init(&paths).unwrap();
        assert!(public.starts_with("age1"));

        let vault = Vault::open(&paths).unwrap();
        assert_eq!(vault.public_key(), public);
        vault.set("proxmox.api-token", &secret("hunter2")).unwrap();
        vault.set("truenas_root", &secret("swordfish")).unwrap();

        assert_eq!(vault.get_string("proxmox.api-token").unwrap().expose_secret(), "hunter2");
        assert_eq!(vault.list().unwrap(), ["proxmox.api-token", "truenas_root"]);

        // Ciphertext on disk must not contain the plaintext.
        let raw = fs::read(paths.saplings.join("truenas_root.age")).unwrap();
        assert!(!raw.windows(9).any(|w| w == b"swordfish"));

        vault.remove("truenas_root").unwrap();
        assert!(matches!(vault.get("truenas_root"), Err(Error::NotFound(_))));
    }

    #[test]
    fn init_refuses_to_overwrite() {
        let tmp = tempfile::tempdir().unwrap();
        let paths = test_paths(tmp.path());
        init(&paths).unwrap();
        assert!(matches!(init(&paths), Err(Error::KeyExists(_))));
    }

    #[test]
    fn rejects_loose_permissions() {
        let tmp = tempfile::tempdir().unwrap();
        let paths = test_paths(tmp.path());
        init(&paths).unwrap();

        fs::set_permissions(paths.heartwood(), fs::Permissions::from_mode(0o644)).unwrap();
        assert!(matches!(Vault::open(&paths), Err(Error::LoosePermissions { .. })));
        fs::set_permissions(paths.heartwood(), fs::Permissions::from_mode(0o600)).unwrap();

        fs::set_permissions(&paths.saplings, fs::Permissions::from_mode(0o755)).unwrap();
        assert!(matches!(Vault::open(&paths), Err(Error::LoosePermissions { .. })));
    }

    #[test]
    fn names_are_validated() {
        for bad in ["", ".hidden", "../escape", "a/b", "UPPER", "spa ce"] {
            assert!(validate_name(bad).is_err(), "{bad:?} should be rejected");
        }
        assert!(validate_name("proxmox.api-token_2").is_ok());
    }

    #[test]
    fn debug_never_prints_secrets() {
        let s = secret("hunter2");
        assert!(!format!("{s:?}").contains("hunter2"));
    }
}
