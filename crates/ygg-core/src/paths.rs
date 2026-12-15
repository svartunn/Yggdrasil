//! Where Yggdrasil keeps things. Every path can be overridden by an env var,
//! which is mainly for tests and for running a second, throwaway instance.

use std::env;
use std::path::PathBuf;

/// Encrypted secrets, one `<name>.age` file each.
pub const SAPLINGS_DEFAULT: &str = "/opt/yggdrasil/.saplings";
/// File name of the master age identity inside the treeroot directory.
pub const HEARTWOOD_FILE: &str = "heartwood.key";
/// Installed by the yggdrasil-server package: its paths, read by the service
/// and by yggdrasil-admin.
pub const SERVER_ENV: &str = "/usr/lib/yggdrasil/server.env";

#[derive(Debug, Clone)]
pub struct Paths {
    /// Directory holding the master key (`~/.treeroot`).
    pub treeroot: PathBuf,
    /// Directory holding encrypted secrets (`/opt/yggdrasil/.saplings`).
    pub saplings: PathBuf,
    /// The redb database file.
    pub database: PathBuf,
    /// Unix socket the service listens on.
    pub socket: PathBuf,
    /// Your probes: one script file each (ADR 0011).
    pub probes: PathBuf,
    /// Extensions: one folder each (ADR 0010).
    pub extensions: PathBuf,
    /// Your certificate authority: its key, certificate and what it issued.
    pub ca: PathBuf,
}

impl Paths {
    /// Resolves paths from `YGG_TREEROOT`, `YGG_SAPLINGS`, `YGG_DATABASE`,
    /// `YGG_SOCKET`, `YGG_PROBES`, `YGG_EXTENSIONS` and `YGG_CA`, falling back to the defaults.
    pub fn from_env() -> Result<Self, String> {
        let home = env::var_os("HOME")
            .map(PathBuf::from)
            .ok_or("HOME is not set")?;
        let data_home = env::var_os("XDG_DATA_HOME")
            .map(PathBuf::from)
            .unwrap_or_else(|| home.join(".local/share"));

        Ok(Self {
            treeroot: env::var_os("YGG_TREEROOT")
                .map(PathBuf::from)
                .unwrap_or_else(|| home.join(".treeroot")),
            saplings: env::var_os("YGG_SAPLINGS")
                .map(PathBuf::from)
                .unwrap_or_else(|| PathBuf::from(SAPLINGS_DEFAULT)),
            database: env::var_os("YGG_DATABASE")
                .map(PathBuf::from)
                .unwrap_or_else(|| data_home.join("yggdrasil/yggdrasil.redb")),
            probes: env::var_os("YGG_PROBES").map(PathBuf::from).unwrap_or_else(|| data_home.join("yggdrasil/probes")),
            extensions: env::var_os("YGG_EXTENSIONS").map(PathBuf::from).unwrap_or_else(|| data_home.join("yggdrasil/extensions")),
            ca: env::var_os("YGG_CA").map(PathBuf::from).unwrap_or_else(|| data_home.join("yggdrasil/ca")),
            socket: match env::var_os("YGG_SOCKET") {
                Some(p) => PathBuf::from(p),
                None => env::var_os("XDG_RUNTIME_DIR").map(|d| PathBuf::from(d).join("yggdrasil.sock")).ok_or_else(|| {
                    if std::path::Path::new(SERVER_ENV).exists() {
                        "XDG_RUNTIME_DIR is not set. On this server, run commands as the service's account: sudo yggdrasil-admin <command>"
                    } else {
                        "XDG_RUNTIME_DIR is not set; set YGG_SOCKET instead"
                    }
                })?,
            },
        })
    }

    pub fn heartwood(&self) -> PathBuf {
        self.treeroot.join(HEARTWOOD_FILE)
    }
}

/// Expands a leading `~/` using `$HOME`.
pub fn expand_tilde(path: &std::path::Path) -> PathBuf {
    match (path.strip_prefix("~"), env::var_os("HOME")) {
        (Ok(rest), Some(home)) => PathBuf::from(home).join(rest),
        _ => path.to_path_buf(),
    }
}
