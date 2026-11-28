//! Getting hosts into Yggdrasil (seed import) and out to Ansible (dynamic inventory).

pub mod ansible;
pub mod seed;

pub use ansible::{dynamic_inventory, host_vars};
pub use seed::{ImportReport, Seed, import};

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("reading seed file: {0}")]
    Io(#[from] std::io::Error),
    #[error("parsing seed file: {0}")]
    Yaml(#[from] serde_yaml_ng::Error),
    #[error("`{0}` is not a valid IP address (hosts are keyed by IP)")]
    BadIp(String),
    #[error("{0}")]
    BadGroup(String),
    #[error(transparent)]
    Store(#[from] ygg_store::Error),
}

pub type Result<T> = std::result::Result<T, Error>;
