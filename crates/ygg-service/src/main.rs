//! `yggdrasild`: owns the database, answers clients on a Unix socket, and runs
//! health checks on a schedule.
//!
//! Environment:
//!   YGG_HEALTH_INTERVAL, YGG_VULN_INTERVAL  starting timings, only until the built-in
//!                        schedules are changed on the Schedules page (seconds; 0 = off)
//!   RUST_LOG             log filter (default `info`)
//!   plus the path overrides in `ygg_core::paths`.

mod abom;
mod ca;
mod certs;
mod devices;
mod events;
mod extensions;
mod fleet;
mod health;
mod hostkeys;
mod playbooks;
mod probes;
mod reach;
mod runner;
mod schedules;
mod server;
mod status;
mod vulns;

use std::io::IsTerminal;
use std::sync::Arc;
use std::sync::atomic::AtomicU64;
use std::time::Duration;

use anyhow::{Context, Result};
use tokio::signal::unix::{SignalKind, signal};
use tracing::info;
use ygg_core::paths::Paths;
use ygg_store::Store;

pub struct State {
    pub store: Arc<Store>,
    /// Serialises health check rounds so a manual check and the scheduler don't overlap.
    pub health_lock: tokio::sync::Mutex<()>,
    pub runner: runner::Runner,
    pub paths: Paths,
    /// Unix seconds.
    pub started_at: u64,
    /// Unix seconds when the last all-hosts health round finished; 0 = never.
    pub last_health_round: AtomicU64,
    pub ansible: status::AnsibleCache,
    pub scheduler: schedules::Scheduler,
    /// Serialises ABOM scans (they're heavy).
    pub abom_lock: tokio::sync::Mutex<()>,
    /// Serialises vulnerability checks (one OSV.dev conversation at a time).
    pub vuln_lock: tokio::sync::Mutex<()>,
    /// The Overview's trends and when they were worked out (`health::trends`).
    pub trends: std::sync::Mutex<Option<(u64, ygg_core::history::Trends)>>,
    /// A device's name, when it's removed or its role changes: its open
    /// connections close.
    pub revoked: tokio::sync::broadcast::Sender<String>,
    /// Held while Yggdrasil's key is made, put on hosts or rotated: one at a time.
    pub fleet_lock: Arc<tokio::sync::Mutex<()>>,
    /// When each host still on the old key was last tried (`fleet::after_health`).
    pub fleet_tried: fleet::Tried,
    /// Serialises writes to the service account's known_hosts.
    pub known_hosts_lock: tokio::sync::Mutex<()>,
    /// How scripts reach hosts: over SSH, or (in tests) on this machine.
    pub reach: reach::Reach,
    /// The probes with a round running now: never two rounds of one probe.
    pub probe_rounds: std::sync::Mutex<std::collections::HashSet<String>>,
}

/// Takes no arguments; this exists so `--help` and `--version` work.
#[derive(clap::Parser)]
#[command(
    name = "yggdrasild",
    version = ygg_core::VERSION,
    about = "Yggdrasil service: owns the database, serves clients, runs health checks",
    long_about = "Yggdrasil service.\n\n\
        Owns the inventory database, answers the `yggdrasil` CLI and `yggdrasil-inventory` \
        on a Unix socket, and runs health checks on a schedule. Normally started by systemd \
        (the yggdrasil-server package):\n\n  \
        systemctl status yggdrasild\n  \
        journalctl -u yggdrasild -f",
    after_help = "Environment:\n  \
        YGG_HEALTH_INTERVAL  starting health check interval in seconds, until changed on the Schedules page\n  \
        YGG_VULN_INTERVAL    starting vulnerability check interval, likewise (both: 0 = off)\n  \
        RUST_LOG             log level (default info; try debug)\n  \
        YGG_DATABASE         database file (default ~/.local/share/yggdrasil/yggdrasil.redb)\n  \
        YGG_SOCKET           socket path (default $XDG_RUNTIME_DIR/yggdrasil.sock)\n  \
        YGG_TREEROOT         master key directory (default ~/.treeroot)\n  \
        YGG_SAPLINGS         secrets directory (default /opt/yggdrasil/.saplings)\n  \
        YGG_PROBES           your probes (default ~/.local/share/yggdrasil/probes)\n  \
        YGG_EXTENSIONS       extensions (default ~/.local/share/yggdrasil/extensions)\n  \
        YGG_CA               your certificate authority (default ~/.local/share/yggdrasil/ca)\n  \
        YGG_BUILTIN_PLAYBOOKS  Yggdrasil's own playbooks, read only (the package's)\n  \
        YGG_OWN_PLAYBOOKS    where your playbooks go until you pick folders\n  \
        YGG_AUTHORIZED_KEYS  the devices' keys file sshd reads, kept in step on a server"
)]
struct Args {}

#[tokio::main]
async fn main() -> Result<()> {
    <Args as clap::Parser>::parse();
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "info".into()),
        )
        .with_target(false)
        // journald adds its own timestamps and doesn't render colour codes.
        .with_ansi(std::io::stderr().is_terminal())
        .init();

    let paths = Paths::from_env().map_err(anyhow::Error::msg)?;
    // Claim the socket first so a second instance gets "already running"
    // rather than a database lock error.
    let listener = server::bind(&paths.socket)?;
    let store = match Store::open(&paths.database) {
        Ok(s) => s,
        Err(e) => {
            let _ = std::fs::remove_file(&paths.socket);
            return Err(e).with_context(|| format!("opening {}", paths.database.display()));
        }
    };
    match store.mark_interrupted_runs(ygg_core::health::now_unix()) {
        Ok(0) => {}
        Ok(n) => tracing::warn!("{n} run(s) were interrupted by the last shutdown"),
        Err(e) => tracing::warn!("checking for interrupted runs: {e:#}"),
    }
    match store.reclassify_partial_runs() {
        Ok(0) => {}
        Ok(n) => info!("{n} earlier run(s) where only some hosts failed are now marked partial"),
        Err(e) => tracing::warn!("reclassifying partial runs: {e:#}"),
    }
    match fleet::follow_moved_key(&store) {
        Ok(0) => {}
        Ok(n) => info!("{n} host(s) now use Yggdrasil's key from its current folder"),
        Err(e) => tracing::warn!("pointing hosts at Yggdrasil's key: {e:#}"),
    }
    // From now on a VM host's memory counts what its VMs use: the charts say
    // from when, since the points before count what they hold.
    if matches!(store.setting::<u64>(ygg_core::history::MEMORY_LOAD_SETTING), Ok(None))
        && let Err(e) = store.put_setting(ygg_core::history::MEMORY_LOAD_SETTING, &ygg_core::health::now_unix())
    {
        tracing::warn!("recording when memory began counting what VMs use: {e:#}");
    }
    let socket = paths.socket.clone();
    let state = Arc::new(State {
        store: Arc::new(store),
        health_lock: Default::default(),
        runner: Default::default(),
        paths,
        started_at: ygg_core::health::now_unix(),
        last_health_round: AtomicU64::new(0),
        ansible: Default::default(),
        scheduler: Default::default(),
        abom_lock: Default::default(),
        vuln_lock: Default::default(),
        trends: Default::default(),
        revoked: tokio::sync::broadcast::channel(64).0,
        fleet_lock: Default::default(),
        fleet_tried: Default::default(),
        known_hosts_lock: Default::default(),
        reach: reach::Reach::Ssh,
        probe_rounds: Default::default(),
    });

    info!(socket = %socket.display(), db = %state.paths.database.display(), "yggdrasild {} started", env!("CARGO_PKG_VERSION"));
    tokio::spawn(status::refresh_ansible(state.clone()));
    tokio::spawn(schedules::run(state.clone()));
    tokio::spawn(probes::run(state.clone()));

    // The built-in jobs, at the times set on the Schedules page.
    for job in ygg_core::schedule::SystemJob::ALL {
        tokio::spawn(schedules::system(state.clone(), job));
    }
    // A fresh look at every host soon after starting, whatever the timing.
    let st = state.clone();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_secs(10)).await;
        let on = {
            let store = st.store.clone();
            tokio::task::spawn_blocking(move || schedules::system_timings(&store).health.enabled).await.unwrap_or(true)
        };
        if on && let Err(e) = health::run(&st, &[]).await {
            tracing::warn!("first health round: {e:#}");
        }
    });

    let mut term = signal(SignalKind::terminate())?;
    tokio::select! {
        r = server::serve(listener, state) => r?,
        _ = tokio::signal::ctrl_c() => info!("interrupted"),
        _ = term.recv() => info!("terminated"),
    }

    let _ = std::fs::remove_file(&socket);
    info!("stopped");
    Ok(())
}
