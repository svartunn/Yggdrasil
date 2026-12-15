//! Yggdrasil's desktop window: hosts and their health, playbook runs with live
//! logs, and starting playbooks. All data comes from the yggdrasild service.
//!
//! `yggdrasil-gui` opens the window. Headless, for checking layouts without one
//! (debug builds only): `target/debug/yggdrasil-gui --snap hosts.png --scene hosts`
//! (scenes: overview, hosts, runs, playbooks, status, schedules, abom, docker,
//! servers, extension).

mod abom;
mod accepted;
mod certs;
mod data;
mod docker;
mod extensions;
mod hosts;
mod missed;
mod nav;
mod overview;
mod prefs;
mod playbooks;
mod rows;
mod runs;
mod scan;
mod schedules;
mod servers;
mod ssh_local;
mod status;
mod theme;
mod vulns;

use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::mpsc::Sender;

use rune::{AppSpec, Color, Cx, El, KeyEvent, TextEdit, Tx, Waker, col, el, row, text};
use rune_kit::shell::{self, PaneState, SplitView, Toolbar};
use rune_kit::{Kit, SortDir, TableState};
use ygg_core::Host;
use ygg_core::health::{HostHealth, Status};
use ygg_core::paths::Paths;
use ygg_core::run::{RunEvent, RunId, RunRecord, RunStatus};
use ygg_ipc::{AppStatus, PlaybookInfo, StartRun};

use data::{Cmd, Inbox, Msg};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum SecurityTab {
    #[default]
    Abom,
    Vulns,
    /// Every certificate: the hosts' own and the watched names.
    Certs,
    /// Accepted risks, every kind on every host.
    Accepted,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Page {
    /// The whole stack at a glance; the page the window opens on.
    Overview,
    Hosts,
    Docker,
    Runs,
    Playbooks,
    Schedules,
    Abom,
    /// Yggdrasil itself: opened from the tree at the top of the sidebar.
    Status,
    /// The servers this window can manage, and adding one: opened from the
    /// connection line at the bottom of the sidebar.
    Servers,
    /// An extension's page (`State::extension_open` says which).
    Extension,
}

pub struct State {
    pub page: Page,
    /// The navigation rail shows names too (it starts as icons only).
    pub nav_expanded: bool,
    pub inspector: PaneState,
    /// Why the service can't be reached (or the last request failed).
    pub error: Option<String>,
    pub loaded: bool,
    /// Unix seconds of the last time everything was fetched successfully.
    pub fresh_at: u64,

    pub hosts: Vec<Host>,
    pub health: HashMap<IpAddr, HostHealth>,
    pub hosts_table: TableState,
    pub host_sort: (String, SortDir),
    pub checking: bool,
    /// The host a GUI-started health check is for; `None` with `checking` = all.
    /// The hosts being checked; every host when empty.
    pub checking_ips: Vec<IpAddr>,
    /// Sudo password for host actions on hosts you log into as a normal user.
    /// Masked; used for one action, then wiped.
    pub host_sudo: TextEdit,
    /// Host waiting for "Reboot now" to be confirmed.
    pub confirm_reboot: Option<IpAddr>,
    /// The "Add a host" / "Edit host" popup, while open.
    pub host_form: Option<HostForm>,
    /// The "Delete host" popup, while open (needs DELETE typed out).
    pub delete_host: Option<DeleteConfirm>,
    /// The "Install SSH key" popup, while open.
    pub key_form: Option<KeyForm>,
    /// Scan a network…, while open.
    pub scan_form: Option<scan::ScanForm>,
    /// The "Add Yggdrasil's key to host" popup, while open.
    pub fleet_form: Option<FleetForm>,
    /// The alerts list (from the info button in the title bar) is open.
    pub alerts_open: bool,
    /// The Bulk actions menu is open.
    /// The hosts selected on the Hosts page, by inventory name: one shows its
    /// details, several the panel that acts on them all.
    pub host_picks: std::collections::BTreeSet<String>,
    /// Where a Shift-click range starts.
    pub host_anchor: Option<String>,
    /// The "add a group" box in the several-hosts panel.
    pub bulk_group: TextEdit,
    /// The details panel's width as last saved (to save it again only when it changes).
    pub saved_width: f32,
    /// The confirmation for a bulk install or reboot, while open.
    pub bulk: Option<BulkConfirm>,
    /// The confirmation for adding the selected hosts to a group, while open.
    pub group_confirm: Option<GroupConfirm>,
    /// Where a popup's field edits go if they arrive after it closed (a field
    /// can still hold focus for a frame). Never shown.
    pub spare_edit: TextEdit,

    pub runs: Vec<RunRecord>,
    pub runs_table: TableState,
    pub selected_run: Option<RunId>,
    pub log: Vec<RunEvent>,
    pub log_generation: u64,
    /// Show "skipped" results in run logs (hidden by default: they're noise).
    pub show_skipped: bool,
    /// Log events whose long report the user expanded (by index in `log`).
    pub expanded: HashSet<usize>,

    /// Yggdrasil's own status (service, database, Ansible, file permissions).
    pub app_status: Option<AppStatus>,
    /// Password for "retry the hosts that refused the key". Masked; wiped on clear/drop.
    pub retry_password: TextEdit,
    /// The run whose Retry dialog is open, and the passwords it asks for again
    /// (masked; wiped when it closes).
    pub retry_run: Option<RunId>,
    pub retry_ssh: TextEdit,
    pub retry_become: TextEdit,

    pub playbooks: Vec<PlaybookInfo>,
    /// Every probe, for the Probes section of the Playbooks page.
    pub probes: Vec<ygg_ipc::ProbeInfo>,
    /// The server's extensions, loaded or not (the Status page).
    pub extensions: Vec<ygg_ipc::ExtensionInfo>,
    /// Each loaded extension's page: its manifest, settings and latest readings.
    pub extension_pages: Vec<ygg_ipc::ExtensionPage>,
    /// The extension whose page is open (`Page::Extension`), by its id.
    pub extension_open: Option<String>,
    /// The host its page shows (the first of its hosts until one is picked),
    /// and whether the list to pick one from is open.
    pub extension_host: Option<IpAddr>,
    pub extension_host_open: bool,
    /// An extension's Settings, while open.
    pub extension_settings: Option<extensions::SettingsForm>,
    /// The extension action whose run form is open.
    pub run_dialog: Option<playbooks::RunDialog>,
    /// The probe whose script is open, and the script once it's here.
    pub probe_open: Option<String>,
    pub probe_script: Option<Result<ygg_ipc::ProbeDetail, String>>,
    /// The probe whose hosts are being picked (Schedules page).
    pub probe_hosts_form: Option<schedules::ProbeHostsForm>,
    /// The probe a Check now is running for, and why the last one couldn't run.
    pub probe_checking: Option<String>,
    pub probe_check_error: Option<String>,
    /// Writing or editing one of your probes.
    pub probe_editor: Option<playbooks::ProbeEditor>,
    /// A probe waiting for "Delete it?": its name in the list, and its title.
    pub probe_delete: Option<(String, String)>,
    pub playbooks_table: TableState,

    pub schedules: Vec<ygg_ipc::ScheduleView>,
    pub schedules_table: TableState,
    /// The new/edit schedule popup, while open.
    pub schedule_form: Option<schedules::ScheduleForm>,
    /// "Delete this schedule?", while open.
    pub delete_schedule: Option<ygg_core::schedule::ScheduleId>,

    /// Every host's latest ABOM, without package lists.
    pub abom: Vec<ygg_core::abom::AbomSummary>,
    pub abom_table: TableState,
    /// The selected host's full ABOM (with packages), once fetched.
    pub abom_detail: Option<ygg_core::abom::Abom>,
    /// Package search text, and the matching rows (indices into the packages).
    pub abom_filter: TextEdit,
    pub abom_rows: Vec<usize>,
    pub packages_table: TableState,
    /// A scan in progress: `Some(None)` = all hosts.
    pub abom_scanning: Option<Option<IpAddr>>,

    /// The Security page's tab (the page is `Page::Abom`).
    pub security_tab: SecurityTab,
    /// Every host's latest vulnerability check, and the table's rows (one per vulnerability).
    pub vulns: Vec<ygg_core::vuln::HostVulns>,
    /// Saved defaults and what can be suggested (who runs this, its networks).
    pub setup: ygg_core::setup::SetupInfo,

    /// Each page's search box, and what its table shows (indexes into its list).
    pub hosts_search: TextEdit,
    pub hosts_shown: Vec<usize>,
    pub playbooks_search: TextEdit,
    pub playbooks_shown: Vec<usize>,
    pub docker_search: TextEdit,
    pub runs_search: TextEdit,
    pub runs_shown: Vec<usize>,
    /// The service's answer to the runs search: the text it was for, and the runs.
    pub runs_matches: Option<(String, HashSet<RunId>)>,
    pub vuln_search: TextEdit,
    /// Built-in jobs (health checks, vulnerability check) and their timings.
    pub system_schedules: Vec<ygg_ipc::SystemScheduleView>,
    /// The environment's uptime and trends, from the health check history.
    pub trends: ygg_core::history::Trends,
    /// Accepted risks, the expired ones too.
    pub accepted: Vec<ygg_core::accept::Acceptance>,
    /// The public keys (by name) in the service account's ~/.ssh: what the key
    /// pickers offer. They're the server's, wherever this window runs.
    pub ssh_keys: Vec<String>,
    /// Who this window is to the service: a device and its role (none: the
    /// server itself, which may do anything).
    pub me: (Option<String>, ygg_core::device::Role),
    /// Yggdrasil's own key and which hosts log in with it.
    pub fleet: Option<ygg_ipc::FleetStatus>,
    /// "Rotate Yggdrasil's key?" is open.
    pub rotate_confirm: bool,
    /// The "Accept this risk" dialog, while it's open.
    pub accept_form: Option<accepted::AcceptForm>,
    /// The Overview's "needs you" list is open.
    pub overview_alerts_open: bool,
    /// The "Change timing" dialog for a built-in job, while open.
    pub system_form: Option<schedules::SystemForm>,
    /// The playbook editor, while open.
    pub playbook_editor: Option<playbooks::Editor>,
    /// The playbook whose "Delete?" dialog is open.
    pub playbook_delete: Option<std::path::PathBuf>,
    /// "Saved" after an edit, shown on the Playbooks page.
    pub playbook_notice: Option<String>,
    pub vuln_rows: Vec<vulns::Row>,
    pub vulns_table: TableState,
    pub vuln_filter: vulns::Filter,
    /// Check now is running.
    pub vuln_checking: bool,
    /// Every certificate (the watched names' and the hosts' own), and the
    /// Certificates tab's rows built from them.
    pub certs: ygg_ipc::CertList,
    pub cert_rows: Vec<certs::Row>,
    pub certs_table: TableState,
    /// The certificates' Check now is running.
    pub certs_checking: bool,
    /// The "Watch a name" dialog, while it's open.
    pub cert_watch: Option<certs::WatchForm>,
    /// Your CA and what it issued; "Make a CA" while it's open; the
    /// certificate was just copied.
    pub ca: ygg_ipc::CaStatus,
    pub ca_form: Option<certs::CaForm>,
    pub ca_copied: bool,
    /// The security alerts list (the shield in the title bar) is open.
    pub security_alerts_open: bool,
    /// The Overview's missed-checks popup, while it's open.
    pub missed: Option<missed::MissedView>,

    /// Hosts the ABOM scan found Docker on, and the table's rows built from them.
    pub docker: Vec<ygg_core::docker::DockerHost>,
    pub docker_rows: Vec<docker::Row>,
    pub docker_table: TableState,
    /// The Compose project (row id) waiting for "Bring down" to be confirmed.
    pub docker_confirm_down: Option<String>,
    /// A Docker action was sent and its run hasn't started yet.
    pub docker_waiting: bool,
    /// The last Docker action's runs (one per host), so a failure stays visible on the page.
    pub docker_last_runs: Vec<RunId>,
    /// The containers ticked on the Docker page (row ids, `c/<ip>/<name>`):
    /// one shows its details, several the panel that acts on them all.
    pub docker_picks: std::collections::BTreeSet<String>,
    /// Where a Shift-click range starts.
    pub docker_anchor: Option<String>,
    /// The confirmation for stopping, restarting or updating ticked containers.
    pub docker_bulk: Option<docker::DockerConfirm>,
    pub form: RunForm,

    /// The app icon, drawn next to the name at the top of the sidebar.
    logo: Option<rune::Image>,
    _images: Option<rune::ImageCache>,

    /// The Servers page: what's saved, and the form for adding one.
    pub servers: servers::ServersPage,
    /// This device's key for the server, when it's locked and ssh-agent doesn't
    /// hold it: nothing connects until it's unlocked.
    pub locked: Option<PathBuf>,
    /// This computer's side of reaching the server: its files, key and known_hosts.
    pub device: Vec<ygg_ipc::FileCheck>,
    /// The server turned this computer away on the last refresh (its key, or
    /// the server's host key): something to do on the Servers page.
    pub refused: bool,

    /// Where the service is: this computer's socket, or a server through ssh.
    /// `None` until one is picked (no server saved yet).
    target: Option<ygg_ipc::Target>,
    inbox: Inbox,
    cmd: Option<Sender<Cmd>>,
    /// Wakes the window when a message arrives (from `setup`).
    waker: Option<Waker>,
}

/// Also installed as the desktop icon (`contrib/desktop/`).
static ICON_SVG: &[u8] = include_bytes!("../assets/yggdrasil.svg");
/// Matches `yggdrasil.desktop`, so the desktop shows the right icon for the window.
const APP_ID: &str = "yggdrasil";

/// A new number each time a popup opens. It keys the popup's scroll area, so
/// each opening starts at the top, even one that catches the last on its way
/// out (which would come back scrolled as it was left).
pub fn opening() -> u64 {
    static OPENED: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    OPENED.fetch_add(1, std::sync::atomic::Ordering::Relaxed) + 1
}

/// The fields `yggdrasil inventory add` takes, with the same defaults. Also
/// edits an existing host, whose IP is fixed.
pub struct HostForm {
    /// `Some` when editing that host (its IP can't change); `None` when adding.
    pub editing: Option<IpAddr>,
    pub ip: TextEdit,
    pub name: TextEdit,
    pub user: TextEdit,
    pub key: TextEdit,
    pub groups: TextEdit,
    /// Reachable from the internet: 0 internal, 1 port forwards, 2 public.
    pub exposure: usize,
    /// For port forwards: the ports, comma-separated.
    pub exposed_ports: TextEdit,
    /// What it runs on (`runs_on`): a host's name or IP, or empty for its own hardware.
    pub runs_on: TextEdit,
    /// Counts in the Overview's health and performance figures (`monitor`).
    pub monitor: bool,
    /// How it logs in: 0 Yggdrasil's key, 1 another key; `None` until picked
    /// (the dialog then goes by the host's key).
    pub login: Option<usize>,
    /// Adding: add Yggdrasil's key to it now, signing in once with `password`.
    pub install: bool,
    pub password: TextEdit,
    /// Adding as root: sign in once as another account (`via_user`) and use sudo.
    pub via: bool,
    pub via_user: TextEdit,
    /// Adding: the host key check, for the IP it was for.
    pub scan: Option<(IpAddr, Result<ygg_ipc::HostKeyScan, String>)>,
    pub scanning: bool,
    /// You compared the offered host key with the host's own, and it's the same.
    pub host_key_ok: bool,
    /// Why the last attempt failed.
    pub error: Option<String>,
    /// Sent to the service, waiting for its answer.
    pub saving: bool,
    /// Which opening of the form this is. It keys the form's scroll area, so
    /// each opening starts at the top, even one that catches the last on its
    /// way out.
    pub opened: u64,
}

impl Default for HostForm {
    fn default() -> Self {
        let mut ip = TextEdit::new("");
        ip.focused = true;
        Self {
            editing: None,
            ip,
            name: TextEdit::new(""),
            // Root unless changed: it can run every check and update.
            user: TextEdit::new("root"),
            key: TextEdit::new(""),
            groups: TextEdit::new(""),
            exposure: 0,
            exposed_ports: TextEdit::new(""),
            runs_on: TextEdit::new(""),
            monitor: true,
            login: None,
            install: true,
            password: TextEdit::new("").secure(),
            via: false,
            via_user: TextEdit::new(""),
            scan: None,
            scanning: false,
            host_key_ok: false,
            error: None,
            saving: false,
            opened: 0,
        }
    }
}

impl HostForm {
    /// Pre-filled with the host's current details. It opens with the dialog
    /// itself focused, not a field: a field with the caret gets scrolled back
    /// into view whenever the input method reports on it (IBus does as the
    /// caret moves on screen), so the form couldn't be scrolled away from it.
    pub fn edit(host: &Host) -> Self {
        let name = TextEdit::new(host.name.clone().unwrap_or_default());
        Self {
            editing: Some(host.ip),
            ip: TextEdit::new(host.ip.to_string()),
            name,
            user: TextEdit::new(host.ansible_user.clone().unwrap_or_else(|| "root".into())),
            key: TextEdit::new(host.ssh_key.as_ref().map(|k| k.display().to_string()).unwrap_or_default()),
            // `internet_facing` is the exposure setting's, so it isn't listed here.
            groups: TextEdit::new(
                host.groups.iter().filter(|g| *g != ygg_core::vuln::INTERNET_FACING).cloned().collect::<Vec<_>>().join(", "),
            ),
            exposure: match ygg_core::vuln::Exposure::of(host) {
                ygg_core::vuln::Exposure::Internal => 0,
                ygg_core::vuln::Exposure::Ports(_) => 1,
                ygg_core::vuln::Exposure::Public => 2,
            },
            exposed_ports: TextEdit::new(match ygg_core::vuln::Exposure::of(host) {
                ygg_core::vuln::Exposure::Ports(p) => p.iter().map(ToString::to_string).collect::<Vec<_>>().join(", "),
                _ => String::new(),
            }),
            runs_on: TextEdit::new(host.runs_on().unwrap_or_default()),
            monitor: host.monitored(),
            login: None,
            install: false,
            password: TextEdit::new("").secure(),
            via: false,
            via_user: TextEdit::new(""),
            scan: None,
            scanning: false,
            host_key_ok: false,
            error: None,
            saving: false,
            opened: 0,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum BulkAction {
    Install,
    Reboot,
}

impl BulkAction {
    /// The built-in playbook it runs.
    pub fn playbook(self) -> &'static str {
        match self {
            BulkAction::Install => "install-available-updates.yaml",
            BulkAction::Reboot => "reboot-and-wait-for-hosts.yaml",
        }
    }
}

/// "Add N hosts to <group>?", while open: the group, and the selected hosts it
/// adds, as listed (those already in it are only counted).
pub struct GroupConfirm {
    pub group: String,
    pub hosts: Vec<IpAddr>,
    pub already: usize,
    /// From the typed box, which empties once they're added.
    pub typed: bool,
    /// Which opening this is (`opening`): keys its scroll area.
    pub opened: u64,
}

/// Which hosts a bulk install or reboot covers, and the sudo password if needed.
pub struct BulkConfirm {
    pub action: BulkAction,
    /// The hosts it's for (the selection), as listed.
    pub hosts: Vec<IpAddr>,
    /// The ones still ticked.
    pub selected: std::collections::BTreeSet<IpAddr>,
    pub sudo: TextEdit,
    /// Which opening this is (`opening`): keys its scroll area.
    pub opened: u64,
}

impl BulkConfirm {
    /// For these hosts: each ticked, except ones that aren't healthy or are busy.
    pub fn new(s: &State, action: BulkAction, hosts: Vec<IpAddr>) -> Self {
        let selected = s
            .hosts
            .iter()
            .filter(|h| hosts.contains(&h.ip))
            .filter(|h| s.busy(h).is_none() && s.health.get(&h.ip).is_none_or(|r| r.status == Status::Ok))
            .map(|h| h.ip)
            .collect();
        Self { action, hosts, selected, sudo: TextEdit::new("").secure(), opened: opening() }
    }
}

/// "Install SSH key": which of your keys, who to log in as, and their password
/// (masked; sent with the run, then wiped).
pub struct KeyForm {
    pub ip: IpAddr,
    /// Your public keys, by name (`homelab` for ~/.ssh/homelab.pub).
    pub keys: Vec<String>,
    pub key: Option<String>,
    pub user: TextEdit,
    pub password: TextEdit,
    /// Optional: a directory on the server to put the key in (an authorized_keys
    /// file there) instead of the account's own ~/.ssh.
    pub dir: TextEdit,
    /// Write as root (sudo), with the same password. Off: a directory the
    /// account can't write to fails.
    pub sudo: bool,
    pub error: Option<String>,
}

impl KeyForm {
    /// `keys`: the public keys the service has (`State::ssh_keys`).
    pub fn new(host: &Host, keys: &[String]) -> Self {
        let keys = keys.to_vec();
        let mut user = TextEdit::new(host.ansible_user.clone().unwrap_or_default());
        user.focused = true;
        // The host's own key if it's one of yours; otherwise you pick.
        let own = host.ssh_key.as_ref().and_then(|p| p.file_name()).and_then(|n| n.to_str()).map(str::to_owned);
        Self {
            ip: host.ip,
            key: own.filter(|o| keys.contains(o)),
            keys,
            user,
            password: TextEdit::new("").secure(),
            dir: TextEdit::new(""),
            sudo: false,
            error: None,
        }
    }
}

/// "Add Yggdrasil's key to host" for a host already added: who to sign in as
/// once, and the password (masked; sent with the request, then wiped).
pub struct FleetForm {
    pub ip: IpAddr,
    /// Sign in as another account and use sudo, instead of as root.
    pub via: bool,
    pub account: TextEdit,
    pub password: TextEdit,
    pub error: Option<String>,
}

impl FleetForm {
    pub fn new(ip: IpAddr) -> Self {
        let mut password = TextEdit::new("").secure();
        password.focused = true;
        FleetForm { ip, via: false, account: TextEdit::new(""), password, error: None }
    }
}

/// Deleting a host only goes ahead once DELETE is typed out exactly.
pub struct DeleteConfirm {
    pub ip: IpAddr,
    pub typed: TextEdit,
}

impl DeleteConfirm {
    pub const WORD: &str = "DELETE";

    pub fn new(ip: IpAddr) -> Self {
        let mut typed = TextEdit::new("");
        typed.focused = true;
        Self { ip, typed }
    }

    pub fn confirmed(&self) -> bool {
        self.typed.text == Self::WORD
    }
}

/// The "run a playbook" form. Passwords live only in masked edits until Run.
pub struct RunForm {
    pub limit: TextEdit,
    pub check: bool,
    pub diff: bool,
    pub become_: bool,
    pub ask_pass: bool,
    pub ask_become_pass: bool,
    pub ssh_password: TextEdit,
    pub become_password: TextEdit,
    /// Values for the selected playbook's own fields (its `yggdrasil_form`), by variable.
    pub fields: std::collections::BTreeMap<String, TextEdit>,
    /// The Extra variables line: what `-e` takes (`key=value …` or JSON).
    pub extra: TextEdit,
    /// The dropdown field that's open, by variable.
    pub open_choice: Option<String>,
    /// Why Run didn't start (a required field left empty).
    pub error: Option<String>,
}

impl Default for RunForm {
    fn default() -> Self {
        Self {
            limit: TextEdit::new(""),
            check: false,
            diff: false,
            become_: false,
            ask_pass: false,
            ask_become_pass: false,
            ssh_password: TextEdit::new("").secure(),
            become_password: TextEdit::new("").secure(),
            fields: Default::default(),
            extra: TextEdit::new(""),
            open_choice: None,
            error: None,
        }
    }
}

impl State {
    pub fn send(&self, cmd: Cmd) {
        if let Some(tx) = &self.cmd {
            let _ = tx.send(cmd);
        }
    }

    /// Why the Servers page needs you, if it does: no server yet, a locked key,
    /// or the server turning this computer away. The connection dot pulses and
    /// the Status page offers the way there.
    pub fn servers_action(&self) -> Option<&'static str> {
        if self.target.is_none() {
            Some("No server is set up yet.")
        } else if self.locked.is_some() {
            Some("This computer's key is locked.")
        } else if self.refused {
            Some("The server refused this computer's sign-in.")
        } else {
            None
        }
    }

    /// The page on screen: the one picked, or Servers while there's no server.
    pub fn shown_page(&self) -> Page {
        if self.target.is_none() { Page::Servers } else { self.page }
    }

    /// Whether this window may do what needs `access` (docs/adr/0001): what
    /// its device's role allows (the server's own socket may do anything).
    /// Buttons it may not use aren't shown at all.
    pub fn can(&self, access: ygg_ipc::Access) -> bool {
        ygg_ipc::role_allows(self.me.1, access)
    }

    /// Runs what's there: playbooks, checks and scans.
    pub fn can_operate(&self) -> bool {
        self.can(ygg_ipc::Access::Operate)
    }

    /// Changes things: inventory, schedules, playbooks, settings, accepted risks.
    pub fn can_admin(&self) -> bool {
        self.can(ygg_ipc::Access::Admin)
    }

    /// The service refused this window for being from an older version.
    pub fn out_of_date(&self) -> bool {
        self.error.as_deref().is_some_and(|e| e.contains("protocol mismatch") && e.contains("older than the service"))
    }

    pub fn host_label(&self, inventory_name: &str) -> String {
        if inventory_name == ygg_core::appbom::APP_IP.to_string() {
            return "Yggdrasil (this app)".into();
        }
        self.hosts
            .iter()
            .find(|h| h.inventory_name() == inventory_name)
            .map_or_else(|| inventory_name.to_owned(), |h| h.to_string())
    }

    /// The one host selected on the Hosts page (none when several are).
    pub fn selected_host(&self) -> Option<&Host> {
        let mut picks = self.host_picks.iter();
        let (Some(id), None) = (picks.next(), picks.next()) else { return None };
        self.hosts.iter().find(|h| h.inventory_name() == *id)
    }

    /// Starts a health check from the GUI (one host, or all).
    pub fn check_health(&mut self, ip: Option<IpAddr>) {
        self.check_hosts(ip.into_iter().collect());
    }

    /// Starts a health check of these hosts (every host when empty).
    pub fn check_hosts(&mut self, ips: Vec<IpAddr>) {
        if !self.checking {
            self.checking = true;
            self.checking_ips = ips.clone();
            self.send(Cmd::CheckHealth(ips));
        }
    }

    /// What's running against this host right now, if anything: a health check
    /// started here, or a playbook/ad-hoc run whose hosts include it.
    pub fn busy(&self, host: &Host) -> Option<String> {
        if self.checking && (self.checking_ips.is_empty() || self.checking_ips.contains(&host.ip)) {
            return Some("Health check".into());
        }
        if self.abom_scanning.is_some_and(|t| t.is_none_or(|ip| ip == host.ip)) {
            return Some("ABOM scan".into());
        }
        self.runs
            .iter()
            .filter(|r| r.status == RunStatus::Running)
            .find(|r| {
                let limit_ok = r.options.limit.as_deref().is_none_or(|l| host.matches_pattern(l));
                let pattern_ok = match &r.kind {
                    ygg_core::run::RunKind::AdHoc { pattern, .. } => host.matches_pattern(pattern),
                    ygg_core::run::RunKind::Playbook { .. } => true,
                    ygg_core::run::RunKind::AbomScan { ip, ips, .. } | ygg_core::run::RunKind::VulnCheck { ip, ips } => {
                        ygg_core::run::scan_hosts(*ip, ips).is_none_or(|l| l.contains(&host.ip))
                    }
                    ygg_core::run::RunKind::FleetKey { ips, .. } => ips.contains(&host.ip),
                };
                limit_ok && pattern_ok
            })
            .map(|r| format!("{} · run #{}", r.kind.label(), r.id))
    }

    pub fn selected_run_record(&self) -> Option<&RunRecord> {
        let id = self.selected_run?;
        self.runs.iter().find(|r| r.id == id)
    }

    /// Shows a run's log: replays it, and keeps following if it's still going.
    pub fn select_run(&mut self, id: RunId) {
        self.selected_run = Some(id);
        self.runs_table.select(id.to_string());
        self.log.clear();
        self.expanded.clear();
        self.log_generation += 1;
        self.retry_password.clear();
        self.send(Cmd::Follow { id, generation: self.log_generation });
    }

    pub fn start(&mut self, start: StartRun) {
        self.send(Cmd::Start(Box::new(start)));
    }

    fn apply(&mut self, msg: Msg) {
        match msg {
            Msg::Snapshot(snap) => {
                self.error = None;
                self.refused = false;
                self.loaded = true;
                self.fresh_at = ygg_core::health::now_unix();
                self.hosts = snap.hosts;
                self.health = snap.health.into_iter().map(|h| (h.ip, h)).collect();
                hosts::sort(self);
                // Keep a live run's record from the event stream if it's newer.
                self.runs = snap.runs;
                self.playbooks = snap.playbooks;
                self.probes = snap.probes;
                self.extensions = snap.extensions;
                self.extension_pages = snap.extension_pages;
                self.app_status = snap.status;
                self.schedules = snap.schedules;
                self.abom = snap.abom;
                self.docker = snap.docker;
                self.vulns = snap.vulns;
                self.certs = snap.certs;
                self.ca = snap.ca;
                self.setup = snap.setup;
                self.system_schedules = snap.system_schedules;
                self.trends = snap.trends;
                self.accepted = snap.accepted;
                self.ssh_keys = snap.ssh_keys;
                self.me = snap.me;
                self.fleet = snap.fleet;
                // Ticked containers that are gone (removed, or their host) aren't ticked any more.
                let exists: HashSet<String> = self.docker.iter().flat_map(|h| h.docker.containers.iter().map(|c| docker::Row::Container(h.ip, c.name.clone()).id())).collect();
                self.docker_picks.retain(|id| exists.contains(id));
                self.refilter();
                // New runs since the search was asked: ask again.
                if !self.runs_search.text.trim().is_empty() {
                    self.send(Cmd::SearchRuns(self.runs_search.text.trim().to_lowercase()));
                }
            }
            Msg::ProbeSaved(result) => match result {
                Ok(problems) if problems.is_empty() => {
                    // Saved: the open row shows the script as it is now.
                    if let Some(id) = self.probe_editor.take().and_then(|e| e.id)
                        && self.probe_open.as_deref() == Some(id.as_str())
                    {
                        self.probe_script = None;
                        self.send(Cmd::OpenProbe(id));
                    }
                }
                Ok(problems) => {
                    if let Some(e) = self.probe_editor.as_mut() {
                        e.problems = problems;
                        e.saving = false;
                    }
                }
                Err(why) => {
                    if let Some(e) = self.probe_editor.as_mut() {
                        e.problems = vec![why];
                        e.saving = false;
                    }
                }
            },
            Msg::ProbeChecked(id, result) => {
                if self.probe_checking.as_deref() == Some(id.as_str()) {
                    self.probe_checking = None;
                }
                match result {
                    Ok(readings) => {
                        self.probe_check_error = None;
                        if let Some(Ok(p)) = self.probe_script.as_mut()
                            && p.info.id == id
                        {
                            p.readings = readings;
                        }
                    }
                    Err(e) => self.probe_check_error = Some(e),
                }
            }
            Msg::ProbeOpened(script) => {
                // Only for the row still open: an answer for one closed since is dropped.
                let id = script.as_ref().map_or(self.probe_open.clone(), |p| Some(p.info.id.clone()));
                if id.is_some() && id == self.probe_open {
                    self.probe_script = Some(script);
                }
            }
            Msg::PlaybookOpened(path, text) => {
                self.playbook_notice = None;
                self.playbook_editor = Some(playbooks::Editor::new(path, text));
            }
            Msg::PlaybookSaved { saved, problems } => {
                if saved {
                    if let Some(ed) = self.playbook_editor.take() {
                        let name = ed.path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
                        self.playbook_notice = Some(if problems.is_empty() {
                            format!("Saved {name}: it passes the syntax check. The previous version is kept as .{name}.previous.")
                        } else {
                            format!("Saved {name} anyway, although it failed the check. The previous version is kept as .{name}.previous.")
                        });
                    }
                } else if let Some(ed) = self.playbook_editor.as_mut() {
                    ed.saving = false;
                    ed.problems = Some(problems);
                }
            }
            Msg::PlaybookCreated(Ok(path)) => {
                self.playbook_editor = None;
                let file = path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
                self.playbook_notice = Some(format!("Created {file}: it passes the syntax check."));
                self.playbooks_table.select(path.display().to_string());
            }
            Msg::PlaybookCreated(Err(problems)) => {
                if let Some(ed) = self.playbook_editor.as_mut() {
                    ed.saving = false;
                    ed.problems = Some(problems);
                }
            }
            Msg::PlaybookDeleted(path) => {
                self.playbook_delete = None;
                let file = path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
                self.playbook_notice = Some(format!("Deleted {file}. A copy is kept beside it as .{file}.deleted."));
                if self.playbooks_table.is_selected(&path.display().to_string()) {
                    self.playbooks_table.clear_selection();
                }
                self.playbooks.retain(|p| p.path != path);
                self.refilter();
            }
            Msg::PlaybookDeleteFailed(e) => {
                self.playbook_delete = None;
                self.error = Some(e);
            }
            Msg::PlaybookEditFailed(e) => {
                if let Some(ed) = self.playbook_editor.as_mut() {
                    ed.saving = false;
                }
                self.error = Some(e);
            }
            Msg::RunMatches(text, ids) => {
                self.runs_matches = Some((text, ids.into_iter().collect()));
                self.refilter();
            }
            Msg::VulnChecked(list) => {
                self.vuln_checking = false;
                for v in list {
                    match self.vulns.iter_mut().find(|x| x.ip == v.ip) {
                        Some(x) => *x = v,
                        None => self.vulns.push(v),
                    }
                }
                self.vuln_rows = vulns::rows(self);
            }
            Msg::Accepted => self.accept_form = None,
            Msg::AcceptFailed(e) => match &mut self.accept_form {
                Some(f) => {
                    f.saving = false;
                    f.error = Some(e);
                }
                None => self.error = Some(e),
            },
            Msg::CertWatched(Ok(w)) => {
                // Checked straight away, so it doesn't sit there "Not checked yet".
                self.cert_watch = None;
                self.certs_table.select(format!("w/{}", w.label()));
                self.certs_checking = true;
                self.send(Cmd::CheckCerts);
            }
            Msg::CertWatched(Err(e)) => match &mut self.cert_watch {
                Some(f) => {
                    f.saving = false;
                    f.error = Some(e);
                }
                None => self.error = Some(e),
            },
            Msg::CaCreated(Ok(status)) => {
                self.ca = status;
                self.ca_form = None;
            }
            Msg::CaCreated(Err(e)) => match &mut self.ca_form {
                Some(f) => {
                    f.saving = false;
                    f.error = Some(e);
                }
                None => self.error = Some(e),
            },
            Msg::MissedChecks { from, to, result } => missed::answered(self, from, to, result),
            Msg::CertsChecked(result) => {
                self.certs_checking = false;
                match result {
                    Ok(list) => {
                        self.certs = list;
                        self.cert_rows = certs::rows(&self.certs, ygg_core::health::now_unix());
                    }
                    Err(e) => self.error = Some(format!("Certificate check failed: {e}")),
                }
            }
            Msg::VulnCheckFailed(e) => {
                self.vuln_checking = false;
                self.error = Some(format!("Vulnerability check failed: {e}"));
            }
            Msg::Error(e) => {
                self.docker_waiting = false;
                self.error = Some(e);
            }
            Msg::Health(results) => {
                self.checking = false;
                self.checking_ips.clear();
                for h in results {
                    self.health.insert(h.ip, h);
                }
                hosts::sort(self);
            }
            Msg::HealthFailed(e) => {
                self.checking = false;
                self.checking_ips.clear();
                self.error = Some(format!("health check failed: {e}"));
            }
            Msg::HostAdded(ip) => {
                self.host_form = None;
                self.page = Page::Hosts;
                self.pick_host(&ip.to_string());
                // A new host starts with a health check, so it isn't "not checked".
                self.check_health(Some(ip));
            }
            Msg::HostSaved(ip) => {
                self.host_form = None;
                // Login details may have changed: check it with them.
                self.check_health(Some(ip));
            }
            Msg::HostAddedWithKey { ip, run } => {
                self.host_form = None;
                self.pick_host(&ip.to_string());
                // No health check yet: until the key is on it would only fail, and
                // failed logins make a host's sshd turn the server away for a while.
                // The service checks it once the key works.
                self.page = Page::Runs;
                self.select_run(run);
            }
            Msg::NetworkScanned(result) => {
                if let Some(f) = &mut self.scan_form {
                    f.scanned(result);
                }
            }
            Msg::ScannedAdded { added, failed, run } => {
                let mut why = Vec::new();
                if !failed.is_empty() {
                    why.push(format!("Added {} of {}. Not added: {}.", added.len(), added.len() + failed.len(), failed.join("; ")));
                }
                if let Some(Err(e)) = &run {
                    why.push(format!("Putting Yggdrasil's key on them didn't start: {e}"));
                }
                if let Some(f) = &mut self.scan_form {
                    f.added(&added);
                }
                if !why.is_empty() {
                    // The form stays open, saying what didn't happen.
                    match &mut self.scan_form {
                        Some(f) => f.error = Some(why.join(" ")),
                        None => self.error = Some(why.join(" ")),
                    }
                } else {
                    self.scan_form = None;
                    match run {
                        // The key run checks them once the key works.
                        Some(Ok(id)) => {
                            self.page = Page::Runs;
                            self.select_run(id);
                        }
                        _ => {
                            self.page = Page::Hosts;
                            self.check_hosts(added);
                        }
                    }
                }
            }
            Msg::HostKeyScanned(ip, result) => {
                if let Some(f) = &mut self.host_form {
                    f.scanning = false;
                    f.host_key_ok = false;
                    f.scan = Some((ip, result));
                }
            }
            Msg::AddFailed(e) => {
                if let Some(f) = &mut self.host_form {
                    f.saving = false;
                    f.error = Some(e);
                } else {
                    // A save from outside the form (the Monitored switch).
                    self.error = Some(e);
                }
            }
            Msg::AbomScanned(mut list) => {
                self.abom_scanning = None;
                // The scan answers with hosts only; keep Yggdrasil's own row.
                if let Some(app) = self.abom.iter().find(|a| a.ip == ygg_core::appbom::APP_IP).cloned() {
                    list.insert(0, app);
                }
                self.abom = list;
                // Show the fresh scan of whatever's selected.
                if let Some(ip) = self.abom_selected() {
                    self.abom_detail = None;
                    self.send(Cmd::LoadAbom(ip));
                } else if let Some(first) = self.abom.first().map(|a| a.ip) {
                    self.select_abom(first);
                }
            }
            Msg::AbomScanFailed(e) => {
                self.abom_scanning = None;
                self.error = Some(format!("ABOM scan failed: {e}"));
            }
            Msg::AbomLoaded(a) => {
                if self.abom_selected().is_some_and(|ip| a.as_ref().is_some_and(|a| a.ip == ip)) {
                    self.abom_detail = a.map(|b| *b);
                    self.filter_packages();
                }
            }
            Msg::ScheduleSaved(id) => {
                // Only the form's own save closes the form (the On/Off switch saves too).
                if self.schedule_form.as_ref().is_some_and(|f| f.saving) {
                    self.schedule_form = None;
                    self.schedules_table.select(id.to_string());
                }
            }
            Msg::ScheduleFailed(e) => match &mut self.schedule_form {
                Some(f) if f.saving => {
                    f.saving = false;
                    f.error = Some(e);
                }
                _ => self.error = Some(e),
            },
            Msg::HostDeleted(ip) => {
                self.delete_host = None;
                self.hosts.retain(|h| h.ip != ip);
                self.health.remove(&ip);
            }
            // Docker actions stay on the Docker page, which shows the runs.
            Msg::DockerStarted { runs, failed } => {
                self.docker_waiting = false;
                self.docker_last_runs = runs;
                if !failed.is_empty() {
                    self.error = Some(format!("couldn't start: {}", failed.join("; ")));
                }
            }
            Msg::Device(checks) => self.device = checks,
            Msg::ExtensionSuggested(id, result) => {
                if let Some(f) = self.extension_settings.as_mut().filter(|f| f.id == id) {
                    f.suggestions = Some(result);
                }
            }
            Msg::ExtensionSettingsSaved(result) => match result {
                Ok(()) => self.extension_settings = None,
                Err(why) => {
                    if let Some(f) = self.extension_settings.as_mut() {
                        f.error = Some(why);
                        f.saving = false;
                    }
                }
            },
            Msg::Refused(e) => {
                self.docker_waiting = false;
                self.error = Some(e);
                self.refused = true;
            }
            Msg::ServerHostKeys { host, port, result } => servers::host_keys(self, host, port, result),
            Msg::KeyMade(result) => servers::key_made(self, result),
            Msg::Unlocked(result) => servers::unlocked(self, result),
            Msg::ServerSaved(result) => match result {
                Ok(server) => {
                    self.switch_to(Some(ygg_ipc::Target::Ssh(server)));
                    self.page = Page::Status;
                }
                Err(e) => {
                    self.servers.saving = false;
                    self.servers.error = Some(e);
                }
            },
            Msg::Started(id) => {
                self.page = Page::Runs;
                self.select_run(id);
            }
            Msg::Event { generation, event } => {
                if generation != self.log_generation {
                    return;
                }
                if let RunEvent::Finished { record } = &event {
                    match self.runs.iter_mut().find(|r| r.id == record.id) {
                        Some(r) => *r = record.clone(),
                        None => self.runs.insert(0, record.clone()),
                    }
                }
                self.log.push(event);
            }
        }
    }
}

/// The details panel's width until it's dragged.
const DETAILS_WIDTH: f32 = 360.0;

fn init() -> State {
    let (target, error) = first_target();
    let mut s = new_state(target, error);
    // Nothing to connect to yet: the page for adding a server.
    if s.target.is_none() {
        s.page = Page::Servers;
    }
    s
}

/// Where the window starts (docs/adr/0001, 0008): $YGG_SERVER, else the saved
/// default server, else this computer's own service when it has one (on the
/// server itself), else none yet.
fn first_target() -> (Option<ygg_ipc::Target>, Option<String>) {
    let saved = match ygg_ipc::Servers::load() {
        Ok(saved) => saved,
        Err(e) => return (None, Some(e)),
    };
    let named = std::env::var("YGG_SERVER").ok().filter(|s| !s.trim().is_empty());
    let local = Paths::from_env().ok().map(|p| p.socket);
    if named.is_none() && saved.default.is_none() {
        return (local.filter(|p| p.exists()).map(ygg_ipc::Target::Local), None);
    }
    match saved.target(named.as_deref(), local) {
        Ok(t) => (Some(t), None),
        Err(e) => (None, Some(e)),
    }
}

impl State {
    /// Connects to the server it's set to: starts the worker that fetches
    /// everything, unless there's none yet or its key is locked.
    fn connect(&mut self) {
        self.cmd = None;
        self.locked = None;
        let Some(target) = self.target.clone() else { return };
        if let ygg_ipc::Target::Ssh(server) = &target
            && let Some(key) = &server.identity
            && !ssh_local::usable(key)
        {
            // A locked key would only fail, and failed logins get this computer shut out.
            self.locked = Some(key.clone());
            self.device = ssh_local::device_checks(&target);
            return;
        }
        if let Some(waker) = self.waker.clone() {
            self.cmd = Some(data::start(target, self.inbox.clone(), waker));
        }
    }

    /// Changes the server this window shows: everything from the last one goes,
    /// the window's own settings stay.
    pub fn switch_to(&mut self, target: Option<ygg_ipc::Target>) {
        let mut fresh = new_state(target, None);
        fresh.nav_expanded = self.nav_expanded;
        std::mem::swap(&mut fresh.inspector, &mut self.inspector);
        fresh.saved_width = self.saved_width;
        fresh.logo = self.logo.take();
        fresh._images = self._images.take();
        fresh.waker = self.waker.clone();
        // What the old worker still says goes to its own inbox, never read again.
        *self = fresh;
        self.servers.reload();
        self.connect();
    }
}

fn new_state(target: Option<ygg_ipc::Target>, error: Option<String>) -> State {
    let mut hosts_table = TableState::new();
    hosts_table.set_sort("host", SortDir::Ascending);
    // Until the server says, a device is taken to be a viewer: nothing it may
    // not do is offered. The server's own socket may do anything.
    let me = match &target {
        Some(ygg_ipc::Target::Local(_)) => (None, ygg_core::device::Role::Admin),
        _ => (None, ygg_core::device::Role::Viewer),
    };
    State {
        page: Page::Overview,
        nav_expanded: false,
        inspector: PaneState::new(DETAILS_WIDTH).range(260.0, 720.0),
        error,
        loaded: false,
        fresh_at: 0,
        hosts: Vec::new(),
        health: HashMap::new(),
        hosts_table,
        host_sort: ("host".into(), SortDir::Ascending),
        checking: false,
        checking_ips: Vec::new(),
        host_sudo: TextEdit::new("").secure(),
        confirm_reboot: None,
        host_form: None,
        delete_host: None,
        key_form: None,
        scan_form: None,
        fleet_form: None,
        alerts_open: false,
        host_picks: Default::default(),
        host_anchor: None,
        bulk_group: TextEdit::new(""),
        saved_width: 0.0,
        bulk: None,
        group_confirm: None,
        spare_edit: TextEdit::new(""),
        runs: Vec::new(),
        runs_table: TableState::new(),
        selected_run: None,
        log: Vec::new(),
        log_generation: 0,
        show_skipped: false,
        expanded: HashSet::new(),
        app_status: None,
        retry_password: TextEdit::new("").secure(),
        retry_run: None,
        retry_ssh: TextEdit::new("").secure(),
        retry_become: TextEdit::new("").secure(),
        playbooks: Vec::new(),
        probes: Vec::new(),
        extensions: Vec::new(),
        extension_pages: Vec::new(),
        extension_open: None,
        extension_host: None,
        extension_host_open: false,
        extension_settings: None,
        run_dialog: None,
        probe_open: None,
        probe_script: None,
        probe_hosts_form: None,
        probe_checking: None,
        probe_check_error: None,
        probe_editor: None,
        probe_delete: None,
        playbooks_table: TableState::new(),
        schedules: Vec::new(),
        schedules_table: TableState::new(),
        schedule_form: None,
        delete_schedule: None,
        abom: Vec::new(),
        abom_table: TableState::new(),
        abom_detail: None,
        abom_filter: TextEdit::new(""),
        abom_rows: Vec::new(),
        packages_table: TableState::new(),
        abom_scanning: None,
        security_tab: SecurityTab::default(),
        vulns: Vec::new(),
        trends: Default::default(),
        accepted: Vec::new(),
        ssh_keys: Vec::new(),
        me,
        fleet: None,
        rotate_confirm: false,
        accept_form: None,
        overview_alerts_open: false,
        setup: Default::default(),
        hosts_search: TextEdit::new(""),
        hosts_shown: Vec::new(),
        playbooks_search: TextEdit::new(""),
        playbooks_shown: Vec::new(),
        docker_search: TextEdit::new(""),
        runs_search: TextEdit::new(""),
        runs_shown: Vec::new(),
        runs_matches: None,
        vuln_search: TextEdit::new(""),
        system_schedules: Vec::new(),
        system_form: None,
        playbook_editor: None,
        playbook_delete: None,
        playbook_notice: None,
        vuln_rows: Vec::new(),
        vulns_table: TableState::new(),
        vuln_filter: vulns::Filter::default(),
        vuln_checking: false,
        certs: Default::default(),
        cert_rows: Vec::new(),
        certs_table: TableState::new(),
        certs_checking: false,
        cert_watch: None,
        ca: Default::default(),
        ca_form: None,
        missed: None,
        ca_copied: false,
        security_alerts_open: false,
        docker: Vec::new(),
        docker_rows: Vec::new(),
        docker_table: TableState::new(),
        docker_confirm_down: None,
        docker_waiting: false,
        docker_last_runs: Vec::new(),
        docker_picks: Default::default(),
        docker_anchor: None,
        docker_bulk: None,
        form: RunForm::default(),
        logo: None,
        _images: None,
        servers: servers::ServersPage::load(),
        locked: None,
        device: Vec::new(),
        refused: false,
        target,
        inbox: Default::default(),
        cmd: None,
        waker: None,
    }
}

fn setup(s: &mut State, waker: Waker) {
    let images = rune::ImageCache::new(waker.clone());
    // Rasterised at 2×; smaller scales use its mips.
    let logo = images.svg(ICON_SVG, nav::LOGO, 2.0);
    // A 256-unit SVG takes a millisecond; waiting means it's there on the first frame.
    let _ = logo.wait();
    s.logo = Some(logo);
    s._images = Some(images);

    s.waker = Some(waker);
    // Screenshots of made-up data mustn't have the server's arrive on top.
    let fixture = std::env::var("YGG_SNAP_FIXTURE").as_deref() == Ok("1");
    if s.error.is_none() && !fixture {
        s.connect();
        // A locked key: its passphrase first.
        if s.locked.is_some() {
            s.page = Page::Servers;
        }
    }
    // The details panel as wide as it was left.
    if let Some(w) = prefs::details_width() {
        s.inspector.set_width(w);
    }
    s.saved_width = s.inspector.width();
}

fn poll(s: &mut State, _: f64, _: &mut Tx) -> bool {
    // A drag on the details panel's edge that's finished: remember the width.
    if !s.inspector.is_resizing() && (s.inspector.width() - s.saved_width).abs() >= 1.0 {
        s.saved_width = s.inspector.width();
        prefs::save_details_width(s.saved_width);
    }
    let msgs: Vec<Msg> = std::mem::take(&mut *s.inbox.lock().unwrap());
    let changed = !msgs.is_empty();
    for m in msgs {
        s.apply(m);
    }
    changed
}

fn on_key(s: &mut State, ev: &KeyEvent, _: &mut Tx) -> bool {
    if shell::is_sidebar_toggle(ev) {
        // The usual sidebar shortcut grows or shrinks the navigation rail.
        s.nav_expanded = !s.nav_expanded;
        return true;
    }
    false
}

// ---- shared look ----

/// A coloured dot and the status word beside it, for the Status columns on
/// Hosts and Docker (the user wanted the dots there).
pub fn status_dot(k: &Kit, color: Color, label: &str) -> El {
    row()
        .gap(7.0)
        .center_y()
        .child(el().size(8.0, 8.0).radius(4.0).fill(color).a11y_hidden())
        .child(text(label.to_owned()).font(k.ty.ui).color(k.c.text_base).truncate().shrink().min_w(0.0).help_when_truncated(label.to_owned()))
}

/// A status word ("Healthy", "Low on disk"), in its colour only when it isn't
/// the everyday state (mint), so problems stand out. No dot.
pub fn status_text(k: &Kit, color: Color, label: &str) -> El {
    let ink = if color == theme::color(theme::MINT) { k.c.text_base } else { color };
    text(label.to_owned()).font(k.ty.ui).color(ink).truncate().shrink().min_w(0.0).help_when_truncated(label.to_owned())
}

impl State {
    /// Recomputes what every searchable table shows, after its data or its
    /// search changed.
    pub fn refilter(&mut self) {
        let q = |e: &TextEdit| e.text.trim().to_lowercase();
        let has = |text: &str, n: &str| text.to_lowercase().contains(n);

        let n = q(&self.hosts_search);
        self.hosts_shown = (0..self.hosts.len())
            .filter(|&i| {
                let h = &self.hosts[i];
                n.is_empty() || h.ip.to_string().contains(&n) || h.name.as_deref().is_some_and(|x| has(x, &n))
            })
            .collect();

        let n = q(&self.playbooks_search);
        self.playbooks_shown = (0..self.playbooks.len())
            .filter(|&i| {
                let p = &self.playbooks[i];
                n.is_empty()
                    || p.path.file_name().is_some_and(|f| has(&f.to_string_lossy(), &n))
                    || p.title.as_deref().is_some_and(|t| has(t, &n))
                    || p.extension.as_deref().is_some_and(|e| has(e, &n))
            })
            .collect();

        // Runs: the service's matches for this text; until they arrive, the runs' names.
        let n = q(&self.runs_search);
        let matches = self.runs_matches.as_ref().filter(|(t, _)| *t == n).map(|(_, ids)| ids);
        self.runs_shown = (0..self.runs.len())
            .filter(|&i| {
                let r = &self.runs[i];
                n.is_empty() || matches.map_or_else(|| has(&r.kind.label(), &n), |ids| ids.contains(&r.id))
            })
            .collect();

        let n = q(&self.docker_search);
        let labels: HashMap<IpAddr, String> = self.hosts.iter().map(|h| (h.ip, h.to_string())).collect();
        self.docker_rows = docker::rows_matching(&self.docker, &n, &labels);
        self.vuln_rows = vulns::rows(self);
        self.cert_rows = certs::rows(&self.certs, ygg_core::health::now_unix());
    }
}

/// A search box above a table; `changed` re-filters as you type.
pub fn search_box(k: &Kit, edit: &TextEdit, placeholder: &str, key: &str, get: fn(&mut State) -> &mut TextEdit, changed: fn(&mut State)) -> El {
    rune_kit::TextInput::new(edit)
        .label(placeholder)
        .placeholder(placeholder)
        .on_edit(get)
        .on_change(move |s: &mut State, _| changed(s))
        .build(k)
        .w(360.0)
        .key(key.to_owned())
}

/// "Last full scan 4m ago", muted, beside a page's scan or refresh button.
pub fn last_ran(k: &Kit, what: &str, at: Option<u64>) -> El {
    let words = match at {
        Some(t) => format!("{what} {} ago", ygg_core::health::short_duration(ygg_core::health::now_unix().saturating_sub(t))),
        None => format!("{what}: never"),
    };
    text(words).font(k.ty.text_xsmall).color(theme::muted()).key("last-ran")
}

/// A page's toolbar actions with the "last ran" note in front.
pub fn with_last_ran(k: &Kit, what: &str, at: Option<u64>, actions: El) -> El {
    row().gap(12.0).center_y().child(last_ran(k, what, at)).child(actions)
}

/// A message across the top of a page: what happened and what to do.
pub fn banner(k: &Kit, color: Color, msg: &str) -> El {
    row()
        .w_full()
        .px(14.0)
        .py(10.0)
        .gap(10.0)
        .center_y()
        .radius(k.radius.md)
        .fill(theme::panel())
        .child(el().size(8.0, 8.0).radius(4.0).fill(color))
        .child(text(msg.to_owned()).font(k.ty.ui).color(k.c.text_base).wrap().shrink())
}

/// A titled block of label/value rows (status page, host details).
pub fn section(k: &Kit, key: &str, title: &str) -> El {
    col()
        .key(key.to_owned())
        .w_full()
        .gap(6.0)
        .child(text(title.to_owned()).font(theme::heading()).color(k.c.text_base).pb(2.0))
}

pub fn field(k: &Kit, label: &str, value: impl Into<String>) -> El {
    row()
        .w_full()
        .gap(12.0)
        .justify_between()
        .child(text(label.to_owned()).font(k.ty.ui).color(theme::muted()))
        .child(text(value.into()).font(k.ty.ui).color(k.c.text_base).wrap().shrink())
}

/// What a page puts in the window.
pub struct PageView {
    pub main: El,
    pub actions: Option<El>,
    pub inspector: Option<El>,
    /// Menus and popovers the page opens, mounted above everything.
    pub overlays: Vec<El>,
}

fn view(s: &State, cx: &mut Cx<State>) -> El {
    let k = theme::kit();
    let page = match s.shown_page() {
        Page::Overview => overview::view(s, &k),
        Page::Hosts => hosts::view(s, &k),
        Page::Docker => docker::view(s, &k),
        Page::Runs => runs::view(s, &k),
        Page::Playbooks => playbooks::view(s, &k),
        Page::Schedules => schedules::view(s, &k),
        Page::Abom => vulns::security_view(s, &k),
        Page::Status => status::view(s, &k),
        Page::Servers => servers::view(s, &k),
        Page::Extension => extensions::view(s, &k),
    };

    let mut main = col()
        .key("main")
        .w_full()
        .h_full()
        .min_h(0.0)
        .px(20.0)
        .pb(20.0)
        .gap(14.0)
        // A faint rule between the title bar and the page.
        .child(el().key("title-rule").w_full().h(1.0).fill(theme::color(theme::LINE)));
    if let Some(e) = &s.error {
        main = main.child(banner(&k, theme::color(theme::EMBER), e).key("error"));
    }
    main = main.child(page.main);

    // Popups (menus, add/edit/delete host, bulk actions) sit above everything.
    let mut layer = page.overlays;
    // The page's name at the top of the panel, its actions on the right, and
    // the alerts button at the far right on every page.
    let mut toolbar = Toolbar::new().leading(nav::page_title(s, &k));
    if let Some(actions) = page.actions {
        toolbar = toolbar.trailing(actions);
    }
    toolbar = toolbar.trailing(nav::security_alerts(s, &k, &mut layer));
    toolbar = toolbar.trailing(nav::alerts(s, &k, &mut layer));
    let mut split = SplitView::new(main)
        .toolbar(toolbar)
        // No sidebar in the split (the rail is beside it), so no room for its toggle:
        // the title lines up with the page (28 = the 8-point frame + the page's 20).
        .sidebar_toggle(shell::SidebarToggle::new().edge(28.0))
        // The rail owns the window's leading corner and clears any window buttons there.
        .titlebar_inset(0.0)
        .frame_inset(8.0)
        .toolbar_in_panel()
        .reduced_motion(cx.is_reduced_motion());
    if let Some(details) = page.inspector {
        // A card like the main panel: the lighter inside colour, on the darker outside.
        let card = row()
            .key("details-card")
            .w_full()
            .h_full()
            // No top padding: the window's 8-point strip above both panels is already
            // there, so the card's top lines up with the main panel's.
            .pr(8.0)
            .pb(8.0)
            // The edge it's dragged by (the split view's grip sits over it): a short
            // bar in the gap, so it's plain the panel can be made wider.
            .child(
                col()
                    .key("details-handle")
                    .w(8.0)
                    .h_full()
                    .center()
                    .a11y_hidden()
                    .child(el().w(3.0).h(36.0).radius(1.5).fill(theme::color(theme::LINE))),
            )
            .child(
                col()
                    .grow(1.0)
                    .min_w(0.0)
                    .h_full()
                    .min_h(0.0)
                    .fill(theme::color(theme::OUTSIDE))
                    .radius(k.radius.lg)
                    .border(1.0, k.c.border_muted)
                    .clip_rounded(k.radius.lg)
                    .child(details),
            );
        split = split.inspector(&s.inspector, |s: &mut State| &mut s.inspector, card);
    }
    hosts::dialogs(s, &k, &mut layer);
    scan::dialog(s, &k, &mut layer);
    docker::dialogs(s, &k, &mut layer);
    accepted::dialog(s, &k, &mut layer);
    status::dialogs(s, &k, &mut layer);
    schedules::dialogs(s, &k, &mut layer);
    extensions::dialogs(s, &k, &mut layer);
    playbooks::run_dialog(s, &k, &mut layer);
    // The navigation rail sits beside the split, not in it: the split's own
    // sidebar can only be open or hidden, not shrunk to icons.
    let window = row().key("window").w_full().h_full().child(nav::rail(s, &k, cx.titlebar_inset())).child(split.build(&k).grow(1.0).min_w(0.0));
    rune_kit::root(window, layer)
}

// ---- headless scenes: real data, fetched synchronously ----

fn load_now(s: &mut State) {
    // `YGG_SNAP_NAV=expanded` shows the navigation with its names.
    s.nav_expanded = std::env::var("YGG_SNAP_NAV").as_deref() == Ok("expanded");
    // `YGG_SNAP_ALERTS=open` opens the alerts list.
    s.alerts_open = std::env::var("YGG_SNAP_ALERTS").as_deref() == Ok("open");
    // `YGG_SNAP_ALERTS=security` opens the shield's list instead.
    s.security_alerts_open = std::env::var("YGG_SNAP_ALERTS").as_deref() == Ok("security");
    // `YGG_SNAP_FIXTURE=1`: made-up hosts and containers (documentation
    // addresses) instead of the server's, for pages a fresh server leaves empty.
    // This computer's side (saved servers, ~/.ssh) is still read from $HOME: give
    // it a made-up home for screenshots others will see.
    if std::env::var("YGG_SNAP_FIXTURE").as_deref() == Ok("1") {
        if let Some(target) = s.target.clone() {
            s.device = ssh_local::device_checks(&target);
        }
        return fixture(s);
    }
    let Some(target) = s.target.clone() else { return };
    s.device = ssh_local::device_checks(&target);
    match data::fetch(&target) {
        Ok(snap) => s.apply(Msg::Snapshot(Box::new(snap))),
        Err(e) => s.error = Some(e.to_string()),
    }
    // `YGG_SNAP_SEARCH=text` types it into every page's search box (runs ask the service).
    if let Ok(q) = std::env::var("YGG_SNAP_SEARCH") {
        for e in [&mut s.hosts_search, &mut s.playbooks_search, &mut s.docker_search, &mut s.runs_search, &mut s.vuln_search] {
            *e = TextEdit::new(q.clone());
        }
        if let Some(Ok(ids)) = s.target.as_ref().map(|t| ygg_ipc::Client::open(t).and_then(|mut c| c.search_runs(&q))) {
            s.runs_matches = Some((q.trim().to_lowercase(), ids.into_iter().collect()));
        }
        s.refilter();
    }
}

/// What a network scan of the fixture's network finds: the server, the
/// fixture's hosts (added), three new machines and one that isn't SSH.
fn fixture_network_scan(s: &State) -> ygg_ipc::NetworkScan {
    let key = |fp: &str| vec![ygg_ipc::HostKeyOffer { kind: "ssh-ed25519".into(), fingerprint: format!("SHA256:{fp}") }];
    let found = |ip: &str, name: Option<&str>, fp: &str| ygg_ipc::FoundHost {
        ip: ip.parse().unwrap(),
        name: name.map(Into::into),
        offered: key(fp),
        trusted: vec![],
        added: false,
        this_server: false,
        problem: None,
    };
    let mut list = vec![ygg_ipc::FoundHost { this_server: true, ..found("192.0.2.2", Some("ygg.example.lan"), "Lq2v8dJ0mZcR5nYt3kXw1aHfB7sE9uG4oP6iT0yNc8M") }];
    for h in &s.hosts {
        let fp = "Xc4nP9wQ2eL7tR1yU5iO3aS6dF8gH0jK2lZ4xC6vB8n";
        list.push(ygg_ipc::FoundHost { added: true, trusted: vec![format!("SHA256:{fp}")], ..found(&h.ip.to_string(), h.name.as_deref(), fp) });
    }
    list.push(found("192.0.2.30", Some("pihole.example.lan"), "7f3kQm1vX0b9Y2s6n4LhR8cWzUe5JtA1pG3oD7iK2qE"));
    list.push(found("192.0.2.31", Some("backup.example.lan"), "Rb6tY1uI8oP3aS5dF7gH9jK2lZ4xC6vB0nM1qW3eR5t"));
    list.push(found("192.0.2.35", None, "Vn2mB4cX6zL8kJ0hG1fD3sA5pO7iU9yT2rE4wQ6eR8t"));
    list.push(ygg_ipc::FoundHost { offered: vec![], problem: Some("Port 22 answered, but not as SSH".into()), ..found("192.0.2.40", None, "") });
    list.sort_by_key(|h| h.ip);
    ygg_ipc::NetworkScan { range: "192.0.2.0/24".into(), addresses: 254, found: list }
}

/// Made-up scans for the fixture's hosts, so the window knows their package
/// managers: media runs Fedora, the others Debian.
fn fixture_scans(s: &mut State) {
    s.abom = s
        .hosts
        .iter()
        .map(|h| {
            let fedora = h.ip.to_string() == "192.0.2.10";
            ygg_core::abom::Abom {
                ip: h.ip,
                scanned_at: ygg_core::health::now_unix(),
                error: None,
                hostname: h.name.clone(),
                os: Some(if fedora { "Fedora Linux 43 (Server Edition)" } else { "Debian GNU/Linux 13 (trixie)" }.into()),
                kernel: None,
                arch: None,
                virtualization: None,
                package_manager: Some(if fedora { "rpm" } else { "dpkg" }.into()),
                packages: vec![],
                ports: vec![],
                kernel_installed: None,
                ssh: None,
                firewall: None,
                certs: vec![],
                notes: vec![],
                docker: None,
                os_id: None,
                os_version_id: None,
                advisories: None,
                running_kernel_package: None,
                unreached: None,
            }
            .summary()
        })
        .collect();
}

/// Made-up data for screenshots (`YGG_SNAP_FIXTURE=1`).
fn fixture(s: &mut State) {
    use ygg_core::docker::{ComposeProject, Container, Docker, DockerHost, ImageCheck, ImageVerdict};
    s.loaded = true;
    s.error = None;
    s.me = (Some("desktop".into()), ygg_core::device::Role::Admin);
    let host = |ip: &str, name: &str, groups: &[&str]| {
        let mut h = Host::new(ip.parse().unwrap());
        h.name = Some(name.into());
        h.ansible_user = Some("root".into());
        h.groups = groups.iter().map(|g| (*g).to_owned()).collect();
        h
    };
    s.hosts = vec![
        host("192.0.2.10", "media.example.lan", &["lan"]),
        host("192.0.2.11", "vps.example.lan", &["lan", ygg_core::vuln::INTERNET_FACING]),
        host("192.0.2.26", "docker1.example.lan", &["lan", "docker"]),
        host("192.0.2.50", "docker2.example.lan", &["docker"]),
    ];
    for h in &s.hosts {
        let mut r = HostHealth { status: Status::Ok, checked_at: ygg_core::health::now_unix(), ..HostHealth::unchecked(h.ip) };
        if h.ip.to_string() == "192.0.2.10" {
            r.status = Status::Degraded;
            r.detail = Some("/ 96% full".into());
            r.filesystems = vec![ygg_core::health::Filesystem { mount: "/".into(), size_kb: 100, used_kb: 96, avail_kb: 4, use_percent: 96 }];
        }
        s.health.insert(h.ip, r);
    }
    let c = |name: &str, project: Option<&str>, state: &str| Container {
        id: format!("{name}0000000000"),
        name: name.into(),
        image: format!("example/{name}:latest"),
        state: state.into(),
        status: if state == "running" { "Up 3 days".into() } else { "Exited (0) 2 days ago".into() },
        ports: String::new(),
        project: project.map(Into::into),
        service: project.map(|_| name.into()),
    };
    let project = |name: &str| ComposeProject { name: name.into(), working_dir: format!("/srv/{name}"), config_files: vec![format!("/srv/{name}/compose.yml")], last_seen: 0 };
    let now = ygg_core::health::now_unix();
    s.docker = vec![
        DockerHost {
            ip: "192.0.2.26".parse().unwrap(),
            scanned_at: now,
            scan_error: None,
            docker: Docker {
                version: Some("28.5.1".into()),
                compose_version: Some("2.40.0".into()),
                containers: vec![c("sonarr", Some("media"), "running"), c("radarr", Some("media"), "running"), c("zomboid", Some("games"), "exited"), c("watchtower", None, "running")],
                projects: vec![project("games"), project("media")],
                images: vec![ImageCheck { container_id: "sonarr0000000000".into(), container: "sonarr".into(), image: "example/sonarr:latest".into(), verdict: ImageVerdict::Newer, accepted: false }],
                images_checked_at: Some(now),
                ..Default::default()
            },
        },
        DockerHost {
            ip: "192.0.2.50".parse().unwrap(),
            scanned_at: now,
            scan_error: None,
            docker: Docker { containers: vec![c("prowlarr", Some("arr"), "running")], projects: vec![project("arr")], ..Default::default() },
        },
    ];
    let now = ygg_core::health::now_unix();
    // The service's own status, Yggdrasil's key and this device, for the Status
    // page: a server installed from the packages, everything in order, secrets not
    // set up (a grey row).
    let file = |label: &str, path: &str, mode: Option<u32>, expected: u32, note: Option<&str>| ygg_ipc::FileCheck {
        label: label.into(),
        path: path.into(),
        mode,
        expected,
        problem: None,
        fix: None,
        note: note.map(Into::into),
    };
    s.app_status = Some(ygg_ipc::AppStatus {
        version: env!("CARGO_PKG_VERSION").into(),
        protocol: ygg_ipc::PROTOCOL_VERSION,
        build: ygg_core::BUILD_ID.into(),
        pid: 1234,
        user: "ratatoskr".into(),
        hostname: "ygg".into(),
        os: "Fedora Linux 44 (Server Edition)".into(),
        started_at: now - 3 * 86_400,
        health_interval_secs: 0,
        health_schedule: "Every 5 minutes".into(),
        last_health_round: Some(now - 60),
        running_runs: 0,
        database: ygg_ipc::DbStatus {
            path: "/var/lib/ratatoskr/yggdrasil.redb".into(),
            size_bytes: 2 * 1024 * 1024,
            schema_version: 1,
            hosts: 4,
            groups: 3,
            health_records: 4,
            runs: 1,
            run_events: 40,
        },
        ansible: ygg_ipc::AnsibleStatus {
            core_version: Some("2.20.0".into()),
            posix_version: Some("2.1.0".into()),
            inventory_script: "/usr/bin/yggdrasil-inventory".into(),
            playbook_dirs: vec![
                ygg_ipc::PlaybookDirStatus { path: "/usr/share/yggdrasil/playbooks".into(), exists: true, playbooks: 12, builtin: true },
                ygg_ipc::PlaybookDirStatus { path: "/var/lib/ratatoskr/playbooks".into(), exists: true, playbooks: 1, builtin: false },
            ],
        },
        secrets: 0,
        files: vec![
            file("Service socket", "/run/ratatoskr/yggdrasil.sock", Some(0o600), 0o600, None),
            file("Database folder", "/var/lib/ratatoskr", Some(0o700), 0o700, None),
            file("Database", "/var/lib/ratatoskr/yggdrasil.redb", Some(0o600), 0o600, None),
            file("Master key", "/var/lib/ratatoskr/.treeroot/heartwood.key", None, 0o600, Some("Not configured (required only for secrets). To configure it, run on the server: sudo yggdrasil-admin init")),
            file("SSH folder", "/var/lib/ratatoskr/.ssh", Some(0o700), 0o700, None),
            file("Devices' keys", "/var/lib/ratatoskr/.ssh/authorized_keys", Some(0o600), 0o600, None),
            file("SSH key, used by 4 hosts", "/var/lib/ratatoskr/.ssh/yggdrasil-20261127", Some(0o600), 0o600, None),
            file("Known hosts", "/var/lib/ratatoskr/.ssh/known_hosts", Some(0o644), 0o644, None),
            file("Inventory script", "/usr/bin/yggdrasil-inventory", Some(0o755), 0o755, None),
            file("Service unit", "/usr/lib/systemd/system/yggdrasild.service", Some(0o644), 0o644, None),
        ],
    });
    s.fleet = Some(ygg_ipc::FleetStatus {
        key: Some(ygg_ipc::KeyInfo {
            name: "yggdrasil-20261127".into(),
            fingerprint: "SHA256:q2Vd8fXo1mP4yN7kR0aT5bLc9wHs3jEu6iGz2nKtQxY".into(),
            created_at: now - 2 * 86_400,
        }),
        previous: None,
        path: Some("/var/lib/ratatoskr/.ssh/yggdrasil-20261127".into()),
        on_key: s.hosts.iter().map(|h| h.ip).collect(),
        waiting: Vec::new(),
        other: Vec::new(),
    });
    s.me = (Some("laptop".into()), ygg_core::device::Role::Admin);
    // A built-in playbook and one of your own (the Playbooks page and its dialogs).
    let pb = |path: &str, title: &str, builtin: bool| PlaybookInfo {
        path: path.into(),
        title: Some(title.into()),
        fields: vec![],
        asks_password: false,
        vars_help: vec![],
        builtin,
        extension: None,
        reboots: false,
        runs: vec![],
    };
    // What the built-ins run, as their `runs` lines say.
    let runs = |on: Option<&str>, command: &str| ygg_ipc::Runs { on: on.map(Into::into), command: command.into() };
    let updates = |dnf: &str, apt: &str| vec![runs(Some("dnf"), dnf), runs(Some("apt"), apt)];
    s.playbooks = vec![
        PlaybookInfo { runs: updates("dnf check-update --refresh", "apt-get update && apt list --upgradable"), ..pb("/usr/share/yggdrasil/playbooks/check-for-updates.yaml", "Check for updates", true) },
        PlaybookInfo { runs: updates("dnf upgrade -y", "apt-get dist-upgrade -y"), ..pb("/usr/share/yggdrasil/playbooks/install-available-updates.yaml", "Install updates", true) },
        PlaybookInfo { runs: vec![runs(None, "shutdown -r 0")], ..pb("/usr/share/yggdrasil/playbooks/reboot-and-wait-for-hosts.yaml", "Reboot", true) },
        pb("/usr/share/yggdrasil/playbooks/renew-certificates.yaml", "Renew certificates", true),
        pb("/usr/share/yggdrasil/playbooks/get-certificate-from-yggdrasil-ca.yaml", "Get a certificate from Yggdrasil's CA", true),
        pb("/usr/share/yggdrasil/playbooks/trust-yggdrasil-ca.yaml", "Trust Yggdrasil's CA", true),
        pb("/var/lib/ratatoskr/playbooks/restart-plex-server.yaml", "Restart Plex server", false),
    ];
    // The built-in probes, then one of the user's.
    let probe = |id: &str, name: &str, about: &str, source, job, every_secs| ygg_ipc::ProbeInfo {
        id: id.into(),
        name: name.into(),
        about: about.into(),
        source,
        job,
        on_runs: id == "abom",
        every_secs,
        timeout_secs: every_secs.map(|_| 20),
        interpreter: "sh".into(),
        problem: None,
        schedule: Default::default(),
        last_round: None,
        extension: None,
        extension_hosts: false,
        settings_only: false,
    };
    s.probes = vec![
        probe("health", "Health check", "Whether each host answers, and its disks, memory, load and login.", ygg_ipc::ProbeSource::BuiltIn, Some(ygg_core::schedule::SystemJob::Health), None),
        probe("abom", "ABOM scan", "Each host's system, packages, ports, SSH settings, firewall, certificates and Docker.", ygg_ipc::ProbeSource::BuiltIn, Some(ygg_core::schedule::SystemJob::Vulns), None),
        probe("disk-temp", "Disk temperature", "Each drive's temperature, from smartctl.", ygg_ipc::ProbeSource::Yours, None, Some(900)),
    ];
    // One partial run, for the Runs page and its Retry dialog.
    let recap = |failed, unreachable| ygg_core::run::HostRecap { ok: 4, failed, unreachable, ..Default::default() };
    s.runs = vec![RunRecord {
        id: 12,
        kind: ygg_core::run::RunKind::Playbook { path: "/usr/share/yggdrasil/playbooks/update-and-reboot-if-needed.yaml".into() },
        options: ygg_core::run::RunOptions { limit: Some("lan".into()), ..Default::default() },
        started_at: now - 1800,
        finished_at: Some(now - 1500),
        status: RunStatus::Partial,
        exit_code: Some(2),
        hosts: [("192.0.2.10", recap(0, 0)), ("192.0.2.11", recap(1, 0)), ("192.0.2.26", recap(0, 1))].into_iter().map(|(h, r)| (h.to_owned(), r)).collect(),
        used_password: false,
        used_become_password: true,
        retry_of: None,
        schedule: None,
        error: None,
        not_monitored: Vec::new(),
        started_by: Some("laptop".into()),
    }];
    // Certificates: three watched names (one expiring, one not trusted, one
    // out of reach) and what two hosts serve (Security → Certificates).
    let cert = |port, cn: &str, issuer: &str, days: i64| ygg_core::abom::Cert {
        port,
        subject: format!("CN = {cn}"),
        issuer: format!("C = US, O = Let's Encrypt, CN = {issuer}"),
        not_after: (now as i64 + days * 86_400 + 3600) as u64,
    };
    let checked = |name: &str, c: Option<ygg_core::abom::Cert>, untrusted: Option<&str>, error: Option<&str>| ygg_ipc::WatchedCert {
        watch: ygg_core::cert::Watched::new(name, 443).unwrap(),
        check: Some(ygg_core::cert::Checked {
            name: name.into(),
            port: 443,
            checked_at: now - 5 * 3600,
            cert: c,
            untrusted: untrusted.map(Into::into),
            error: error.map(Into::into),
        }),
    };
    let self_signed = |port, cn: &str, days| ygg_core::abom::Cert { issuer: format!("CN = {cn}"), ..cert(port, cn, "", days) };
    s.certs = ygg_ipc::CertList {
        watched: vec![
            checked("media.example.com", Some(cert(443, "media.example.com", "YE2", 18)), None, None),
            checked("wiki.example.com", Some(cert(443, "proxy.example.lan", "YE1", 61)), Some("hostname mismatch"), None),
            checked("files.example.com", None, None, Some("Connection refused")),
        ],
        hosts: vec![
            ygg_ipc::HostCert { ip: "192.0.2.11".parse().unwrap(), scanned_at: now - 3 * 3600, cert: cert(443, "vps.example.com", "YE2", 52) },
            ygg_ipc::HostCert { ip: "192.0.2.10".parse().unwrap(), scanned_at: now - 3 * 3600, cert: self_signed(8006, "media.example.lan", 640) },
            // One your CA signed.
            ygg_ipc::HostCert {
                ip: "192.0.2.26".parse().unwrap(),
                scanned_at: now - 3 * 3600,
                cert: ygg_core::abom::Cert { issuer: "CN = Home Lab CA".into(), ..cert(443, "docker1.example.lan", "", 300) },
            },
        ],
    };
    // Your CA, and two certificates it issued.
    let issued = |names: &[&str], days: u64, by: Option<&str>| ygg_core::ca::Issued {
        names: names.iter().map(|n| (*n).to_owned()).collect(),
        serial: "3f1c9a0d5e7b2c4a8f6e1d0b9a7c5e3f".into(),
        issued_at: now - days * 86_400,
        not_after: now + (397 - days) * 86_400,
        by: by.map(Into::into),
    };
    s.ca = ygg_ipc::CaStatus {
        ca: Some(ygg_core::ca::Ca {
            name: "Home Lab CA".into(),
            domains: vec!["example.lan".into(), "home.arpa".into()],
            created_at: now - 30 * 86_400,
            not_after: now + 3620 * 86_400,
            fingerprint: "8C:87:7F:B0:1D:73:65:78:5C:AA:78:ED:F5:B7:FE:8D:C2:77:FB:27:7F:54:4D:54:B0:15:B5:5D:CC:9B:5A:2B".into(),
            pem: "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n".into(),
        }),
        issued: vec![issued(&["media.example.lan"], 20, None), issued(&["nas.example.lan", "*.nas.example.lan"], 2, Some("laptop"))],
    };
    fixture_extension(s, now);
    s.refilter();
}

/// A made-up extension and its page (the extension scene): on media, 3 of 20
/// players and the server falling behind; on vps, its tick probe failing.
fn fixture_extension(s: &mut State, now: u64) {
    use ygg_core::device::Role;
    use ygg_core::extension::{Action, Column, ExtensionSettings, Manifest, Setting, Tile, Widget};
    let info = ygg_ipc::ExtensionInfo {
        id: "game".into(),
        name: "Game server".into(),
        version: "0.1.0".into(),
        author: "Example".into(),
        about: "Players and tick time for a game server, read over its admin console.".into(),
        icon: Some(r#"<g fill="none" stroke="currentColor" stroke-width="1.2"><rect x="2.5" y="4.5" width="11" height="7" rx="2"/><path d="M5 8H7.4M6.2 6.8V9.2" stroke-linecap="round"/><circle cx="10.4" cy="7.4" r=".7" fill="currentColor" stroke="none"/><circle cx="11.6" cy="9" r=".7" fill="currentColor" stroke="none"/></g>"#.into()),
        problem: None,
    };
    let setting = |name: &str, label: &str, help: &str, required: bool, choices: &[&str], suggest: Option<&str>| Setting {
        name: name.into(),
        label: label.into(),
        help: help.into(),
        required,
        choices: choices.iter().map(|c| (*c).to_owned()).collect(),
        suggest: suggest.map(Into::into),
    };
    let manifest = Manifest {
        yggdrasil_extension: 1,
        id: "game".into(),
        name: info.name.clone(),
        version: info.version.clone(),
        author: info.author.clone(),
        about: info.about.clone(),
        icon: "icon.svg".into(),
        hosts: ygg_core::extension::HostsSetting { listening: vec![25575] },
        settings: vec![
            setting("server_folder", "Server folder", "Where the server's files are, on its host.", true, &[], Some("find.folder")),
            setting("announce", "Announce restarts", "Whether players are told before a restart.", false, &["1 minute before", "5 minutes before"], None),
        ],
        page: vec![
            Widget::Tiles(vec![
                Tile { label: "Players online".into(), value: "players.online".into(), of: Some("players.max".into()) },
                Tile { label: "Milliseconds per tick".into(), value: "tick.mspt".into(), of: None },
            ]),
            Widget::Notice { when: "tick.lagging".into(), text: "The server is falling behind: ticks take longer than 50 ms.".into() },
            Widget::Table {
                label: "Who's online".into(),
                rows: "players.list".into(),
                columns: [("Player", "name"), ("World", "world"), ("Ping (ms)", "ping")].map(|(label, key)| Column { label: label.into(), key: key.into() }).to_vec(),
            },
            Widget::Chart { label: "Players online".into(), value: "players.online".into(), days: 7 },
            Widget::Details { probe: "players".into(), values: vec!["names".into(), "version".into()] },
        ],
        actions: vec![
            Action { label: "Say".into(), playbook: "say.yaml".into(), role: Role::Operator },
            Action { label: "Kick".into(), playbook: "kick.yaml".into(), role: Role::Operator },
            Action { label: "Console".into(), playbook: "console.yaml".into(), role: Role::Admin },
        ],
    };
    // Its playbooks, each with its run form.
    for (file, title, field, label, help) in [
        ("say.yaml", "Say something", "message", "Message", "What everyone on the server reads, from the server."),
        ("kick.yaml", "Kick a player", "player", "Player", "Their name, as the player list shows it."),
        ("console.yaml", "Run a console command", "command", "Command", "Any command, as an admin types it in the server's console."),
    ] {
        s.playbooks.push(PlaybookInfo {
            path: format!("/var/lib/ratatoskr/extensions/game/playbooks/{file}").into(),
            title: Some(title.into()),
            fields: vec![ygg_ipc::PlaybookField {
                name: field.into(),
                label: label.into(),
                help: help.into(),
                kind: String::new(),
                required: true,
                choices: vec![],
                show_if: None,
            }],
            asks_password: false,
            vars_help: vec![],
            builtin: true,
            extension: Some(info.name.clone()),
            reboots: false,
            runs: vec![],
        });
    }
    let (media, vps): (IpAddr, IpAddr) = ("192.0.2.10".parse().unwrap(), "192.0.2.11".parse().unwrap());
    let reading = |probe: &str, ip: IpAddr, values: Option<serde_json::Value>, error: Option<&str>| ygg_core::probe::Reading {
        probe: format!("game/{probe}"),
        ip,
        at: now - 95,
        took_ms: 60,
        values: values.and_then(|v| v.as_object().cloned()),
        error: error.map(Into::into),
    };
    s.extension_pages = vec![ygg_ipc::ExtensionPage {
        info: info.clone(),
        manifest,
        settings: ExtensionSettings { hosts: [media, vps].into(), ..Default::default() },
        readings: vec![
            reading(
                "players",
                media,
                Some(serde_json::json!({
                    "online": 3, "max": 20, "names": ["alex", "robin", "sam"], "version": "1.4.2",
                    "list": [{"name": "alex", "world": "overworld", "ping": 24}, {"name": "robin", "world": "nether", "ping": 61}, {"name": "sam", "world": "overworld", "ping": 18}],
                })),
                None,
            ),
            reading("tick", media, Some(serde_json::json!({"mspt": 61.4, "lagging": true})), None),
            reading("players", vps, Some(serde_json::json!({"online": 0, "max": 10, "names": [], "version": "1.4.2", "list": []})), None),
            reading("tick", vps, None, Some("connection refused: is its admin console on?")),
        ],
        // A week of evenings busier than mornings, and five hours two days ago
        // when every reading failed.
        charts: vec![ygg_ipc::ChartLine {
            value: "players.online".into(),
            days: 7,
            ip: media,
            step: 3600,
            points: (0..168u64)
                .rev()
                .filter(|ago| !(49..54).contains(ago))
                .map(|ago| {
                    let at = now / 3600 * 3600 - ago * 3600;
                    let evening = (((at / 3600 % 24) as f64 - 20.0) / 24.0 * std::f64::consts::TAU).cos();
                    (at, (5.0 + 5.0 * evening + (ago * 37 % 10) as f64 / 10.0 - 0.5).max(0.0))
                })
                .collect(),
        }],
    }];
    s.extensions = vec![info];
    for (id, name, about) in [("game/players", "Players", "Who's online, of how many."), ("game/tick", "Tick time", "How long the server takes over each tick.")] {
        s.probes.push(ygg_ipc::ProbeInfo {
            id: id.into(),
            name: name.into(),
            about: about.into(),
            source: ygg_ipc::ProbeSource::Extension,
            job: None,
            on_runs: false,
            every_secs: Some(300),
            timeout_secs: Some(20),
            interpreter: "sh".into(),
            problem: None,
            schedule: Default::default(),
            last_round: None,
            extension: Some("Game server".into()),
            extension_hosts: true,
            settings_only: false,
        });
    }
}

fn scene_hosts(s: &mut State) {
    load_now(s);
    s.page = Page::Hosts;
    if std::env::var("YGG_SNAP_FIXTURE").as_deref() == Ok("1") {
        fixture_scans(s);
    }
    // `YGG_SNAP_HOST=<ip>` picks the host whose details show; `<ip>,<ip>,…` several.
    let want = std::env::var("YGG_SNAP_HOST").unwrap_or_default();
    if let Some(h) = s.hosts.iter().find(|h| want.split(',').next() == Some(h.ip.to_string().as_str())).or(s.hosts.first()) {
        let id = h.inventory_name();
        s.pick_host(&id);
    }
    for more in want.split(',').skip(1) {
        if let Some(id) = s.hosts.iter().find(|h| h.ip.to_string() == more).map(Host::inventory_name) {
            s.toggle_host(&id);
        }
    }
    // `YGG_SNAP_DIALOG=add|edit|delete|install-key|bulk-menu|bulk-install|bulk-reboot|group` opens that popup.
    match std::env::var("YGG_SNAP_DIALOG").as_deref() {
        // Adding the selected hosts (`YGG_SNAP_HOST=<ip>,<ip>,…`) to the first group.
        Ok("group") => {
            let picked: Vec<&Host> = s.hosts.iter().filter(|h| s.host_picks.contains(&h.inventory_name())).collect();
            let group = picked.iter().flat_map(|h| h.groups.iter()).find(|g| *g != ygg_core::vuln::INTERNET_FACING).cloned().unwrap_or_else(|| "lan".into());
            let hosts: Vec<IpAddr> = picked.iter().filter(|h| !h.groups.contains(&group)).map(|h| h.ip).collect();
            let already = picked.len() - hosts.len();
            s.group_confirm = Some(GroupConfirm { group, hosts, already, typed: false, opened: opening() });
        }
        // Scan a network…, with what a scan of the fixture's network found.
        Ok("scan") => {
            s.setup.networks = vec!["192.0.2.0/24".into()];
            let mut f = scan::ScanForm::new();
            f.range = TextEdit::new("192.0.2.0/24");
            f.scanned(Ok(fixture_network_scan(s)));
            f.groups = TextEdit::new("lan");
            s.scan_form = Some(f);
        }
        Ok("bulk-install") => s.bulk = Some(BulkConfirm::new(s, BulkAction::Install, s.hosts.iter().map(|h| h.ip).collect())),
        Ok("bulk-reboot") => s.bulk = Some(BulkConfirm::new(s, BulkAction::Reboot, s.hosts.iter().map(|h| h.ip).collect())),
        Ok("add") => s.host_form = Some(HostForm::default()),
        Ok("edit") => s.host_form = s.selected_host().map(HostForm::edit),
        Ok("install-key") => s.key_form = s.selected_host().map(|h| KeyForm::new(h, &s.ssh_keys)),
        Ok("delete") => {
            if let Some(h) = s.selected_host() {
                let mut d = DeleteConfirm::new(h.ip);
                d.typed = TextEdit::new("DELE");
                s.delete_host = Some(d);
            }
        }
        // The Accept dialog for the host's first full disk.
        Ok("accept") => {
            if let Some(r) = s.selected_host().and_then(|h| s.health.get(&h.ip))
                && let Some(f) = r.filesystems.iter().find(|f| f.use_percent >= ygg_core::health::DISK_WARN_PERCENT)
            {
                s.accept_form = Some(accepted::AcceptForm::for_snapshot(r.ip, ygg_core::accept::disk(&f.mount), format!("{} {}% full", f.mount, f.use_percent)));
                // `YGG_SNAP_COVERS=lan` picks that group in it.
                if let (Ok(g), Some(f)) = (std::env::var("YGG_SNAP_COVERS"), s.accept_form.as_mut()) {
                    f.covers = accepted::Covers::Wide(ygg_core::accept::Scope::Group(g));
                }
            }
        }
        _ => {}
    }
}

fn scene_runs(s: &mut State) {
    load_now(s);
    s.page = Page::Runs;
    // `YGG_SNAP_RUN=<id>` picks the run; else the newest. Its log loads now.
    let want = std::env::var("YGG_SNAP_RUN").ok().and_then(|v| v.parse::<RunId>().ok());
    let pick = s.runs.iter().find(|r| Some(r.id) == want).or(s.runs.first()).map(|r| r.id);
    // `YGG_SNAP_DIALOG=retry` opens its Retry dialog.
    if std::env::var("YGG_SNAP_DIALOG").as_deref() == Ok("retry") {
        s.retry_run = pick;
    }
    let fixture = std::env::var("YGG_SNAP_FIXTURE").as_deref() == Ok("1");
    if let Some(id) = pick {
        s.selected_run = Some(id);
        s.runs_table.select(id.to_string());
        if let Some(Ok(mut c)) = s.target.as_ref().filter(|_| !fixture).map(ygg_ipc::Client::open) {
            let mut log = Vec::new();
            let _ = c.follow_run(id, |ev| log.push(ev.clone()));
            s.log = log;
        }
    }
}

fn scene_playbooks(s: &mut State) {
    load_now(s);
    s.page = Page::Playbooks;
    // `YGG_SNAP_PLAYBOOK=install-ssh-key-with-password` picks that one.
    let want = std::env::var("YGG_SNAP_PLAYBOOK").unwrap_or_default();
    if let Some(p) = s.playbooks.iter().find(|p| p.path.file_stem().is_some_and(|n| n == want.as_str())).or(s.playbooks.first()) {
        s.playbooks_table.select(p.path.display().to_string());
    }
    s.form.limit = TextEdit::new(s.hosts.first().map(|h| h.inventory_name()).unwrap_or_default());
    s.form.check = true;
    s.form.ask_pass = std::env::var("YGG_SNAP_FIELDS").is_err();
    // `YGG_SNAP_DIALOG=playbook-new` opens a new one, filled in; `playbook-delete`
    // asks about deleting the selected one.
    match std::env::var("YGG_SNAP_DIALOG").as_deref() {
        Ok("playbook-new") => {
            let mut e = playbooks::Editor::create();
            e.name = Some(TextEdit::new("Restart Plex server"));
            e.text = TextEdit::new("- name: Restart Plex server\n  hosts: all\n  become: true\n  tasks:\n    - name: Restart it\n      ansible.builtin.systemd:\n        name: plexmediaserver\n        state: restarted\n");
            s.playbook_editor = Some(e);
        }
        Ok("playbook-delete") => s.playbook_delete = s.playbooks_table.selected().next().map(std::path::PathBuf::from),
        _ => {}
    }
    // `YGG_SNAP_DIALOG=playbook-editor` opens the selected playbook in the editor.
    if std::env::var("YGG_SNAP_DIALOG").as_deref() == Ok("playbook-editor")
        && let Some(path) = s.playbooks_table.selected().next().map(std::path::PathBuf::from)
        && let Some(Ok(text)) = s.target.as_ref().map(|t| ygg_ipc::Client::open(t).and_then(|mut c| c.read_playbook(path.clone())))
    {
        s.playbook_editor = Some(playbooks::Editor::new(path, text));
    }
    // `YGG_SNAP_FIELDS="docker_action=pull-up compose_project=docker"` fills fields;
    // `YGG_SNAP_CHOICE=docker_action` opens that dropdown; `YGG_SNAP_EXTRA` fills Extra variables.
    for pair in std::env::var("YGG_SNAP_FIELDS").unwrap_or_default().split_whitespace() {
        if let Some((k, v)) = pair.split_once('=') {
            s.form.fields.insert(k.to_owned(), TextEdit::new(v));
        }
    }
    s.form.open_choice = std::env::var("YGG_SNAP_CHOICE").ok();
    if let Ok(extra) = std::env::var("YGG_SNAP_EXTRA") {
        s.form.extra = TextEdit::new(extra);
    }
}

fn scene_schedules(s: &mut State) {
    load_now(s);
    s.page = Page::Schedules;
    if let Some(v) = s.schedules.first() {
        s.schedules_table.select(v.schedule.id.to_string());
    }
    // `YGG_SNAP_DIALOG=schedule-form` opens a filled-in form.
    if std::env::var("YGG_SNAP_DIALOG").as_deref() == Ok("schedule-form") {
        let mut f = schedules::ScheduleForm::new();
        f.name = TextEdit::new("Sunday updates");
        f.description = TextEdit::new("Update and reboot the media servers together");
        for want in ["install-available-updates.yaml", "reboot-and-wait-for-hosts.yaml"] {
            if let Some(p) = s.playbooks.iter().find(|p| p.path.ends_with(want)) {
                f.steps.push(p.path.clone());
            }
        }
        for h in s.hosts.iter().take(4) {
            f.hosts.insert(h.ip);
        }
        s.schedule_form = Some(f);
    }
}

fn scene_abom(s: &mut State) {
    load_now(s);
    s.page = Page::Abom;
    // `YGG_SNAP_HOST=<ip>` picks the host; its package list loads now.
    let want = std::env::var("YGG_SNAP_HOST").unwrap_or_default();
    if let Some(ip) = s.abom.iter().map(|a| a.ip).find(|ip| ip.to_string() == want).or(s.abom.first().map(|a| a.ip)) {
        s.abom_table.select(ip.to_string());
        if let Some(Ok(mut c)) = s.target.as_ref().map(ygg_ipc::Client::open) {
            s.abom_detail = if ip == ygg_core::appbom::APP_IP {
                c.app_bom().ok().map(|b| b.as_abom(ygg_core::health::now_unix()))
            } else {
                c.abom_host(ip).ok().flatten()
            };
        }
        if let Ok(f) = std::env::var("YGG_SNAP_FILTER") {
            s.abom_filter = TextEdit::new(f);
        }
        s.filter_packages();
    }
    // `YGG_SNAP_TAB=vulns` shows the Vulnerabilities tab; `YGG_SNAP_VULN=<id>` picks one
    // (the first when not given); `YGG_SNAP_FILTER=all` adds the ones that don't count.
    if std::env::var("YGG_SNAP_TAB").as_deref() == Ok("vulns") {
        s.security_tab = SecurityTab::Vulns;
        if std::env::var("YGG_SNAP_FILTER").as_deref() == Ok("all") {
            s.vuln_filter.uncounted = true;
        }
        s.vuln_rows = vulns::rows(s);
        let want = std::env::var("YGG_SNAP_VULN").ok().or_else(|| s.vuln_rows.first().map(|r| r.id.clone()));
        if let Some(id) = want {
            s.vulns_table.select(id);
        }
    }
    // `YGG_SNAP_TAB=certs` shows the Certificates tab; `YGG_SNAP_ROW=<row id>`
    // picks one (the first when not given), `YGG_SNAP_WATCH=<name>` opens Watch a name…,
    // `YGG_SNAP_DIALOG=ca` Make a CA….
    if std::env::var("YGG_SNAP_TAB").as_deref() == Ok("certs") {
        s.security_tab = SecurityTab::Certs;
        let want = std::env::var("YGG_SNAP_ROW").ok().or_else(|| s.cert_rows.first().map(|r| r.id.clone()));
        if let Some(id) = want {
            s.certs_table.select(id);
        }
        if let Ok(name) = std::env::var("YGG_SNAP_WATCH") {
            let mut f = certs::WatchForm::new();
            f.name = TextEdit::new(name);
            s.cert_watch = Some(f);
        }
        // `YGG_SNAP_DIALOG=ca`: no CA yet, and Make a CA… open.
        if std::env::var("YGG_SNAP_DIALOG").as_deref() == Ok("ca") {
            s.ca = Default::default();
            s.ca_form = Some(certs::CaForm::new());
        }
    }
    // `YGG_SNAP_TAB=accepted` shows the Accepted tab.
    if std::env::var("YGG_SNAP_TAB").as_deref() == Ok("accepted") {
        s.security_tab = SecurityTab::Accepted;
    }
}

fn scene_docker(s: &mut State) {
    load_now(s);
    s.page = Page::Docker;
    // `YGG_SNAP_ROW=c/<ip>/<container>` picks the row.
    match std::env::var("YGG_SNAP_ROW") {
        Ok(id) => s.docker_table.select(id),
        Err(_) => {
            if let Some(r) = s.docker_rows.first() {
                s.docker_table.select(r.id());
            }
        }
    }
    if std::env::var("YGG_SNAP_DIALOG").as_deref() == Ok("docker-down") {
        s.docker_confirm_down = s.docker_table.selected().next().map(str::to_owned);
    }
    // `YGG_SNAP_PICK=all` ticks every container; `YGG_SNAP_DIALOG=docker-update`
    // (or `docker-restart`) then asks about updating (restarting) them.
    if std::env::var("YGG_SNAP_PICK").as_deref() == Ok("all") {
        s.pick_all_docker();
        let action = match std::env::var("YGG_SNAP_DIALOG").as_deref() {
            Ok("docker-update") => Some(ygg_core::docker::Action::Update),
            Ok("docker-restart") => Some(ygg_core::docker::Action::Restart),
            _ => None,
        };
        if let Some(action) = action {
            let items: Vec<(IpAddr, String)> = s.picked_containers().iter().map(|(ip, c)| (*ip, c.name.clone())).collect();
            s.docker_bulk = Some(docker::DockerConfirm::new(s, action, items));
        }
    }
}

fn scene_overview(s: &mut State) {
    load_now(s);
    s.page = Page::Overview;
    // `YGG_SNAP_ALERTS=list` opens the "needs you" list.
    s.overview_alerts_open = std::env::var("YGG_SNAP_ALERTS").as_deref() == Ok("list");
    // Made-up data: 90 days of uptime with a few missed checks; and
    // `YGG_SNAP_DIALOG=missed` opens yesterday's.
    if std::env::var("YGG_SNAP_FIXTURE").as_deref() == Ok("1") {
        fixture_trends(s);
        if std::env::var("YGG_SNAP_DIALOG").as_deref() == Ok("missed") {
            let today = ygg_core::schedule::local_day_start(ygg_core::health::now_unix());
            let from = today - 86_400;
            let answer = fixture_missed(from, today);
            s.missed = Some(missed::MissedView { title: ygg_core::schedule::local_day(from), from, to: today, answer: Some(Ok(answer)), opened: 1 });
        }
    }
}

/// The fixture's uptime: 4 hosts checked every 5 minutes for 90 days, a few
/// checks missed on three days, yesterday's with a reboot by a Full update.
fn fixture_trends(s: &mut State) {
    use ygg_core::history::{Day, HostUptime};
    let today = ygg_core::schedule::local_day_start(ygg_core::health::now_unix());
    s.trends.since = Some(today - 89 * 86_400);
    s.trends.days = (0..90u64).rev().map(|ago| Day { at: today - ago * 86_400, checks: 1152, up: 1152, maintenance: 0 }).collect();
    s.trends.days[89].checks = 600;
    s.trends.days[89].up = 600;
    s.trends.days[41].up = 1080;
    s.trends.days[72].up = 1150;
    s.trends.days[88].up = 1149;
    s.trends.days[88].maintenance = 4;
    s.trends.uptime = [Some(1149.0 / 1152.0), Some(0.9996), Some(0.9998), Some(0.9991)];
    s.trends.hosts = vec![HostUptime { ip: "192.0.2.11".parse().unwrap(), uptime: [Some(0.9896), Some(0.9985), Some(0.9993), Some(0.9971)] }];
}

/// Yesterday's missed checks on the fixture's hosts.
fn fixture_missed(from: u64, to: u64) -> ygg_core::missed::Missed {
    use ygg_core::missed::{FailedRun, HostSpans, Maintenance, Missed, Span};
    let span = |at: u64, checks: u32, reasons: &[&str]| Span { from: at, to: at + u64::from(checks - 1) * 300, checks, reasons: reasons.iter().map(|r| (*r).to_owned()).collect() };
    Missed {
        from,
        to,
        checks: 1152,
        answered: 1149,
        maintenance: 4,
        hosts: vec![HostSpans { ip: "192.0.2.11".parse().unwrap(), checks: 3, spans: vec![span(from + 11_400, 3, &["Connection timed out"])] }],
        maintenance_runs: vec![Maintenance {
            run: Some(412),
            title: "Full update".into(),
            hosts: vec![
                HostSpans { ip: "192.0.2.10".parse().unwrap(), checks: 2, spans: vec![span(from + 14_520, 2, &["Connection refused"])] },
                HostSpans { ip: "192.0.2.26".parse().unwrap(), checks: 2, spans: vec![span(from + 14_580, 2, &["Connection refused"])] },
            ],
        }],
        failed_runs: vec![FailedRun {
            id: 410,
            title: "Update Docker containers".into(),
            status: ygg_core::run::RunStatus::Partial,
            started_at: from + 10_800,
            hosts: vec!["192.0.2.26".into()],
            problem: Some("error from registry: toomanyrequests: You have reached your pull rate limit".into()),
        }],
        partly_hourly: false,
    }
}

fn scene_servers(s: &mut State) {
    load_now(s);
    s.page = Page::Servers;
    // `YGG_SNAP_DIALOG=add` fills in the form, with a host key to compare
    // (documentation addresses, not anyone's network); `locked` shows the unlock card.
    match std::env::var("YGG_SNAP_DIALOG").as_deref() {
        Ok("add") => {
            let p = &mut s.servers;
            p.adding = true;
            p.name = TextEdit::new("lab");
            p.host = TextEdit::new("192.0.2.40");
            p.account = TextEdit::new("ratatoskr");
            p.scan = Some((
                "192.0.2.40".into(),
                None,
                Ok(ssh_local::HostKeys { offered: vec![("ssh-ed25519".into(), "SHA256:Ez1t/4nJMvaLAERRS1XYnCl7vzA/gp/AA5i8A2AhpPM".into())], trusted: vec![] }),
            ));
            p.host_key_ok = true;
            p.new_key = true;
            p.device = TextEdit::new("laptop");
        }
        Ok("locked") => s.locked = Some(PathBuf::from("/home/me/.ssh/yggdrasil_lab")),
        _ => {}
    }
}

fn scene_extension(s: &mut State) {
    load_now(s);
    let Some(id) = s.extensions.first().map(|e| e.id.clone()) else { return };
    extensions::open(s, &id);
    // `YGG_SNAP_HOST=<ip>` shows another of its hosts.
    s.extension_host = std::env::var("YGG_SNAP_HOST").ok().and_then(|ip| ip.parse().ok());
    // `YGG_SNAP_DIALOG=action` opens its first action's run form.
    if std::env::var("YGG_SNAP_DIALOG").as_deref() == Ok("action") {
        extensions::open_action(s, 0);
    }
    // `YGG_SNAP_DIALOG=settings` opens its Settings, with what they'd suggest.
    if std::env::var("YGG_SNAP_DIALOG").as_deref() == Ok("settings") {
        extensions::open_settings(s);
        let first = s.hosts.first().map(|h| h.ip);
        if let (Some(f), Some(ip)) = (s.extension_settings.as_mut(), first) {
            f.suggestions = Some(Ok(ygg_ipc::Suggestions {
                hosts: vec![ygg_ipc::HostSuggestion { ip, why: "port 25575 is listening (java)".into() }],
                values: vec![ygg_ipc::ValueSuggestion { setting: "server_folder".into(), ip, value: "/srv/game".into() }],
                problems: vec![],
            }));
        }
    }
}

fn scene_status(s: &mut State) {
    load_now(s);
    s.page = Page::Status;
    // `YGG_SNAP_DIALOG=rotate` opens "Rotate Yggdrasil's key?".
    s.rotate_confirm = std::env::var("YGG_SNAP_DIALOG").as_deref() == Ok("rotate");
}

fn main() {
    rune::set_app_id(APP_ID);
    rune::run(AppSpec {
        min_size: Some((820.0, 520.0)),
        fonts: theme::FONTS,
        families: theme::FAMILIES,
        scenes: &[
            ("overview", scene_overview),
            ("hosts", scene_hosts),
            ("runs", scene_runs),
            ("playbooks", scene_playbooks),
            ("status", scene_status),
            ("schedules", scene_schedules),
            ("abom", scene_abom),
            ("docker", scene_docker),
            ("servers", scene_servers),
            ("extension", scene_extension),
        ],
        setup: Some(setup),
        poll: Some(poll),
        on_key: Some(on_key),
        ..AppSpec::new("Yggdrasil", (1320.0, 780.0), init, view)
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use rune::{Env, Runtime};
    use std::sync::mpsc;
    use std::time::{Duration, Instant};
    use ygg_core::run::{RunKind, RunOptions, RunRecord, RunStatus};

    /// A window on a server's own socket (so an admin), whatever this
    /// computer has saved.
    fn init() -> State {
        let mut s = new_state(Some(ygg_ipc::Target::Local("/run/yggdrasil-test.sock".into())), None);
        s.servers = servers::ServersPage::load();
        s
    }

    fn click(rt: &mut Runtime<State>, key: &str) {
        let (x, y) = rt.find(key).unwrap_or_else(|| panic!("no element `{key}` on screen"));
        rt.pointer_down(x, y);
        rt.pointer_up(x, y);
        for _ in 0..3 {
            rt.frame(1.0 / 60.0);
        }
    }

    #[test]
    fn run_button_sends_the_form_and_wipes_passwords() {
        let (tx, rx) = mpsc::channel();
        let mut s = init();
        s.error = None;
        s.loaded = true;
        s.cmd = Some(tx);
        s.page = Page::Playbooks;
        s.playbooks = vec![PlaybookInfo { path: "/pb/first-time-server-setup.yaml".into(), title: Some("First-time setup".into()), fields: vec![], asks_password: false, vars_help: vec![], builtin: false, extension: None, reboots: false, runs: vec![] }];
        s.playbooks_table.select("/pb/first-time-server-setup.yaml");
        s.form.limit = TextEdit::new("198.51.100.60");
        s.form.check = true;
        s.form.ask_pass = true;
        s.form.ssh_password = TextEdit::new("hunter2").secure();

        let mut rt = Runtime::new(s, view, (1320.0, 780.0), Env { system_dark: true, scale: 1.0 });
        rt.frame(0.0);
        click(&mut rt, "run");

        let Ok(Cmd::Start(start)) = rx.try_recv() else { panic!("Run didn't send a start command") };
        assert_eq!(start.kind, RunKind::Playbook { path: "/pb/first-time-server-setup.yaml".into() });
        assert_eq!(start.options.limit.as_deref(), Some("198.51.100.60"));
        assert!(start.options.check);
        assert_eq!(start.ssh_password.as_ref().map(|p| p.expose()), Some("hunter2"));
        assert!(start.become_password.is_none());
        assert!(rt.state.form.ssh_password.text.is_empty(), "the password field is wiped after Run");
    }

    fn hosts_page_with_222() -> (State, mpsc::Receiver<Cmd>) {
        let (tx, rx) = mpsc::channel();
        let mut s = init();
        s.error = None;
        s.loaded = true;
        s.cmd = Some(tx);
        s.page = Page::Hosts;
        let mut h = Host::new("198.51.100.222".parse().unwrap());
        h.ansible_user = Some("ops".into());
        s.hosts = vec![h];
        s.pick_host("198.51.100.222");
        s.playbooks = ["check-for-updates.yaml", "install-available-updates.yaml", "reboot-and-wait-for-hosts.yaml"]
            .iter()
            .map(|f| PlaybookInfo { path: format!("/pb/{f}").into(), title: None, fields: vec![], asks_password: false, vars_help: vec![], builtin: false, extension: None, reboots: false, runs: vec![] })
            .collect();
        (s, rx)
    }

    #[test]
    fn searches_narrow_the_tables() {
        let mut s = init();
        let host = |ip: &str, name: &str| {
            let mut h = Host::new(ip.parse().unwrap());
            h.name = Some(name.into());
            h
        };
        s.hosts = vec![host("192.0.2.10", "media.example.lan"), host("192.0.2.50", "web1.example.lan"), host("198.51.100.7", "vps.example.net")];
        s.playbooks = ["check-for-updates.yaml", "reboot-and-wait-for-hosts.yaml"]
            .iter()
            .map(|f| PlaybookInfo { path: format!("/pb/{f}").into(), title: f.starts_with("reboot").then(|| "Reboot".into()), fields: vec![], asks_password: false, vars_help: vec![], builtin: false, extension: None, reboots: false, runs: vec![] })
            .collect();
        s.refilter();
        assert_eq!(s.hosts_shown.len(), 3, "no search: everything");
        s.hosts_search = TextEdit::new("WEB");
        s.playbooks_search = TextEdit::new("reboot");
        s.refilter();
        assert_eq!(s.hosts_shown, [1], "names, any case");
        assert_eq!(s.playbooks_shown, [1]);
        s.hosts_search = TextEdit::new("198.51");
        s.refilter();
        assert_eq!(s.hosts_shown, [2], "IPs");

        // Vulnerabilities: by host, and by exposure.
        let finding = |id: &str, pkg: &str, tier| ygg_core::vuln::Finding {
            id: id.into(),
            aliases: vec![],
            severity: ygg_core::vuln::Severity::Critical,
            score: None,
            rated_by: "Ubuntu".into(),
            summary: String::new(),
            package: pkg.into(),
            installed: "1".into(),
            fixed: Some("2".into()),
            fix: ygg_core::vuln::Fix::UpdateReady,
            tier,
            ports: vec![],
            first_seen: 0,
            url: String::new(),
            accepted: false,
        };
        let at = |ip: &str, findings| ygg_core::vuln::HostVulns {
            ip: ip.parse().unwrap(),
            checked_at: 0,
            source: None,
            error: None,
            notes: vec![],
            findings,
            checked_digest: String::new(),
        };
        s.vulns = vec![
            at("192.0.2.10", vec![finding("CVE-1", "openssl", ygg_core::vuln::Tier::ExposedService)]),
            at("192.0.2.50", vec![finding("CVE-1", "openssl", ygg_core::vuln::Tier::Internal), finding("CVE-2", "curl", ygg_core::vuln::Tier::Internal)]),
        ];
        s.vuln_search = TextEdit::new("web1");
        let r = vulns::rows(&s);
        assert_eq!(r.iter().map(|r| r.id.as_str()).collect::<Vec<_>>(), ["CVE-1", "CVE-2"]);
        assert!(r.iter().all(|r| r.on.len() == 1), "only that host's findings");
        s.vuln_search.clear();
        s.vuln_filter.tier = Some(ygg_core::vuln::Tier::ExposedService);
        assert_eq!(vulns::rows(&s).len(), 1);
        s.vuln_filter.tier = None;
        s.vuln_search = TextEdit::new("CURL");
        assert_eq!(vulns::rows(&s)[0].id, "CVE-2", "by package, any case");
    }

    #[test]
    fn exposure_and_fix_have_hover_legends() {
        let mut s = init();
        s.error = None;
        s.loaded = true;
        s.page = Page::Abom;
        s.security_tab = SecurityTab::Vulns;
        s.vulns = vec![ygg_core::vuln::HostVulns {
            ip: "192.0.2.10".parse().unwrap(),
            checked_at: 0,
            source: None,
            error: None,
            notes: vec![],
            findings: vec![],
            checked_digest: String::new(),
        }];
        let mut rt = Runtime::new(s, view, (1320.0, 900.0), Env { system_dark: true, scale: 1.0 });
        rt.frame(0.0);
        let helps: Vec<String> = rt.elements().into_iter().filter_map(|e| e.help).collect();
        assert!(helps.iter().any(|h| h.contains("Service:") && h.contains("Internal:")), "{helps:?}");
        assert!(helps.iter().any(|h| h.contains("Reboot:") && h.contains("TrueNAS:")));
    }

    /// The Security page on one host whose SSH allows password logins, with
    /// Yggdrasil's playbook that turns them off on the server.
    fn password_finding_state(role: ygg_core::device::Role) -> (State, mpsc::Receiver<Cmd>) {
        let (tx, rx) = mpsc::channel();
        let mut s = init();
        s.error = None;
        s.loaded = true;
        s.cmd = Some(tx);
        s.me = (Some("laptop".into()), role);
        s.page = Page::Abom;
        let ip: IpAddr = "192.0.2.10".parse().unwrap();
        s.hosts = vec![Host::new(ip)];
        let abom = ygg_core::abom::Abom {
            ip,
            scanned_at: 0,
            error: None,
            hostname: None,
            os: None,
            kernel: None,
            arch: None,
            virtualization: None,
            package_manager: None,
            packages: vec![],
            ports: vec![],
            kernel_installed: None,
            ssh: Some(ygg_core::abom::SshConfig {
                source: "sshd -T".into(),
                password_authentication: Some("yes".into()),
                permit_root_login: Some("prohibit-password".into()),
                password_set_by: Some(String::new()),
                ..Default::default()
            }),
            firewall: None,
            certs: vec![],
            notes: vec![],
            docker: None,
            os_id: None,
            os_version_id: None,
            advisories: None,
            running_kernel_package: None,
            unreached: None,
        };
        s.abom = vec![abom.summary()];
        s.abom_detail = Some(abom);
        s.abom_table.select(ip.to_string());
        s.playbooks = vec![PlaybookInfo {
            path: "/usr/share/yggdrasil/playbooks/turn-off-ssh-password-logins.yaml".into(),
            title: Some("Turn off SSH password logins".into()),
            fields: vec![ygg_ipc::PlaybookField {
                name: "keyless_accounts".into(),
                label: "Accounts without a key".into(),
                help: String::new(),
                kind: "choice".into(),
                required: false,
                choices: ["stop", "anyway"].map(|v| ygg_ipc::FieldChoice { value: v.into(), label: v.into(), help: String::new() }).to_vec(),
                show_if: None,
            }],
            asks_password: false,
            vars_help: vec![],
            builtin: true,
            extension: None,
            reboots: false,
            runs: vec![],
        }];
        (s, rx)
    }

    #[test]
    fn a_host_the_latest_scan_didnt_reach_shows_the_last_scan_that_did() {
        let (mut s, _rx) = password_finding_state(ygg_core::device::Role::Viewer);
        let now = ygg_core::health::now_unix();
        let a = s.abom_detail.as_mut().unwrap();
        a.scanned_at = now - 18 * 86_400;
        a.unreached = Some(ygg_core::abom::Unreached { at: now - 11 * 3600, error: "No route to host".into() });
        s.abom = vec![a.summary()];
        let mut rt = Runtime::new(s, view, (1320.0, 900.0), Env { system_dark: true, scale: 1.0 });
        rt.frame(0.0);
        let t = texts(&rt);
        assert!(t.iter().any(|t| t == "Not reached"), "{t:?}");
        assert!(t.iter().any(|t| t == "Scanned 18d ago"), "{t:?}");
        assert!(t.iter().any(|t| t == "The scan 11h ago didn't reach it: No route to host. What's shown is from the last scan that did."), "{t:?}");
    }

    #[test]
    fn a_hosts_certificates_say_who_issued_them_by_name() {
        let (mut s, _rx) = password_finding_state(ygg_core::device::Role::Viewer);
        let cert = |port, subject: &str, issuer: &str| ygg_core::abom::Cert { port, subject: subject.into(), issuer: issuer.into(), not_after: u64::MAX / 2 };
        s.abom_detail.as_mut().unwrap().certs =
            vec![cert(443, "CN = media.example.com", "C = US, O = Let's Encrypt, CN = YR2"), cert(8006, "CN = media.example.lan", "CN = media.example.lan")];
        let mut rt = Runtime::new(s, view, (1320.0, 1400.0), Env { system_dark: true, scale: 1.0 });
        rt.frame(0.0);
        let t = texts(&rt);
        assert!(t.iter().any(|t| t == "issued by Let's Encrypt (YR2)"), "{t:?}");
        assert!(t.iter().any(|t| t == "self-signed"), "{t:?}");
    }

    #[test]
    fn a_password_finding_says_why_and_offers_its_fix_to_operators() {
        use ygg_core::device::Role;
        let (s, _rx) = password_finding_state(Role::Viewer);
        let mut rt = Runtime::new(s, view, (1320.0, 900.0), Env { system_dark: true, scale: 1.0 });
        rt.frame(0.0);
        let t = texts(&rt);
        assert!(t.iter().any(|t| t.contains("PasswordAuthentication is yes: no line sets it (commented-out ones don't count), so OpenSSH's default applies")), "{t:?}");
        assert!(rt.find("finding-ssh-passwords/fix-finding/button").is_none(), "viewers run nothing");

        let (s, rx) = password_finding_state(Role::Operator);
        let mut rt = Runtime::new(s, view, (1320.0, 900.0), Env { system_dark: true, scale: 1.0 });
        rt.frame(0.0);
        click(&mut rt, "finding-ssh-passwords/fix-finding/button");
        settle(&mut rt);
        // Its own run form, for this host, with Dry run there to try it first.
        assert!(texts(&rt).iter().any(|t| t == "Turn off SSH password logins"));
        assert!(texts(&rt).iter().any(|t| t == "Dry run (check)"));
        assert_eq!(rt.state.form.limit.text, "192.0.2.10");
        rt.update(|s, _| s.form.check = true);
        click(&mut rt, "run-dialog-run");
        settle(&mut rt);
        let start = rx.try_iter().find_map(|c| if let Cmd::Start(start) = c { Some(start) } else { None }).expect("a run");
        assert!(matches!(&start.kind, RunKind::Playbook { path } if path.ends_with("turn-off-ssh-password-logins.yaml")), "{:?}", start.kind);
        assert_eq!((start.options.limit.as_deref(), start.options.check), (Some("192.0.2.10"), true));
        assert!(rt.state.run_dialog.is_none());
    }

    #[test]
    fn built_in_schedules_change_their_timing() {
        use ygg_core::schedule::{SystemJob, SystemTiming};
        let (tx, rx) = mpsc::channel();
        let mut s = init();
        s.error = None;
        s.loaded = true;
        s.cmd = Some(tx);
        s.page = Page::Schedules;
        s.system_schedules = SystemJob::ALL
            .iter()
            .map(|&job| ygg_ipc::SystemScheduleView {
                job,
                timing: SystemTiming { enabled: true, cron: job.default_cron().into() },
                next_fire: Some(0),
                last_ran: None,
                running: false,
            })
            .collect();
        let mut rt = Runtime::new(s, view, (1320.0, 900.0), Env { system_dark: true, scale: 1.0 });
        rt.frame(0.0);
        let t = texts(&rt);
        assert!(t.iter().any(|t| t == "Health checks") && t.iter().any(|t| t == "Vulnerability check"), "{t:?}");

        click(&mut rt, "built-in-vulns-change");
        settle(&mut rt);
        assert_eq!(rt.state.system_form.as_ref().map(|f| f.cron.text.clone()).as_deref(), Some("0 5 * * *"));
        click(&mut rt, "system-preset-1");
        click(&mut rt, "system-save");
        let saved = rx.try_iter().find_map(|c| if let Cmd::SaveSystemSchedule(j, t) = c { Some((j, t)) } else { None });
        assert_eq!(saved, Some((SystemJob::Vulns, SystemTiming { enabled: true, cron: "0 */12 * * *".into() })));
        assert!(rt.state.system_form.is_none());

        // The switch turns it off without opening anything.
        settle(&mut rt);
        click(&mut rt, "built-in-health-on");
        let saved = rx.try_iter().find_map(|c| if let Cmd::SaveSystemSchedule(j, t) = c { Some((j, t)) } else { None });
        assert_eq!(saved, Some((SystemJob::Health, SystemTiming { enabled: false, cron: "*/5 * * * *".into() })));
    }

    fn probe_info(id: &str, source: ygg_ipc::ProbeSource, job: Option<ygg_core::schedule::SystemJob>, problem: Option<&str>) -> ygg_ipc::ProbeInfo {
        let yours = source == ygg_ipc::ProbeSource::Yours;
        ygg_ipc::ProbeInfo {
            id: id.into(),
            name: id.into(),
            about: "What it's for.".into(),
            source,
            job,
            on_runs: id == "abom",
            every_secs: yours.then_some(900),
            timeout_secs: yours.then_some(20),
            interpreter: "sh".into(),
            problem: problem.map(Into::into),
            schedule: Default::default(),
            last_round: None,
            extension: None,
            extension_hosts: false,
            settings_only: false,
        }
    }

    #[test]
    fn every_role_sees_the_probes_and_can_read_a_script() {
        use ygg_core::schedule::SystemJob;
        use ygg_ipc::ProbeSource::{BuiltIn, Yours};
        for role in [ygg_core::device::Role::Viewer, ygg_core::device::Role::Operator, ygg_core::device::Role::Admin] {
            let (tx, rx) = mpsc::channel();
            let mut s = init();
            s.error = None;
            s.loaded = true;
            s.cmd = Some(tx);
            s.page = Page::Playbooks;
            s.me = (Some("laptop".into()), role);
            s.probes = vec![
                probe_info("health", BuiltIn, Some(SystemJob::Health), None),
                probe_info("abom", BuiltIn, Some(SystemJob::Vulns), None),
                probe_info("broken", Yours, None, Some("syntax error: unexpected `then`")),
                probe_info("disk-temp", Yours, None, None),
            ];
            let mut rt = Runtime::new(s, view, (1320.0, 900.0), Env { system_dark: true, scale: 1.0 });
            rt.frame(0.0);
            for key in ["probes", "probe-health", "probe-abom", "probe-abom-runs", "probe-disk-temp", "probe-broken", "probe-broken-problem"] {
                assert!(rt.find(key).is_some(), "{role:?}: no {key}");
            }
            assert!(rt.find("probe-disk-temp-problem").is_none(), "a working probe has no problem line");

            click(&mut rt, "probe-health");
            assert!(rx.try_iter().any(|c| matches!(c, Cmd::OpenProbe(ref id) if id == "health")), "opening a probe asks for its script");
            rt.update(|s, _| {
                let info = s.probes[0].clone();
                s.apply(Msg::ProbeOpened(Ok(ygg_ipc::ProbeDetail { info, script: "cat /proc/uptime".into(), readings: vec![] })));
            });
            settle(&mut rt);
            assert!(rt.find("probe-script").is_some(), "{role:?}: the script shows");
            click(&mut rt, "probe-health");
            settle(&mut rt);
            assert!(rt.find("probe-script").is_none(), "opening it again closes it");
        }
    }

    #[test]
    fn an_extensions_probes_and_playbooks_are_marked_with_its_name_and_read_only() {
        let (tx, _rx) = mpsc::channel();
        let mut s = init();
        s.error = None;
        s.loaded = true;
        s.cmd = Some(tx);
        s.page = Page::Playbooks;
        s.me = (Some("laptop".into()), ygg_core::device::Role::Admin);
        let mut players = probe_info("game/players", ygg_ipc::ProbeSource::Extension, None, None);
        players.extension = Some("Test game".into());
        s.probes = vec![players];
        let say = "/ext/game/playbooks/say.yaml";
        s.playbooks = vec![PlaybookInfo {
            path: say.into(),
            title: Some("Say something".into()),
            fields: vec![],
            asks_password: false,
            vars_help: vec![],
            builtin: true,
            extension: Some("Test game".into()),
            reboots: false,
            runs: vec![],
        }];
        s.refilter();
        let mut rt = Runtime::new(s, view, (1320.0, 900.0), Env { system_dark: true, scale: 1.0 });
        rt.frame(0.0);
        let t = texts(&rt);
        assert!(t.iter().any(|t| t.starts_with("From the Test game extension.")), "{t:?}");
        assert!(t.iter().any(|t| t == "say.yaml (Test game extension)"), "{t:?}");

        // Its probe can be checked now, but not edited or deleted here.
        click(&mut rt, "probe-game/players");
        rt.update(|s, _| {
            let info = s.probes[0].clone();
            s.apply(Msg::ProbeOpened(Ok(ygg_ipc::ProbeDetail { info, script: "echo '{}'".into(), readings: vec![] })));
        });
        settle(&mut rt);
        assert!(rt.find("probe-script").is_some() && rt.find("probe-check").is_some());
        assert!(rt.find("probe-edit").is_none() && rt.find("probe-delete").is_none(), "an extension's probe is read-only");

        // Its playbook runs, and can't be deleted.
        rt.update(|s, _| s.playbooks_table.select(say));
        settle(&mut rt);
        assert!(rt.find("run").is_some());
        assert!(rt.find("playbook-delete").is_none(), "an extension's playbook is read-only");
    }

    fn game_info(icon: Option<&str>) -> ygg_ipc::ExtensionInfo {
        ygg_ipc::ExtensionInfo {
            id: "game".into(),
            name: "Test game".into(),
            version: "0.1.0".into(),
            author: "Someone".into(),
            about: "A made-up game server.".into(),
            icon: icon.map(Into::into),
            problem: None,
        }
    }

    /// A made-up extension's page: on nas, 3 of 10 players online (with
    /// broadcasting on) and its tick probe failing; nothing read on web yet.
    fn game_page() -> ygg_ipc::ExtensionPage {
        use ygg_core::extension::{Manifest, Setting, Tile, Widget};
        let (nas, web): (IpAddr, IpAddr) = ("192.0.2.10".parse().unwrap(), "192.0.2.11".parse().unwrap());
        let setting = |name: &str, label: &str, required: bool, choices: &[&str], suggest: Option<&str>| Setting {
            name: name.into(),
            label: label.into(),
            help: String::new(),
            required,
            choices: choices.iter().map(|c| c.to_string()).collect(),
            suggest: suggest.map(Into::into),
        };
        let manifest = Manifest {
            yggdrasil_extension: 1,
            id: "game".into(),
            name: "Test game".into(),
            version: "0.1.0".into(),
            author: "Someone".into(),
            about: "A made-up game server.".into(),
            icon: "icon.svg".into(),
            hosts: Default::default(),
            settings: vec![setting("greeting", "Greeting", true, &[], Some("find.greeting")), setting("mode", "Mode", false, &["quiet", "loud"], None)],
            page: vec![
                Widget::Tiles(vec![
                    Tile { label: "Players online".into(), value: "players.online".into(), of: Some("players.max".into()) },
                    Tile { label: "Tick time".into(), value: "tick.ms".into(), of: None },
                ]),
                Widget::Notice { when: "players.broadcast".into(), text: "Ops see every command in chat.".into() },
                Widget::Details { probe: "players".into(), values: vec!["names".into()] },
            ],
            actions: vec![],
        };
        let reading = |probe: &str, values: Option<serde_json::Value>, error: Option<&str>| ygg_core::probe::Reading {
            probe: format!("game/{probe}"),
            ip: nas,
            at: ygg_core::health::now_unix() - 120,
            took_ms: 40,
            values: values.map(|v| v.as_object().unwrap().clone()),
            error: error.map(Into::into),
        };
        ygg_ipc::ExtensionPage {
            info: game_info(None),
            manifest,
            settings: ygg_core::extension::ExtensionSettings { hosts: [nas, web].into(), ..Default::default() },
            readings: vec![
                reading("players", Some(serde_json::json!({"online": 3, "max": 10, "broadcast": true, "names": ["alex", "<b>sam</b>"]})), None),
                reading("tick", None, Some("connection refused")),
            ],
            charts: vec![],
        }
    }

    /// The made-up extension's page open, for someone with `role`.
    fn game_state(role: ygg_core::device::Role) -> (State, mpsc::Receiver<Cmd>) {
        let (tx, rx) = mpsc::channel();
        let mut s = init();
        s.error = None;
        s.loaded = true;
        s.cmd = Some(tx);
        s.me = (Some("laptop".into()), role);
        let mut nas = Host::new("192.0.2.10".parse().unwrap());
        nas.name = Some("nas".into());
        nas.groups.insert("lan".into());
        let mut web = Host::new("192.0.2.11".parse().unwrap());
        web.name = Some("web".into());
        s.hosts = vec![nas, web];
        let page = game_page();
        s.extensions = vec![page.info.clone()];
        s.extension_pages = vec![page];
        extensions::open(&mut s, "game");
        (s, rx)
    }

    #[test]
    fn extensions_are_in_the_sidebar_below_a_line_in_name_order() {
        let (mut s, _rx) = game_state(ygg_core::device::Role::Viewer);
        s.page = Page::Overview;
        let icon = r#"<g fill="none" stroke="currentColor"><circle cx="8" cy="8" r="5"/></g>"#;
        let mut zoo = game_info(Some(icon));
        (zoo.id, zoo.name) = ("zoo".into(), "Animal zoo".into());
        let mut broken = game_info(None);
        (broken.id, broken.name, broken.problem) = ("broken".into(), "Broken".into(), Some("its manifest's name is empty".into()));
        s.extensions = vec![broken, game_info(None), zoo.clone()];
        // Its own icon, made once; the plain one when it has none.
        let own = extensions::glyph(&zoo);
        assert_eq!(own.body, icon);
        assert!(std::ptr::eq(own, extensions::glyph(&zoo)), "made once");
        assert!(std::ptr::eq(extensions::glyph(&game_info(None)), &extensions::PLAIN));

        let mut rt = Runtime::new(s, view, (1320.0, 900.0), Env { system_dark: true, scale: 1.0 });
        rt.frame(0.0);
        let y = |rt: &Runtime<State>, key: &str| rt.find(key).unwrap_or_else(|| panic!("no element `{key}`")).1;
        assert!(rt.find("nav-ext-broken").is_none(), "a broken one gets no page");
        assert!(y(&rt, "nav-Security") < y(&rt, "nav-extensions"), "after the built-in pages, below a line");
        assert!(y(&rt, "nav-extensions") < y(&rt, "nav-ext-zoo") && y(&rt, "nav-ext-zoo") < y(&rt, "nav-ext-game"), "in name order");
        click(&mut rt, "nav-ext-game");
        assert!(rt.state.page == Page::Extension && rt.state.extension_open.as_deref() == Some("game"));
        assert!(texts(&rt).iter().any(|t| t == "Test game"), "its name is the page's title");
    }

    #[test]
    fn an_extensions_actions_open_their_playbooks_run_forms_for_the_roles_they_name() {
        use ygg_core::device::Role;
        use ygg_core::extension::Action;
        let field = |name: &str, label: &str| ygg_ipc::PlaybookField {
            name: name.into(),
            label: label.into(),
            help: String::new(),
            kind: String::new(),
            required: true,
            choices: vec![],
            show_if: None,
        };
        let playbook = |file: &str, title: &str, fields| PlaybookInfo {
            path: format!("/ext/game/playbooks/{file}").into(),
            title: Some(title.into()),
            fields,
            asks_password: false,
            vars_help: vec![],
            builtin: true,
            extension: Some("Test game".into()),
            reboots: false,
            runs: vec![],
        };
        let with_actions = |role| {
            let (mut s, rx) = game_state(role);
            s.extension_pages[0].manifest.actions = vec![
                Action { label: "Say".into(), playbook: "say.yaml".into(), role: Role::Operator },
                Action { label: "Console".into(), playbook: "console.yaml".into(), role: Role::Admin },
            ];
            s.playbooks = vec![playbook("say.yaml", "Say something", vec![field("message", "Message")]), playbook("console.yaml", "Console", vec![field("command", "Command")])];
            let mut rt = Runtime::new(s, view, (1320.0, 900.0), Env { system_dark: true, scale: 1.0 });
            rt.frame(0.0);
            (rt, rx)
        };
        // Viewers get no buttons, operators those for operators, admins all.
        for (role, say, console) in [(Role::Viewer, false, false), (Role::Operator, true, false), (Role::Admin, true, true)] {
            let (rt, _rx) = with_actions(role);
            assert_eq!((rt.find("extension-action-0").is_some(), rt.find("extension-action-1").is_some()), (say, console), "{role:?}");
        }

        // A button opens its playbook's run form, for the host the page shows.
        let (mut rt, rx) = with_actions(Role::Operator);
        click(&mut rt, "extension-action-0");
        settle(&mut rt);
        assert!(texts(&rt).iter().any(|t| t == "Say"), "titled by the action");
        assert_eq!(rt.state.form.limit.text, "192.0.2.10");
        click(&mut rt, "run-dialog-run");
        settle(&mut rt);
        assert!(texts(&rt).iter().any(|t| t == "Message is needed to run this."), "{:?}", texts(&rt));
        type_into(&mut rt, "field-message", "hello");
        click(&mut rt, "run-dialog-run");
        settle(&mut rt);
        let start = rx.try_iter().find_map(|c| if let Cmd::Start(start) = c { Some(start) } else { None }).expect("a run");
        assert!(matches!(&start.kind, RunKind::Playbook { path } if path == std::path::Path::new("/ext/game/playbooks/say.yaml")), "{:?}", start.kind);
        assert_eq!((start.options.limit.as_deref(), start.options.extra_vars.as_slice()), (Some("192.0.2.10"), [r#"{"message":{"__ansible_unsafe":"hello"}}"#.to_owned()].as_slice()));
        assert!(rt.state.run_dialog.is_none(), "the form closes once the run is asked for");

        // Elsewhere too, an admin's action is for admins: no Run on the Playbooks page.
        rt.update(|s, _| {
            s.page = Page::Playbooks;
            s.refilter();
            s.playbooks_table.select("/ext/game/playbooks/console.yaml");
        });
        settle(&mut rt);
        assert!(rt.find("run").is_none(), "an operator can't run Console");
        assert!(texts(&rt).iter().any(|t| t == "Running this playbook needs an admin: it's an admin's action on the Test game page."), "{:?}", texts(&rt));
        rt.update(|s, _| s.playbooks_table.select("/ext/game/playbooks/say.yaml"));
        settle(&mut rt);
        assert!(rt.find("run").is_some(), "but can run Say");
        // Nor can they retry a run of it.
        for (file, retry) in [("console.yaml", false), ("say.yaml", true)] {
            rt.update(|s, _| {
                let mut r = run(7, RunKind::Playbook { path: format!("/ext/game/playbooks/{file}").into() }, Some("192.0.2.10"), RunStatus::Failed);
                r.hosts.insert("192.0.2.10".into(), ygg_core::run::HostRecap { failed: 1, ..Default::default() });
                s.runs = vec![r];
                s.refilter();
                s.selected_run = Some(7);
                s.page = Page::Runs;
            });
            settle(&mut rt);
            assert_eq!(rt.find("retry-run").is_some(), retry, "{file}");
        }

        // Its playbooks can be picked in a schedule.
        rt.update(|s, _| {
            s.me.1 = Role::Admin;
            s.page = Page::Schedules;
        });
        settle(&mut rt);
        click(&mut rt, "new-schedule");
        settle(&mut rt);
        assert!(rt.find("step-say").is_some() && rt.find("step-console").is_some());
    }

    #[test]
    fn an_extension_page_shows_tables_and_charts_of_its_readings() {
        use ygg_core::extension::{Column, Widget};
        let (mut s, _rx) = game_state(ygg_core::device::Role::Viewer);
        let page = &mut s.extension_pages[0];
        let column = |label: &str, key: &str| Column { label: label.into(), key: key.into() };
        page.manifest.page.extend([
            Widget::Table { label: "Who's online".into(), rows: "players.list".into(), columns: vec![column("Player", "name"), column("Ping", "ping")] },
            Widget::Table { label: "Everything".into(), rows: "players.list".into(), columns: vec![] },
            Widget::Table { label: "Names".into(), rows: "players.names".into(), columns: vec![] },
            Widget::Table { label: "Banned".into(), rows: "players.banned".into(), columns: vec![] },
            Widget::Chart { label: "Players this week".into(), value: "players.online".into(), days: 7 },
        ]);
        let values = page.readings[0].values.as_mut().unwrap();
        values.insert("list".into(), serde_json::json!([{"name": "alex", "ping": 24}, {"name": "<b>sam</b>", "world": "nether"}]));
        values.insert("banned".into(), serde_json::json!([]));
        let (nas, hour): (IpAddr, u64) = ("192.0.2.10".parse().unwrap(), ygg_core::health::now_unix() / 3600 * 3600);
        let points = vec![(hour - 5 * 3600, 2.0), (hour - 4 * 3600, 4.0), (hour - 3600, 2.5)];
        page.charts.push(ygg_ipc::ChartLine { value: "players.online".into(), days: 7, ip: nas, step: 3600, points });
        let mut rt = Runtime::new(s, view, (1320.0, 2400.0), Env { system_dark: true, scale: 1.0 });
        rt.frame(0.0);
        let inside = |rt: &Runtime<State>, key: &str| -> Vec<String> {
            rt.elements().into_iter().filter(|e| e.path.split('/').any(|p| p == key)).filter_map(|e| e.text).collect()
        };

        // The rows, with the columns it names: plain text, and a dash for what a row lacks.
        assert_eq!(inside(&rt, "extension-table-3"), ["Who's online", "Player", "Ping", "alex", "24", "<b>sam</b>", "—"]);
        // None named: a column for each key.
        assert_eq!(inside(&rt, "extension-table-4"), ["Everything", "name", "ping", "world", "alex", "24", "—", "<b>sam</b>", "—", "nether"]);
        // A list of plain values: one column, under the table's own title.
        assert_eq!(inside(&rt, "extension-table-5"), ["Names", "alex", "<b>sam</b>"]);
        // An empty list says so.
        assert_eq!(inside(&rt, "extension-table-6"), ["Banned", "None."]);

        // The chart: its latest hour beside its title, over the last 7 days.
        let chart = inside(&rt, "extension-chart-7");
        assert_eq!(chart[..2], ["Players this week", "2.5"], "{chart:?}");
        assert!(chart.iter().any(|t| t == "7 days ago") && chart.iter().any(|t| t == "0 to 10"), "{chart:?}");
        let helps: Vec<String> = rt.elements().into_iter().filter_map(|e| e.help).collect();
        assert!(helps.iter().any(|h| h == "Players this week, hourly over 7 days (0 to 10)"), "{helps:?}");

        // Its other host has no line yet; a failed reading says so in its tables.
        rt.update(|s, _| {
            s.extension_host = Some("192.0.2.11".parse().unwrap());
            s.extension_pages[0].readings[0] = ygg_core::probe::Reading { ip: "192.0.2.11".parse().unwrap(), values: None, error: Some("not answering".into()), ..s.extension_pages[0].readings[0].clone() };
        });
        settle(&mut rt);
        assert_eq!(inside(&rt, "extension-table-3"), ["Who's online", "Failed."]);
        assert_eq!(inside(&rt, "extension-chart-7")[..2], ["Players this week", "—"]);
    }

    #[test]
    fn an_extension_page_shows_its_latest_readings_as_plain_text() {
        let (s, _rx) = game_state(ygg_core::device::Role::Viewer);
        let mut rt = Runtime::new(s, view, (1320.0, 900.0), Env { system_dark: true, scale: 1.0 });
        rt.frame(0.0);
        let t = texts(&rt);
        for want in ["A made-up game server.", "3 of 10", "Players online", "Failed", "Tick time", "Ops see every command in chat.", "alex, <b>sam</b>"] {
            assert!(t.iter().any(|t| t == want), "{want}: {t:?}");
        }
        assert!(t.iter().any(|t| t == "tick couldn't read nas 2 minutes ago: connection refused"), "a failed reading says why: {t:?}");
        assert!(rt.find("extension-settings").is_none(), "only admins get Settings");

        // A notice shows only while its value says so.
        rt.update(|s, _| {
            let values = s.extension_pages[0].readings[0].values.as_mut().unwrap();
            values.insert("broadcast".into(), serde_json::json!(false));
        });
        settle(&mut rt);
        let t = texts(&rt);
        assert!(t.iter().any(|t| t == "3 of 10") && !t.iter().any(|t| t == "Ops see every command in chat."), "{t:?}");

        // Its other host, picked from the list: nothing read there yet.
        click(&mut rt, "extension-host-pick-trigger");
        settle(&mut rt);
        assert!(rt.state.extension_host_open);
        click(&mut rt, "option1");
        settle(&mut rt);
        assert_eq!(rt.state.extension_host, Some("192.0.2.11".parse().unwrap()));
        let t = texts(&rt);
        assert!(t.iter().any(|t| t == "Nothing read from web yet."), "{t:?}");
        assert!(!t.iter().any(|t| t == "3 of 10" || t == "Failed"), "{t:?}");

        // No hosts at all: who picks them.
        rt.update(|s, _| {
            s.extension_pages[0].settings = Default::default();
            s.extension_pages[0].readings.clear();
        });
        settle(&mut rt);
        assert!(texts(&rt).iter().any(|t| t == "No hosts yet: an admin picks the hosts it reads in Settings."));
    }

    #[test]
    fn admins_set_an_extensions_hosts_and_settings_with_suggestions() {
        use ygg_core::device::Role;
        for role in [Role::Viewer, Role::Operator] {
            let (s, _rx) = game_state(role);
            let mut rt = Runtime::new(s, view, (1320.0, 900.0), Env { system_dark: true, scale: 1.0 });
            rt.frame(0.0);
            assert!(rt.find("extension-settings").is_none(), "{role:?}: only admins change its settings");
        }
        let (mut s, rx) = game_state(Role::Admin);
        let nas: IpAddr = "192.0.2.10".parse().unwrap();
        s.extension_pages[0].settings =
            ygg_core::extension::ExtensionSettings { hosts: [nas].into(), groups: Default::default(), values: [("greeting".to_owned(), "hi".to_owned())].into() };
        let mut rt = Runtime::new(s, view, (1320.0, 900.0), Env { system_dark: true, scale: 1.0 });
        rt.frame(0.0);
        click(&mut rt, "extension-settings");
        settle(&mut rt);
        // Opening it asks its probes, on its hosts.
        let asked = rx.try_iter().find_map(|c| if let Cmd::ExtensionSuggestions { id, hosts } = c { Some((id, hosts)) } else { None });
        assert_eq!(asked, Some(("game".to_owned(), vec![nas])));
        assert!(texts(&rt).iter().any(|t| t == "Asking its probes for suggestions…"));
        rt.update(|s, _| {
            s.apply(Msg::ExtensionSuggested(
                "game".into(),
                Ok(ygg_ipc::Suggestions {
                    hosts: vec![ygg_ipc::HostSuggestion { ip: "192.0.2.11".parse().unwrap(), why: "port 25575 is listening (java)".into() }],
                    values: vec![ygg_ipc::ValueSuggestion { setting: "greeting".into(), ip: nas, value: "hello".into() }],
                    problems: vec![],
                }),
            ))
        });
        settle(&mut rt);
        let t = texts(&rt);
        assert!(t.iter().any(|t| t == "Suggested: port 25575 is listening (java)"), "{t:?}");
        assert!(t.iter().any(|t| t == "hello (on nas)"), "{t:?}");
        click(&mut rt, "ext-suggest-greeting-0");
        click(&mut rt, "ext-host-192.0.2.11");
        // Not set, quiet, loud.
        click(&mut rt, "ext-setting-mode/items/item2");
        click(&mut rt, "ext-settings-save");
        let saved = rx.try_iter().find_map(|c| if let Cmd::SaveExtensionSettings { id, settings } = c { Some((id, settings)) } else { None });
        let (id, settings) = saved.expect("Save sends them");
        assert_eq!(id, "game");
        assert_eq!(settings.hosts.iter().map(|ip| ip.to_string()).collect::<Vec<_>>(), ["192.0.2.10", "192.0.2.11"]);
        assert_eq!(settings.values, [("greeting".to_owned(), "hello".to_owned()), ("mode".to_owned(), "loud".to_owned())].into());
        // The service's answer: refused (it says why), then saved (it closes).
        rt.update(|s, _| s.apply(Msg::ExtensionSettingsSaved(Err("Greeting needs a value".into()))));
        settle(&mut rt);
        assert!(texts(&rt).iter().any(|t| t == "Greeting needs a value"));
        rt.update(|s, _| s.apply(Msg::ExtensionSettingsSaved(Ok(()))));
        settle(&mut rt);
        assert!(rt.state.extension_settings.is_none());

        // A required setting left empty isn't sent.
        click(&mut rt, "extension-settings");
        settle(&mut rt);
        rt.update(|s, _| {
            s.extension_settings.as_mut().unwrap().values.insert("greeting".into(), TextEdit::new("  "));
        });
        settle(&mut rt);
        click(&mut rt, "ext-settings-save");
        assert!(texts(&rt).iter().any(|t| t == "Greeting needs a value."));
        assert!(!rx.try_iter().any(|c| matches!(c, Cmd::SaveExtensionSettings { .. })));
    }

    #[test]
    fn admins_pick_a_probes_hosts_on_the_schedules_page() {
        use ygg_core::device::Role;
        use ygg_ipc::ProbeSource::{BuiltIn, Yours};
        for role in [Role::Viewer, Role::Operator, Role::Admin] {
            let (tx, rx) = mpsc::channel();
            let mut s = init();
            s.error = None;
            s.loaded = true;
            s.cmd = Some(tx);
            s.page = Page::Schedules;
            s.me = (Some("laptop".into()), role);
            let mut nas = Host::new("192.0.2.10".parse().unwrap());
            nas.name = Some("nas".into());
            nas.groups.insert("lan".into());
            s.hosts = vec![nas, Host::new("192.0.2.11".parse().unwrap())];
            s.probes = vec![probe_info("health", BuiltIn, Some(ygg_core::schedule::SystemJob::Health), None), probe_info("disk-temp", Yours, None, None)];
            let mut rt = Runtime::new(s, view, (1320.0, 900.0), Env { system_dark: true, scale: 1.0 });
            rt.frame(0.0);
            assert!(rt.find("probe-schedule-disk-temp").is_some(), "{role:?}: every role sees where it runs");
            assert!(rt.find("probe-schedule-health").is_none(), "a built-in's timing is under Built in");
            if role != Role::Admin {
                assert!(rt.find("probe-hosts-disk-temp").is_none(), "{role:?}: only admins pick hosts");
                continue;
            }
            click(&mut rt, "probe-hosts-disk-temp");
            settle(&mut rt);
            click(&mut rt, "probe-group-lan");
            click(&mut rt, "probe-host-192.0.2.11");
            click(&mut rt, "probe-hosts-save");
            let saved = rx.try_iter().find_map(|c| if let Cmd::SaveProbeSchedule(id, schedule) = c { Some((id, schedule)) } else { None });
            let (id, schedule) = saved.expect("Save sends where it runs");
            assert_eq!(id, "disk-temp");
            assert_eq!(schedule.groups.into_iter().collect::<Vec<_>>(), ["lan"]);
            assert_eq!(schedule.hosts.into_iter().map(|ip| ip.to_string()).collect::<Vec<_>>(), ["192.0.2.11"]);
        }
    }

    #[test]
    fn an_extensions_probe_stays_on_its_hosts_until_given_its_own() {
        let (tx, rx) = mpsc::channel();
        let mut s = init();
        s.error = None;
        s.loaded = true;
        s.cmd = Some(tx);
        s.page = Page::Schedules;
        s.me = (Some("laptop".into()), ygg_core::device::Role::Admin);
        let mut nas = Host::new("192.0.2.10".parse().unwrap());
        nas.name = Some("nas".into());
        s.hosts = vec![nas];
        // On the extension's hosts (the service fills them in), and one only its Settings runs.
        let mut players = probe_info("game/players", ygg_ipc::ProbeSource::Extension, None, None);
        players.extension = Some("Test game".into());
        players.extension_hosts = true;
        players.schedule.hosts.insert("192.0.2.10".parse().unwrap());
        let mut find = probe_info("game/find", ygg_ipc::ProbeSource::Extension, None, None);
        find.extension = Some("Test game".into());
        find.settings_only = true;
        s.probes = vec![players, find];
        let mut rt = Runtime::new(s, view, (1320.0, 900.0), Env { system_dark: true, scale: 1.0 });
        rt.frame(0.0);
        let t = texts(&rt);
        assert!(t.iter().any(|t| t == "On the Test game extension's hosts: nas (192.0.2.10)."), "{t:?}");
        assert!(t.iter().any(|t| t == "It runs only when Settings opens on the Test game page, to suggest values."), "{t:?}");
        assert!(rt.find("probe-onoff-game/find").is_none() && rt.find("probe-hosts-game/find").is_none(), "nothing to set for it");

        // Off keeps it on the extension's hosts, not on a copy of them.
        click(&mut rt, "probe-onoff-game/players");
        let saved = rx.try_iter().find_map(|c| if let Cmd::SaveProbeSchedule(_, schedule) = c { Some(schedule) } else { None });
        assert!(saved.is_some_and(|s| s.off && s.hosts.is_empty() && s.groups.is_empty()));
        // Its own hosts start empty, and the dialog says what that means.
        click(&mut rt, "probe-hosts-game/players");
        settle(&mut rt);
        assert!(rt.state.probe_hosts_form.as_ref().is_some_and(|f| f.hosts.is_empty() && f.groups.is_empty()));
        assert!(rt.find("probe-hosts-extension").is_some());
    }

    #[test]
    fn admins_set_how_often_a_probe_runs_and_turn_it_off() {
        let (tx, rx) = mpsc::channel();
        let mut s = init();
        s.error = None;
        s.loaded = true;
        s.cmd = Some(tx);
        s.page = Page::Schedules;
        s.me = (Some("laptop".into()), ygg_core::device::Role::Admin);
        s.hosts = vec![Host::new("192.0.2.10".parse().unwrap())];
        let mut probe = probe_info("disk-temp", ygg_ipc::ProbeSource::Yours, None, None);
        probe.schedule.hosts.insert("192.0.2.10".parse().unwrap());
        s.probes = vec![probe];
        let mut rt = Runtime::new(s, view, (1320.0, 900.0), Env { system_dark: true, scale: 1.0 });
        rt.frame(0.0);
        let saved = |rx: &mpsc::Receiver<Cmd>| rx.try_iter().find_map(|c| if let Cmd::SaveProbeSchedule(_, schedule) = c { Some(schedule) } else { None });

        click(&mut rt, "probe-onoff-disk-temp");
        assert!(saved(&rx).is_some_and(|s| s.off && s.hosts.len() == 1), "the switch turns it off and keeps its hosts");

        click(&mut rt, "probe-hosts-disk-temp");
        settle(&mut rt);
        rt.update(|s, _| s.probe_hosts_form.as_mut().unwrap().every = TextEdit::new("30s"));
        settle(&mut rt);
        assert!(rt.find("probe-every-error").is_some(), "30 seconds is too often");
        click(&mut rt, "probe-hosts-save");
        assert!(saved(&rx).is_none(), "nothing saved while it's wrong");
        rt.update(|s, _| s.probe_hosts_form.as_mut().unwrap().every = TextEdit::new("5m"));
        settle(&mut rt);
        click(&mut rt, "probe-hosts-save");
        assert_eq!(saved(&rx).map(|s| s.every_secs), Some(Some(300)));
    }

    #[test]
    fn admins_write_edit_and_delete_probes_in_the_window() {
        use ygg_core::device::Role;
        for role in [Role::Viewer, Role::Operator, Role::Admin] {
            let (tx, rx) = mpsc::channel();
            let mut s = init();
            s.error = None;
            s.loaded = true;
            s.cmd = Some(tx);
            s.page = Page::Playbooks;
            s.me = (Some("laptop".into()), role);
            s.probes = vec![probe_info("disk-temp", ygg_ipc::ProbeSource::Yours, None, None)];
            let mut rt = Runtime::new(s, view, (1320.0, 900.0), Env { system_dark: true, scale: 1.0 });
            rt.frame(0.0);
            click(&mut rt, "probe-disk-temp");
            rt.update(|s, _| {
                let info = s.probes[0].clone();
                s.apply(Msg::ProbeOpened(Ok(ygg_ipc::ProbeDetail { info, script: "#!/bin/sh\necho '{}'\n".into(), readings: vec![] })));
            });
            settle(&mut rt);
            if role != Role::Admin {
                for key in ["probe-new", "probe-edit", "probe-delete"] {
                    assert!(rt.find(key).is_none(), "{role:?}: {key}");
                }
                continue;
            }

            // A new one: its name and its script; what the check finds stays in view.
            click(&mut rt, "probe-new");
            settle(&mut rt);
            rt.update(|s, _| {
                let e = s.probe_editor.as_mut().expect("the editor is open");
                e.name = TextEdit::new("uptime");
            });
            settle(&mut rt);
            click(&mut rt, "probe-editor-save");
            let sent = rx.try_iter().find_map(|c| if let Cmd::SaveProbe { id, create, .. } = c { Some((id, create)) } else { None });
            assert_eq!(sent, Some(("uptime".into(), true)));
            rt.update(|s, _| s.apply(Msg::ProbeSaved(Ok(vec!["syntax error: unexpected `then`".into()]))));
            settle(&mut rt);
            assert!(rt.find("probe-editor-problems").is_some(), "the check's problems show, and nothing closes");
            rt.update(|s, _| s.apply(Msg::ProbeSaved(Ok(vec![]))));
            settle(&mut rt);
            assert!(rt.state.probe_editor.is_none(), "saved: the editor closes");

            // Editing the open one starts from its script.
            click(&mut rt, "probe-edit");
            settle(&mut rt);
            assert_eq!(rt.state.probe_editor.as_ref().map(|e| e.text.text.clone()), Some("#!/bin/sh\necho '{}'\n".into()));
            click(&mut rt, "probe-editor-save");
            let sent = rx.try_iter().find_map(|c| if let Cmd::SaveProbe { id, create, .. } = c { Some((id, create)) } else { None });
            assert_eq!(sent, Some(("disk-temp".into(), false)));
            rt.update(|s, _| s.apply(Msg::ProbeSaved(Ok(vec![]))));
            settle(&mut rt);

            // Deleting asks first.
            click(&mut rt, "probe-delete");
            settle(&mut rt);
            assert!(rx.try_iter().all(|c| !matches!(c, Cmd::DeleteProbe(_))), "not before it's confirmed");
            click(&mut rt, "probe-delete-confirm");
            assert!(rx.try_iter().any(|c| matches!(c, Cmd::DeleteProbe(ref id) if id == "disk-temp")));
        }
    }

    #[test]
    fn a_probes_row_says_how_its_last_round_went() {
        let mut s = init();
        s.error = None;
        s.loaded = true;
        s.page = Page::Playbooks;
        let mut probe = probe_info("disk-temp", ygg_ipc::ProbeSource::Yours, None, None);
        probe.last_round = Some(ygg_core::probe::LastRound { at: 1, answered: 12, of: 13 });
        s.probes = vec![probe, probe_info("new", ygg_ipc::ProbeSource::Yours, None, None)];
        let mut rt = Runtime::new(s, view, (1320.0, 900.0), Env { system_dark: true, scale: 1.0 });
        rt.frame(0.0);
        assert!(rt.find("probe-disk-temp-last").is_some());
        assert!(rt.find("probe-new-last").is_some(), "\"No rounds yet\" for one that hasn't run");
    }

    #[test]
    fn an_open_probe_shows_its_readings_and_operators_check_it_now() {
        use ygg_core::device::Role;
        use ygg_core::probe::Reading;
        let reading = |ip: &str, values: Option<&str>, error: Option<&str>| Reading {
            probe: "disk-temp".into(),
            ip: ip.parse().unwrap(),
            at: 1,
            took_ms: 40,
            values: values.map(|v| serde_json::from_str(v).unwrap()),
            error: error.map(Into::into),
        };
        for role in [Role::Viewer, Role::Operator, Role::Admin] {
            let (tx, rx) = mpsc::channel();
            let mut s = init();
            s.error = None;
            s.loaded = true;
            s.cmd = Some(tx);
            s.page = Page::Playbooks;
            s.me = (Some("laptop".into()), role);
            s.probes = vec![probe_info("disk-temp", ygg_ipc::ProbeSource::Yours, None, None)];
            let mut rt = Runtime::new(s, view, (1320.0, 900.0), Env { system_dark: true, scale: 1.0 });
            rt.frame(0.0);
            click(&mut rt, "probe-disk-temp");
            rt.update(|s, _| {
                let info = s.probes[0].clone();
                let readings = vec![reading("192.0.2.10", Some(r#"{"sda": 31}"#), None), reading("192.0.2.11", None, Some("exited with 1"))];
                s.apply(Msg::ProbeOpened(Ok(ygg_ipc::ProbeDetail { info, script: "smartctl".into(), readings })));
            });
            settle(&mut rt);
            assert!(rt.find("reading-192.0.2.10").is_some() && rt.find("reading-192.0.2.11").is_some(), "{role:?}: each host's reading");
            if role == Role::Viewer {
                assert!(rt.find("probe-check").is_none(), "viewers don't run probes");
                continue;
            }
            click(&mut rt, "probe-check");
            assert!(rx.try_iter().any(|c| matches!(c, Cmd::CheckProbe(ref id) if id == "disk-temp")), "Check now asks the service");
            rt.update(|s, _| s.apply(Msg::ProbeChecked("disk-temp".into(), Ok(vec![reading("192.0.2.10", Some(r#"{"sda": 35}"#), None)]))));
            settle(&mut rt);
            let shown = rt.state.probe_script.as_ref().and_then(|r| r.as_ref().ok()).map(|p| p.readings.clone()).unwrap_or_default();
            assert_eq!(shown.len(), 1, "the new round's readings take the earlier ones' place");
            assert!(rt.find("reading-192.0.2.11").is_none());
        }
    }

    #[test]
    fn playbook_editor_checks_before_saving_and_can_force() {
        let (tx, rx) = mpsc::channel();
        let mut s = init();
        s.error = None;
        s.loaded = true;
        s.cmd = Some(tx);
        s.page = Page::Playbooks;
        s.playbooks = vec![PlaybookInfo { path: "/pb/check-for-updates.yaml".into(), title: None, fields: vec![], asks_password: false, vars_help: vec![], builtin: false, extension: None, reboots: false, runs: vec![] }];
        s.refilter();
        s.playbooks_table.select("/pb/check-for-updates.yaml");
        let mut rt = Runtime::new(s, view, (1320.0, 900.0), Env { system_dark: true, scale: 1.0 });
        rt.frame(0.0);

        click(&mut rt, "playbook-edit");
        let opened = rx.try_iter().any(|c| matches!(c, Cmd::OpenPlaybook(ref p) if p.ends_with("check-for-updates.yaml")));
        assert!(opened, "Edit asks the service for the file");
        rt.update(|s, _| s.apply(Msg::PlaybookOpened("/pb/check-for-updates.yaml".into(), "- hosts: all\n".into())));
        settle(&mut rt);
        click(&mut rt, "playbook-save");
        assert!(rx.try_iter().all(|c| !matches!(c, Cmd::SavePlaybook { .. })), "nothing changed: nothing to save");

        rt.update(|s, _| s.playbook_editor.as_mut().unwrap().text = TextEdit::new("- hosts: all\n  tasks: [\n"));
        settle(&mut rt);
        click(&mut rt, "playbook-save");
        let sent = rx.try_iter().find_map(|c| if let Cmd::SavePlaybook { force, .. } = c { Some(force) } else { None });
        assert_eq!(sent, Some(false), "Save checks first");

        // The check fails: nothing saved; the problem shows with Save anyway.
        rt.update(|s, _| s.apply(Msg::PlaybookSaved { saved: false, problems: vec!["ERROR! bad YAML".into()] }));
        settle(&mut rt);
        assert!(texts(&rt).iter().any(|t| t == "ERROR! bad YAML"));
        click(&mut rt, "playbook-force");
        let sent = rx.try_iter().find_map(|c| if let Cmd::SavePlaybook { force, .. } = c { Some(force) } else { None });
        assert_eq!(sent, Some(true));
        rt.update(|s, _| s.apply(Msg::PlaybookSaved { saved: true, problems: vec!["ERROR! bad YAML".into()] }));
        assert!(rt.state.playbook_editor.is_none());
        assert!(rt.state.playbook_notice.as_deref().is_some_and(|n| n.contains("anyway")));

        // Cancel with changes asks first.
        rt.update(|s, _| {
            s.apply(Msg::PlaybookOpened("/pb/check-for-updates.yaml".into(), "- hosts: all\n".into()));
            s.playbook_editor.as_mut().unwrap().text = TextEdit::new("- hosts: lan\n");
        });
        settle(&mut rt);
        click(&mut rt, "playbook-cancel");
        assert!(rt.state.playbook_editor.as_ref().is_some_and(|e| e.confirm_discard), "asks before throwing changes away");
        click(&mut rt, "playbook-cancel");
        assert!(rt.state.playbook_editor.is_none());
    }

    fn playbooks_page(playbooks: Vec<PlaybookInfo>) -> (Runtime<State>, mpsc::Receiver<Cmd>) {
        let (tx, rx) = mpsc::channel();
        let mut s = init();
        s.error = None;
        s.loaded = true;
        s.cmd = Some(tx);
        s.page = Page::Playbooks;
        s.playbooks = playbooks;
        s.refilter();
        let mut rt = Runtime::new(s, view, (1320.0, 900.0), Env { system_dark: true, scale: 1.0 });
        rt.frame(0.0);
        (rt, rx)
    }

    fn playbook(path: &str, builtin: bool) -> PlaybookInfo {
        PlaybookInfo { path: path.into(), title: None, fields: vec![], asks_password: false, vars_help: vec![], builtin, extension: None, reboots: false, runs: vec![] }
    }

    #[test]
    fn a_new_playbook_is_named_pasted_and_checked_before_it_is_saved() {
        let (mut rt, rx) = playbooks_page(vec![playbook("/pb/check-for-updates.yaml", true)]);
        click(&mut rt, "playbook-new");
        assert!(rt.state.playbook_editor.as_ref().is_some_and(|e| e.name.is_some()), "opens empty, asking for a name");
        click(&mut rt, "playbook-save");
        assert!(!rx.try_iter().any(|c| matches!(c, Cmd::CreatePlaybook { .. })), "nothing to save yet");

        rt.update(|s, _| {
            let e = s.playbook_editor.as_mut().unwrap();
            e.name = Some(TextEdit::new("Restart Plex server"));
            e.text = TextEdit::new("- name: Restart Plex\n  hosts: all\n  tasks: []\n");
        });
        settle(&mut rt);
        assert!(texts(&rt).iter().any(|t| t == "Saved as restart-plex-server.yaml in your playbook folder."), "{:?}", texts(&rt));
        click(&mut rt, "playbook-save");
        let sent = rx.try_iter().find_map(|c| if let Cmd::CreatePlaybook { name, .. } = c { Some(name) } else { None });
        assert_eq!(sent.as_deref(), Some("Restart Plex server"));

        // It fails the check: nothing is saved, and a new one has no Save anyway.
        rt.update(|s, _| s.apply(Msg::PlaybookCreated(Err(vec!["ERROR! no hosts".into()]))));
        settle(&mut rt);
        assert!(texts(&rt).iter().any(|t| t == "ERROR! no hosts"));
        assert!(rt.find("playbook-force").is_none(), "saved only once it passes");

        rt.update(|s, _| s.apply(Msg::PlaybookCreated(Ok("/pb/restart-plex-server.yaml".into()))));
        settle(&mut rt);
        assert!(rt.state.playbook_editor.is_none(), "closed once created");
        assert_eq!(rt.state.playbook_notice.as_deref(), Some("Created restart-plex-server.yaml: it passes the syntax check."));
    }

    #[test]
    fn deleting_a_playbook_asks_first_and_never_offers_a_built_in_one() {
        let mine = "/srv/playbooks/restart-plex.yaml";
        let (mut rt, rx) = playbooks_page(vec![playbook("/pb/check-for-updates.yaml", true), playbook(mine, false)]);
        rt.update(|s, _| s.playbooks_table.select("/pb/check-for-updates.yaml"));
        settle(&mut rt);
        assert!(rt.find("playbook-edit").is_some() && rt.find("playbook-delete").is_none(), "Yggdrasil's own can't be deleted");

        rt.update(|s, _| s.playbooks_table.select(mine));
        settle(&mut rt);
        click(&mut rt, "playbook-delete");
        assert!(texts(&rt).iter().any(|t| t == "Delete restart-plex.yaml?"), "{:?}", texts(&rt));
        assert!(!rx.try_iter().any(|c| matches!(c, Cmd::DeletePlaybook(_))), "asks first");
        click(&mut rt, "playbook-delete-confirm");
        let sent = rx.try_iter().find_map(|c| if let Cmd::DeletePlaybook(p) = c { Some(p) } else { None });
        assert_eq!(sent, Some(mine.into()));

        rt.update(|s, _| s.apply(Msg::PlaybookDeleted(mine.into())));
        settle(&mut rt);
        assert!(rt.state.playbook_delete.is_none());
        assert!(rt.state.playbooks.iter().all(|p| p.path != std::path::Path::new(mine)), "gone from the list at once");
    }

    fn started(rx: &mpsc::Receiver<Cmd>) -> Option<Box<StartRun>> {
        rx.try_iter().find_map(|c| if let Cmd::Start(s) = c { Some(s) } else { None })
    }

    /// The runs a Docker action started (one per host), if it started any.
    fn docker_started(rx: &mpsc::Receiver<Cmd>) -> Option<Vec<StartRun>> {
        rx.try_iter().find_map(|c| if let Cmd::StartDocker(s) = c { Some(s) } else { None })
    }

    #[test]
    fn host_actions_run_their_playbook_on_that_host_with_sudo() {
        let (mut s, rx) = hosts_page_with_222();
        s.host_sudo = TextEdit::new("sudo-pw").secure();
        let mut rt = Runtime::new(s, view, (1320.0, 900.0), Env { system_dark: true, scale: 1.0 });
        rt.frame(0.0);
        click(&mut rt, "check-updates");

        let start = started(&rx).expect("Check for updates didn't start a run");
        assert_eq!(start.kind, RunKind::Playbook { path: "/pb/check-for-updates.yaml".into() });
        assert_eq!(start.options.limit.as_deref(), Some("198.51.100.222"));
        assert_eq!(start.become_password.as_ref().map(|p| p.expose()), Some("sudo-pw"));
        assert!(start.ssh_password.is_none());
        assert!(rt.state.host_sudo.text.is_empty(), "the sudo password is wiped after use");
    }

    #[test]
    fn install_ssh_key_sends_the_key_user_and_password_then_wipes_it() {
        let (mut s, rx) = hosts_page_with_222();
        s.playbooks.push(PlaybookInfo { path: "/pb/install-ssh-key-with-password.yaml".into(), title: None, fields: vec![], asks_password: false, vars_help: vec![], builtin: false, extension: None, reboots: false, runs: vec![] });
        let mut rt = Runtime::new(s, view, (1320.0, 900.0), Env { system_dark: true, scale: 1.0 });
        rt.frame(0.0);
        click(&mut rt, "install-key");
        assert!(rt.state.key_form.is_some(), "the button opens the form");
        rt.update(|s, _| {
            let f = s.key_form.as_mut().unwrap();
            f.keys = vec!["lab_key".into(), "truenas".into()];
            f.key = Some("truenas".into());
            f.user = TextEdit::new("admin");
            f.password = TextEdit::new("hunter2").secure();
        });
        rt.frame(1.0 / 60.0);
        click(&mut rt, "key-submit");

        let start = started(&rx).expect("Install key didn't start a run");
        assert_eq!(start.kind, RunKind::Playbook { path: "/pb/install-ssh-key-with-password.yaml".into() });
        assert_eq!(start.options.limit.as_deref(), Some("198.51.100.222"));
        assert_eq!(start.options.extra_vars, [r#"{"ansible_user":"admin","ssh_key":"truenas"}"#]);
        assert_eq!(start.ssh_password.as_ref().map(|p| p.expose()), Some("hunter2"));
        assert!(!start.options.become_ && start.become_password.is_none(), "no sudo unless asked for");
        assert!(rt.state.key_form.is_none(), "the form (and its password) is gone");
    }

    #[test]
    fn alerts_button_lists_what_needs_you_and_jumps_to_the_host() {
        let (mut s, _rx) = hosts_page_with_222();
        s.page = Page::Docker;
        let ip: IpAddr = "198.51.100.222".parse().unwrap();
        s.health.insert(ip, healthy(ip, Status::Unreachable));
        let mut rt = Runtime::new(s, view, (1320.0, 900.0), Env { system_dark: true, scale: 1.0 });
        rt.frame(0.0);
        assert!(!texts(&rt).iter().any(|t| t.contains("isn't answering")), "the list starts closed");
        click(&mut rt, "alerts");
        assert!(rt.state.alerts_open);
        assert!(texts(&rt).iter().any(|t| t == "198.51.100.222 isn't answering."), "the alert is listed: {:?}", texts(&rt));
        click(&mut rt, "alerts-menu-item0");
        assert!(rt.state.page == Page::Hosts, "picking an alert shows the host");
        assert_eq!(rt.state.hosts_table.selected().next(), Some("198.51.100.222"));
        assert!(!rt.state.alerts_open);
    }

    #[test]
    fn hosts_not_monitored_never_alert() {
        let (mut s, _rx) = hosts_page_with_222();
        let ip: IpAddr = "198.51.100.222".parse().unwrap();
        s.health.insert(ip, healthy(ip, Status::Unreachable));
        assert_eq!(hosts::alerts(&s).len(), 1);
        assert_eq!(nav::hosts_needing_you(&s), 1);
        s.hosts.iter_mut().find(|h| h.ip == ip).unwrap().set_monitored(false);
        assert!(hosts::alerts(&s).is_empty(), "still checked, but it doesn't alert");
        assert_eq!(nav::hosts_needing_you(&s), 0, "and doesn't mark Hosts in the rail");
    }

    #[test]
    fn a_playbooks_own_fields_show_and_are_sent_with_run() {
        let (tx, rx) = mpsc::channel();
        let mut s = init();
        s.error = None;
        s.loaded = true;
        s.cmd = Some(tx);
        s.page = Page::Playbooks;
        let field = |name: &str, label: &str, kind: &str, required: bool| ygg_ipc::PlaybookField {
            name: name.into(),
            label: label.into(),
            help: String::new(),
            kind: kind.into(),
            required,
            choices: vec![],
            show_if: None,
        };
        s.playbooks = vec![PlaybookInfo {
            path: "/pb/install-ssh-key-with-password.yaml".into(),
            title: Some("Install an SSH key".into()),
            fields: vec![field("ssh_key", "Key", "ssh_key", true), field("ansible_user", "Username", "", false)],
            asks_password: true,
            vars_help: vec![],
            builtin: false,
            extension: None,
            reboots: false,
            runs: vec![],
        }];
        let mut rt = Runtime::new(s, view, (1320.0, 900.0), Env { system_dark: true, scale: 1.0 });
        rt.frame(0.0);
        // Selected, it shows its own fields.
        rt.update(|s, _| s.playbooks_table.select("/pb/install-ssh-key-with-password.yaml"));
        rt.frame(1.0 / 60.0);
        let t = texts(&rt);
        assert!(t.iter().any(|t| t == "Key"), "{t:?}");
        assert!(t.iter().any(|t| t == "Username (optional)"));

        // Required and empty: Run says so instead of starting.
        click(&mut rt, "run");
        assert!(started(&rx).is_none());
        assert_eq!(rt.state.form.error.as_deref(), Some("Key is needed to run this."));

        rt.update(|s, _| {
            s.form.fields.insert("ssh_key".into(), TextEdit::new("truenas"));
            s.form.fields.insert("ansible_user".into(), TextEdit::new("admin"));
            s.form.limit = TextEdit::new("198.51.100.221");
        });
        rt.frame(1.0 / 60.0);
        click(&mut rt, "run");
        let start = started(&rx).expect("Run didn't start");
        // Typed text goes marked unsafe (never read as a template); a picked key as it is.
        assert_eq!(start.options.extra_vars, [r#"{"ansible_user":{"__ansible_unsafe":"admin"},"ssh_key":"truenas"}"#]);
        assert_eq!(start.options.limit.as_deref(), Some("198.51.100.221"));
    }

    #[test]
    fn choices_show_their_own_fields_and_extra_variables_go_last() {
        let (tx, rx) = mpsc::channel();
        let mut s = init();
        s.error = None;
        s.loaded = true;
        s.cmd = Some(tx);
        s.page = Page::Playbooks;
        let choice = |value: &str, label: &str| ygg_ipc::FieldChoice { value: value.into(), label: label.into(), help: String::new() };
        let when = |values: &[&str]| Some(ygg_ipc::ShowIf { field: "docker_action".into(), values: values.iter().map(|v| (*v).to_owned()).collect() });
        let field = |name: &str, label: &str| ygg_ipc::PlaybookField {
            name: name.into(),
            label: label.into(),
            help: String::new(),
            kind: String::new(),
            required: true,
            choices: vec![],
            show_if: None,
        };
        s.playbooks = vec![PlaybookInfo {
            path: "/pb/docker-container-functions.yaml".into(),
            title: Some("Docker Functions".into()),
            fields: vec![
                ygg_ipc::PlaybookField { kind: "choice".into(), choices: vec![choice("up", "Up"), choice("restart", "Restart")], ..field("docker_action", "Action") },
                ygg_ipc::PlaybookField { show_if: when(&["up"]), ..field("compose_project", "Compose project") },
                ygg_ipc::PlaybookField { show_if: when(&["restart"]), ..field("container", "Container") },
                // A choice with nothing to choose is a text box: typed, so marked unsafe.
                ygg_ipc::PlaybookField { kind: "choice".into(), required: false, ..field("tag", "Tag") },
            ],
            asks_password: false,
            vars_help: vec![ygg_ipc::VarHelp { name: "compose_dir".into(), help: "Where to run it".into() }],
            builtin: false,
            extension: None,
            reboots: false,
            runs: vec![],
        }];
        let mut rt = Runtime::new(s, view, (1320.0, 900.0), Env { system_dark: true, scale: 1.0 });
        rt.frame(0.0);
        rt.update(|s, _| s.playbooks_table.select("/pb/docker-container-functions.yaml"));
        rt.frame(1.0 / 60.0);
        let t = texts(&rt);
        assert!(t.iter().any(|t| t == "Action"), "{t:?}");
        assert!(!t.iter().any(|t| t.starts_with("Compose project") || t.starts_with("Container")), "nothing chosen: both hidden");
        assert!(t.iter().any(|t| t == "compose_dir") && t.iter().any(|t| t == "Where to run it"), "the playbook's variable help");

        click(&mut rt, "run");
        assert!(started(&rx).is_none());
        assert_eq!(rt.state.form.error.as_deref(), Some("Action is needed to run this."));

        rt.update(|s, _| {
            s.form.fields.insert("docker_action".into(), TextEdit::new("up"));
            s.form.fields.insert("container".into(), TextEdit::new("zomboid"));
        });
        rt.frame(1.0 / 60.0);
        let t = texts(&rt);
        assert!(t.iter().any(|t| t == "Compose project") && !t.iter().any(|t| t == "Container"), "{t:?}");
        click(&mut rt, "run");
        assert_eq!(rt.state.form.error.as_deref(), Some("Compose project is needed to run this."), "required while shown");

        rt.update(|s, _| {
            s.form.fields.insert("compose_project".into(), TextEdit::new("docker"));
            s.form.extra = TextEdit::new("compose_dir=/srv/docker oops");
        });
        click(&mut rt, "run");
        assert!(rt.state.form.error.as_deref().is_some_and(|e| e.contains("`oops` isn't key=value")));

        rt.update(|s, _| {
            s.form.extra = TextEdit::new("compose_dir=/srv/docker");
            s.form.fields.insert("tag".into(), TextEdit::new("{{ v1 }}"));
        });
        click(&mut rt, "run");
        let start = started(&rx).expect("Run didn't start");
        assert_eq!(
            start.options.extra_vars,
            [r#"{"compose_project":{"__ansible_unsafe":"docker"},"docker_action":"up","tag":{"__ansible_unsafe":"{{ v1 }}"}}"#, r#"{"compose_dir":"/srv/docker"}"#],
            "the hidden container field isn't sent; typed variables come last"
        );
    }

    #[test]
    fn a_tall_run_form_keeps_run_in_view() {
        let mut s = init();
        s.error = None;
        s.loaded = true;
        s.page = Page::Playbooks;
        let field = |name: &str| ygg_ipc::PlaybookField {
            name: name.into(),
            label: name.into(),
            help: "Some help that takes a line of its own".into(),
            kind: String::new(),
            required: false,
            choices: vec![],
            show_if: None,
        };
        s.playbooks = vec![PlaybookInfo {
            path: "/pb/many.yaml".into(),
            title: None,
            fields: (0..8).map(|i| field(&format!("field_{i}"))).collect(),
            asks_password: false,
            vars_help: vec![],
            builtin: false,
            extension: None,
            reboots: false,
            runs: vec![],
        }];
        s.playbooks_table.select("/pb/many.yaml");
        let mut rt = Runtime::new(s, view, (1320.0, 600.0), Env { system_dark: true, scale: 1.0 });
        rt.frame(0.0);
        settle(&mut rt);
        // The fields scroll in the panel; Run sits below them, in the window, before and after scrolling.
        let ([vx, vy, vw, vh], _) = rt.presented("run-form-scroll").expect("the form scrolls");
        let ([_, fy, _, fh], _) = rt.presented("run-form").unwrap();
        assert!(fh > vh, "the form is taller than its scroll area");
        let run_in_window = |rt: &Runtime<State>| {
            let ([_, y, _, h], _) = rt.presented("run").unwrap();
            y >= vy + vh && y + h <= 600.0
        };
        assert!(run_in_window(&rt), "Run is in view without scrolling");
        rt.wheel(vx + vw / 2.0, vy + vh / 2.0, -5000.0);
        settle(&mut rt);
        let ([_, moved, _, _], _) = rt.presented("run-form").unwrap();
        assert!(moved < fy, "the fields scroll");
        assert!(run_in_window(&rt), "Run stays put");
    }

    #[test]
    fn extra_variables_take_pairs_or_a_json_object() {
        use crate::playbooks::parse_extra;
        assert_eq!(parse_extra("  ").unwrap(), None);
        assert_eq!(parse_extra("a=1 b=x=y").unwrap().as_deref(), Some(r#"{"a":"1","b":"x=y"}"#));
        assert_eq!(parse_extra(r#"{"skip": ["docker"]}"#).unwrap().as_deref(), Some(r#"{"skip":["docker"]}"#));
        assert!(parse_extra("[1, 2]").is_err(), "not an object, and not key=value either");
        assert!(parse_extra(r#"{"a": 1}"#).is_ok() && parse_extra("{}").is_ok());
        assert!(parse_extra(r#"{"a": }"#).is_err());
        assert!(parse_extra("9lives=1").is_err());
        assert!(parse_extra("{oops").is_err());
    }

    #[test]
    fn reboot_waits_for_confirmation() {
        let (s, rx) = hosts_page_with_222();
        let mut rt = Runtime::new(s, view, (1320.0, 900.0), Env { system_dark: true, scale: 1.0 });
        rt.frame(0.0);

        click(&mut rt, "reboot");
        assert!(started(&rx).is_none(), "the first click only asks");
        click(&mut rt, "reboot-cancel");
        assert!(rt.state.confirm_reboot.is_none());
        assert!(started(&rx).is_none(), "cancel doesn't reboot");

        click(&mut rt, "reboot");
        click(&mut rt, "reboot-confirm");
        let start = started(&rx).expect("confirming didn't start the reboot");
        assert_eq!(start.kind, RunKind::Playbook { path: "/pb/reboot-and-wait-for-hosts.yaml".into() });
        assert_eq!(start.options.limit.as_deref(), Some("198.51.100.222"));
    }

    fn run(id: u64, kind: RunKind, limit: Option<&str>, status: RunStatus) -> RunRecord {
        RunRecord {
            id,
            kind,
            options: RunOptions { limit: limit.map(Into::into), ..Default::default() },
            started_at: 0,
            finished_at: None,
            status,
            exit_code: None,
            hosts: Default::default(),
            used_password: false,
            used_become_password: false,
            retry_of: None,
            schedule: None,
            error: None,
            not_monitored: Vec::new(),
            started_by: None,
        }
    }

    #[test]
    fn retry_runs_the_failed_hosts_again_and_asks_for_the_passwords_it_used() {
        use ygg_core::device::Role;
        use ygg_core::run::HostRecap;
        let page = |role: Role, kind: RunKind| {
            let (tx, rx) = mpsc::channel();
            let mut s = init();
            s.error = None;
            s.loaded = true;
            s.cmd = Some(tx);
            s.page = Page::Runs;
            s.me = (Some("laptop".into()), role);
            let mut r = run(7, kind, Some("lan"), RunStatus::Partial);
            r.hosts.insert("192.0.2.10".into(), HostRecap { ok: 3, ..Default::default() });
            r.hosts.insert("192.0.2.11".into(), HostRecap { ok: 1, failed: 1, ..Default::default() });
            r.used_become_password = true;
            r.options.check = true;
            s.runs = vec![r];
            s.refilter();
            s.selected_run = Some(7);
            let mut rt = Runtime::new(s, view, (1320.0, 780.0), Env { system_dark: true, scale: 1.0 });
            rt.frame(0.0);
            (rt, rx)
        };
        let playbook = || RunKind::Playbook { path: "/pb/updates.yaml".into() };

        let (rt, _) = page(Role::Viewer, playbook());
        assert!(rt.find("retry-run").is_none(), "a viewer can't run playbooks");
        let (rt, _) = page(Role::Operator, RunKind::AdHoc { pattern: "all".into(), module: "ping".into(), args: None });
        assert!(rt.find("retry-run").is_none(), "commands are an admin's");

        let (mut rt, rx) = page(Role::Operator, playbook());
        click(&mut rt, "retry-run");
        let t = texts(&rt);
        assert!(t.iter().any(|t| t == "Retry run #7?"), "{t:?}");
        assert!(t.iter().any(|t| t.contains("on the host that failed or was unreachable: 192.0.2.11.")), "{t:?}");
        assert!(t.iter().any(|t| t == "This is a dry run, like the original."), "{t:?}");
        assert!(rt.find("retry-ssh").is_none(), "no SSH password was used");
        click(&mut rt, "retry-confirm");
        assert!(started(&rx).is_none(), "the sudo password the run used comes first");

        rt.update(|s, _| s.retry_become = TextEdit::new("hunter2").secure());
        rt.frame(0.0);
        click(&mut rt, "retry-confirm");
        let start = started(&rx).expect("didn't start the retry");
        assert_eq!(start.kind, playbook());
        assert_eq!(start.options.limit.as_deref(), Some("192.0.2.11"), "only the host that failed");
        assert!(start.options.check, "the same settings");
        assert_eq!(start.retry_of, Some(7));
        assert_eq!(start.become_password.as_ref().map(|p| p.expose()), Some("hunter2"));
        assert!(start.ssh_password.is_none());
        assert!(rt.state.retry_run.is_none() && rt.state.retry_become.text.is_empty(), "closed, and the password wiped");
    }

    #[test]
    fn add_host_always_opens_at_the_top() {
        let (tx, _rx) = mpsc::channel();
        let mut s = init();
        s.error = None;
        s.loaded = true;
        s.cmd = Some(tx);
        s.page = Page::Hosts;
        let mut rt = Runtime::new(s, view, (1320.0, 780.0), Env { system_dark: true, scale: 1.0 });
        rt.frame(0.0);
        click(&mut rt, "add-host");
        let top = rt.find("add-ip").expect("the form's first field").1;

        let (x, y) = rt.find(&form_fields(&rt)).expect("the form's scroll area");
        rt.wheel(x, y, -400.0);
        for _ in 0..60 {
            rt.frame(1.0 / 60.0);
        }
        let scrolled = rt.find("add-ip").map(|p| p.1);
        assert!(scrolled.is_none_or(|y| y < top - 50.0), "the wheel didn't scroll the form ({top} → {scrolled:?})");

        click(&mut rt, "add-cancel");
        assert!(rt.state.host_form.is_none(), "Cancel closes it");
        // At once, while the old one is still on its way out: it would come back as it was.
        click(&mut rt, "add-host");
        assert_eq!(rt.find("add-ip").map(|p| p.1), Some(top), "opened where it was left, not at the top");
    }

    #[test]
    fn the_edit_form_opens_with_the_dialog_focused_and_scrolls_to_its_end() {
        let (mut s, _rx) = fleet();
        for (i, h) in s.hosts.iter_mut().enumerate() {
            h.name = Some(format!("host{i}.example.lan"));
            h.groups.insert(if i % 2 == 0 { "games".into() } else { "media".into() });
        }
        s.refilter();
        let mut rt = Runtime::new(s, view, (1320.0, 780.0), Env { system_dark: true, scale: 1.0 });
        rt.frame(0.0);
        click(&mut rt, "edit-host");
        // The dialog has focus, not a field: no caret for the input method to pull back into view.
        let focused: Vec<String> = rt.elements().into_iter().filter(|e| e.focused).map(|e| e.path).collect();
        assert!(!focused.is_empty() && focused.iter().all(|p| p.contains("host-form-dialog") && !p.ends_with("/input")), "{focused:?}");

        let key = form_fields(&rt);
        let (x, y) = rt.find(&key).unwrap();
        let ([_, top, _, h], _) = rt.presented(&key).unwrap();
        for _ in 0..12 {
            rt.wheel(x, y, -120.0);
            // What IBus sends as a caret moves on screen. With a focused field, this scrolled it back.
            rt.ime(rune::Ime::Preedit(String::new(), None, Vec::new()));
            for _ in 0..20 {
                rt.frame(1.0 / 60.0);
            }
        }
        let ([_, monitor, _, mh], _) = rt.presented("add-monitor").unwrap();
        assert!(monitor + mh <= top + h, "the end of the form came into view ({monitor} + {mh} vs {top} + {h})");
    }

    #[test]
    fn edit_trusts_an_unknown_host_key_once_it_is_confirmed() {
        let (mut s, rx) = hosts_page_with_222();
        let ip: IpAddr = "198.51.100.222".parse().unwrap();
        s.health.insert(ip, healthy(ip, Status::HostKeyUnknown));
        let mut rt = Runtime::new(s, view, (1320.0, 900.0), Env { system_dark: true, scale: 1.0 });
        rt.frame(0.0);
        click(&mut rt, "edit-host");
        assert!(rt.find("add-hostkey-check").is_some(), "Edit offers Fetch host key while the key isn't trusted");

        let fp = "SHA256:abcdefghijklmnopqrstuvwxyz0123456789ABCDEFG".to_owned();
        let scan = ygg_ipc::HostKeyScan { ip, offered: vec![ygg_ipc::HostKeyOffer { kind: "ssh-ed25519".into(), fingerprint: fp.clone() }], trusted: vec![] };
        rt.update(|s, _| s.apply(Msg::HostKeyScanned(ip, Ok(scan))));
        settle(&mut rt);
        click(&mut rt, "add-submit");
        assert!(!rx.try_iter().any(|c| matches!(c, Cmd::SaveHost { .. })), "not before the fingerprints are confirmed");
        assert!(rt.state.host_form.as_ref().and_then(|f| f.error.clone()).is_some_and(|e| e.contains("confirm they match")));

        rt.update(|s, _| s.host_form.as_mut().unwrap().host_key_ok = true);
        settle(&mut rt);
        click(&mut rt, "add-submit");
        let trust = rx.try_iter().find_map(|c| if let Cmd::SaveHost { trust, .. } = c { Some(trust) } else { None });
        assert_eq!(trust, Some(Some(fp)), "trusts the confirmed key, then saves");
    }

    #[test]
    fn memory_counts_what_vms_use_and_says_what_they_reserve() {
        use ygg_core::health::Memory;
        let gib = 1024 * 1024;
        let (mut s, _rx) = hosts_page_with_222();
        let (pve, vm): (IpAddr, IpAddr) = ("198.51.100.10".parse().unwrap(), "198.51.100.11".parse().unwrap());
        let mut host = Host::new(pve);
        host.name = Some("pve.example.lan".into());
        let mut guest = Host::new(vm);
        guest.vars.insert(ygg_core::RUNS_ON.into(), serde_json::json!("pve.example.lan"));
        s.hosts = vec![host, guest];
        let mut r = healthy(pve, Status::Ok);
        r.memory = Some(Memory {
            total_kb: 126 * gib,
            available_kb: 18 * gib,
            vms: Some(3),
            vms_kb: Some(92 * gib),
            vms_used_kb: Some(28 * gib),
            vms_unmeasured: Some(1),
            ..Default::default()
        });
        s.health.insert(pve, r);
        s.health.insert(vm, healthy(vm, Status::Ok));
        s.page = Page::Overview;
        s.refilter();
        let mut rt = Runtime::new(s, view, (1320.0, 1400.0), Env { system_dark: true, scale: 1.0 });
        rt.frame(0.0);
        let t = texts(&rt);
        assert!(t.iter().any(|t| t == "44 / 126 GB"), "what's actually in use: {t:?}");
        assert!(t.iter().any(|t| t.starts_with("Memory counts what VMs actually use. They reserve 92 GB in all") && t.contains("1 VM isn't a host in Yggdrasil")), "{t:?}");
        assert!(t.iter().any(|t| t.contains("pve's memory 86% in use, counting what its VMs reserve")), "the reading is what the host reports: {t:?}");

        rt.update(|s, _| {
            s.page = Page::Hosts;
            s.pick_host("198.51.100.10");
        });
        settle(&mut rt);
        assert!(texts(&rt).iter().any(|t| t.starts_with("3 VMs reserve 92 GB and use 28 GB of it.")), "the details say how it adds up");
    }

    fn docker_page() -> (State, mpsc::Receiver<Cmd>) {
        use ygg_core::docker::{ComposeProject, Container, Docker, DockerHost};
        let (tx, rx) = mpsc::channel();
        let mut s = init();
        s.error = None;
        s.loaded = true;
        s.cmd = Some(tx);
        s.page = Page::Docker;
        s.hosts = vec![Host::new("198.51.100.226".parse().unwrap())];
        s.playbooks = vec![PlaybookInfo { path: "/pb/docker-container-functions.yaml".into(), title: None, fields: vec![], asks_password: false, vars_help: vec![], builtin: false, extension: None, reboots: false, runs: vec![] }];
        let c = |name: &str, state: &str| Container {
            id: name.into(),
            name: name.into(),
            image: "img".into(),
            state: state.into(),
            status: "Exited (143) 11 days ago".into(),
            ports: String::new(),
            project: Some("docker".into()),
            service: Some(name.into()),
        };
        s.docker = vec![DockerHost {
            ip: "198.51.100.226".parse().unwrap(),
            scanned_at: 0,
            scan_error: None,
            docker: Docker {
                containers: vec![c("project_zomboid", "exited"), c("enshrouded", "running")],
                projects: vec![
                    ComposeProject { name: "docker".into(), working_dir: "/docker".into(), config_files: vec!["/docker/compose.yml".into()], last_seen: 0 },
                    ComposeProject { name: "old".into(), working_dir: "/old".into(), config_files: vec![], last_seen: 0 },
                ],
                ..Default::default()
            },
        }];
        s.docker_rows = docker::rows(&s.docker);
        (s, rx)
    }

    #[test]
    fn docker_start_runs_the_playbook_and_stays_on_the_page() {
        let (mut s, rx) = docker_page();
        s.docker_table.select("c/198.51.100.226/project_zomboid");
        let mut rt = Runtime::new(s, view, (1320.0, 900.0), Env { system_dark: true, scale: 1.0 });
        rt.frame(0.0);
        click(&mut rt, "docker-start");

        let starts = docker_started(&rx).expect("Start didn't start a run");
        let [start] = starts.as_slice() else { panic!("one run, got {}", starts.len()) };
        assert_eq!(start.kind, RunKind::Playbook { path: "/pb/docker-container-functions.yaml".into() });
        assert_eq!(start.options.limit.as_deref(), Some("198.51.100.226"));
        assert_eq!(start.options.extra_vars, [r#"{"container":"project_zomboid","docker_action":"start"}"#]);

        rt.update(|s, _| s.apply(Msg::DockerStarted { runs: vec![7], failed: vec![] }));
        assert!(rt.state.page == Page::Docker, "Docker actions don't jump to Runs");
        assert_eq!(rt.state.docker_last_runs, [7]);
    }

    #[test]
    fn compose_down_waits_for_confirmation() {
        let (mut s, rx) = docker_page();
        s.docker_table.select("p/198.51.100.226/docker");
        let mut rt = Runtime::new(s, view, (1320.0, 900.0), Env { system_dark: true, scale: 1.0 });
        rt.frame(0.0);

        click(&mut rt, "docker-down");
        assert!(docker_started(&rx).is_none(), "the first click only asks");
        click(&mut rt, "docker-down-cancel");
        assert!(rt.state.docker_confirm_down.is_none());

        click(&mut rt, "docker-down");
        click(&mut rt, "docker-down-confirm");
        let starts = docker_started(&rx).expect("confirming didn't take it down");
        assert_eq!(
            starts[0].options.extra_vars,
            [r#"{"compose_dir":"/docker","compose_files":["/docker/compose.yml"],"compose_project":"docker","docker_action":"down"}"#]
        );
    }

    /// The Docker page with a second host: sonarr in Compose, watchtower not.
    fn docker_two_hosts() -> (State, mpsc::Receiver<Cmd>) {
        use ygg_core::docker::{ComposeProject, Container, Docker, DockerHost};
        let (mut s, rx) = docker_page();
        let c = |name: &str, project: Option<&str>| Container {
            id: name.into(),
            name: name.into(),
            image: "img".into(),
            state: "running".into(),
            status: "Up 2 days".into(),
            ports: String::new(),
            project: project.map(Into::into),
            service: project.map(|_| name.into()),
        };
        s.hosts.push(Host::new("198.51.100.50".parse().unwrap()));
        s.docker.push(DockerHost {
            ip: "198.51.100.50".parse().unwrap(),
            scanned_at: 0,
            scan_error: None,
            docker: Docker {
                containers: vec![c("sonarr", Some("arr")), c("watchtower", None)],
                projects: vec![ComposeProject { name: "arr".into(), working_dir: "/srv/arr".into(), config_files: vec!["/srv/arr/compose.yml".into()], last_seen: 0 }],
                ..Default::default()
            },
        });
        s.docker_rows = docker::rows(&s.docker);
        (s, rx)
    }

    #[test]
    fn ticked_containers_are_acted_on_together_one_run_per_host() {
        let (s, rx) = docker_two_hosts();
        let mut rt = Runtime::new(s, view, (1320.0, 900.0), Env { system_dark: true, scale: 1.0 });
        rt.frame(0.0);
        // A project's box ticks all its containers.
        click(&mut rt, "pick-p/198.51.100.226/docker");
        assert_eq!(rt.state.docker_picks.len(), 2);
        click(&mut rt, "pick-c/198.51.100.50/sonarr");
        assert!(rt.find("docker-several").is_some(), "several ticked: the panel for them all");

        // Stop asks first, with the list; one unticked stays put.
        click(&mut rt, "docker-bulk-stop");
        assert!(docker_started(&rx).is_none(), "the first click only asks");
        click(&mut rt, "docker-bulk-198.51.100.226-enshrouded");
        click(&mut rt, "docker-bulk-confirm");
        let starts = docker_started(&rx).expect("confirming stops them");
        let vars: Vec<(&str, &str)> = starts.iter().map(|s| (s.options.limit.as_deref().unwrap_or(""), s.options.extra_vars[0].as_str())).collect();
        assert_eq!(
            vars,
            [
                ("198.51.100.226", r#"{"containers":["project_zomboid"],"docker_action":"stop"}"#),
                ("198.51.100.50", r#"{"containers":["sonarr"],"docker_action":"stop"}"#),
            ]
        );
        rt.update(|s, _| s.apply(Msg::DockerStarted { runs: vec![8, 9], failed: vec![] }));
        rt.frame(0.0);

        // Start doesn't ask.
        click(&mut rt, "docker-bulk-start");
        assert_eq!(docker_started(&rx).map(|s| s.len()), Some(2));
        rt.update(|s, _| s.apply(Msg::DockerStarted { runs: vec![10, 11], failed: vec![] }));
        rt.frame(0.0);

        // Update names the Compose services, and leaves out what isn't in Compose.
        click(&mut rt, "pick-c/198.51.100.50/watchtower");
        click(&mut rt, "docker-bulk-update");
        click(&mut rt, "docker-bulk-confirm");
        let starts = docker_started(&rx).expect("confirming updates them");
        assert_eq!(starts.len(), 2);
        let v: serde_json::Value = serde_json::from_str(&starts[0].options.extra_vars[0]).unwrap();
        assert_eq!(v["docker_action"], "update");
        assert_eq!(v["compose_updates"][0]["project"], "docker");
        assert_eq!(v["compose_updates"][0]["services"], serde_json::json!(["project_zomboid", "enshrouded"]));
        let v: serde_json::Value = serde_json::from_str(&starts[1].options.extra_vars[0]).unwrap();
        assert_eq!(v["compose_updates"][0]["services"], serde_json::json!(["sonarr"]), "watchtower isn't in Compose");
    }

    #[test]
    fn select_all_and_shift_click_tick_containers_only() {
        let (mut s, _rx) = docker_two_hosts();
        s.pick_all_docker();
        assert_eq!(s.docker_picks.len(), 4, "every container, no hosts or projects");
        s.pick_all_docker();
        assert!(s.docker_picks.is_empty(), "again: none");
        s.pick_docker_row("c/198.51.100.226/project_zomboid");
        s.pick_docker_range("c/198.51.100.50/sonarr");
        assert_eq!(s.docker_picks.len(), 3, "the range, containers only: {:?}", s.docker_picks);
    }

    #[test]
    fn a_viewer_sees_no_buttons_it_cant_use_and_an_operator_no_admin_ones() {
        use ygg_core::device::Role;
        let screen = |role: Role, page: Page| {
            let (mut s, _rx) = hosts_page_with_222();
            s.target = Some(ygg_ipc::Target::Ssh(ygg_ipc::SshServer { name: "lab".into(), destination: "ratatoskr@ygg.example.lan".into(), port: None, identity: None }));
            s.me = (Some("phone".into()), role);
            s.page = page;
            // Checked, so the details show everything (the Monitored switch among them).
            let ip: std::net::IpAddr = "198.51.100.222".parse().unwrap();
            s.health.insert(ip, HostHealth { status: Status::Ok, ..HostHealth::unchecked(ip) });
            s.playbooks_table.select("/pb/check-for-updates.yaml");
            let mut rt = Runtime::new(s, view, (1320.0, 900.0), Env { system_dark: true, scale: 1.0 });
            rt.frame(0.0);
            rt
        };
        let viewer = screen(Role::Viewer, Page::Hosts);
        for key in ["add-host", "edit-host", "delete-host", "health-check", "reboot", "details-monitored"] {
            assert!(viewer.find(key).is_none(), "a viewer sees no {key}");
        }
        let operator = screen(Role::Operator, Page::Hosts);
        assert!(operator.find("health-check").is_some() && operator.find("reboot").is_some(), "an operator runs things");
        for key in ["add-host", "edit-host", "delete-host", "details-monitored"] {
            assert!(operator.find(key).is_none(), "an operator sees no {key}");
        }
        let admin = screen(Role::Admin, Page::Hosts);
        for key in ["add-host", "edit-host", "delete-host", "health-check", "details-monitored"] {
            assert!(admin.find(key).is_some(), "an admin sees {key}");
        }
        let viewer = screen(Role::Viewer, Page::Playbooks);
        assert!(viewer.find("run").is_none() && viewer.find("cannot-run").is_some());
        let operator = screen(Role::Operator, Page::Playbooks);
        assert!(operator.find("run").is_some() && operator.find("playbook-edit").is_none());
    }

    #[test]
    fn until_the_server_answers_a_device_is_offered_nothing() {
        let s = new_state(Some(ygg_ipc::Target::Ssh(ygg_ipc::SshServer { name: "lab".into(), destination: "ratatoskr@ygg.example.lan".into(), port: None, identity: None })), None);
        assert!(!s.can_operate());
        let local = new_state(Some(ygg_ipc::Target::Local("/run/x.sock".into())), None);
        assert!(local.can_admin(), "the server's own socket may do anything");
    }

    #[test]
    fn without_a_server_the_window_shows_how_to_add_one() {
        let mut s = new_state(None, None);
        s.servers.saved = ygg_ipc::Servers::default();
        s.servers.adding = true;
        s.servers.keys = vec![ssh_local::LocalKey {
            name: "yggdrasil_lab".into(),
            path: "/home/me/.ssh/yggdrasil_lab".into(),
            public: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGwNdHnI7wKxDKcuK3T3nKt8m9yL0sMrAXRr2Nc8ZdYr me@laptop".into(),
            encrypted: true,
        }];
        s.servers.new_key = false;
        s.page = Page::Hosts;
        let mut rt = Runtime::new(s, view, (1320.0, 900.0), Env { system_dark: true, scale: 1.0 });
        rt.frame(0.0);
        assert!(rt.state.shown_page() == Page::Servers, "no server: the Servers page, whatever was picked");
        assert!(rt.find("servers-form").is_some());

        click(&mut rt, "servers-connect");
        assert_eq!(rt.state.servers.error.as_deref(), Some("Enter a name for this server."));
        rt.update(|s, _| {
            s.servers.name = TextEdit::new("lab");
            s.servers.host = TextEdit::new("192.0.2.40");
            s.servers.account = TextEdit::new("ratatoskr");
            s.servers.key = Some("yggdrasil_lab".into());
            s.servers.device = TextEdit::new("laptop");
        });
        rt.frame(0.0);
        assert!(rt.find("server-admin-command").is_some(), "the command that lets the key in");
        click(&mut rt, "servers-connect");
        assert_eq!(rt.state.servers.error.as_deref(), Some("Fetch its host key first (step 2)."), "never connects to an unchecked host key");
        assert!(!rt.state.servers.saving);
    }

    #[test]
    fn accepting_for_a_group_is_one_acceptance_that_leaves_exposed_hosts_out() {
        use ygg_core::accept::Scope;
        let (tx, rx) = mpsc::channel();
        let mut s = init();
        s.loaded = true;
        s.cmd = Some(tx);
        let host = |ip: &str, groups: &[&str]| {
            let mut h = Host::new(ip.parse().unwrap());
            h.groups = groups.iter().map(|g| (*g).to_owned()).collect();
            h
        };
        s.hosts = vec![host("192.0.2.10", &["lan"]), host("192.0.2.11", &["lan", ygg_core::vuln::INTERNET_FACING]), host("192.0.2.12", &["games"])];
        let ip: std::net::IpAddr = "192.0.2.10".parse().unwrap();
        s.accept_form = Some(accepted::AcceptForm::one(ip, "vuln:CVE-2026-1".into(), "CVE-2026-1 in openssl (High)".into()));
        s.accept_form.as_mut().unwrap().covers = accepted::Covers::Wide(Scope::Group("lan".into()));
        let mut rt = Runtime::new(s, view, (1320.0, 900.0), Env { system_dark: true, scale: 1.0 });
        rt.frame(0.0);
        assert!(rt.find("accept-internet-facing").is_some(), "lan has an internet-facing host: the box to take it in");
        click(&mut rt, "accept-submit");
        let sent = rx.try_iter().find_map(|c| if let Cmd::Accept(list) = c { Some(list) } else { None }).expect("accepted");
        assert_eq!(sent.len(), 1);
        assert_eq!((sent[0].scope.clone(), sent[0].internet_facing), (Scope::Group("lan".into()), false));

        // Health problems are only ever for the host itself.
        let mut s = init();
        s.hosts = vec![host("192.0.2.10", &["lan"])];
        s.accept_form = Some(accepted::AcceptForm::one(ip, "health:unreachable".into(), "Unreachable".into()));
        let mut rt = Runtime::new(s, view, (1320.0, 900.0), Env { system_dark: true, scale: 1.0 });
        rt.frame(0.0);
        assert!(rt.find("accept-covers").is_none(), "no choice of hosts for a host problem");
    }

    #[test]
    fn a_project_thats_down_can_be_forgotten() {
        let (mut s, rx) = docker_page();
        s.docker_table.select("p/198.51.100.226/old");
        let mut rt = Runtime::new(s, view, (1320.0, 900.0), Env { system_dark: true, scale: 1.0 });
        rt.frame(0.0);
        click(&mut rt, "docker-forget");
        assert!(rx.try_iter().any(|c| matches!(c, Cmd::ForgetCompose(_, ref p) if p == "old")));
    }

    #[test]
    fn hosts_are_busy_while_something_runs_on_them() {
        let (mut s, _rx) = hosts_page_with_222();
        let mut other = Host::new("198.51.100.50".parse().unwrap());
        other.groups.insert("lan".into());
        s.hosts[0].groups.insert("lan".into());
        s.hosts.push(other);
        let (h222, h50) = (s.hosts[0].clone(), s.hosts[1].clone());
        assert!(s.busy(&h222).is_none());

        let reboot = RunKind::Playbook { path: "/pb/reboot-and-wait-for-hosts.yaml".into() };
        s.runs = vec![
            run(12, reboot.clone(), Some("198.51.100.222"), RunStatus::Running),
            run(11, reboot, Some("198.51.100.50"), RunStatus::Succeeded),
        ];
        assert_eq!(s.busy(&h222).as_deref(), Some("reboot-and-wait-for-hosts.yaml · run #12"));
        assert!(s.busy(&h50).is_none(), "a finished run doesn't count");

        let adhoc = RunKind::AdHoc { pattern: "lan:!198.51.100.50".into(), module: "ping".into(), args: None };
        s.runs = vec![run(13, adhoc, None, RunStatus::Running)];
        assert!(s.busy(&h222).is_some());
        assert!(s.busy(&h50).is_none(), "excluded by the pattern");

        s.runs.clear();
        s.check_health(Some(h50.ip));
        assert_eq!(s.busy(&h50).as_deref(), Some("Health check"));
        assert!(s.busy(&h222).is_none());

        // The details panel says so.
        s.pick_host("198.51.100.50");
        let mut rt = Runtime::new(s, view, (1320.0, 900.0), Env { system_dark: true, scale: 1.0 });
        rt.frame(0.0);
        assert!(rt.find("busy").is_some(), "the details panel shows Busy");
    }

    /// Runs half a second of frames so popups finish animating open.
    fn settle(rt: &mut Runtime<State>) {
        for _ in 0..30 {
            rt.frame(1.0 / 60.0);
        }
    }

    fn added(rx: &mpsc::Receiver<Cmd>) -> Option<Box<Host>> {
        rx.try_iter().find_map(|c| match c {
            Cmd::AddHost(h) | Cmd::AddHostWithKey { host: h, .. } => Some(h),
            _ => None,
        })
    }

    /// Types into whichever field has focus, as a person would.
    fn type_text(rt: &mut Runtime<State>, text: &str) {
        rt.key(rune::KeyEvent { key: rune::Key::Text(text.into()), mods: rune::Mods::default() });
        settle(rt);
    }

    /// Clicks a field (focusing it, caret at the end of short text) and types.
    fn type_into(rt: &mut Runtime<State>, field: &str, text: &str) {
        click(rt, field);
        type_text(rt, text);
    }

    /// The open host form's scroll area (keyed by which opening it is).
    fn form_fields(rt: &Runtime<State>) -> String {
        format!("host-form-fields-{}", rt.state.host_form.as_ref().expect("the host form is open").opened)
    }

    /// Scrolls the host form until `key` is fully in view (the form is taller
    /// than its box), as a person would before clicking it.
    fn in_view(rt: &mut Runtime<State>, key: &str) {
        let ([vx, vy, vw, vh], _) = rt.presented(&form_fields(rt)).unwrap();
        for _ in 0..60 {
            let ([_, y, _, h], _) = rt.presented(key).unwrap_or_else(|| panic!("no element `{key}`"));
            let dy = if y + h > vy + vh { -40.0 } else if y < vy { 40.0 } else { return };
            rt.wheel(vx + vw / 2.0, vy + vh / 2.0, dy);
            settle(rt);
        }
        panic!("`{key}` never came into view");
    }

    #[test]
    fn plus_opens_the_add_popup_and_sends_a_checked_host() {
        let (s, rx) = hosts_page_with_222();
        let mut rt = Runtime::new(s, view, (1320.0, 900.0), Env { system_dark: true, scale: 1.0 });
        rt.frame(0.0);
        click(&mut rt, "add-host");
        settle(&mut rt);
        let f = rt.state.host_form.as_ref().expect("+ opens the popup");
        assert_eq!((f.user.text.as_str(), f.key.text.as_str(), f.groups.text.as_str()), ("root", "", ""), "root unless changed; nothing else is assumed");

        // Empty: Add host is disabled.
        click(&mut rt, "add-submit");
        assert!(added(&rx).is_none());

        // Not an IP: says so, sends nothing.
        type_into(&mut rt, "add-ip", "198.51.100.509");
        click(&mut rt, "add-submit");
        assert!(added(&rx).is_none());
        let err = rt.state.host_form.as_ref().unwrap().error.clone().unwrap_or_default();
        assert!(err.contains("isn't an IP address"), "{err:?}");
        click(&mut rt, "add-cancel");
        settle(&mut rt);

        // Already in the inventory: refused.
        click(&mut rt, "add-host");
        settle(&mut rt);
        type_into(&mut rt, "add-ip", "198.51.100.222");
        click(&mut rt, "add-submit");
        assert!(added(&rx).is_none());
        let err = rt.state.host_form.as_ref().unwrap().error.clone().unwrap_or_default();
        assert!(err.contains("already"), "{err:?}");
        click(&mut rt, "add-cancel");
        assert!(rt.state.host_form.is_none(), "Cancel closes it");
        settle(&mut rt);

        // No account (root cleared): asked for, not assumed.
        click(&mut rt, "add-host");
        settle(&mut rt);
        type_into(&mut rt, "add-ip", "198.51.100.60");
        rt.update(|s, _| s.host_form.as_mut().unwrap().user = TextEdit::new(""));
        settle(&mut rt);
        click(&mut rt, "add-submit");
        assert!(added(&rx).is_none());
        let err = rt.state.host_form.as_ref().unwrap().error.clone().unwrap_or_default();
        assert!(err.contains("Enter the account Yggdrasil signs in as"), "{err:?}");

        // Saved defaults are offered first, as suggestions to click.
        rt.update(|s, _| {
            s.setup.defaults = ygg_core::setup::SetupDefaults {
                login_user: Some("admin".into()),
                ssh_key: Some("~/.ssh/homelab".into()),
                groups: vec!["lan".into()],
                networks: vec![],
            };
        });
        settle(&mut rt);
        click(&mut rt, "suggest-user-0");
        // A key of your own, not Yggdrasil's: its suggestions show.
        rt.update(|s, _| s.host_form.as_mut().unwrap().login = Some(1));
        settle(&mut rt);
        in_view(&mut rt, "suggest-key-0");
        click(&mut rt, "suggest-key-0");
        in_view(&mut rt, "suggest-groups-0");
        click(&mut rt, "suggest-groups-0");
        in_view(&mut rt, "add-name");
        type_into(&mut rt, "add-name", "nas.example.lan");
        in_view(&mut rt, "add-groups");
        type_into(&mut rt, "add-groups", ", storage");
        click(&mut rt, "add-submit");
        let h = added(&rx).expect("a valid form is sent");
        assert_eq!(h.ip.to_string(), "198.51.100.60");
        assert_eq!(h.name.as_deref(), Some("nas.example.lan"));
        assert_eq!(h.ansible_user.as_deref(), Some("admin"));
        assert_eq!(h.ssh_key.as_deref(), Some(std::path::Path::new("~/.ssh/homelab")));
        assert_eq!(h.groups.iter().map(String::as_str).collect::<Vec<_>>(), ["lan", "storage"]);
        assert!(rt.state.host_form.as_ref().unwrap().saving);

        // The service's answer closes it and selects the new host.
        rt.update(|s, _| s.apply(Msg::HostAdded(h.ip)));
        assert!(rt.state.host_form.is_none());
        assert_eq!(rt.state.hosts_table.selected().next(), Some("198.51.100.60"));
    }

    #[test]
    fn scan_a_network_adds_the_new_hosts_ticked_trusting_only_compared_keys() {
        let (s, rx) = hosts_page_with_222();
        let mut rt = Runtime::new(s, view, (1320.0, 900.0), Env { system_dark: true, scale: 1.0 });
        rt.frame(0.0);
        click(&mut rt, "add-host");
        settle(&mut rt);
        click(&mut rt, "add-scan");
        settle(&mut rt);
        assert!(rt.state.host_form.is_none() && rt.state.scan_form.is_some(), "Add host gives way to the scan");
        type_into(&mut rt, "scan-range", "198.51.100.0/24");
        click(&mut rt, "scan-start");
        let range = rx.try_iter().find_map(|c| if let Cmd::ScanNetwork(r) = c { Some(r) } else { None });
        assert_eq!(range.as_deref(), Some("198.51.100.0/24"));

        // What answered: a host already added, the server, a new one, and a new
        // one whose key the server trusts already.
        let found = |last: u8, fp: &str| ygg_ipc::FoundHost {
            ip: format!("198.51.100.{last}").parse().unwrap(),
            name: Some(format!("h{last}.example.lan")),
            offered: vec![ygg_ipc::HostKeyOffer { kind: "ssh-ed25519".into(), fingerprint: fp.into() }],
            trusted: vec![],
            added: false,
            this_server: false,
            problem: None,
        };
        let scan = ygg_ipc::NetworkScan {
            range: "198.51.100.0/24".into(),
            addresses: 254,
            found: vec![
                ygg_ipc::FoundHost { this_server: true, ..found(2, "SHA256:server") },
                found(30, "SHA256:thirty"),
                ygg_ipc::FoundHost { trusted: vec!["SHA256:known".into()], ..found(31, "SHA256:known") },
                ygg_ipc::FoundHost { added: true, ..found(222, "SHA256:old") },
            ],
        };
        rt.update(|s, _| s.apply(Msg::NetworkScanned(Ok(scan))));
        settle(&mut rt);
        let ip = |last: u8| -> IpAddr { format!("198.51.100.{last}").parse().unwrap() };
        assert_eq!(rt.state.scan_form.as_ref().unwrap().picked, [ip(30), ip(31)].into(), "the new ones start ticked");
        assert!(rt.find("scan-pick-198.51.100.222").is_none() && rt.find("scan-pick-198.51.100.2").is_none(), "added hosts and the server are only listed");
        assert!(texts(&rt).iter().any(|t| t == "Added already: h222.example.lan (198.51.100.222)."), "{:?}", texts(&rt));

        // Yggdrasil's key needs the keys trusted: compared first. (The settings
        // are under the list: scrolled to.)
        rt.update(|s, _| s.scan_form.as_mut().unwrap().groups = TextEdit::new("lan"));
        let fields = format!("scan-fields-{}", rt.state.scan_form.as_ref().unwrap().opened);
        let (x, y) = rt.find(&fields).expect("the dialog's scroll area");
        rt.wheel(x, y, -3000.0);
        for _ in 0..60 {
            rt.frame(1.0 / 60.0);
        }
        type_into(&mut rt, "scan-password", "pw");
        click(&mut rt, "scan-add");
        assert!(rt.state.scan_form.as_ref().unwrap().error.as_deref().unwrap_or_default().starts_with("Compare the host keys"));
        assert!(!rx.try_iter().any(|c| matches!(c, Cmd::AddScanned { .. })), "nothing sent");
        click(&mut rt, "scan-keys-match");
        click(&mut rt, "scan-add");
        let Some(Cmd::AddScanned { hosts, password, via }) = rx.try_iter().find(|c| matches!(c, Cmd::AddScanned { .. })) else { panic!("Add sends them") };
        assert_eq!(hosts.iter().map(|(h, trust)| (h.ip, trust.clone())).collect::<Vec<_>>(), [(ip(30), Some("SHA256:thirty".to_owned())), (ip(31), None)], "the key shown, unless one is trusted already");
        assert_eq!(hosts[0].0.name.as_deref(), Some("h30.example.lan"));
        assert_eq!((hosts[0].0.ansible_user.as_deref(), hosts[0].0.groups.contains("lan"), hosts[0].0.ssh_key.is_none()), (Some("root"), true, true));
        assert_eq!((password.map(|p| p.expose().to_owned()), via), (Some("pw".to_owned()), None));

        // One failed: the form stays, saying so, with the added one no longer ticked.
        rt.update(|s, _| s.apply(Msg::ScannedAdded { added: vec![ip(30)], failed: vec!["198.51.100.31: refused".into()], run: Some(Ok(7)) }));
        let f = rt.state.scan_form.as_ref().expect("still open");
        assert_eq!(f.error.as_deref(), Some("Added 1 of 2. Not added: 198.51.100.31: refused."));
        assert_eq!(f.picked, [ip(31)].into());
        rt.update(|s, _| s.apply(Msg::ScannedAdded { added: vec![ip(31)], failed: vec![], run: Some(Ok(8)) }));
        assert!(rt.state.scan_form.is_none() && rt.state.page == Page::Runs, "done: the key run");
    }

    #[test]
    fn scanned_hosts_without_yggdrasils_key_now_use_it_once_it_exists() {
        let mut f = scan::ScanForm::new();
        f.install = false;
        let found = ygg_ipc::FoundHost {
            ip: "198.51.100.30".parse().unwrap(),
            name: None,
            offered: vec![ygg_ipc::HostKeyOffer { kind: "ssh-ed25519".into(), fingerprint: "SHA256:thirty".into() }],
            trusted: vec![],
            added: false,
            this_server: false,
            problem: None,
        };
        f.scanned(Ok(ygg_ipc::NetworkScan { range: "198.51.100.30".into(), addresses: 1, found: vec![found] }));
        let Err(e) = scan::plan(&f, None) else { panic!("no key to sign in with") };
        assert!(e.starts_with("Yggdrasil has no key yet"));
        let fleet = std::path::Path::new("/srv/.ssh/yggdrasil-20261124");
        let Ok(Cmd::AddScanned { hosts, password, .. }) = scan::plan(&f, Some(fleet)) else { panic!("planned") };
        assert_eq!((hosts[0].0.ssh_key.as_deref(), hosts[0].1.as_deref(), password.is_none()), (Some(fleet), None, true), "Yggdrasil's key, the host key not trusted (not compared), no password");
    }

    #[test]
    fn a_new_host_gets_yggdrasils_key_after_its_host_key_is_checked() {
        let (mut s, rx) = hosts_page_with_222();
        s.fleet = Some(ygg_ipc::FleetStatus { path: Some("/srv/.ssh/yggdrasil-20261124".into()), ..Default::default() });
        let mut rt = Runtime::new(s, view, (1320.0, 900.0), Env { system_dark: true, scale: 1.0 });
        rt.frame(0.0);
        click(&mut rt, "add-host");
        settle(&mut rt);
        type_into(&mut rt, "add-ip", "192.0.2.60");
        assert_eq!(rt.state.host_form.as_ref().unwrap().user.text, "root", "root unless changed");
        let error = |rt: &Runtime<State>| rt.state.host_form.as_ref().unwrap().error.clone().unwrap_or_default();

        // Yggdrasil's key, added now: not before its host key is checked...
        click(&mut rt, "add-submit");
        assert!(added(&rx).is_none());
        assert!(error(&rt).contains("Fetch the host key first"), "{}", error(&rt));
        in_view(&mut rt, "add-hostkey-check");
        click(&mut rt, "add-hostkey-check");
        assert!(rx.try_iter().any(|c| matches!(c, Cmd::ScanHostKey(ip) if ip.to_string() == "192.0.2.60")));
        let scan = ygg_ipc::HostKeyScan {
            ip: "192.0.2.60".parse().unwrap(),
            offered: vec![ygg_ipc::HostKeyOffer { kind: "ssh-ed25519".into(), fingerprint: "SHA256:abc".into() }],
            trusted: vec![],
        };
        rt.update(|s, _| s.apply(Msg::HostKeyScanned(scan.ip, Ok(scan.clone()))));
        settle(&mut rt);
        assert!(texts(&rt).iter().any(|t| t == "ssh-ed25519  SHA256:abc"));
        // ...and compared with the host's own...
        click(&mut rt, "add-submit");
        assert!(added(&rx).is_none());
        assert!(error(&rt).contains("confirm they match"), "{}", error(&rt));
        in_view(&mut rt, "add-hostkey-ok");
        click(&mut rt, "add-hostkey-ok");
        // ...and with the password for its first login.
        click(&mut rt, "add-submit");
        assert!(error(&rt).contains("password"), "{}", error(&rt));
        in_view(&mut rt, "add-password");
        type_into(&mut rt, "add-password", "hunter2");
        click(&mut rt, "add-submit");
        let sent = rx.try_iter().find_map(|c| match c {
            Cmd::AddHostWithKey { host, trust, password, via } => Some((host, trust, password, via)),
            _ => None,
        });
        let (host, trust, password, via) = sent.expect("a checked form is sent");
        assert_eq!(via, None, "signing in as root itself");
        assert_eq!(host.ansible_user.as_deref(), Some("root"));
        assert_eq!(trust.as_deref(), Some("SHA256:abc"));
        assert_eq!(password.map(|p| p.expose().to_owned()).as_deref(), Some("hunter2"));
        assert_eq!(host.ssh_key, None, "the run sets it once Yggdrasil's key logs in");
        assert!(rt.state.host_form.as_ref().unwrap().password.text.is_empty(), "the typed password isn't kept");
    }

    #[test]
    fn root_can_get_yggdrasils_key_through_an_account_with_sudo() {
        let (mut s, rx) = hosts_page_with_222();
        s.fleet = Some(ygg_ipc::FleetStatus { path: Some("/srv/.ssh/yggdrasil-20261124".into()), ..Default::default() });
        let ip: std::net::IpAddr = "192.0.2.61".parse().unwrap();
        let offered = vec![ygg_ipc::HostKeyOffer { kind: "ssh-ed25519".into(), fingerprint: "SHA256:abc".into() }];
        s.host_form = Some(HostForm {
            ip: TextEdit::new("192.0.2.61"),
            scan: Some((ip, Ok(ygg_ipc::HostKeyScan { ip, offered, trusted: vec![] }))),
            host_key_ok: true,
            via: true,
            password: TextEdit::new("hunter2").secure(),
            ..Default::default()
        });
        let mut rt = Runtime::new(s, view, (1320.0, 900.0), Env { system_dark: true, scale: 1.0 });
        rt.frame(0.0);
        assert!(rt.find("add-via-user").is_some(), "asks which account to sign in as");
        click(&mut rt, "add-submit");
        assert!(rt.state.host_form.as_ref().unwrap().error.as_deref().unwrap_or("").contains("account with sudo"));
        rt.update(|s, _| s.host_form.as_mut().unwrap().via_user = TextEdit::new("admin"));
        rt.frame(0.0);
        click(&mut rt, "add-submit");
        let (host, via) = rx
            .try_iter()
            .find_map(|c| match c {
                Cmd::AddHostWithKey { host, via, .. } => Some((host, via)),
                _ => None,
            })
            .expect("sent");
        assert_eq!(via.as_deref(), Some("admin"));
        assert_eq!(host.ansible_user.as_deref(), Some("root"), "Yggdrasil signs in as root afterwards");
    }

    #[test]
    fn a_host_already_added_gets_the_key_from_its_details() {
        let (mut s, rx) = hosts_page_with_222();
        s.fleet = Some(ygg_ipc::FleetStatus { path: Some("/srv/.ssh/yggdrasil-20261124".into()), ..Default::default() });
        let mut rt = Runtime::new(s, view, (1320.0, 900.0), Env { system_dark: true, scale: 1.0 });
        rt.frame(0.0);
        click(&mut rt, "add-fleet-key");
        assert!(rt.state.fleet_form.is_some());
        rt.update(|s, _| {
            let f = s.fleet_form.as_mut().unwrap();
            f.via = true;
            f.account = TextEdit::new("admin");
            f.password = TextEdit::new("hunter2").secure();
        });
        rt.frame(0.0);
        click(&mut rt, "fleet-submit");
        let sent = rx.try_iter().find_map(|c| match c {
            Cmd::InstallFleetKey { ips, password, via } => Some((ips, password.map(|p| p.expose().to_owned()), via)),
            _ => None,
        });
        let (ips, password, via) = sent.expect("sent");
        assert_eq!(ips, ["198.51.100.222".parse::<std::net::IpAddr>().unwrap()]);
        assert_eq!((password.as_deref(), via.as_deref()), (Some("hunter2"), Some("admin")));
        assert!(rt.state.fleet_form.is_none(), "closed, and the password with it");
    }

    #[test]
    fn the_status_page_points_to_the_servers_page_when_it_needs_you() {
        let mut s = status_fixture();
        s.target = Some(ygg_ipc::Target::Ssh(ygg_ipc::SshServer { name: "lab".into(), destination: "ratatoskr@ygg.example.lan".into(), port: None, identity: None }));
        s.apply(Msg::Refused("ygg.example.lan didn't accept this device's key.".into()));
        assert_eq!(s.servers_action(), Some("The server refused this computer's sign-in."));
        let mut rt = Runtime::new(s, view, (1320.0, 900.0), Env { system_dark: true, scale: 1.0 });
        rt.frame(0.0);
        click(&mut rt, "open-servers-action");
        assert!(rt.state.page == Page::Servers);
        // Answering again clears it.
        let mut s = status_fixture();
        s.refused = true;
        s.apply(Msg::Snapshot(Box::new(data::Snapshot {
            hosts: vec![],
            health: vec![],
            runs: vec![],
            playbooks: vec![],
            probes: vec![],
            extensions: vec![],
            extension_pages: vec![],
            status: None,
            schedules: vec![],
            abom: vec![],
            docker: vec![],
            vulns: vec![],
            certs: Default::default(),
            ca: Default::default(),
            setup: Default::default(),
            system_schedules: vec![],
            trends: Default::default(),
            accepted: vec![],
            ssh_keys: vec![],
            me: (None, ygg_core::device::Role::Admin),
            fleet: None,
        })));
        assert_eq!(s.servers_action(), None);
    }

    #[test]
    fn the_ip_field_has_focus_when_add_opens() {
        let (s, _rx) = hosts_page_with_222();
        let mut rt = Runtime::new(s, view, (1320.0, 900.0), Env { system_dark: true, scale: 1.0 });
        rt.frame(0.0);
        click(&mut rt, "add-host");
        settle(&mut rt);
        type_text(&mut rt, "192");
        assert_eq!(rt.state.host_form.as_ref().unwrap().ip.text, "192", "typing goes straight into the IP field");
        // Closing while a field has focus must not crash.
        click(&mut rt, "add-cancel");
        settle(&mut rt);
        assert!(rt.state.host_form.is_none());
    }

    /// The service's "added" reply closes the popup from outside it; the window
    /// must be clickable again straight away (no leftover backdrop).
    #[test]
    fn closing_from_the_services_reply_leaves_the_window_clickable() {
        let (s, _rx) = hosts_page_with_222();
        let mut rt = Runtime::new(s, view, (1320.0, 900.0), Env { system_dark: true, scale: 1.0 });
        rt.frame(0.0);
        click(&mut rt, "add-host");
        settle(&mut rt);
        let (x, y) = rt.find("add-host").unwrap();
        // As poll() delivers it: a committed state change.
        rt.update(|s, _| s.apply(Msg::HostAdded("10.0.0.1".parse().unwrap())));
        rt.frame(1.0 / 60.0);
        let hit = rt.element_at(x, y).map(|p| format!("{p:?}")).unwrap_or_default();
        assert!(hit.contains("add-host/"), "the + button takes clicks again, got {hit}");
    }

    #[test]
    fn edit_changes_everything_but_the_ip() {
        let (mut s, rx) = hosts_page_with_222();
        s.hosts[0].groups.insert("lan".into());
        s.hosts[0].vars.insert("http_port".into(), serde_json::json!(8080));
        let mut rt = Runtime::new(s, view, (1320.0, 900.0), Env { system_dark: true, scale: 1.0 });
        rt.frame(0.0);
        click(&mut rt, "edit-host");
        settle(&mut rt);

        let f = rt.state.host_form.as_ref().expect("Edit opens the form");
        assert_eq!(f.editing.map(|ip| ip.to_string()).as_deref(), Some("198.51.100.222"));
        assert_eq!((f.user.text.as_str(), f.groups.text.as_str()), ("ops", "lan"));
        assert!(rt.find("add-ip").is_none(), "no IP field when editing");
        assert!(rt.find("edit-ip").is_some(), "the IP is shown read-only");

        // It opens with the dialog focused, not the name field: click it first.
        type_into(&mut rt, "add-name", "dev.example.com");
        type_into(&mut rt, "add-groups", ", docker");
        click(&mut rt, "add-submit");
        let h = rx
            .try_iter()
            .find_map(|c| if let Cmd::SaveHost { host, trust: None } = c { Some(host) } else { None })
            .expect("Save changes sends an update, trusting no new key");
        assert_eq!(h.ip.to_string(), "198.51.100.222");
        assert_eq!(h.name.as_deref(), Some("dev.example.com"));
        assert_eq!(h.ansible_user.as_deref(), Some("ops"));
        assert_eq!(h.groups.iter().map(String::as_str).collect::<Vec<_>>(), ["docker", "lan"]);
        assert_eq!(h.vars["http_port"], 8080, "variables the form doesn't show are kept");

        rt.update(|s, _| s.apply(Msg::HostSaved(h.ip)));
        assert!(rt.state.host_form.is_none(), "saving closes it");
    }

    /// Clicks the Bulk actions menu item showing this text (menu items have no
    /// key of ours, and the same words appear elsewhere, e.g. "Health check").
    fn healthy(ip: IpAddr, status: Status) -> HostHealth {
        HostHealth {
            ip,
            status,
            detail: None,
            checked_at: 0,
            last_seen: None,
            latency_ms: None,
            uptime_secs: None,
            load: None,
            cpus: None,
            container: None,
            memory: None,
            privilege: None,
            filesystems: vec![],
            accepted: None,
        }
    }

    /// Seven hosts: .222 logs in as ops, .200 is low on disk, the rest are fine.
    fn fleet() -> (State, mpsc::Receiver<Cmd>) {
        let (mut s, rx) = hosts_page_with_222();
        for last in [50, 110, 180, 200, 225, 226] {
            let mut h = Host::new(format!("198.51.100.{last}").parse().unwrap());
            h.ansible_user = Some("root".into());
            s.hosts.push(h);
        }
        for h in &s.hosts {
            let status = if h.ip.to_string() == "198.51.100.200" { Status::Degraded } else { Status::Ok };
            s.health.insert(h.ip, healthy(h.ip, status));
        }
        (s, rx)
    }

    /// Select all, then the panel's actions act on every host shown.
    fn all_selected() -> (Runtime<State>, mpsc::Receiver<Cmd>) {
        let (mut s, rx) = fleet();
        s.refilter();
        let mut rt = Runtime::new(s, view, (1320.0, 900.0), Env { system_dark: true, scale: 1.0 });
        rt.frame(0.0);
        click(&mut rt, "hosts-select-all");
        settle(&mut rt);
        (rt, rx)
    }

    #[test]
    fn ticking_hosts_selects_several_and_the_panel_acts_on_them() {
        let (mut s, rx) = fleet();
        s.refilter();
        let mut rt = Runtime::new(s, view, (1320.0, 900.0), Env { system_dark: true, scale: 1.0 });
        rt.frame(0.0);
        assert!(rt.find("host-details").is_some(), "one host: its details");
        click(&mut rt, "pick-198.51.100.50");
        settle(&mut rt);
        assert_eq!(rt.state.host_picks.len(), 2, "the tick adds to the host already selected, not replaces it");
        assert!(rt.find("several").is_some(), "several hosts: the panel for them all");
        assert_eq!(rt.state.hosts_table.selected_len(), 0, "no row highlight: the ticks show them");
        click(&mut rt, "bulk-health");
        let checked = rx.try_iter().find_map(|c| if let Cmd::CheckHealth(ips) = c { Some(ips) } else { None });
        assert_eq!(checked.map(|v| v.len()), Some(2), "a health check of just those two");
        click(&mut rt, "pick-198.51.100.50");
        settle(&mut rt);
        assert!(rt.find("host-details").is_some(), "back to one host");
    }

    #[test]
    fn shift_picks_a_range_and_select_all_toggles() {
        let (mut s, _rx) = fleet();
        s.refilter();
        let ids: Vec<String> = s.hosts_shown.iter().map(|&j| s.hosts[j].inventory_name()).collect();
        s.pick_host(&ids[1]);
        s.pick_range(&ids[4]);
        assert_eq!(s.host_picks.len(), 4, "rows 1 to 4");
        s.pick_all_shown();
        assert_eq!(s.host_picks.len(), ids.len());
        s.pick_all_shown();
        assert!(s.host_picks.is_empty(), "all selected: Select all clears");
    }

    #[test]
    fn groups_change_on_every_selected_host_once_confirmed() {
        let (mut rt, rx) = all_selected();
        type_into(&mut rt, "bulk-group", "appliances");
        click(&mut rt, "bulk-group-add");
        assert!(!rx.try_iter().any(|c| matches!(c, Cmd::UpdateHosts(_))), "nothing changes before it's confirmed");
        assert!(texts(&rt).iter().any(|t| t == "Add 7 hosts to appliances?"), "{:?}", texts(&rt));
        assert!(rt.find("group-host-198.51.100.50").is_some(), "the preview lists the hosts");

        // Cancel leaves everything as it was, and the name stays for another go.
        click(&mut rt, "group-confirm-cancel");
        assert!(rt.state.group_confirm.is_none());
        assert!(rt.state.hosts.iter().all(|h| !h.groups.contains("appliances")));
        assert_eq!(rt.state.bulk_group.text, "appliances");
        assert!(!rx.try_iter().any(|c| matches!(c, Cmd::UpdateHosts(_))));

        click(&mut rt, "bulk-group-add");
        click(&mut rt, "group-confirm");
        let saved = rx.try_iter().find_map(|c| if let Cmd::UpdateHosts(h) = c { Some(h) } else { None }).expect("saved together");
        assert_eq!(saved.len(), 7);
        assert!(saved.iter().all(|h| h.groups.contains("appliances")));
        assert!(rt.state.hosts.iter().all(|h| h.groups.contains("appliances")), "shown at once");
        assert!(rt.state.bulk_group.text.is_empty(), "the box empties");
        settle(&mut rt);
        click(&mut rt, "group-remove");
        let removed = rx.try_iter().find_map(|c| if let Cmd::UpdateHosts(h) = c { Some(h) } else { None }).expect("saved");
        assert!(removed.iter().all(|h| !h.groups.contains("appliances")));
    }

    #[test]
    fn add_to_all_lists_only_the_hosts_it_adds() {
        let (mut s, rx) = fleet();
        for h in s.hosts.iter_mut().take(3) {
            h.groups.insert("games".into());
        }
        s.refilter();
        let mut rt = Runtime::new(s, view, (1320.0, 900.0), Env { system_dark: true, scale: 1.0 });
        rt.frame(0.0);
        click(&mut rt, "hosts-select-all");
        settle(&mut rt);
        click(&mut rt, "group-add-all");
        assert_eq!(rt.state.group_confirm.as_ref().map(|c| c.hosts.len()), Some(4), "asks first, about the 4 not in it");
        assert!(texts(&rt).iter().any(|t| t == "3 of the selected hosts are already in games."), "{:?}", texts(&rt));
        click(&mut rt, "group-confirm");
        let saved = rx.try_iter().find_map(|c| if let Cmd::UpdateHosts(h) = c { Some(h) } else { None }).expect("saved");
        assert_eq!(saved.len(), 4, "only the ones that weren't in it");
        assert!(rt.state.hosts.iter().all(|h| h.groups.contains("games")));
    }

    #[test]
    fn security_scan_checks_just_the_selected_hosts() {
        let (mut rt, rx) = all_selected();
        click(&mut rt, "bulk-security-scan");
        let scanned = rx.try_iter().find_map(|c| if let Cmd::VulnCheck(ips) = c { Some(ips) } else { None });
        assert_eq!(scanned.map(|v| v.len()), Some(7), "one check of the 7 selected");
        assert!(rt.state.vuln_checking, "shows it's scanning");
    }

    #[test]
    fn the_hosts_buttons_show_what_they_run_by_package_manager() {
        let (mut s, _rx) = fleet();
        let install = s.playbooks.iter_mut().find(|p| p.path.ends_with("install-available-updates.yaml")).unwrap();
        install.runs = vec![
            ygg_ipc::Runs { on: Some("dnf".into()), command: "dnf upgrade -y".into() },
            ygg_ipc::Runs { on: Some("apt".into()), command: "apt-get dist-upgrade -y".into() },
        ];
        // What the scans found: .50 runs Fedora, .110 Debian.
        let scan = |ip: &str, manager: &str| serde_json::from_value(serde_json::json!({"ip": ip, "scanned_at": 0, "packages": 0, "package_manager": manager})).unwrap();
        s.abom = vec![scan("198.51.100.50", "rpm"), scan("198.51.100.110", "dpkg")];
        s.refilter();
        s.pick_host("198.51.100.50");
        let mut rt = Runtime::new(s, view, (1320.0, 900.0), Env { system_dark: true, scale: 1.0 });
        rt.frame(0.0);
        let shown = texts(&rt);
        assert!(shown.iter().any(|t| t == "dnf upgrade -y"), "this host's command: {shown:?}");
        assert!(!shown.iter().any(|t| t.contains("apt-get")), "not another package manager's");
        assert!(shown.iter().any(|t| t == "rpm -qa, ss -tulnp, sshd -T and more"));
        assert!(shown.iter().any(|t| t == ygg_core::health::PROBE_RUNS));

        // Both hosts: either command; the confirmation, the ticked hosts' only.
        rt.update(|s, _| s.toggle_host("198.51.100.110"));
        settle(&mut rt);
        assert!(texts(&rt).iter().any(|t| t == "dnf upgrade -y or apt-get dist-upgrade -y"), "{:?}", texts(&rt));
        click(&mut rt, "bulk-install");
        settle(&mut rt);
        assert!(texts(&rt).iter().any(|t| t == "Runs: dnf upgrade -y or apt-get dist-upgrade -y"));
        click(&mut rt, "bulk-198.51.100.50");
        settle(&mut rt);
        assert!(texts(&rt).iter().any(|t| t == "Runs: apt-get dist-upgrade -y"), "{:?}", texts(&rt));
    }

    #[test]
    fn bulk_install_runs_on_the_checked_hosts() {
        let (mut rt, rx) = all_selected();
        click(&mut rt, "bulk-install");
        settle(&mut rt);
        let b = rt.state.bulk.as_ref().expect("Install updates… opens the confirmation");
        assert_eq!(b.action, BulkAction::Install);
        assert_eq!(b.selected.len(), 6, "every healthy host is checked");
        assert!(!b.selected.contains(&"198.51.100.200".parse().unwrap()), "the low-on-disk host starts unchecked");
        assert!(rt.find("bulk-sudo").is_some(), "198.51.100.222 logs in as ops, so sudo is asked for");

        click(&mut rt, "bulk-198.51.100.50");
        assert_eq!(rt.state.bulk.as_ref().unwrap().selected.len(), 5, "unchecking leaves a host out");
        type_into(&mut rt, "bulk-sudo", "sudo-pw");
        click(&mut rt, "bulk-confirm");

        let start = started(&rx).expect("confirming starts one run");
        assert_eq!(start.kind, RunKind::Playbook { path: "/pb/install-available-updates.yaml".into() });
        let limit = start.options.limit.clone().unwrap();
        assert_eq!(limit.split(',').count(), 5);
        assert!(!limit.contains("198.51.100.50,") && !limit.ends_with("198.51.100.50"));
        assert!(!limit.contains("198.51.100.200"));
        assert_eq!(start.become_password.as_ref().map(|p| p.expose()), Some("sudo-pw"));
        assert!(rt.state.bulk.is_none(), "the confirmation closes");
    }

    #[test]
    fn bulk_reboot_reboots_them_all_at_once() {
        let (mut s, rx) = fleet();
        // All healthy this time: seven hosts.
        for h in s.health.values_mut() {
            h.status = Status::Ok;
        }
        s.refilter();
        let mut rt = Runtime::new(s, view, (1320.0, 900.0), Env { system_dark: true, scale: 1.0 });
        rt.frame(0.0);
        click(&mut rt, "hosts-select-all");
        settle(&mut rt);
        click(&mut rt, "bulk-reboot");
        settle(&mut rt);
        assert_eq!(rt.state.bulk.as_ref().unwrap().action, BulkAction::Reboot);
        click(&mut rt, "bulk-confirm");
        let start = started(&rx).expect("confirming starts the reboot");
        assert_eq!(start.kind, RunKind::Playbook { path: "/pb/reboot-and-wait-for-hosts.yaml".into() });
        assert_eq!(start.options.limit.as_deref().map(|l| l.split(',').count()), Some(7));
        assert_eq!(start.options.forks, Some(7), "all seven at the same time, not five then two");
    }

    #[test]
    fn the_details_panel_widens_by_dragging_its_edge() {
        let (mut s, _rx) = fleet();
        s.refilter();
        let mut rt = Runtime::new(s, view, (1320.0, 900.0), Env { system_dark: true, scale: 1.0 });
        rt.frame(0.0);
        let before = rt.state.inspector.width();
        let (x, y) = rt.find("inspector-grip").expect("the panel has a grip");
        rt.pointer_down(x, y);
        for step in 1..=10 {
            rt.pointer_move(x - step as f32 * 20.0, y);
            rt.frame(1.0 / 60.0);
        }
        rt.pointer_up(x - 200.0, y);
        settle(&mut rt);
        assert!(rt.state.inspector.width() >= before + 150.0, "dragged 200 points left: {} -> {}", before, rt.state.inspector.width());
    }

    #[test]
    fn new_schedule_saves_steps_in_order_and_skips_password_hosts() {
        use ygg_core::health::Privilege;
        let (mut s, rx) = hosts_page_with_222();
        s.page = Page::Schedules;
        let mut h222 = healthy("198.51.100.222".parse().unwrap(), Status::Ok);
        h222.privilege = Some(Privilege::PasswordlessSudo);
        s.health.insert(h222.ip, h222);
        let mut proxmox = Host::new("198.51.100.200".parse().unwrap());
        proxmox.ansible_user = Some("ops".into());
        s.hosts.push(proxmox);
        let mut hp = healthy("198.51.100.200".parse().unwrap(), Status::Ok);
        hp.privilege = Some(Privilege::NeedsPassword);
        s.health.insert(hp.ip, hp);

        let mut rt = Runtime::new(s, view, (1320.0, 900.0), Env { system_dark: true, scale: 1.0 });
        rt.frame(0.0);
        click(&mut rt, "new-schedule-empty");
        settle(&mut rt);
        assert_eq!(rt.state.schedule_form.as_ref().expect("form opens").cron.text, "0 4 * * 0");

        // It opens with the dialog focused, not the name field: click it first.
        type_into(&mut rt, "schedule-name", "Sunday updates");
        click(&mut rt, "step-reboot-and-wait-for-hosts");
        click(&mut rt, "step-install-available-updates");
        scroll_form_down(&mut rt, "host-198.51.100.222");
        click(&mut rt, "host-198.51.100.200");
        assert!(rt.state.schedule_form.as_ref().unwrap().hosts.is_empty(), "a host needing a sudo password can't be picked");
        click(&mut rt, "host-198.51.100.222");
        click(&mut rt, "schedule-save");

        let saved = rx
            .try_iter()
            .find_map(|c| if let Cmd::SaveSchedule(s) = c { Some(s) } else { None })
            .expect("Save schedule sends it");
        assert_eq!(saved.name, "Sunday updates");
        assert_eq!(saved.steps, [std::path::PathBuf::from("/pb/reboot-and-wait-for-hosts.yaml"), "/pb/install-available-updates.yaml".into()], "in the order ticked");
        assert_eq!(saved.hosts.iter().map(ToString::to_string).collect::<Vec<_>>(), ["198.51.100.222"]);
        assert!(saved.enabled);
    }

    /// The open schedule form's scroll area (keyed by which opening it is).
    fn schedule_fields(rt: &Runtime<State>) -> String {
        format!("schedule-form-scroll-{}", rt.state.schedule_form.as_ref().expect("the schedule form is open").opened)
    }

    /// Scrolls the schedule form until `key` is fully in view.
    fn scroll_form_down(rt: &mut Runtime<State>, key: &str) {
        let ([vx, vy, vw, vh], _) = rt.presented(&schedule_fields(rt)).unwrap();
        for dy in [-5000.0, 10_000.0] {
            let ([_, y, _, h], _) = rt.presented(key).unwrap();
            if y >= vy && y + h <= vy + vh {
                return;
            }
            rt.wheel(vx + vw / 2.0, vy + vh / 2.0, dy);
            settle(rt);
        }
    }

    #[test]
    fn schedule_form_scrolls_to_the_last_host() {
        let (mut s, rx) = fleet();
        s.page = Page::Schedules;
        let mut rt = Runtime::new(s, view, (1320.0, 900.0), Env { system_dark: true, scale: 1.0 });
        rt.frame(0.0);
        click(&mut rt, "new-schedule-empty");
        settle(&mut rt);

        let ([vx, vy, vw, vh], _) = rt.presented(&schedule_fields(&rt)).expect("the form scrolls");
        let last = "host-198.51.100.226";
        let visible = |rt: &Runtime<State>| {
            let ([_, y, _, h], _) = rt.presented(last).unwrap();
            y >= vy && y + h <= vy + vh
        };
        assert!(!visible(&rt), "the last host starts below the fold");
        rt.wheel(vx + vw / 2.0, vy + vh / 2.0, -5000.0);
        settle(&mut rt);
        if !visible(&rt) {
            rt.wheel(vx + vw / 2.0, vy + vh / 2.0, 10_000.0);
            settle(&mut rt);
        }
        assert!(visible(&rt), "scrolling brings the last host into view");

        click(&mut rt, last);
        assert!(rt.state.schedule_form.as_ref().unwrap().hosts.contains(&"198.51.100.226".parse().unwrap()));
        assert!(rt.find("on-divider").is_some(), "groups and hosts are divided");
        drop(rx);
    }

    /// The Certificates tab with the screenshot data, for this role.
    fn certs_state(role: ygg_core::device::Role) -> (State, mpsc::Receiver<Cmd>) {
        let (tx, rx) = mpsc::channel();
        let mut s = init();
        fixture(&mut s);
        s.cmd = Some(tx);
        s.me = (Some("laptop".into()), role);
        s.page = Page::Abom;
        s.security_tab = SecurityTab::Certs;
        (s, rx)
    }

    #[test]
    fn certificates_are_listed_by_days_left_with_their_status() {
        let (s, _rx) = certs_state(ygg_core::device::Role::Viewer);
        let rows: Vec<(&str, certs::Status)> = s.cert_rows.iter().map(|r| (r.id.as_str(), r.status.clone())).collect();
        assert_eq!(
            rows,
            vec![
                ("w/files.example.com:443", certs::Status::Unreachable("Connection refused".into())),
                ("w/media.example.com:443", certs::Status::Expiring(18)),
                ("h/192.0.2.11/443", certs::Status::Valid),
                ("w/wiki.example.com:443", certs::Status::Untrusted("hostname mismatch".into())),
                ("h/192.0.2.26/443", certs::Status::Valid),
                ("h/192.0.2.10/8006", certs::Status::Valid),
            ],
            "one that can't be checked first, then by days left"
        );
        let mut rt = Runtime::new(s, view, (1320.0, 900.0), Env { system_dark: true, scale: 1.0 });
        rt.frame(0.0);
        let t = texts(&rt);
        for want in ["Certificates (3)", "wiki.example.com (watched)", "vps, port 443", "Not trusted", "18 days left", "Self-signed", "Let's Encrypt", "Your CA"] {
            assert!(t.iter().any(|x| x == want), "{want}: {t:?}");
        }
        assert!(!t.iter().any(|x| x == "YE2"), "the issuer's organization, not its intermediate");
        // Issuers: who signed what, the busiest first.
        for want in [
            "Let's Encrypt: 3 certificates",
            "media.example.com (watched); vps, port 443; wiki.example.com (watched)",
            "Self-signed: 1 certificate",
            "Your CA: 1 certificate",
            "docker1, port 443",
        ] {
            assert!(t.iter().any(|x| x == want), "{want}: {t:?}");
        }
        // What self-signed and your CA's mean is on an (i) beside them, not written out.
        assert!(rt.find("issuer-note-1").is_some() && rt.find("issuer-note-2").is_some() && rt.find("issuer-note-0").is_none());
        assert!(!t.iter().any(|x| x.starts_with("Each signed by itself")));
        // Why, in full, beside it.
        rt.update(|s, _| s.certs_table.select("w/wiki.example.com:443".to_owned()));
        rt.frame(0.0);
        assert!(texts(&rt).iter().any(|x| x == "Not trusted: hostname mismatch"));
    }

    #[test]
    fn certificate_buttons_go_by_role() {
        use ygg_core::device::Role;
        for (role, watch, check) in [(Role::Viewer, false, false), (Role::Operator, false, true), (Role::Admin, true, true)] {
            let (mut s, rx) = certs_state(role);
            s.certs_table.select("w/files.example.com:443".to_owned());
            let mut rt = Runtime::new(s, view, (1320.0, 900.0), Env { system_dark: true, scale: 1.0 });
            rt.frame(0.0);
            assert_eq!(rt.find("cert-watch").is_some(), watch, "{role:?}: Watch a name…");
            assert_eq!(rt.find("cert-unwatch").is_some(), watch, "{role:?}: Stop watching");
            assert_eq!(rt.find("cert-check").is_some(), check, "{role:?}: Check now");
            if check {
                click(&mut rt, "cert-check");
                assert!(rx.try_iter().any(|c| matches!(c, Cmd::CheckCerts)), "{role:?} checks");
                assert!(rt.state.certs_checking);
            }
            if watch {
                click(&mut rt, "cert-unwatch");
                let gone = rx.try_iter().find_map(|c| if let Cmd::UnwatchCert(w) = c { Some(w) } else { None });
                assert_eq!(gone.map(|w| w.label()).as_deref(), Some("files.example.com:443"));
            }
        }
    }

    #[test]
    fn a_hosts_certificate_offers_renew_to_operators_for_that_host() {
        use ygg_core::device::Role;
        for role in [Role::Viewer, Role::Operator] {
            let (mut s, rx) = certs_state(role);
            s.playbooks.push(PlaybookInfo {
                path: "/usr/share/yggdrasil/playbooks/renew-certificates.yaml".into(),
                title: Some("Renew certificates".into()),
                fields: vec![],
                asks_password: false,
                vars_help: vec![],
                builtin: true,
                extension: None,
                reboots: false,
                runs: vec![],
            });
            s.certs_table.select("h/192.0.2.11/443".to_owned());
            let mut rt = Runtime::new(s, view, (1320.0, 900.0), Env { system_dark: true, scale: 1.0 });
            rt.frame(0.0);
            if role == Role::Viewer {
                assert!(rt.find("cert-renew").is_none(), "viewers run nothing");
                continue;
            }
            click(&mut rt, "cert-renew");
            settle(&mut rt);
            assert_eq!(rt.state.form.limit.text, "192.0.2.11", "that host");
            assert!(texts(&rt).iter().any(|t| t == "Dry run (check)"), "Dry run there, to test first");
            click(&mut rt, "run-dialog-run");
            settle(&mut rt);
            let start = rx.try_iter().find_map(|c| if let Cmd::Start(start) = c { Some(start) } else { None }).expect("a run");
            assert!(matches!(&start.kind, RunKind::Playbook { path } if path.ends_with("renew-certificates.yaml")), "{:?}", start.kind);

            // A watched name isn't a host: nothing to renew from here.
            rt.update(|s, _| s.certs_table.select("w/media.example.com:443".to_owned()));
            rt.frame(0.0);
            assert!(rt.find("cert-renew").is_none());
        }
    }

    #[test]
    fn your_ca_by_role() {
        use ygg_core::device::Role;
        for role in [Role::Viewer, Role::Operator, Role::Admin] {
            let (s, rx) = certs_state(role);
            let mut rt = Runtime::new(s, view, (1320.0, 1000.0), Env { system_dark: true, scale: 1.0 });
            rt.frame(0.0);
            let t = texts(&rt);
            let what = format!("Home Lab CA, for example.lan, home.arpa and everything under them. Valid until {}.", ygg_core::abom::date(rt.state.ca.ca.as_ref().unwrap().not_after));
            assert!(t.contains(&what), "{t:?}");
            assert!(t.iter().any(|x| x.starts_with("8C:87:7F")), "its fingerprint, for everyone");
            assert!(t.iter().any(|x| x.starts_with("nas.example.lan, *.nas.example.lan: until ") && x.ends_with(", asked by laptop")), "newest first: {t:?}");
            assert!(rt.find("ca-copy").is_some(), "{role:?} copies its certificate");
            let operate = role != Role::Viewer;
            assert_eq!((rt.find("ca-get").is_some(), rt.find("ca-trust").is_some()), (operate, operate), "{role:?}");
            assert!(rt.find("ca-make").is_none(), "made once");
            if operate {
                click(&mut rt, "ca-trust");
                settle(&mut rt);
                assert!(rt.state.run_dialog.as_ref().is_some_and(|d| d.path.ends_with("trust-yggdrasil-ca.yaml")));
                assert_eq!(rt.state.form.limit.text, "", "the hosts are picked in the form");
                drop(rx);
            }
        }
        // None yet: admins make one; the rest are told who can.
        for (role, make) in [(Role::Operator, false), (Role::Admin, true)] {
            let (mut s, _rx) = certs_state(role);
            s.ca = Default::default();
            let mut rt = Runtime::new(s, view, (1320.0, 1000.0), Env { system_dark: true, scale: 1.0 });
            rt.frame(0.0);
            assert_eq!(rt.find("ca-make").is_some(), make, "{role:?}");
            assert_eq!(texts(&rt).iter().any(|t| t == "There's none yet: an admin can make one."), !make);
        }
    }

    #[test]
    fn making_a_ca_asks_for_its_name_and_domains() {
        let (mut s, rx) = certs_state(ygg_core::device::Role::Admin);
        s.ca = Default::default();
        let mut rt = Runtime::new(s, view, (1320.0, 1000.0), Env { system_dark: true, scale: 1.0 });
        rt.frame(0.0);
        click(&mut rt, "ca-make");
        settle(&mut rt);
        type_into(&mut rt, "ca-form-name", "Home Lab CA");
        click(&mut rt, "ca-form-make");
        assert!(texts(&rt).iter().any(|t| t.contains("at least one domain")), "{:?}", texts(&rt));
        rt.update(|s, _| s.ca_form.as_mut().unwrap().domains = TextEdit::new("192.0.2.1"));
        click(&mut rt, "ca-form-make");
        assert!(rt.find("ca-form-error").is_some());
        assert!(!rx.try_iter().any(|c| matches!(c, Cmd::CreateCa { .. })), "nothing sent");
        rt.update(|s, _| s.ca_form.as_mut().unwrap().domains = TextEdit::new("Example.lan, home.arpa"));
        click(&mut rt, "ca-form-make");
        let sent = rx.try_iter().find_map(|c| if let Cmd::CreateCa { name, domains } = c { Some((name, domains)) } else { None });
        assert_eq!(sent, Some(("Home Lab CA".to_owned(), vec!["example.lan".to_owned(), "home.arpa".to_owned()])));
        rt.update(|s, _| s.apply(Msg::CaCreated(Err("there's a CA already".into()))));
        assert_eq!(rt.state.ca_form.as_ref().and_then(|f| f.error.as_deref()), Some("there's a CA already"), "said in the dialog");
    }

    #[test]
    fn watching_asks_for_a_name_and_port_and_refuses_a_bad_one() {
        let (s, rx) = certs_state(ygg_core::device::Role::Admin);
        let mut rt = Runtime::new(s, view, (1320.0, 900.0), Env { system_dark: true, scale: 1.0 });
        rt.frame(0.0);
        click(&mut rt, "cert-watch");
        settle(&mut rt);
        click(&mut rt, "cert-watch-submit");
        assert!(texts(&rt).iter().any(|t| t.starts_with("Give the name to check")), "an empty name");
        type_into(&mut rt, "cert-watch-name", "not a name");
        click(&mut rt, "cert-watch-submit");
        assert!(rt.find("cert-watch-error").is_some(), "refused");
        assert!(!rx.try_iter().any(|c| matches!(c, Cmd::WatchCert(_))), "nothing sent");

        rt.update(|s, _| {
            let f = s.cert_watch.as_mut().unwrap();
            f.name = TextEdit::new("Plex.Example.com");
            f.port = TextEdit::new("99999");
        });
        click(&mut rt, "cert-watch-submit");
        assert!(texts(&rt).iter().any(|t| t.contains("isn't a port")), "{:?}", texts(&rt));
        rt.update(|s, _| s.cert_watch.as_mut().unwrap().port = TextEdit::new("8443"));
        click(&mut rt, "cert-watch-submit");
        let w = rx.try_iter().find_map(|c| if let Cmd::WatchCert(w) = c { Some(w) } else { None }).expect("sent");
        assert_eq!(w.label(), "plex.example.com:8443");

        // Watched: the dialog closes, its row is picked and it's checked now.
        rt.update(|s, _| s.apply(Msg::CertWatched(Ok(w))));
        assert!(rt.state.cert_watch.is_none());
        assert_eq!(rt.state.certs_table.selected().next().map(|id| id.to_string()).as_deref(), Some("w/plex.example.com:8443"));
        assert!(rx.try_iter().any(|c| matches!(c, Cmd::CheckCerts)));
    }

    #[test]
    fn a_watched_certificate_that_needs_looking_at_is_a_security_alert() {
        let (mut s, _rx) = certs_state(ygg_core::device::Role::Viewer);
        s.page = Page::Overview;
        let certs: Vec<(bool, String)> =
            vulns::security_alerts(&s).into_iter().filter(|a| matches!(a.shows, vulns::Shows::Cert(_))).map(|a| (a.critical, a.msg)).collect();
        assert_eq!(
            certs,
            vec![
                (true, "Certificate on wiki.example.com isn't trusted: hostname mismatch.".to_owned()),
                (false, "Certificate on media.example.com expires in 18 days.".to_owned()),
                (false, "Certificate on files.example.com can't be checked: Connection refused.".to_owned()),
            ],
            "not trusted in red first; the hosts' own certificates are host findings, not here"
        );
        let wiki = vulns::security_alerts(&s).into_iter().find(|a| a.msg.contains("wiki")).unwrap();
        vulns::show(&mut s, &wiki.shows);
        assert!(s.page == Page::Abom && s.security_tab == SecurityTab::Certs);
        assert_eq!(s.certs_table.selected().next().map(|id| id.to_string()).as_deref(), Some("w/wiki.example.com:443"));
    }

    #[test]
    fn a_day_cell_counts_maintenance_apart() {
        use ygg_core::history::Day;
        let mut s = init();
        s.loaded = true;
        s.page = Page::Overview;
        s.hosts = vec![Host::new("192.0.2.10".parse().unwrap())];
        s.refilter();
        let today = ygg_core::schedule::local_day_start(ygg_core::health::now_unix());
        s.trends.since = Some(today - 89 * 86_400);
        s.trends.days = (0..90u64).rev().map(|ago| Day { at: today - ago * 86_400, checks: 0, up: 0, maintenance: 0 }).collect();
        // Yesterday: everything answered but 4 checks during a reboot; today: only maintenance.
        s.trends.days[88] = Day { at: today - 86_400, checks: 288, up: 288, maintenance: 4 };
        s.trends.days[89] = Day { at: today, checks: 0, up: 0, maintenance: 2 };
        let mut rt = Runtime::new(s, view, (1320.0, 1400.0), Env { system_dark: true, scale: 1.0 });
        rt.frame(0.0);
        let helps: Vec<String> = rt.elements().into_iter().filter_map(|e| e.help).collect();
        assert!(helps.iter().any(|h| h.ends_with(": 100% of 288 checks answered, 4 during maintenance")), "{helps:?}");
        assert!(helps.iter().any(|h| h.ends_with(": 2 during maintenance")), "{helps:?}");
    }

    /// A day's missed checks, as the service would answer them.
    fn missed_answer(from: u64, to: u64) -> ygg_core::missed::Missed {
        use ygg_core::missed::{FailedRun, HostSpans, Maintenance, Missed, Span};
        let span = |at: u64, checks, reasons: &[&str]| Span { from: at, to: at + (checks as u64 - 1) * 300, checks, reasons: reasons.iter().map(|r| (*r).to_owned()).collect() };
        Missed {
            from,
            to,
            checks: 2520,
            answered: 2517,
            maintenance: 4,
            hosts: vec![HostSpans { ip: "192.0.2.11".parse().unwrap(), checks: 3, spans: vec![span(from + 11_400, 3, &["Connection timed out"])] }],
            maintenance_runs: vec![Maintenance {
                run: Some(412),
                title: "Full update".into(),
                hosts: vec![HostSpans { ip: "192.0.2.10".parse().unwrap(), checks: 4, spans: vec![span(from + 14_520, 4, &["Connection refused"])] }],
            }],
            failed_runs: vec![FailedRun {
                id: 410,
                title: "Update Docker containers".into(),
                status: ygg_core::run::RunStatus::Partial,
                started_at: from + 10_800,
                hosts: vec!["192.0.2.10".into()],
                problem: Some("error from registry: toomanyrequests".into()),
            }],
            partly_hourly: false,
        }
    }

    #[test]
    fn a_day_opens_what_was_missed_and_its_links_go_there() {
        use ygg_core::history::Day;
        for role in [ygg_core::device::Role::Viewer, ygg_core::device::Role::Admin] {
            let (tx, rx) = mpsc::channel();
            let mut s = init();
            s.loaded = true;
            s.cmd = Some(tx);
            s.me = (Some("laptop".into()), role);
            s.page = Page::Overview;
            let mut nas = Host::new("192.0.2.10".parse().unwrap());
            nas.name = Some("nas.example.lan".into());
            s.hosts = vec![nas, Host::new("192.0.2.11".parse().unwrap())];
            s.refilter();
            let today = ygg_core::schedule::local_day_start(ygg_core::health::now_unix());
            s.trends.since = Some(today - 89 * 86_400);
            s.trends.days = (0..90u64).rev().map(|ago| Day { at: today - ago * 86_400, checks: 2520, up: 2520, maintenance: 0 }).collect();
            s.trends.days[88].up = 2517;
            let mut rt = Runtime::new(s, view, (1320.0, 1400.0), Env { system_dark: true, scale: 1.0 });
            rt.frame(0.0);

            // Yesterday's cell asks for yesterday.
            let (from, to) = (today - 86_400, today);
            click(&mut rt, "ov-day-88");
            let asked: Vec<(u64, u64)> = rx.try_iter().filter_map(|c| match c {
                Cmd::MissedChecks { from, to } => Some((from, to)),
                _ => None,
            }).collect();
            assert_eq!(asked.len(), 1, "{role:?}");
            let (f, t) = asked[0];
            assert_eq!(f, from);
            assert!(t >= to && t <= to + 3_600, "to the next midnight");
            assert!(texts(&rt).iter().any(|x| x == "Loading…"));

            // An answer for another span is ignored; this one shows.
            rt.update(|s, _| s.apply(Msg::MissedChecks { from: 1, to: 2, result: Ok(missed_answer(1, 2)) }));
            rt.update(|s, _| s.apply(Msg::MissedChecks { from: f, to: t, result: Ok(missed_answer(f, t)) }));
            settle(&mut rt);
            let x = texts(&rt);
            let day = ygg_core::schedule::local_day(from);
            for want in [
                format!("{day}: 3 of 2520 checks missed"),
                "4 checks during maintenance, not counted.".to_owned(),
                "Missed".to_owned(),
                "192.0.2.11, 3 checks".to_owned(),
                "Maintenance".to_owned(),
                "Run #412: Full update".to_owned(),
                "Failed runs".to_owned(),
                "Run #410: Update Docker containers, partial, failed on nas.example.lan (192.0.2.10)".to_owned(),
                "error from registry: toomanyrequests".to_owned(),
            ] {
                assert!(x.contains(&want), "{want}: {x:?}");
            }
            assert!(x.iter().any(|y| y.ends_with(", 3 checks: Connection timed out")), "{x:?}");
            assert!(x.iter().any(|y| y.starts_with("nas.example.lan (192.0.2.10): ") && y.ends_with("4 checks: Connection refused")), "{x:?}");

            // A run opens on Runs; the popup closes.
            click(&mut rt, "missed-run-0-open");
            assert!(rt.state.page == Page::Runs && rt.state.selected_run == Some(410) && rt.state.missed.is_none());
            // A host opens on Hosts.
            rt.update(|s, _| {
                s.page = Page::Overview;
                crate::missed::open(s, "Last 7 days", from, to);
                crate::missed::answered(s, from, to, Ok(missed_answer(from, to)));
            });
            settle(&mut rt);
            click(&mut rt, "missed-host-0-open");
            assert!(rt.state.page == Page::Hosts && rt.state.missed.is_none());
        }
    }

    fn texts(rt: &Runtime<State>) -> Vec<String> {
        rt.elements().into_iter().filter_map(|e| e.text).collect()
    }

    fn status_fixture() -> State {
        let mut s = init();
        s.target = Some(ygg_ipc::Target::Local("/run/user/1000/yggdrasil.sock".into()));
        s.loaded = true;
        s.page = Page::Status;
        s.fresh_at = ygg_core::health::now_unix() - 840;
        s.app_status = Some(AppStatus {
            version: "0.1.0".into(),
            protocol: ygg_ipc::PROTOCOL_VERSION,
            build: ygg_core::BUILD_ID.into(),
            pid: 1,
            user: "ops".into(),
            hostname: "ygg".into(),
            os: "Fedora Linux 44 (Server Edition)".into(),
            started_at: 0,
            health_interval_secs: 0,
            health_schedule: "Every 5 minutes".into(),
            last_health_round: None,
            running_runs: 0,
            database: ygg_ipc::DbStatus {
                path: "/db".into(),
                size_bytes: 1,
                schema_version: 5,
                hosts: 0,
                groups: 0,
                health_records: 0,
                runs: 0,
                run_events: 0,
            },
            ansible: ygg_ipc::AnsibleStatus {
                core_version: None,
                posix_version: None,
                inventory_script: "/x".into(),
                playbook_dirs: vec![],
            },
            secrets: 0,
            files: vec![],
        });
        s
    }

    #[test]
    fn status_page_never_vouches_for_stale_data() {
        // Fresh: all good.
        let mut rt = Runtime::new(status_fixture(), view, (1320.0, 900.0), Env { system_dark: true, scale: 1.0 });
        rt.frame(0.0);
        assert!(texts(&rt).iter().any(|t| t == "All checks passed."));

        // Refused for being older than the service.
        let mut s = status_fixture();
        s.error = Some(
            "protocol mismatch: this program is older than the service (it speaks v6, the service v7). Close it and open it again; if that doesn't help, reinstall it."
                .into(),
        );
        // Expanded, the navigation says it in words (collapsed it's a gold dot,
        // and the banner on every page says it in full).
        s.nav_expanded = true;
        let mut rt = Runtime::new(s, view, (1320.0, 900.0), Env { system_dark: true, scale: 1.0 });
        rt.frame(0.0);
        let t = texts(&rt);
        assert!(t.iter().any(|t| t == "This window is out of date."), "{t:?}");
        assert!(t.iter().any(|t| t.starts_with("Showing the last known state, from 14 minutes ago")));
        assert!(t.iter().any(|t| t == "Restart required"));
        assert!(!t.iter().any(|t| t == "All checks passed."), "stale data isn't vouched for");
        assert!(!t.iter().any(|t| t.contains("the same as the service")));

        // Service down.
        let mut s = status_fixture();
        s.error = Some("can't reach the Yggdrasil service".into());
        let mut rt = Runtime::new(s, view, (1320.0, 900.0), Env { system_dark: true, scale: 1.0 });
        rt.frame(0.0);
        let t = texts(&rt);
        assert!(t.iter().any(|t| t == "Unable to connect to the service."));
        assert!(!t.iter().any(|t| t == "All checks passed."));
    }

    #[test]
    fn the_status_page_lists_extensions_and_why_one_isnt_loaded() {
        let extension = |id: &str, problem: Option<&str>| ygg_ipc::ExtensionInfo {
            id: id.into(),
            name: format!("Test {id}"),
            version: "0.1.0".into(),
            author: "Someone".into(),
            about: "A made-up game server.".into(),
            icon: None,
            problem: problem.map(Into::into),
        };
        let mut s = status_fixture();
        s.extensions = vec![extension("game", None), extension("newer", Some("it's written for a newer Yggdrasil (extension format 2); this one reads format 1"))];
        let mut rt = Runtime::new(s, view, (1320.0, 2400.0), Env { system_dark: true, scale: 1.0 });
        rt.frame(0.0);
        assert!(rt.find("extension-game").is_some() && rt.find("extension-newer").is_some());
        let t = texts(&rt);
        assert!(t.iter().any(|t| t == "Not loaded: it's written for a newer Yggdrasil (extension format 2); this one reads format 1."), "{t:?}");
        assert!(t.iter().any(|t| t == "A made-up game server."), "a loaded one says what it's for");
        assert!(t.iter().any(|t| t == "1 extension can't be loaded."), "the verdict counts it: {t:?}");

        // None yet: how to add one.
        let mut rt = Runtime::new(status_fixture(), view, (1320.0, 2400.0), Env { system_dark: true, scale: 1.0 });
        rt.frame(0.0);
        assert!(rt.find("no-extensions").is_some());
        assert!(texts(&rt).iter().any(|t| t == "All checks passed."));
    }

    #[test]
    fn status_page_names_the_server_it_is_connected_to() {
        let mut s = status_fixture();
        s.target = Some(ygg_ipc::Target::Ssh(ygg_ipc::SshServer {
            name: "lab".into(),
            destination: "ratatoskr@ygg.example.lan".into(),
            port: Some(2222),
            identity: Some("/nowhere/.ssh/lab_device".into()),
        }));
        s.me = (Some("laptop".into()), ygg_core::device::Role::Operator);
        s.nav_expanded = true;
        let mut rt = Runtime::new(s, view, (1320.0, 900.0), Env { system_dark: true, scale: 1.0 });
        rt.frame(0.0);
        let t = texts(&rt);
        for want in [
            "lab",
            "ratatoskr@ygg.example.lan, port 2222",
            "ygg, Fedora Linux 44 (Server Edition)",
            "laptop (Operator: can run playbooks, checks and scans)",
            "/nowhere/.ssh/lab_device",
            "Connected to lab",
        ] {
            assert!(t.iter().any(|t| t == want), "{want:?} in {t:?}");
        }

        // Unreachable: the page and the navigation say which server.
        let mut s = rt.state;
        s.error = Some("Couldn't connect to ygg.example.lan: nothing answers on port 2222.".into());
        let mut rt = Runtime::new(s, view, (1320.0, 900.0), Env { system_dark: true, scale: 1.0 });
        rt.frame(0.0);
        let t = texts(&rt);
        assert!(t.iter().any(|t| t == "Unable to connect to lab."), "{t:?}");
        assert!(t.iter().any(|t| t == "Unable to connect to lab"), "{t:?}");
        assert!(t.iter().any(|t| t == "ratatoskr@ygg.example.lan, port 2222"), "the server is still shown");
    }

    #[test]
    fn delete_needs_delete_typed_out() {
        let (s, rx) = hosts_page_with_222();
        let mut rt = Runtime::new(s, view, (1320.0, 900.0), Env { system_dark: true, scale: 1.0 });
        rt.frame(0.0);
        let deleted = |rx: &mpsc::Receiver<Cmd>| rx.try_iter().any(|c| matches!(c, Cmd::DeleteHost(_)));

        for typed in ["", "delete", "DELET", "DELETE "] {
            click(&mut rt, "delete-host");
            settle(&mut rt);
            assert!(rt.state.delete_host.is_some(), "the button opens the confirmation");
            if !typed.is_empty() {
                type_text(&mut rt, typed);
            }
            click(&mut rt, "delete-confirm");
            assert!(!deleted(&rx), "{typed:?} must not delete");
            click(&mut rt, "delete-cancel");
            settle(&mut rt);
            assert!(rt.state.delete_host.is_none(), "Cancel closes it");
        }

        click(&mut rt, "delete-host");
        settle(&mut rt);
        type_text(&mut rt, "DELETE");
        assert!(rt.state.delete_host.as_ref().unwrap().confirmed());
        click(&mut rt, "delete-confirm");
        assert!(deleted(&rx), "DELETE deletes");
    }

    #[test]
    fn a_previous_runs_events_dont_leak_into_the_log() {
        let mut s = init();
        s.log_generation = 2;
        s.apply(Msg::Event { generation: 1, event: RunEvent::TaskStart { name: "old".into() } });
        s.apply(Msg::Event { generation: 2, event: RunEvent::TaskStart { name: "new".into() } });
        assert_eq!(s.log, [RunEvent::TaskStart { name: "new".into() }]);
    }

    /// Needs the real service: `cargo test -p ygg-ui -- --ignored`.
    /// Pings plex through the worker exactly as the window does.
    #[test]
    #[ignore]
    fn worker_runs_and_follows_against_the_service() {
        let paths = Paths::from_env().unwrap();
        let inbox: Inbox = Default::default();
        let tx = data::start(ygg_ipc::Target::Local(paths.socket), inbox.clone(), std::sync::Arc::new(|| {}));
        tx.send(Cmd::Start(Box::new(StartRun {
            kind: RunKind::AdHoc { pattern: "198.51.100.110".into(), module: "ansible.builtin.ping".into(), args: None },
            options: RunOptions::default(),
            ssh_password: None,
            become_password: None,
            retry_of: None,
        })))
        .unwrap();

        let deadline = Instant::now() + Duration::from_secs(60);
        let mut s = init();
        while Instant::now() < deadline {
            for msg in std::mem::take(&mut *inbox.lock().unwrap()) {
                if let Msg::Started(id) = msg {
                    s.log_generation += 1;
                    tx.send(Cmd::Follow { id, generation: s.log_generation }).unwrap();
                    continue;
                }
                s.apply(msg);
            }
            if let Some(RunEvent::Finished { record }) = s.log.last() {
                assert_eq!(record.status, RunStatus::Succeeded, "{record:?}");
                assert!(s.log.iter().any(|e| matches!(e, RunEvent::HostResult { .. })));
                return;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        panic!("run didn't finish in 60s; log: {:?}", s.log);
    }

    #[test]
    fn the_schedule_form_opens_at_the_top_with_the_dialog_focused() {
        let (mut s, _rx) = fleet();
        s.page = Page::Schedules;
        let mut rt = Runtime::new(s, view, (1320.0, 900.0), Env { system_dark: true, scale: 1.0 });
        rt.frame(0.0);
        click(&mut rt, "new-schedule");
        settle(&mut rt);
        // The dialog has focus, not a field: no caret for the input method to pull back into view.
        let focused: Vec<String> = rt.elements().into_iter().filter(|e| e.focused).map(|e| e.path).collect();
        assert!(!focused.is_empty() && focused.iter().all(|p| p.contains("schedule-form-dialog") && !p.ends_with("/input")), "{focused:?}");

        let top = rt.presented("schedule-name").unwrap().0[1];
        let ([x, y, w, h], _) = rt.presented(&schedule_fields(&rt)).unwrap();
        for _ in 0..12 {
            rt.wheel(x + w / 2.0, y + h / 2.0, -120.0);
            // What IBus sends as a caret moves on screen. With a focused field, this scrolled it back.
            rt.ime(rune::Ime::Preedit(String::new(), None, Vec::new()));
            for _ in 0..20 {
                rt.frame(1.0 / 60.0);
            }
        }
        let ([_, last, _, lh], _) = rt.presented("host-198.51.100.226").unwrap();
        assert!(last + lh <= y + h, "the end of the form came into view ({last} + {lh} vs {y} + {h})");

        click(&mut rt, "schedule-cancel");
        // At once, while the old one is still on its way out: it would come back as it was.
        click(&mut rt, "new-schedule");
        settle(&mut rt);
        assert_eq!(rt.presented("schedule-name").map(|p| p.0[1]), Some(top), "opened where it was left, not at the top");
    }

    #[test]
    fn the_playbook_editor_opens_at_the_top_with_the_dialog_focused() {
        let (mut s, _rx) = fleet();
        s.page = Page::Playbooks;
        let mut rt = Runtime::new(s, view, (1320.0, 900.0), Env { system_dark: true, scale: 1.0 });
        rt.frame(0.0);
        let long: String = (0..300).map(|i| format!("# line {i}\n")).collect();
        let open = |rt: &mut Runtime<State>| {
            rt.update(|s, _| s.apply(Msg::PlaybookOpened("/pb/long.yaml".into(), long.clone())));
            settle(rt);
        };
        // Where the open editor's text starts on screen.
        let text_top = |rt: &Runtime<State>| {
            let key = format!("/playbook-text-{}/", rt.state.playbook_editor.as_ref()?.opened);
            rt.elements().into_iter().find(|e| e.path.contains(&key) && e.path.ends_with("/input")).map(|e| e.rect[1])
        };
        open(&mut rt);
        let focused: Vec<String> = rt.elements().into_iter().filter(|e| e.focused).map(|e| e.path).collect();
        assert!(!focused.is_empty() && focused.iter().all(|p| p.contains("playbook-editor-dialog") && !p.ends_with("/input")), "{focused:?}");
        let top = text_top(&rt).unwrap();
        rt.ime(rune::Ime::Preedit(String::new(), None, Vec::new()));
        settle(&mut rt);
        assert_eq!(text_top(&rt), Some(top), "no caret at the end for the input method to scroll to");

        let (x, y) = rt.find(&format!("playbook-text-{}", rt.state.playbook_editor.as_ref().unwrap().opened)).unwrap();
        for _ in 0..3 {
            rt.wheel(x, y, -400.0);
            settle(&mut rt);
        }
        assert!(text_top(&rt).is_some_and(|t| t < top - 100.0), "the wheel scrolls the text");
        rt.update(|s, _| s.playbook_editor = None);
        rt.frame(1.0 / 60.0);
        open(&mut rt);
        assert_eq!(text_top(&rt), Some(top), "opened where the last was left, not at the top");
    }
}
