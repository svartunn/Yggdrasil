//! `yggdrasil` command line.
//!
//! Every command except `init` and `secret` talks to the `yggdrasild` service,
//! which owns the database. Those two work directly on files and don't need it.

use std::collections::HashMap;
use std::io::{IsTerminal, Read, Write};
use std::net::IpAddr;
use std::path::PathBuf;
use std::process::ExitCode;

use anyhow::{Context, Result, bail};
use clap::{Parser, Subcommand};
use ygg_core::Host;
use ygg_core::health::{HostHealth, Status, is_mnt, now_unix, short_duration};
use ygg_core::paths::Paths;
use ygg_core::run::{Outcome, RunEvent, RunKind, RunOptions};
use ygg_ipc::{Client, StartRun};

mod key;
mod remote;
mod runs;
mod scan;
use ygg_secrets::{ExposeSecret, SecretBox, Vault};
use zeroize::Zeroizing;

#[derive(Parser)]
#[command(
    name = "yggdrasil",
    version = ygg_core::VERSION,
    about = "Homelab manager",
    long_about = "Homelab manager.\n\n\
        Every command except `init` and `secret` talks to the yggdrasild service: on your Yggdrasil \
        server, through ssh (`yggdrasil servers`), or on the server itself (systemctl status yggdrasild). \
        Those two work without it.",
    after_help = "Examples:\n  \
        yggdrasil inventory list\n  \
        yggdrasil health check\n  \
        yggdrasil abom\n  \
        yggdrasil docker\n  \
        yggdrasil secret set proxmox.api-token\n\n\
        Run `yggdrasil <command> --help` for details on any command."
)]
struct Cli {
    /// The Yggdrasil to talk to: a saved server's name (`yggdrasil servers`), or
    /// `local` for this computer's. Without it: $YGG_SERVER, then the saved
    /// default, then this computer.
    #[arg(long, global = true, value_name = "NAME")]
    server: Option<String>,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Create the master key in ~/.treeroot (one time only)
    #[command(long_about = "Create the master key (~/.treeroot/heartwood.key) that encrypts every secret.\n\n\
        Refuses to run if a key already exists. Back the key up offline: without it, \
        stored secrets can't be recovered.")]
    Init,
    /// Your defaults for new hosts: login user, key, groups, home networks (asked, never assumed)
    #[command(
        long_about = "Choose the defaults that adding a host (and Windows setup) offers first: who \
            hosts log in as, which key, which groups, and your home networks (what lock-downs allow). \
            A fresh install has none: nothing about anyone's setup is built in.\n\n\
            With no options it shows what it finds (users and keys your hosts already use, your keys \
            in ~/.ssh, the networks this machine is on) and asks for each. Defaults are only ever \
            offered: adding a host still asks, and Enter takes the default.",
        after_help = "Examples:\n  \
            yggdrasil setup                                       ask for each, with suggestions\n  \
            yggdrasil setup --user admin --key ~/.ssh/homelab --group lan --network 192.0.2.0/24\n  \
            yggdrasil setup --show                                what's saved\n  \
            yggdrasil setup --clear                               forget them"
    )]
    Setup {
        /// Default login user
        #[arg(long)]
        user: Option<String>,
        /// Default private key path
        #[arg(long)]
        key: Option<PathBuf>,
        /// Default group; repeat for several
        #[arg(long = "group")]
        groups: Vec<String>,
        /// A home network, as CIDR; repeat for several
        #[arg(long = "network")]
        networks: Vec<String>,
        /// Only show what's saved
        #[arg(long)]
        show: bool,
        /// Forget all defaults
        #[arg(long)]
        clear: bool,
    },
    /// Yggdrasil's own health: service, database, Ansible, file permissions
    #[command(long_about = "Show Yggdrasil's own health: the service, its database, Ansible, \
        and the permissions of every file it depends on (with the command to fix any that are wrong).\n\n\
        If the service isn't running: on the server, systemctl start yggdrasild")]
    Status,
    /// Manage encrypted secrets (API tokens and the like)
    #[command(
        subcommand,
        long_about = "Manage encrypted secrets: API tokens and the like.\n\n\
            Each secret is an age-encrypted file in /var/lib/ratatoskr/saplings on the server, \
            unlocked by the master key in /var/lib/ratatoskr/.treeroot. Server login passwords are never stored here; Ansible asks for those \
            at a prompt (-k)."
    )]
    Secret(SecretCmd),
    /// Manage the host inventory
    #[command(
        subcommand,
        long_about = "Manage the host inventory.\n\n\
            Hosts are keyed by IP, which is what Ansible connects to. The display name is shown \
            as `name (ip)`. Ansible reads this inventory through yggdrasil-inventory."
    )]
    Inventory(InventoryCmd),
    /// Show host health (latest results), or run checks now
    #[command(
        long_about = "Show the latest health check result for each host.\n\n\
            The service checks every host every 5 minutes: SSH reachability, host key, uptime, \
            load (as a % of its CPUs; not shown for containers, which see their host's), memory, \
            disk use, whether it's a container, and whether it can run unattended (root login or \
            passwordless sudo, which schedules require). A filesystem at 90% or more marks the \
            host degraded.",
        after_help = "Examples:\n  \
            yggdrasil health                         latest results\n  \
            yggdrasil health check                   check every host now\n  \
            yggdrasil health check 192.0.2.10        check one host now\n  \
            yggdrasil health show 192.0.2.50         everything about one host, every filesystem\n\n\
            Mounts under /mnt are listed by `health show` but left out of the summary \
            and never mark a host degraded."
    )]
    Health {
        #[command(subcommand)]
        cmd: Option<HealthCmd>,
    },
    /// Run a playbook and watch it live
    #[command(
        long_about = "Run a playbook through the service and watch it live.\n\n\
            Hosts are reached with their SSH key. If some refuse the key, you're offered a retry \
            of just those hosts with a password typed at a prompt (never stored). Use -k to \
            supply a password up front; the key is still tried first.\n\n\
            Ctrl-C stops watching but not the run. Re-attach with `yggdrasil runs log <id>`, \
            stop it with `yggdrasil runs cancel <id>`.",
        after_help = "Examples:\n  \
            yggdrasil run first-time-server-setup -l 192.0.2.60 -k  first-time setup of a new server\n  \
            yggdrasil run playbook.yml --check --diff    dry run, show what would change\n  \
            yggdrasil run playbook.yml -t updates        only the tasks tagged `updates`"
    )]
    Run {
        /// Playbook: a path, or the name of one in your playbook directories
        /// (`yggdrasil playbook list`)
        playbook: String,
        #[command(flatten)]
        opts: RunArgs,
        /// Only these tags (comma-separated or repeated)
        #[arg(short = 't', long = "tags", value_delimiter = ',')]
        tags: Vec<String>,
        /// Skip these tags (comma-separated or repeated)
        #[arg(long = "skip-tags", value_delimiter = ',')]
        skip_tags: Vec<String>,
        /// Don't change anything; report what would change
        #[arg(short = 'C', long)]
        check: bool,
        /// Show file and template differences
        #[arg(short = 'D', long)]
        diff: bool,
        /// Show command output for successful tasks too, not just failures
        #[arg(short, long)]
        verbose: bool,
    },
    /// Run one Ansible module on hosts (ad-hoc command)
    #[command(
        long_about = "Run a single Ansible module against hosts, like `ansible <pattern> -m ...`.\n\n\
            With -a and no -m, runs a shell-less command (the `command` module). \
            With neither, pings.",
        after_help = "Examples:\n  \
            yggdrasil adhoc all                                    ping everything\n  \
            yggdrasil adhoc lan -a 'uptime'                        run a command\n  \
            yggdrasil adhoc plex,arr -a 'uptime'                   by name (full, or before the first dot)\n  \
            yggdrasil adhoc '*.example.lan:!web2' -a uptime   names with wildcards, one left out\n  \
            yggdrasil adhoc 192.0.2.10 -m ansible.builtin.dnf -a 'name=htop state=present' -b"
    )]
    Adhoc {
        /// Hosts: `all`, names (plex.example.lan or plex), groups, IPs, or a pattern like `lan:!web2`
        pattern: String,
        /// Module to run [default: command if -a is given, else ping]
        #[arg(short, long)]
        module: Option<String>,
        /// Module arguments (for `command`, the command line)
        #[arg(short, long)]
        args: Option<String>,
        #[command(flatten)]
        opts: RunArgs,
    },
    /// List past runs, show their results, cancel one or retry one
    Runs {
        #[command(subcommand)]
        cmd: Option<RunsCmd>,
        /// How many runs to list
        #[arg(short = 'n', long, default_value_t = 20)]
        limit: usize,
    },
    /// List playbooks and manage the directories they're found in
    #[command(subcommand)]
    Playbook(PlaybookCmd),
    /// List probes (short scripts the service streams to hosts over SSH), or show one's script
    #[command(after_help = "Examples:\n  \
        yggdrasil probes                 every probe: the built-ins, then yours\n  \
        yggdrasil probes show health     the health check's script\n  \
        yggdrasil probes check disk-temp run it on its hosts now\n  \
        yggdrasil probes history disk-temp sda --days 30")]
    Probes {
        #[command(subcommand)]
        cmd: Option<ProbesCmd>,
    },
    /// List the server's extensions; on the server, add, check or remove one
    #[command(after_help = "Examples:\n  \
        yggdrasil extensions                                every extension, loaded or not\n  \
        sudo yggdrasil-admin extensions check ~/minecraft   check a folder without adding it\n  \
        sudo yggdrasil-admin extensions add ~/minecraft     add it, or a newer version of it\n  \
        sudo yggdrasil-admin extensions remove minecraft")]
    Extensions {
        #[command(subcommand)]
        cmd: Option<ExtensionsCmd>,
    },
    /// Certificates: the hosts' own and the names the server watches, by days left
    #[command(after_help = "Examples:\n  \
        yggdrasil certs                              every certificate, soonest to expire first\n  \
        yggdrasil certs watch plex.example.com       watch a name on port 443\n  \
        yggdrasil certs watch mail.example.com:993   or on another port\n  \
        yggdrasil certs check                        check the watched names now\n  \
        yggdrasil certs unwatch plex.example.com")]
    Certs {
        #[command(subcommand)]
        cmd: Option<CertsCmd>,
    },
    /// Your own certificate authority, for your internal domains
    #[command(after_help = "Examples:\n  \
        yggdrasil ca                                              the CA, its fingerprint and what it issued\n  \
        yggdrasil ca create --name \"Home Lab CA\" --domain example.lan\n  \
        yggdrasil ca cert > home-lab-ca.crt                       its certificate, to trust on devices\n  \
        openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout nas.key \\\n      \
          -subj /CN=nas.example.lan -addext subjectAltName=DNS:nas.example.lan | yggdrasil ca sign --chain > nas.crt")]
    Ca {
        #[command(subcommand)]
        cmd: Option<CaCmd>,
    },
    /// List scheduled tasks, or run one now (create and edit them in the window)
    #[command(after_help = "Examples:\n  \
        yggdrasil schedules           list them, with their next time\n  \
        yggdrasil schedules run 1     run schedule 1 now")]
    Schedules {
        #[command(subcommand)]
        cmd: Option<SchedulesCmd>,
    },
    /// ABOM: kernel, OS, installed packages, open ports and security settings of each host
    #[command(
        long_about = "ABOM: what's on each host, from an on-demand scan over SSH. Read-only on the hosts.\n\n\
            Each scan records the kernel (running, and the newest installed), OS, machine type, every \
            installed package with its version, open ports, SSH server settings, the firewall, TLS \
            certificates on the host's own ports, and Docker containers. Findings (gold in the window) \
            are worked out from that: password SSH logins, no firewall, a kernel waiting for a reboot, \
            certificates expired or expiring within 30 days.\n\n\
            Hosts are also scanned at the end of first-time-server-setup.yaml (first login) and after every \
            docker-container-functions.yaml action.",
        after_help = "Examples:\n  \
            yggdrasil abom                                  latest scan of every host, with findings\n  \
            yggdrasil abom scan                             scan every host now\n  \
            yggdrasil abom scan 192.0.2.26              scan one host now\n  \
            yggdrasil abom show 192.0.2.10              one host: findings, SSH, firewall, certificates, ports\n  \
            yggdrasil abom show 192.0.2.10 --grep ssl   its packages with ssl in the name"
    )]
    Abom {
        #[command(subcommand)]
        cmd: Option<AbomCmd>,
    },
    /// Critical and High vulnerabilities on each host (Fedora advisories, OSV.dev)
    #[command(
        long_about = "Critical and High vulnerabilities in what each host has installed: Fedora's own \
            security advisories on Fedora hosts, OSV.dev on Debian and Ubuntu hosts (package names and \
            versions are sent to OSV.dev; no hostnames or IPs). Kernel packages count only for the \
            running kernel, and not in containers.\n\n\
            Ones with no fix released yet are listed with --all but don't count, unless they score 10.0. \
            Alerts: every Critical with a fix; a High with a fix in an exposed service at once, others \
            after 7 days. Set exposure with `yggdrasil inventory exposure`.\n\n\
            Checked by the built-in Vulnerability check (daily at 05:00 unless changed: `yggdrasil schedules`), \
            after an ABOM scan that changed a host's packages, and with `yggdrasil vulns check`.",
        after_help = "Examples:\n  \
            yggdrasil vulns                        what counts, by host\n  \
            yggdrasil vulns --all                  with the ones that have no fix yet\n  \
            yggdrasil vulns check                  scan and check every host now\n  \
            yggdrasil vulns show CVE-2026-1234     one vulnerability on every host it's on"
    )]
    Vulns {
        #[command(subcommand)]
        cmd: Option<VulnsCmd>,
        /// Also list the ones with no fix yet
        #[arg(long)]
        all: bool,
    },
    /// Docker containers and Compose projects on each host, from the latest ABOM scan
    #[command(
        long_about = "Docker containers (running or stopped) and Compose projects on each host, from the \
            latest ABOM scan. A Compose project that's been taken down (no containers left) is still \
            listed, so it can be brought back up.\n\n\
            This lists only. Control containers on the window's Docker page, or run \
            playbooks/docker-container-functions.yaml with docker_action set to one of:\n  \
            up        docker compose up -d\n  \
            down      docker compose down\n  \
            pull-up   docker compose up -d --pull always\n  \
            rebuild   docker compose up -d --pull always --build\n  \
            start, stop, restart   docker start|stop|restart <container>\n  \
            prune     docker image prune -f\n\
            Compose actions also need compose_project, compose_dir and compose_files (shown by \
            `yggdrasil docker`). up, pull-up and rebuild only touch running services: stopped \
            containers stay stopped (with nothing running, the whole project starts). The host is \
            re-scanned afterwards (except after prune, which changes nothing the scan shows).\n\n\
            To update every running project on a schedule, add playbooks/update-running-docker-containers.yaml as a step: \
            it pulls newer images, recreates only the containers whose image changed, leaves stopped \
            ones alone, and prunes old images.\n\n\
            To see whether anything needs that, run playbooks/health-docker-containers.yaml (read-only): \
            it reports problem containers and newer images, and tells Yggdrasil about the newer images \
            so they show as alerts and are marked below.",
        after_help = "Examples:\n  \
            yggdrasil docker                                 every Docker host's containers\n  \
            yggdrasil abom scan 192.0.2.26               refresh one host first\n  \
            yggdrasil run docker-container-functions.yaml -l 192.0.2.26 -e docker_action=restart -e container=game-server\n  \
            yggdrasil run docker-container-functions.yaml -l 192.0.2.26 -e docker_action=prune\n  \
            yggdrasil run update-running-docker-containers -l 192.0.2.50 --check   what a scheduled update would touch\n  \
            yggdrasil run docker-container-functions.yaml -l 192.0.2.26 -e '{\"docker_action\": \"pull-up\", \"compose_project\": \"docker\",\n      \
            \"compose_dir\": \"/docker\", \"compose_files\": [\"/docker/compose.yml\"]}'\n  \
            yggdrasil run health-docker-containers           problems and newer images, every Docker host"
    )]
    Docker {
        #[command(subcommand)]
        cmd: Option<DockerCmd>,
    },
    /// Accepted risks: alerts you've looked at and decided to live with
    #[command(
        long_about = "Accepted risks: an alert you've looked at and decided to live with, on one host, on every \
            host in a group (--group) or on every host (--all). While it holds, it doesn't alert, a host whose \
            every problem is accepted counts as healthy, and it's shown as accepted. When it expires (or is \
            revoked) it alerts again. A group's or every host's covers hosts added later too, but not \
            internet-facing ones unless you say --internet-facing; host problems (health:…) are accepted one \
            host at a time.\n\n\
            What can be accepted, by key:\n  \
            disk:<mount>        a full disk (another disk filling still alerts)\n  \
            health:<problem>    unreachable, auth-failed, host-key-unknown or error (never a changed host key)\n  \
            finding:<name>      an ABOM finding, e.g. finding:no-firewall\n  \
            vuln:<id>           a vulnerability on that host, e.g. vuln:CVE-2026-1234\n  \
            image:<container>   a newer image for a container\n\
            `yggdrasil accept add <host>` lists what's alerting there, with its key.",
        after_help = "Examples:\n  \
            yggdrasil accept                                  every accepted risk\n  \
            yggdrasil accept add proxmox                      what could be accepted there\n  \
            yggdrasil accept add proxmox disk:/ --for never --reason \"small root disk; VMs live elsewhere\"\n  \
            yggdrasil accept add truenas vuln:CVE-2026-1234 --for 90d\n  \
            yggdrasil accept add --group appliances finding:no-firewall --reason \"firewalled upstream\"\n  \
            yggdrasil accept add --all vuln:CVE-2026-1234 --for 30d\n  \
            yggdrasil accept remove proxmox disk:/            alert on it again\n  \
            yggdrasil accept remove --group appliances finding:no-firewall"
    )]
    Accept {
        #[command(subcommand)]
        cmd: Option<AcceptCmd>,
    },
    /// The Yggdrasil servers this computer can manage (through ssh)
    #[command(
        long_about = "The Yggdrasil servers this computer can manage. The window and the command line reach a \
            server through ssh, as its service account, with this device's key; on the server that key may \
            only run `yggdrasil bridge`. The server must already be in your known_hosts: connect once with \
            plain ssh and check its fingerprint before saving it here.",
        after_help = "Examples:\n  \
            yggdrasil servers                                   what's saved\n  \
            yggdrasil servers add lab ratatoskr@ygg.example.lan --identity ~/.ssh/ygg_device\n  \
            yggdrasil servers test lab                          connect and say who you are there\n  \
            yggdrasil servers default local                     use this computer's service again\n  \
            yggdrasil --server lab status                       one command against one server"
    )]
    Servers {
        #[command(subcommand)]
        cmd: Option<ServersCmd>,
    },
    /// The devices allowed to manage this server, and their roles
    #[command(
        long_about = "The devices allowed to manage Yggdrasil from elsewhere, each with its own SSH key and a role:\n  \
            viewer     sees everything\n  \
            operator   also runs existing playbooks, health checks, scans and schedules\n  \
            admin      also changes inventory, schedules, playbooks, settings and accepted risks, and runs ad-hoc commands\n\n\
            Adding a device is done on the server itself. Changing a role or removing a device closes its open connections.",
        after_help = "Examples:\n  \
            yggdrasil devices                                   who may connect\n  \
            yggdrasil devices add laptop --role operator --key-file laptop.pub\n  \
            yggdrasil devices role laptop viewer\n  \
            yggdrasil devices remove laptop"
    )]
    Devices {
        #[command(subcommand)]
        cmd: Option<DevicesCmd>,
    },
    /// Yggdrasil's own SSH key: make it, add it to hosts, rotate it
    #[command(
        long_about = "Yggdrasil's own SSH key: the one the service signs in to hosts with. It's made on the server and \
            never leaves it. Adding it to a host signs in once (with the host's current key, or with -k a password \
            you type, used once and never stored), adds the key and checks that it signs in; from then on the host \
            signs in with it. With --via <account>, it signs in as that account and uses sudo to add the key for \
            root, sets sshd so root signs in with a key only (PermitRootLogin prohibit-password), and switches the \
            host to root. Rotating makes the next key and moves each host over, removing the old key; a host that's \
            off moves when it next answers a health check, and the old key is deleted once none uses it.",
        after_help = "Examples:\n  \
            yggdrasil key                                       the key, and which hosts log in with it\n  \
            yggdrasil key make                                  make it (putting it on a host makes it too)\n  \
            yggdrasil key install 192.0.2.10 -k                 a new host: sign in once as root with its password\n  \
            yggdrasil key install 192.0.2.10 --via admin        sign in once as admin, sudo, and add the key for root\n  \
            yggdrasil key install lan                           hosts Yggdrasil already reaches, by name, IP or group\n  \
            yggdrasil key rotate                                make the next key and move every host to it"
    )]
    Key {
        #[command(subcommand)]
        cmd: Option<KeyCmd>,
    },
    /// Relay a device's SSH session to the service (what a device's key runs on the server)
    #[command(long_about = "What a device's SSH key may run on the server (its authorized_keys line and sshd's \
        ForceCommand say so). Tells the service which key sshd accepted, then relays the device's requests. \
        Not for running by hand.")]
    Bridge {
        /// The service's socket
        #[arg(long)]
        socket: Option<PathBuf>,
    },
}

#[derive(Subcommand)]
pub(crate) enum ServersCmd {
    /// Save a server (the first one saved becomes the default)
    Add {
        /// What to call it: lab
        name: String,
        /// Its service account: ratatoskr@ygg.example.lan
        destination: String,
        /// Its SSH port, when it isn't 22
        #[arg(long)]
        port: Option<u16>,
        /// This device's private key (absolute path); ssh's agent and defaults otherwise
        #[arg(long)]
        identity: Option<PathBuf>,
        /// Make it the default
        #[arg(long)]
        default: bool,
    },
    /// Forget a server
    Remove {
        /// Its name, as `yggdrasil servers` lists it
        name: String,
    },
    /// Use this server unless another is named (`local`: this computer's service)
    Default {
        /// Its name, as `yggdrasil servers` lists it, or `local`
        name: String,
    },
    /// Connect and say which device and role you are there
    Test {
        /// Its name, as `yggdrasil servers` lists it
        name: String,
    },
}

#[derive(Subcommand)]
pub(crate) enum KeyCmd {
    /// Make Yggdrasil's key (when it has none)
    Make,
    /// Put the key on hosts, check it logs in, and use it for them from then on
    Install {
        /// Hosts, as -l takes them: names, IPs, groups
        #[arg(required = true)]
        hosts: Vec<String>,
        /// Sign in this once with a password (asked; never stored) instead of the host's current key
        #[arg(short = 'k', long = "ask-pass")]
        ask_pass: bool,
        /// Sign in once as this account and use sudo to add the key for root (asks its password);
        /// root then signs in with the key only, and Yggdrasil signs in as root
        #[arg(long, value_name = "ACCOUNT")]
        via: Option<String>,
    },
    /// Make the next key and move every host onto it (or carry on with an unfinished rotation)
    Rotate,
}

#[derive(Subcommand)]
pub(crate) enum DevicesCmd {
    /// Allow a device (on the server itself)
    Add {
        /// A short name: laptop
        name: String,
        /// viewer, operator or admin
        #[arg(long)]
        role: String,
        /// Its public key: "ssh-ed25519 AAAA…"
        #[arg(long)]
        key: Option<String>,
        /// Or the file with it (its .pub)
        #[arg(long)]
        key_file: Option<PathBuf>,
    },
    /// Change a device's role
    Role {
        /// Its name, as `yggdrasil devices` lists it
        name: String,
        /// viewer, operator or admin
        role: String,
    },
    /// Stop allowing a device
    Remove {
        /// Its name, as `yggdrasil devices` lists it
        name: String,
    },
}

/// Where an acceptance applies, as `accept add` and `accept remove` take it.
#[derive(clap::Args)]
struct AcceptScope {
    /// Every host in this group, the ones put in it later too (instead of a host)
    #[arg(long, conflicts_with = "all")]
    group: Option<String>,
    /// Every host, the ones added later too (instead of a host)
    #[arg(long)]
    all: bool,
}

#[derive(Subcommand)]
enum AcceptCmd {
    /// Accept a risk on a host, a group or every host; without a key, list what can be accepted there
    Add {
        /// Host name, short name or IP, then what to accept (see `yggdrasil accept --help`).
        /// With --group or --all, just what to accept.
        #[arg(num_args = 0..=2, value_name = "HOST KEY")]
        args: Vec<String>,
        #[command(flatten)]
        scope: AcceptScope,
        /// A group's or every host's covers internet-facing hosts too (they're left out otherwise)
        #[arg(long)]
        internet_facing: bool,
        /// Why (optional; shown wherever it's listed)
        #[arg(long)]
        reason: Option<String>,
        /// How long: 30d, 90d, 1y, … or never
        #[arg(long = "for", default_value = "90d")]
        length: String,
    },
    /// Revoke an accepted risk, so it alerts again
    Remove {
        /// Host name, short name or IP, then the key. With --group or --all, just the key.
        #[arg(num_args = 1..=2, value_name = "HOST KEY")]
        args: Vec<String>,
        #[command(flatten)]
        scope: AcceptScope,
    },
}

#[derive(Subcommand)]
enum DockerCmd {
    /// Store an image check for a host (health-docker-containers.yaml sends this; JSON on stdin)
    #[command(long_about = "Store what health-docker-containers.yaml found about a host's running images: \
        a JSON list of {container_id, container, image, verdict} on stdin, verdict being current, newer, \
        pulled or unknown. It replaces the host's last check. The playbook runs this for you.")]
    ReportImages {
        /// Host IP
        ip: IpAddr,
    },
}

#[derive(Subcommand)]
enum AbomCmd {
    /// Scan now: all hosts, or one (a few seconds; hosts are scanned in parallel)
    Scan {
        /// Only this host
        ip: Option<IpAddr>,
    },
    /// One host's findings, SSH settings, firewall, kernel, certificates, open ports and (with --packages) every package
    Show {
        /// Host IP
        ip: IpAddr,
        /// List every installed package
        #[arg(long)]
        packages: bool,
        /// Only packages whose name contains this
        #[arg(long, value_name = "TEXT")]
        grep: Option<String>,
    },
}

#[derive(Subcommand)]
enum VulnsCmd {
    /// Scan and check now: every host, or the ones given (recorded as a run)
    Check {
        /// Only these hosts
        ips: Vec<IpAddr>,
    },
    /// One vulnerability (CVE or advisory id) on every host it's on
    Show {
        /// Its id, as `yggdrasil vulns` lists it: CVE-2026-1234, FEDORA-2026-0abc12de34
        id: String,
    },
}

#[derive(Subcommand)]
enum SchedulesCmd {
    /// Run a schedule now, whatever its time (and even if it's off)
    Run {
        /// Schedule number, as listed
        id: u64,
    },
    /// Change a built-in job's timing: health (the health checks) or vulns (the vulnerability check)
    #[command(after_help = "Examples:\n  \
        yggdrasil schedules system health --cron '*/10 * * * *'   every 10 minutes\n  \
        yggdrasil schedules system vulns --cron '30 3 * * *'      daily at 03:30\n  \
        yggdrasil schedules system vulns --off")]
    System {
        /// health or vulns
        job: String,
        /// New timing: 5-field cron, local time
        #[arg(long)]
        cron: Option<String>,
        /// Turn it on
        #[arg(long, conflicts_with = "off")]
        on: bool,
        /// Turn it off
        #[arg(long)]
        off: bool,
    },
}

/// Options shared by `run` and `adhoc`.
#[derive(clap::Args)]
struct RunArgs {
    /// Limit to these hosts: names (plex.example.lan or plex), groups, IPs, `*` wildcards, `!` to exclude
    #[arg(short = 'l', long)]
    limit: Option<String>,
    /// Extra variable, `key=value` or JSON; repeatable
    #[arg(short = 'e', long = "extra-vars", value_name = "VAR")]
    extra_vars: Vec<String>,
    /// Run tasks with sudo (become)
    #[arg(short = 'b', long = "become")]
    become_: bool,
    /// Ask for the SSH password (key is still tried first; never stored)
    #[arg(short = 'k', long = "ask-pass")]
    ask_pass: bool,
    /// Ask for the sudo password (never stored)
    #[arg(short = 'K', long = "ask-become-pass")]
    ask_become_pass: bool,
}

#[derive(Subcommand)]
enum RunsCmd {
    /// One run's details: per-host recap and what failed
    Show {
        /// Run number
        id: u64,
    },
    /// Replay a run's output; if it's still going, keep following it
    Log {
        /// Run number
        id: u64,
    },
    /// Stop a running run (Ctrl-C to Ansible, then harder if needed)
    Cancel {
        /// Run number
        id: u64,
    },
    /// Run a partial or failed run again, on the hosts that failed or were unreachable
    #[command(long_about = "Run a partial, failed or interrupted playbook or command run again, with the same \
        settings, on the hosts that failed or were unreachable (on everything it was for, when it stopped before \
        saying which). Left out: hosts whose host key isn't trusted (verify it first), and hosts that refused the \
        key when the run used no password (run them with -k). It asks again for the passwords the run used; \
        they're never stored.")]
    Retry {
        /// Run number
        id: u64,
    },
}

#[derive(Subcommand)]
enum ProbesCmd {
    /// Every probe: the built-ins, the files in the server's probes folder, then the extensions'
    List,
    /// One probe: what it's for, where and how often it runs, its latest readings and its script
    Show {
        /// Its name in the list: `health`, `abom`, or a probe file's name without its extension
        name: String,
    },
    /// Run one of your probes (or an extension's) on its hosts now, and print what each reported
    Check {
        /// Its name in the list
        name: String,
    },
    /// Create a probe from a file (or what's piped in), saved only if it passes the check
    Add {
        /// Its name: lowercase letters, digits, - and _ (disk-temp)
        name: String,
        /// The script, header and all; standard input when left out
        file: Option<PathBuf>,
    },
    /// Replace one of your probes with a new version, saved only if it passes the check
    Update {
        /// Its name in the list
        name: String,
        /// The script, header and all; standard input when left out
        file: Option<PathBuf>,
    },
    /// Where and how often one of your probes runs (admins): its hosts and groups, replacing what was set
    #[command(after_help = "Examples:\n  \
        yggdrasil probes hosts disk-temp nas lan              on nas and every host in lan, as its header suggests\n  \
        yggdrasil probes hosts disk-temp nas --every 1h       every hour\n  \
        yggdrasil probes hosts disk-temp nas --off            only when checked (yggdrasil probes check disk-temp)\n  \
        yggdrasil probes hosts disk-temp                      on no hosts: it stops running")]
    Hosts {
        /// Its name in the list
        name: String,
        /// Hosts (names, short names, IPs) and groups it runs on; none: it doesn't run
        hosts: Vec<String>,
        /// How often: 1m to 24h (5m, 1h); as its header suggests when left out
        #[arg(long)]
        every: Option<String>,
        /// Don't run it on its own; `probes check` still does
        #[arg(long)]
        off: bool,
    },
    /// Delete one of your probes (kept hidden beside the others), with where it ran, its readings and its history
    Remove {
        /// Its name in the list
        name: String,
    },
    /// One of a probe's numbers over time, on each of its hosts
    History {
        /// Its name in the list
        name: String,
        /// The value: one of the names in what it prints (`temp` in `{"temp": 31}`)
        value: String,
        /// How many days back
        #[arg(long, default_value_t = 7)]
        days: u64,
    },
}

#[derive(Subcommand)]
enum ExtensionsCmd {
    /// Every extension in the server's extensions folder: loaded, or why not
    List,
    /// Check an extension's folder on the server without adding it
    Check {
        /// The extension's folder: its extension.yaml, icon, probes and playbooks
        folder: PathBuf,
    },
    /// Check an extension's folder on the server and, if it passes, add it (over an earlier version of it)
    Add {
        /// The extension's folder: its extension.yaml, icon, probes and playbooks
        folder: PathBuf,
    },
    /// Remove an extension, with its probes' schedules, readings and history; its runs stay
    Remove {
        /// Its id, as the list shows it
        id: String,
    },
}

#[derive(Subcommand)]
enum CertsCmd {
    /// Every certificate: the hosts' own (from their latest scans) and the watched names, soonest to expire first
    List,
    /// Watch a name's certificate, checked from the server every day (admins)
    Watch {
        /// name[:port], port 443 when left out: plex.example.com, mail.example.com:993, 192.0.2.10:8443
        name: String,
    },
    /// Stop watching a name (admins)
    Unwatch {
        /// name[:port], as `certs` lists it
        name: String,
    },
    /// Check the watched names now
    Check,
}

#[derive(Subcommand)]
enum CaCmd {
    /// The CA: its name, domains, expiry, SHA-256 fingerprint, and every certificate it issued
    Show,
    /// Its certificate (PEM), to trust on hosts and devices
    Cert,
    /// Make the CA (admins, once): an ECDSA P-256 key that never leaves the server, and a certificate for 10 years limited to these domains
    Create {
        /// What devices show for it: "Home Lab CA"
        #[arg(long)]
        name: String,
        /// A domain it may sign for, with everything under it (repeat for more): example.lan
        #[arg(long = "domain", required = true)]
        domains: Vec<String>,
    },
    /// Sign a certificate request (PEM, on standard input) for 397 days (admins): every name in it must be within the CA's domains
    Sign {
        /// Follow the certificate with the CA's, as servers send them
        #[arg(long)]
        chain: bool,
    },
}

#[derive(Subcommand)]
enum PlaybookCmd {
    /// Playbooks found in your playbook directories
    List,
    /// Show, add or remove playbook directories
    Dirs {
        #[command(subcommand)]
        cmd: Option<DirsCmd>,
    },
    /// Create a playbook from a file (or what's piped in), saved only if it passes the check
    #[command(
        long_about = "Create a playbook in the first of your playbook directories. Its name becomes the file \
            name (\"Restart Plex server\" → restart-plex-server.yaml), and it's saved only if it passes the \
            check: the YAML, then ansible-playbook --syntax-check.",
        after_help = "Examples:\n  \
            yggdrasil playbook add \"Restart Plex server\" restart.yaml\n  \
            cat restart.yaml | yggdrasil playbook add \"Restart Plex server\""
    )]
    Add {
        /// What to call it; its words become the file name
        name: String,
        /// The playbook's YAML; read from standard input without it
        file: Option<PathBuf>,
    },
    /// Delete one of your playbooks (kept as a hidden .<name>.deleted beside it)
    Remove {
        /// Its file name or name, as `yggdrasil playbook list` shows it
        playbook: String,
    },
}

#[derive(Subcommand)]
enum DirsCmd {
    /// Add a directory (its top-level *.yml/*.yaml playbooks become runnable by name)
    Add {
        /// Directory path
        path: PathBuf,
    },
    /// Remove a directory from the list (files are untouched)
    Rm {
        /// Directory path, as shown by `yggdrasil playbook dirs`
        path: PathBuf,
    },
}

#[derive(Subcommand)]
enum SecretCmd {
    /// Store or replace a secret
    #[command(
        long_about = "Store a secret, replacing any existing one with the same name.\n\n\
            The value comes from a hidden prompt (typed twice), from piped stdin, or from --file. \
            It's never taken as an argument, where it would end up in shell history.",
        after_help = "Examples:\n  \
            yggdrasil secret set proxmox.api-token                 prompt for it\n  \
            printf %s \"$TOKEN\" | yggdrasil secret set proxmox.api-token\n  \
            yggdrasil secret set cloudflare.token --file token.txt"
    )]
    Set {
        /// Secret name: 1-128 of a-z 0-9 _ - . (not starting with `.`)
        name: String,
        /// Read the value from this file instead of prompting
        #[arg(long)]
        file: Option<PathBuf>,
    },
    /// Print a secret to stdout
    #[command(after_help = "Example:\n  yggdrasil secret get proxmox.api-token --reveal")]
    Get {
        /// Secret name
        name: String,
        /// Required, so a secret is never printed by accident
        #[arg(long)]
        reveal: bool,
    },
    /// List secret names (never values)
    List,
    /// Delete a secret
    Rm {
        /// Secret name
        name: String,
    },
}

#[derive(Subcommand)]
enum InventoryCmd {
    /// Add a new host
    #[command(after_help = "Examples:\n  \
        yggdrasil inventory add 192.0.2.60 --name nas                    asks for the rest\n  \
        yggdrasil inventory add 192.0.2.61 --name docker --user admin --key ~/.ssh/homelab --group lan\n  \
        yggdrasil inventory add 192.0.2.62 --defaults                    your saved defaults\n\n\
        Anything not given is asked for, with suggestions (your defaults from `yggdrasil setup`, \
        what your hosts already use, your keys). Without a terminal to ask at, give them as options.\n\n\
        New server with no key installed yet? Add it, then run:\n  \
        yggdrasil run first-time-server-setup -l <ip> -e ssh_key=<key name> -k\n\
        It installs your key with the password you type, then runs the host's first ABOM scan.")]
    Add {
        /// IP address (what Ansible connects to)
        ip: IpAddr,
        /// Display name, e.g. nas.example.lan
        #[arg(long)]
        name: Option<String>,
        /// User Ansible logs in as (asked if not given)
        #[arg(long)]
        user: Option<String>,
        /// Private key path, e.g. ~/.ssh/homelab (asked if not given; Yggdrasil stores only the path)
        #[arg(long)]
        key: Option<PathBuf>,
        /// Group to put it in; repeat for several. Letters, digits and _ only (asked if not given)
        #[arg(long = "group")]
        groups: Vec<String>,
        /// Take your saved defaults for anything not given, without asking
        #[arg(long)]
        defaults: bool,
    },
    /// Write the whole inventory as seed YAML (to a file, or the screen)
    #[command(
        long_about = "Write every host and group as seed YAML: the format `inventory import` reads, \
            so you can edit it as text and load it back. With no file it prints to the screen.\n\n\
            Importing it into an empty database gives back the same inventory; importing it over \
            the current one changes nothing until you edit it. Import never deletes (see \
            `inventory import --help`), so remove hosts with `inventory rm`.",
        after_help = "Examples:\n  \
            yggdrasil inventory export                          print it\n  \
            yggdrasil inventory export ~/inventory.yaml         save it\n  \
            yggdrasil inventory import ~/inventory.yaml         load your edits back"
    )]
    Export {
        /// File to write; prints to the screen without one
        file: Option<PathBuf>,
        /// Replace the file if it already exists
        #[arg(long)]
        force: bool,
    },
    /// Import (or re-import) a seed YAML file
    #[command(
        long_about = "Import hosts and groups from a seed YAML file.\n\n\
            Adds new hosts and updates existing ones. Never deletes: a host removed from the \
            file stays in the inventory until you run `yggdrasil inventory rm`.",
        after_help = "Examples:\n  yggdrasil inventory export ~/inventory.yaml    a file to start from\n  yggdrasil inventory import ~/inventory.yaml\n\n\
            The file format: docs/workflows/hosts.md, \"Inventory files\"."
    )]
    Import {
        /// Inventory YAML file (`inventory export` writes one; format in docs/workflows/hosts.md)
        file: PathBuf,
    },
    /// Show hosts as `name (ip)` with their latest health
    List,
    /// Put hosts in a group, or take them out
    #[command(after_help = "Hosts are names, short names (plex), IPs, groups and * wildcards, as -l takes them.\n\n\
        Examples:\n  \
        yggdrasil inventory group appliances add proxmox truenas\n  \
        yggdrasil inventory group web add 'web*' app1 app2\n  \
        yggdrasil inventory group lan remove vps")]
    Group {
        /// The group, e.g. appliances (letters, digits and _)
        group: String,
        /// add or remove
        #[arg(value_parser = ["add", "remove"])]
        action: String,
        /// The hosts
        #[arg(required = true)]
        hosts: Vec<String>,
    },
    /// Set or clear a host's display name
    #[command(after_help = "Examples:\n  \
        yggdrasil inventory name 192.0.2.10 plex.example.lan\n  \
        yggdrasil inventory name 192.0.2.10          clear it")]
    Name {
        /// Host IP
        ip: IpAddr,
        /// New display name, e.g. plex.example.lan; omit to clear
        name: Option<String>,
    },
    /// Show or set how a host can be reached from the internet (for vulnerability priority)
    #[command(
        long_about = "Show or set a host's internet exposure, which ranks its vulnerabilities: a \
            vulnerable package listening on an exposed port is an \"exposed service\" and alerts sooner.\n\n\
            internal: not reachable from the internet (outbound only).\n\
            public:   every port it has open can be reached (a VPS, a DMZ host).\n\
            PORTS:    only these ports are forwarded to it, e.g. 32400 or 443,8443.\n\n\
            Stored as the `internet_facing` group plus an `exposed_ports` host variable, so \
            playbooks can target `-l internet_facing`.",
        after_help = "Examples:\n  \
            yggdrasil inventory exposure 192.0.2.10             show it\n  \
            yggdrasil inventory exposure 192.0.2.10 32400       port forward\n  \
            yggdrasil inventory exposure 198.51.100.7 public\n  \
            yggdrasil inventory exposure 192.0.2.200 internal"
    )]
    Exposure {
        /// Host IP
        ip: IpAddr,
        /// internal, public, or forwarded ports (comma-separated)
        set: Option<String>,
    },
    /// Scan a network for machines that answer SSH, to add several at once
    #[command(after_help = "Examples:\n  \
        yggdrasil inventory scan 192.0.2.0/24                    what answers on port 22\n  \
        yggdrasil inventory scan 192.0.2.10-192.0.2.60           a span (or 192.0.2.10-60)\n  \
        yggdrasil inventory scan 192.0.2.0/24 --add              then add some of them\n  \
        yggdrasil inventory scan 192.0.2.0/24 --add --user root --group lan\n\n\
        A range is an IPv4 network (at most a /22), a span or one address. The scan connects to \
        port 22 on every address in it, which an intrusion detection system may report. Without \
        --add it trusts and adds nothing. With --add, at a terminal, it asks which hosts to add, \
        whether their host keys match what the hosts themselves show (only then are they \
        trusted), and how they sign in; options answer the last.")]
    Scan {
        /// What to scan: 192.0.2.0/24, 192.0.2.10-192.0.2.60 or 192.0.2.10-60
        range: String,
        /// Then add some of what it found (needs a terminal: host keys need comparing by a person)
        #[arg(long)]
        add: bool,
        /// User they sign in as (asked if not given)
        #[arg(long, requires = "add")]
        user: Option<String>,
        /// Private key path, e.g. ~/.ssh/homelab (asked if not given)
        #[arg(long, requires = "add")]
        key: Option<PathBuf>,
        /// Group to put them in; repeat for several (asked if not given)
        #[arg(long = "group", requires = "add")]
        groups: Vec<String>,
        /// Take your saved defaults for anything not given, without asking
        #[arg(long, requires = "add")]
        defaults: bool,
    },
    /// Show the SSH host keys a host offers, or trust one you've compared with the host's own
    #[command(name = "hostkey")]
    HostKey {
        /// Host IP
        ip: IpAddr,
        /// The fingerprint to trust (SHA256:…), once it matches what the host itself shows
        #[arg(long)]
        trust: Option<String>,
    },
    /// Remove a host (and its health, ABOM and Docker records)
    Rm {
        /// Host IP
        ip: IpAddr,
    },
    /// Print what Ansible sees (same output as `yggdrasil-inventory --list`)
    Ansible {
        /// Only this host's variables
        #[arg(long, value_name = "IP")]
        host: Option<String>,
    },
}

#[derive(Subcommand)]
enum HealthCmd {
    /// Run checks now (all hosts, or one) and show the results
    Check {
        /// Check only this host
        ip: Option<IpAddr>,
    },
    /// Everything from one host's latest check, including every filesystem
    #[command(after_help = "Example:\n  yggdrasil health show 192.0.2.50")]
    Show {
        /// Host IP
        ip: IpAddr,
    },
    /// What the health checks missed: which hosts, when and why, the checks missed during
    /// maintenance, and the runs that failed (the last 24 hours unless told)
    #[command(
        long_about = "What the health checks of the monitored hosts missed over a span: each host that \
            missed checks, with each run of back-to-back misses (when, how many, and why); checks \
            missed while one of Yggdrasil's runs was rebooting the host, by run (maintenance, left \
            out of uptime); and the runs that started then and ended partial, failed or in an error, \
            with their first problem. Why a check was missed is kept for 30 days; older days have \
            hourly counts only. The last 24 hours unless --day or --since says otherwise.",
        after_help = "Examples:\n  yggdrasil health missed\n  yggdrasil health missed --since 7d\n  \
            yggdrasil health missed --day yesterday\n  yggdrasil health missed --day 2026-12-14"
    )]
    Missed {
        /// One local day: YYYY-MM-DD, today or yesterday
        #[arg(long, conflicts_with = "since")]
        day: Option<String>,
        /// The last 24 hours (24h) or 7 days (7d)
        #[arg(long, value_parser = ["24h", "7d"])]
        since: Option<String>,
    },
    /// Print the command a health check runs on each host (health-hosts-fallback.yaml uses it)
    #[command(long_about = "Print the exact command a health check runs on each host over SSH. \
        health-hosts-fallback.yaml runs this same command through Ansible, so its results match \
        the service's own checks.")]
    Probe,
    /// Store a health check done elsewhere (health-hosts-fallback.yaml sends this; JSON on stdin)
    #[command(long_about = "Store a health check done outside the service, judged exactly like the \
        service's own: JSON on stdin with latency_ms, connect_error, error, rc, stdout and stderr \
        (the probe's output). health-hosts-fallback.yaml runs this for you.")]
    Report {
        /// Host IP
        ip: IpAddr,
    },
}

/// `println!` that returns an error instead of panicking when stdout is closed
/// (e.g. `yggdrasil inventory list | head`).
macro_rules! out {
    ($($arg:tt)*) => { writeln!(std::io::stdout(), $($arg)*)? };
}
pub(crate) use out;

/// "1 host", "3 hosts".
pub(crate) fn count(n: impl std::fmt::Display, one: &str, many: &str) -> String {
    let n = n.to_string();
    let word = if n == "1" { one } else { many };
    format!("{n} {word}")
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(e)
            if e.downcast_ref::<std::io::Error>()
                .is_some_and(|e| e.kind() == std::io::ErrorKind::BrokenPipe) =>
        {
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("Error: {e:#}");
            ExitCode::FAILURE
        }
    }
}

fn run() -> Result<()> {
    let cli = Cli::parse();
    // The bridge runs in whatever environment sshd's session gives it, which may
    // have no XDG_RUNTIME_DIR: given its socket, it needs nothing else.
    if let Command::Bridge { socket: Some(socket) } = &cli.command {
        return remote::bridge(socket);
    }
    let paths = Paths::from_env().map_err(anyhow::Error::msg)?;
    // In a terminal, ssh may ask for the device key's passphrase (and nothing else).
    {
        use std::io::IsTerminal;
        ygg_ipc::allow_passphrase_prompts(std::io::stdin().is_terminal());
    }
    // The Yggdrasil to talk to (docs/adr/0001): named, else $YGG_SERVER, else the
    // saved default, else this computer's.
    let server = cli.server.clone().or_else(|| std::env::var("YGG_SERVER").ok().filter(|s| !s.trim().is_empty()));
    let connect = || -> Result<Client> {
        let target = ygg_ipc::Servers::load().map_err(anyhow::Error::msg)?.target(server.as_deref(), Some(paths.socket.clone())).map_err(anyhow::Error::msg)?;
        Ok(Client::open(&target)?)
    };
    // Callbacks from the server's own playbooks always go to the service here.
    let local = || -> Result<Client> { Ok(Client::connect(&paths.socket)?) };
    // Secrets and their master key are files on the server, used there and
    // never sent anywhere: from a device, say where to run it.
    let on_the_server = |run_there: &str| -> Result<()> {
        let target = ygg_ipc::Servers::load().map_err(anyhow::Error::msg)?.target(server.as_deref(), Some(paths.socket.clone())).map_err(anyhow::Error::msg)?;
        if let ygg_ipc::Target::Ssh(_) = target {
            bail!(
                "secrets and their master key are kept on the server, {}, and never leave it: sign in to it and run `sudo yggdrasil-admin {run_there}`",
                target.describe()
            );
        }
        Ok(())
    };

    match cli.command {
        Command::Init => {
            on_the_server("init")?;
            let public = ygg_secrets::init(&paths)?;
            out!("Master key created: {}", paths.heartwood().display());
            out!("Public key: {public}");
            out!();
            out!("Back this file up somewhere offline. Without it, every secret is unrecoverable.");
            out!();
            // yggdrasil-admin sets YGG_AUTHORIZED_KEYS (server.env): this is a server from the packages.
            let setup = if std::env::var_os("YGG_AUTHORIZED_KEYS").is_some() {
                "run `sudo yggdrasil-admin setup` on this server, or `yggdrasil setup` on an admin device"
            } else {
                "run `yggdrasil setup`"
            };
            out!("Next, with the service running, choose the defaults for new hosts: {setup}.");
        }
        Command::Status => print_status(&connect()?.app_status()?)?,
        Command::Setup { user, key, groups, networks, show, clear } => setup(&mut connect()?, user, key, groups, networks, show, clear)?,
        Command::Secret(cmd) => {
            on_the_server(&match &cmd {
                SecretCmd::Set { name, .. } => format!("secret set {name}"),
                SecretCmd::Get { name, .. } => format!("secret get {name} --reveal"),
                SecretCmd::List => "secret list".into(),
                SecretCmd::Rm { name } => format!("secret rm {name}"),
            })?;
            secret(&paths, cmd)?
        }
        Command::Inventory(cmd) => inventory(&mut connect()?, cmd)?,
        Command::Health { cmd: Some(HealthCmd::Probe) } => out!("{}", ygg_core::health::PROBE),
        Command::Health { cmd: Some(HealthCmd::Report { ip }) } => {
            let mut input = String::new();
            std::io::Read::read_to_string(&mut std::io::stdin(), &mut input)?;
            let report: ygg_core::health::ProbeReport = serde_json::from_str(&input).context("reading the check (JSON on stdin)")?;
            let mut client = local()?;
            let results = client.health_report(ip, report)?;
            print_health(&client.hosts()?, &results)?;
        }
        Command::Health { cmd: Some(HealthCmd::Missed { day, since }) } => {
            let mut client = connect()?;
            let now = now_unix();
            let (from, to, what) = match (&day, since.as_deref()) {
                (Some(d), _) => {
                    let start = ygg_core::schedule::local_date_start(d, now).with_context(|| format!("`{d}` isn't a date: give YYYY-MM-DD, today or yesterday"))?;
                    (start, ygg_core::schedule::local_day_end(start), ygg_core::schedule::local_day(start))
                }
                // Up to and including this second.
                (None, Some("7d")) => (now - 7 * 86_400, now + 1, "Last 7 days".to_owned()),
                _ => (now - 86_400, now + 1, "Last 24 hours".to_owned()),
            };
            let m = client.missed_checks(from, to)?;
            print_missed(&client.hosts()?, &what, &m)?;
        }
        Command::Health { cmd } => {
            let mut client = connect()?;
            let hosts = client.hosts()?;
            let results = match cmd {
                None => client.health()?,
                Some(HealthCmd::Check { ip }) => {
                    eprintln!("Checking {}…", ip.map_or("all hosts".into(), |ip| ip.to_string()));
                    client.health_check(ip)?
                }
                Some(HealthCmd::Show { ip }) => {
                    let host = hosts.iter().find(|h| h.ip == ip).with_context(|| format!("no host {ip}"))?;
                    let result = client.health()?.into_iter().find(|r| r.ip == ip);
                    return show_health(host, result.as_ref());
                }
                Some(HealthCmd::Probe | HealthCmd::Report { .. } | HealthCmd::Missed { .. }) => unreachable!("handled above"),
            };
            print_health(&hosts, &results)?;
        }
        Command::Run { playbook, opts, tags, skip_tags, check, diff, verbose } => {
            let mut client = connect()?;
            let path = resolve_playbook(&mut client, &playbook)?;
            let options = RunOptions { tags, skip_tags, check, diff, ..run_options(&opts) };
            start_and_watch(&mut client, RunKind::Playbook { path }, options, &opts, verbose)?;
        }
        Command::Adhoc { pattern, module, args, opts } => {
            let mut client = connect()?;
            let module = module.unwrap_or_else(|| {
                if args.is_some() { "ansible.builtin.command" } else { "ansible.builtin.ping" }.into()
            });
            let kind = RunKind::AdHoc { pattern, module, args };
            start_and_watch(&mut client, kind, run_options(&opts), &opts, true)?;
        }
        Command::Runs { cmd, limit } => {
            let mut client = connect()?;
            match cmd {
                None => runs::list(&client.runs(limit)?),
                Some(RunsCmd::Show { id }) => show_run(&mut client, id)?,
                Some(RunsCmd::Log { id }) => {
                    let printer = runs::Printer::new(&client.hosts()?, true);
                    let rec = client.follow_run(id, |ev| printer.event(ev))?;
                    printer.recap(&rec);
                }
                Some(RunsCmd::Cancel { id }) => {
                    client.cancel_run(id)?;
                    out!("Cancelling run #{id}. Follow it with `yggdrasil runs log {id}`.");
                }
                Some(RunsCmd::Retry { id }) => runs::retry(&mut client, id)?,
            }
        }
        Command::Playbook(cmd) => playbook(&mut connect()?, cmd)?,
        Command::Probes { cmd } => probes(&mut connect()?, cmd.unwrap_or(ProbesCmd::List))?,
        Command::Extensions { cmd } => extensions(&mut connect()?, cmd.unwrap_or(ExtensionsCmd::List))?,
        Command::Certs { cmd } => certs(&mut connect()?, cmd.unwrap_or(CertsCmd::List))?,
        Command::Ca { cmd } => ca(&mut connect()?, cmd.unwrap_or(CaCmd::Show))?,
        Command::Abom { cmd } => {
            // Set by the service when a playbook runs this (bootstrap's init scan):
            // a callback, so it goes to the service on this server.
            let parent: Option<u64> = std::env::var("YGG_RUN_ID").ok().and_then(|v| v.parse().ok());
            let mut client = if parent.is_some() && matches!(cmd, Some(AbomCmd::Scan { .. })) { local()? } else { connect()? };
            let hosts = client.hosts()?;
            let label = |ip: IpAddr| if ip == ygg_core::appbom::APP_IP { "Yggdrasil (this app)".to_owned() } else { hosts.iter().find(|h| h.ip == ip).map_or_else(|| ip.to_string(), ToString::to_string) };
            match cmd {
                None | Some(AbomCmd::Scan { .. }) => {
                    let list = match cmd {
                        Some(AbomCmd::Scan { ip }) => {
                            eprintln!("Scanning {}…", ip.map_or("every host".into(), |ip| ip.to_string()));
                            // The service answers with every host's latest scan; show the one scanned.
                            let mut list = client.abom_scan(ip, parent)?;
                            list.retain(|a| ip.is_none_or(|ip| a.ip == ip));
                            list
                        }
                        _ => client.abom_list()?,
                    };
                    if list.is_empty() {
                        out!("No scans yet. Run `yggdrasil abom scan`.");
                    }
                    let width = list.iter().map(|a| label(a.ip).len()).max().unwrap_or(0);
                    for a in &list {
                        let ago = short_duration(now_unix().saturating_sub(a.scanned_at));
                        out!(
                            "{:<width$}  {:<16}  {:<32}  {:<26}  {:>5} pkgs  {:>2} ports open to the network, {:>2} local only  {ago} ago",
                            label(a.ip),
                            a.virtualization.as_deref().map(ygg_core::abom::machine_kind).unwrap_or_default(),
                            a.os.as_deref().unwrap_or("?"),
                            a.kernel.as_deref().unwrap_or("?"),
                            a.packages,
                            a.exposed(),
                            a.ports.len() - a.exposed(),
                        );
                        if let Some(e) = &a.error {
                            out!("{:<width$}  scan problem: {e}", "");
                        }
                        if let Some(u) = &a.unreached {
                            out!("{:<width$}  the scan {} ago didn't reach it: {}", "", short_duration(now_unix().saturating_sub(u.at)), u.error);
                        }
                        if a.warnings > 0 {
                            out!("{:<width$}  {} to look at: `yggdrasil abom show {}`", "", if a.warnings == 1 { "1 finding".into() } else { format!("{} findings", a.warnings) }, a.ip);
                        }
                    }
                }
                Some(AbomCmd::Show { ip, packages, grep }) => {
                    let a = client.abom_host(ip)?.with_context(|| format!("{ip} hasn't been scanned; run `yggdrasil abom scan {ip}`"))?;
                    out!("{}", label(ip));
                    out!(
                        "  scanned    {} ago{}",
                        short_duration(now_unix().saturating_sub(a.scanned_at)),
                        if a.unreached.is_some() { " (the last scan that reached it)" } else { "" }
                    );
                    if let Some(u) = &a.unreached {
                        out!("  latest     {} ago, didn't reach it: {}", short_duration(now_unix().saturating_sub(u.at)), u.error);
                    }
                    if let Some(e) = &a.error {
                        out!("  problem    {e}");
                    }
                    out!("  hostname   {}", a.hostname.as_deref().unwrap_or("?"));
                    if let Some(v) = &a.virtualization {
                        out!("  type       {}", ygg_core::abom::machine_kind(v));
                    }
                    out!("  os         {}", a.os.as_deref().unwrap_or("?"));
                    let hosts_kernel = a.virtualization.as_deref().is_some_and(ygg_core::abom::is_container);
                    out!(
                        "  kernel     {} ({}){}",
                        a.kernel.as_deref().unwrap_or("?"),
                        a.arch.as_deref().unwrap_or("?"),
                        if hosts_kernel { ", the host's: containers share it" } else { "" }
                    );
                    if let Some(k) = &a.kernel_installed
                        && !hosts_kernel
                    {
                        out!("  installed  {k}{}", if a.kernel.as_ref() == Some(k) { "" } else { ", waiting for a reboot" });
                    }
                    out!("  packages   {} ({})", a.packages.len(), a.package_manager.as_deref().unwrap_or("none found"));

                    let now = now_unix();
                    let findings = a.findings(now);
                    out!("\n  Findings");
                    if a.ssh.is_none() && a.firewall.is_none() {
                        out!("    not checked: this scan is older than the security checks; run `yggdrasil abom scan {ip}`");
                    } else if !findings.iter().any(|f| f.warn) {
                        out!("    nothing to look at");
                    }
                    for f in findings.iter().filter(|f| f.warn) {
                        out!("    ! {}", f.text);
                    }
                    for n in &a.notes {
                        out!("    ({n})");
                    }
                    if let Some(ssh) = &a.ssh {
                        let v = |o: &Option<String>| o.clone().unwrap_or_else(|| "?".into());
                        out!("\n  SSH server (read with {})", ssh.source);
                        out!("    PermitRootLogin           {}", v(&ssh.permit_root_login));
                        out!("    PasswordAuthentication    {}", v(&ssh.password_authentication));
                        out!("    KbdInteractiveAuth        {}", v(&ssh.kbd_interactive_authentication));
                        out!("    PubkeyAuthentication      {}", v(&ssh.pubkey_authentication));
                        out!("    PermitEmptyPasswords      {}", v(&ssh.permit_empty_passwords));
                        out!("    X11Forwarding             {}", v(&ssh.x11_forwarding));
                        out!("    Port                      {}", ssh.ports.iter().map(u16::to_string).collect::<Vec<_>>().join(", "));
                    }
                    if let Some(fw) = &a.firewall {
                        out!("\n  Firewall: {}", fw.kind);
                        for d in &fw.details {
                            out!("    {d}");
                        }
                    }
                    if !a.certs.is_empty() {
                        out!("\n  Certificates");
                        for c in &a.certs {
                            let left = (c.not_after as i64 - now as i64) / 86_400;
                            out!(
                                "    {:>5}  {:<30}  expires {} ({})  {}",
                                c.port,
                                c.name(),
                                ygg_core::abom::date(c.not_after),
                                if left < 0 { "expired".into() } else { count(left, "day", "days") },
                                if c.self_signed() { "self-signed".into() } else { format!("issued by {}", ygg_core::abom::common_name(&c.issuer)) },
                            );
                        }
                    }
                    out!("\n  Open ports");
                    for p in &a.ports {
                        out!(
                            "    {:<4} {:>5}  {:<22}  {:<12}  {}",
                            p.proto,
                            p.port,
                            p.address,
                            if p.local_only() { "local only" } else { "network" },
                            p.process.as_deref().unwrap_or("")
                        );
                    }
                    if packages || grep.is_some() {
                        let needle = grep.unwrap_or_default().to_lowercase();
                        out!("\n  Packages");
                        for p in a.packages.iter().filter(|p| p.name.to_lowercase().contains(&needle)) {
                            out!("    {:<40} {:<30} {}", p.name, p.version, p.arch);
                        }
                    }
                }
            }
        }
        Command::Docker { cmd: Some(DockerCmd::ReportImages { ip }) } => {
            let mut input = String::new();
            std::io::Read::read_to_string(&mut std::io::stdin(), &mut input)?;
            let checks: Vec<ygg_core::docker::ImageCheck> =
                serde_json::from_str(&input).context("reading the image check (JSON on stdin)")?;
            let outdated = checks.iter().filter(|c| c.verdict.outdated()).count();
            let n = checks.len();
            local()?.docker_images(ip, checks)?;
            out!("Stored the image check for {ip}: {n} running, {outdated} with a newer image.");
        }
        Command::Accept { cmd } => accept(&mut connect()?, cmd)?,
        Command::Servers { cmd } => remote::servers(cmd)?,
        Command::Devices { cmd } => remote::devices(&mut connect()?, cmd)?,
        Command::Key { cmd } => key::key(&mut connect()?, cmd)?,
        Command::Bridge { socket } => remote::bridge(&socket.unwrap_or_else(|| paths.socket.clone()))?,
        Command::Docker { cmd: None } => {
            let mut client = connect()?;
            let hosts = client.hosts()?;
            let label = |ip: IpAddr| if ip == ygg_core::appbom::APP_IP { "Yggdrasil (this app)".to_owned() } else { hosts.iter().find(|h| h.ip == ip).map_or_else(|| ip.to_string(), ToString::to_string) };
            let list = client.docker()?;
            if list.is_empty() {
                out!("No Docker found. ABOM scans look for it: `yggdrasil abom scan`.");
            }
            for h in &list {
                let d = &h.docker;
                out!(
                    "{}  Docker {}, Compose {}, {} running of {}, scanned {} ago",
                    label(h.ip),
                    d.version.as_deref().unwrap_or("?"),
                    d.compose_version.as_deref().unwrap_or("none"),
                    d.running(),
                    d.containers.len(),
                    short_duration(now_unix().saturating_sub(h.scanned_at))
                );
                if let Some(e) = h.scan_error.as_ref().or(d.error.as_ref()) {
                    out!("  problem: {e}");
                }
                if let Some(t) = d.images_checked_at {
                    let n = d.outdated().len();
                    out!(
                        "  images checked {} ago (health-docker-containers): {}",
                        short_duration(now_unix().saturating_sub(t)),
                        match n {
                            0 => "none waiting for an update".to_owned(),
                            1 => "1 container has a newer image".to_owned(),
                            n => format!("{n} containers have a newer image"),
                        }
                    );
                }
                for p in &d.projects {
                    let n = d.containers_of(&p.name).count();
                    out!(
                        "  {}  dir {}, files {}{}",
                        p.name,
                        p.working_dir,
                        p.config_files.join(", "),
                        if n == 0 { "  (down: no containers)" } else { "" }
                    );
                    for c in d.containers_of(&p.name) {
                        out!("    {:<28} {:<10} {:<28} {}{}", c.name, c.state, c.status, c.published(), image_note(d, c));
                    }
                }
                let loose: Vec<_> = d.containers.iter().filter(|c| c.project.is_none()).collect();
                if !loose.is_empty() {
                    out!("  not in a Compose project");
                    for c in loose {
                        out!("    {:<28} {:<10} {:<28} {}{}", c.name, c.state, c.status, c.published(), image_note(d, c));
                    }
                }
            }
        }
        Command::Vulns { cmd, all } => {
            let mut client = connect()?;
            let hosts = client.hosts()?;
            let label = |ip: IpAddr| if ip == ygg_core::appbom::APP_IP { "Yggdrasil (this app)".to_owned() } else { hosts.iter().find(|h| h.ip == ip).map_or_else(|| ip.to_string(), ToString::to_string) };
            let list = match &cmd {
                Some(VulnsCmd::Check { ips }) => {
                    if let Some(ip) = ips.iter().find(|ip| !hosts.iter().any(|h| h.ip == **ip)) {
                        bail!("no host {ip} (`yggdrasil inventory list` shows them)");
                    }
                    let which = if ips.is_empty() { "every host".to_owned() } else { ips.iter().map(ToString::to_string).collect::<Vec<_>>().join(", ") };
                    eprintln!("Scanning and checking {which}…");
                    client.vuln_check(ips)?
                }
                _ => client.vulns()?,
            };
            let now = now_unix();
            if let Some(VulnsCmd::Show { id }) = &cmd {
                let mut seen = false;
                for v in &list {
                    for f in v.findings.iter().filter(|f| f.id.eq_ignore_ascii_case(id) || f.aliases.iter().any(|a| a.eq_ignore_ascii_case(id))) {
                        if !seen {
                            out!("{}  {}{}  (rated by {})", f.id, f.severity.label(), f.score.map(|s| format!(" {s:.1}")).unwrap_or_default(), f.rated_by);
                            out!("  {}", f.summary);
                            if !f.aliases.is_empty() {
                                out!("  also: {}", f.aliases.join(", "));
                            }
                            out!("  {}", f.url);
                            seen = true;
                        }
                        out!(
                            "  {:<44} {} {} -> {}  {}  {}{}",
                            label(v.ip),
                            f.package,
                            f.installed,
                            f.fixed.as_deref().unwrap_or("no fix yet"),
                            f.fix.label(),
                            f.tier.label(),
                            if f.ports.is_empty() { String::new() } else { format!(" (ports {})", f.ports.iter().map(ToString::to_string).collect::<Vec<_>>().join(", ")) }
                        );
                    }
                }
                if !seen {
                    bail!("{id} isn't on any host (or isn't Critical/High)");
                }
                return Ok(());
            }
            if list.is_empty() {
                out!("Not checked yet. Run `yggdrasil vulns check`.");
            }
            for v in &list {
                let counted: Vec<_> = v.findings.iter().filter(|f| f.counts()).collect();
                let nofix = v.findings.len() - counted.len();
                let crit = counted.iter().filter(|f| f.severity == ygg_core::vuln::Severity::Critical).count();
                let source = v.source.as_deref().unwrap_or("not covered");
                let ago = short_duration(now.saturating_sub(v.checked_at));
                let head = if let Some(e) = &v.error {
                    format!("problem: {e}")
                } else if counted.is_empty() {
                    "nothing with a fix waiting".into()
                } else {
                    format!("{crit} Critical, {} High with a fix", counted.len() - crit)
                };
                out!("{}  {head}{}  ({source}, {ago} ago)", label(v.ip), if nofix > 0 { format!("; {nofix} more that don't count (--all)") } else { String::new() });
                for n in &v.notes {
                    out!("    note: {n}");
                }
                for f in v.findings.iter().filter(|f| all || f.counts()) {
                    out!(
                        "    {}{:<8} {:<22} {:<20} {:<24} {}{}",
                        if f.alerts(now) { "! " } else { "  " },
                        f.severity.label(),
                        f.id,
                        f.package,
                        f.fix.label(),
                        f.tier.label(),
                        if f.ports.is_empty() { String::new() } else { format!(" ({})", f.ports.iter().map(ToString::to_string).collect::<Vec<_>>().join(", ")) }
                    );
                }
            }
        }
        Command::Schedules { cmd } => {
            let mut client = connect()?;
            match cmd {
                Some(SchedulesCmd::Run { id }) => {
                    client.run_schedule_now(id)?;
                    out!("Schedule {id} started. Watch it with `yggdrasil runs`.");
                }
                Some(SchedulesCmd::System { job, cron, on, off }) => {
                    use ygg_core::schedule::SystemJob;
                    let job = SystemJob::ALL
                        .into_iter()
                        .find(|j| j.key() == job.to_lowercase())
                        .with_context(|| format!("`{job}` isn't a built-in job: health or vulns"))?;
                    let current = client.system_schedules()?.into_iter().find(|v| v.job == job).context("the service didn't list it")?;
                    let mut t = current.timing;
                    if let Some(c) = cron {
                        t.cron = c;
                    }
                    if on {
                        t.enabled = true;
                    }
                    if off {
                        t.enabled = false;
                    }
                    client.save_system_schedule(job, t.clone())?;
                    out!(
                        "{}: {}",
                        job.label(),
                        if t.enabled { ygg_core::schedule::describe(&t.cron).unwrap_or(t.cron) } else { "off".into() }
                    );
                }
                None => {
                    out!("Built in");
                    let system = client.system_schedules()?;
                    let cron_width = system.iter().map(|v| v.timing.cron.len() + 2).max().unwrap_or(0);
                    for v in system {
                        let when = if v.timing.enabled {
                            ygg_core::schedule::describe(&v.timing.cron).unwrap_or_else(|_| v.timing.cron.clone())
                        } else {
                            "Off".into()
                        };
                        let next = v.next_fire.map(|t| format!("next {}", ygg_core::schedule::local_time(t))).unwrap_or_default();
                        let last = v.last_ran.map(|t| format!("last {} ago", short_duration(now_unix().saturating_sub(t)))).unwrap_or_else(|| "never run".into());
                        out!(
                            "  {:<22} {:<32} {:<cron_width$}  {}  {}{}",
                            v.job.label(),
                            when,
                            format!("[{}]", v.timing.cron),
                            next,
                            last,
                            if v.running { "  (running)" } else { "" }
                        );
                    }
                    out!();
                    out!("Yours");
                    let list = client.schedules()?;
                    if list.is_empty() {
                        out!("No schedules yet. Create one in the window (Schedules).");
                    }
                    for v in list {
                        let sch = &v.schedule;
                        let when = ygg_core::schedule::describe(&sch.cron).unwrap_or_else(|_| sch.cron.clone());
                        let next = match (v.running, v.next_fire) {
                            (true, _) => "running now".to_owned(),
                            (_, Some(t)) => format!("next {}", ygg_core::schedule::local_time(t)),
                            _ => "off".to_owned(),
                        };
                        let last = match (sch.last_status, sch.last_fired) {
                            (Some(st), Some(t)) => format!("last {} {} ago", st.label(), short_duration(now_unix().saturating_sub(t))),
                            _ => "never run".to_owned(),
                        };
                        out!("{:>3}  {:<24}  {}  [{}]  {}", sch.id, sch.name, when, sch.cron, next);
                        out!("     {}", last);
                        for skip in &sch.last_skipped {
                            out!("     skipped {skip}");
                        }
                    }
                }
            }
        }
    }
    Ok(())
}

fn run_options(opts: &RunArgs) -> RunOptions {
    RunOptions {
        limit: opts.limit.clone(),
        extra_vars: opts.extra_vars.clone(),
        become_: opts.become_,
        ..Default::default()
    }
}

fn start_and_watch(
    client: &mut Client,
    kind: RunKind,
    options: RunOptions,
    opts: &RunArgs,
    show_output: bool,
) -> Result<()> {
    let passwords = runs::prompt_passwords(opts.ask_pass, opts.ask_become_pass)?;
    let start = StartRun {
        kind,
        options,
        ssh_password: passwords.ssh,
        become_password: passwords.become_,
        retry_of: None,
    };
    let printer = runs::Printer::new(&client.hosts()?, show_output);
    let record = runs::execute(client, start, &printer)?;
    runs::require_success(&record)
}

/// `yggdrasil accept`: list, add or revoke accepted risks.
fn accept(client: &mut Client, cmd: Option<AcceptCmd>) -> Result<()> {
    use ygg_core::accept::{Accepted, Scope, candidates, groupable, parse_duration};
    let hosts = client.hosts()?;
    let find = |key: &str| -> Result<IpAddr> {
        ygg_core::find_host(&hosts, key).map(|h| h.ip).with_context(|| format!("no host called {key} (a name, short name or IP)"))
    };
    let label = |scope: &Scope| match scope {
        Scope::Host(ip) => hosts.iter().find(|h| h.ip == *ip).map_or_else(|| ip.to_string(), ToString::to_string),
        other => other.describe(),
    };
    // "on proxmox", "for every host in lan".
    let on = |scope: &Scope| match scope {
        Scope::Host(_) => format!("on {}", label(scope)),
        wide => format!("for {}", wide.describe()),
    };
    // The host (or the group / every host) and the key, from the arguments.
    let split = |args: Vec<String>, scope: AcceptScope| -> Result<(Scope, Option<String>)> {
        let mut args = args.into_iter();
        let (first, second) = (args.next(), args.next());
        match (scope.group, scope.all) {
            (Some(g), _) if second.is_none() => Ok((Scope::Group(g), first)),
            (None, true) if second.is_none() => Ok((Scope::All, first)),
            (Some(_), _) | (None, true) => bail!("with --group or --all, give just the key (no host)"),
            (None, false) => match first {
                Some(host) => Ok((Scope::Host(find(&host)?), second)),
                None => bail!("which host? (or --group <name>, or --all)"),
            },
        }
    };
    let now = now_unix();
    match cmd {
        None => {
            let all = client.accepted()?;
            if all.is_empty() {
                out!("Nothing accepted. `yggdrasil accept add <host>` lists what can be.");
            }
            for a in &all {
                let until = match a.expires_at {
                    None => "until revoked".to_owned(),
                    Some(e) if e <= now => format!("EXPIRED {} ago, alerting again", short_duration(now - e)),
                    Some(e) => format!("for {} more", short_duration(e - now)),
                };
                let exposed = if a.internet_facing { ", internet-facing hosts too" } else { "" };
                if a.what == a.key {
                    out!("{}  {}", label(&a.scope), a.key);
                } else {
                    out!("{}  {}  ({})", label(&a.scope), a.what, a.key);
                }
                out!("    accepted {} ago, {until}{exposed}{}", short_duration(now.saturating_sub(a.accepted_at)), a.reason.as_ref().map(|r| format!(": {r}")).unwrap_or_default());
            }
        }
        Some(AcceptCmd::Add { args, scope, internet_facing, reason, length }) => {
            let (scope, key) = split(args, scope)?;
            let days = parse_duration(&length).map_err(anyhow::Error::msg)?;
            let all = client.accepted()?;
            let health = client.health()?;
            let abom = client.abom_list()?;
            let vulns = client.vulns()?;
            let docker = client.docker()?;
            let acc = Accepted::new(&all, now, &hosts);
            // What's alerting on the hosts it would cover (internet-facing ones only if asked),
            // each with how many of them.
            let covered: Vec<IpAddr> = hosts
                .iter()
                .filter(|h| {
                    let probe = ygg_core::accept::Acceptance {
                        scope: scope.clone(),
                        internet_facing,
                        key: String::new(),
                        what: String::new(),
                        reason: None,
                        accepted_at: now,
                        expires_at: None,
                    };
                    probe.covers_host(h)
                })
                .map(|h| h.ip)
                .collect();
            let mut open: Vec<(String, String, usize)> = Vec::new();
            for ip in &covered {
                let found = candidates(
                    *ip,
                    health.iter().find(|h| h.ip == *ip),
                    abom.iter().find(|a| a.ip == *ip),
                    vulns.iter().find(|v| v.ip == *ip),
                    docker.iter().find(|d| d.ip == *ip),
                    &acc,
                );
                for (k, what) in found {
                    if !matches!(scope, Scope::Host(_)) && !groupable(&k) {
                        continue;
                    }
                    match open.iter_mut().find(|(o, _, _)| *o == k) {
                        Some((_, _, n)) => *n += 1,
                        None => open.push((k, what, 1)),
                    }
                }
            }
            let Some(key) = key else {
                if open.is_empty() {
                    out!("Nothing alerting on {} to accept.", label(&scope));
                }
                for (k, what, n) in &open {
                    let on = if matches!(scope, Scope::Host(_)) { String::new() } else { format!("  (on {n} of {})", covered.len()) };
                    out!("{k:<32} {what}{on}");
                }
                return Ok(());
            };
            // What it is, in words: from what's alerting, else the key itself (accepted ahead of time).
            let what = open.iter().find(|(k, _, _)| *k == key).map_or_else(|| key.clone(), |(_, w, _)| w.clone());
            client.accept(ygg_ipc::Accept { scope: scope.clone(), key, what: what.clone(), reason, days, internet_facing })?;
            out!("Accepted {}: {what}, {}.", on(&scope), days.map_or("until revoked".into(), |d| format!("for {}", count(d, "day", "days"))));
            if !matches!(scope, Scope::Host(_)) && !internet_facing {
                let left_out = hosts.iter().filter(|h| h.groups.contains(ygg_core::vuln::INTERNET_FACING) && (matches!(&scope, Scope::All) || matches!(&scope, Scope::Group(g) if h.groups.contains(g)))).count();
                if left_out > 0 {
                    out!("Internet-facing hosts still alert ({left_out} left out); --internet-facing takes them in.");
                }
            }
        }
        Some(AcceptCmd::Remove { args, scope }) => {
            let (scope, key) = split(args, scope)?;
            let key = key.context("which key? (`yggdrasil accept` lists them)")?;
            client.unaccept(scope.clone(), &key)?;
            out!("Revoked {}: {key} alerts again.", on(&scope));
        }
    }
    Ok(())
}

/// "  (newer image on the registry)" after a running container the last image
/// check found out of date; empty otherwise.
fn image_note(d: &ygg_core::docker::Docker, c: &ygg_core::docker::Container) -> String {
    match d.image_check(c) {
        Some(i) if c.running() && i.verdict.outdated() => format!("  ({})", i.verdict.describe()),
        _ => String::new(),
    }
}

/// A path to a playbook file, or the name of one in the playbook directories.
fn resolve_playbook(client: &mut Client, given: &str) -> Result<PathBuf> {
    let as_path = PathBuf::from(given);
    if as_path.is_file() {
        return Ok(std::fs::canonicalize(&as_path)?);
    }
    let found = client.playbooks()?;
    let matches: Vec<&PathBuf> = found
        .iter()
        .map(|p| &p.path)
        .filter(|p| {
            p.file_name().is_some_and(|n| n == given) || p.file_stem().is_some_and(|n| n == given)
        })
        .collect();
    match matches.as_slice() {
        [one] => Ok((*one).clone()),
        [] => bail!(
            "no playbook `{given}`: not a file, and not in your playbook directories \
             (see `yggdrasil playbook list`)"
        ),
        many => bail!(
            "`{given}` matches several playbooks; use a path:\n  {}",
            many.iter().map(|p| p.display().to_string()).collect::<Vec<_>>().join("\n  ")
        ),
    }
}

/// `yggdrasil health missed`: the headline, then the hosts that missed
/// checks, maintenance by run, and the runs that failed.
fn print_missed(hosts: &[Host], what: &str, m: &ygg_core::missed::Missed) -> Result<()> {
    use ygg_core::missed::Span;
    let name = |h: &str| hosts.iter().find(|x| x.inventory_name() == h || x.ip.to_string() == h).map_or_else(|| h.to_owned(), ToString::to_string);
    // Times of day within one day; with the day over longer spans.
    let long = m.to - m.from > 86_400 + 3_600;
    let clock = ygg_core::schedule::local_clock;
    let at = |t: u64| if long { ygg_core::schedule::local_time(t) } else { clock(t) };
    // "12:10–12:25"; over longer spans "Mon 14 Dec, 12:10–12:25", the day once if it's the same.
    let when = |s: &Span| {
        let (a, b) = (at(s.from), at(s.to));
        let same_day = ygg_core::schedule::local_day_start(s.from) == ygg_core::schedule::local_day_start(s.to);
        if a == b {
            a
        } else if long && same_day {
            format!("{a}–{}", clock(s.to))
        } else {
            format!("{a}–{b}")
        }
    };
    let missed = m.checks - m.answered.min(m.checks);
    let mut head = if m.checks == 0 && m.maintenance == 0 {
        format!("{what}: no checks recorded.")
    } else {
        format!("{what}: {} of {} missed.", missed, count(m.checks, "check", "checks"))
    };
    if m.maintenance > 0 {
        head = format!("{} {} during maintenance, not counted.", head, count(m.maintenance, "check", "checks"));
    }
    out!("{head}");
    if m.partly_hourly {
        out!("Older than 30 days, only hourly counts are kept: those spans are whole hours, without reasons.");
    }
    if !m.hosts.is_empty() {
        out!("\nMissed");
        for h in &m.hosts {
            out!("  {}  {}", name(&h.ip.to_string()), count(h.checks, "check", "checks"));
            for s in &h.spans {
                let why = if s.reasons.is_empty() { String::new() } else { format!("  {}", s.reasons.join("; ")) };
                out!("    {}  {}{why}", when(s), count(s.checks, "check", "checks"));
            }
        }
    }
    if !m.maintenance_runs.is_empty() {
        out!("\nMaintenance");
        for r in &m.maintenance_runs {
            out!("  {}", r.run.map_or_else(|| r.title.clone(), |id| format!("Run #{id}  {}", r.title)));
            for h in &r.hosts {
                for s in &h.spans {
                    out!("    {}  {}  {}", name(&h.ip.to_string()), when(s), count(s.checks, "check", "checks"));
                }
            }
        }
    }
    if !m.failed_runs.is_empty() {
        out!("\nFailed runs");
        for r in &m.failed_runs {
            out!("  Run #{}  {}  {}", r.id, r.title, r.outcome(name));
            if let Some(p) = &r.problem {
                out!("    {p}");
            }
        }
    }
    if m.hosts.is_empty() && m.checks > 0 {
        out!("Every check was answered.");
    }
    Ok(())
}

fn show_run(client: &mut Client, id: u64) -> Result<()> {
    let printer = runs::Printer::new(&client.hosts()?, true);
    let mut problems = Vec::new();
    let rec = client.follow_run(id, |ev| {
        if let RunEvent::HostResult { outcome: Outcome::Failed | Outcome::Unreachable, .. } = ev {
            problems.push(ev.clone());
        }
    })?;
    out!("Run #{id}: {}", rec.kind.label());
    if let RunKind::Playbook { path } = &rec.kind {
        out!("  playbook  {}", path.display());
    }
    if let RunKind::AdHoc { args: Some(a), .. } = &rec.kind {
        out!("  args      {a}");
    }
    let o = &rec.options;
    let mut flags = Vec::new();
    if let Some(l) = &o.limit {
        flags.push(format!("limit={l}"));
    }
    if !o.tags.is_empty() {
        flags.push(format!("tags={}", o.tags.join(",")));
    }
    if o.check {
        flags.push("check".into());
    }
    if o.diff {
        flags.push("diff".into());
    }
    if o.become_ {
        flags.push("become".into());
    }
    if rec.used_password {
        flags.push("password prompted".into());
    }
    if let Some(of) = rec.retry_of {
        flags.push(format!("retry of #{of}"));
    }
    if !flags.is_empty() {
        out!("  options   {}", flags.join(", "));
    }
    printer.recap(&rec);
    if !problems.is_empty() {
        out!("\nProblems:");
        for ev in &problems {
            if let RunEvent::HostResult { task, .. } = ev {
                out!("TASK  {task}");
            }
            printer.event(ev);
        }
    }
    out!("\nFull output: yggdrasil runs log {id}");
    Ok(())
}

fn probes(client: &mut Client, cmd: ProbesCmd) -> Result<()> {
    match cmd {
        ProbesCmd::List => {
            let list = client.probes()?;
            let width = list.iter().map(|p| p.id.len()).max().unwrap_or(0);
            for p in &list {
                let source = match p.source {
                    ygg_ipc::ProbeSource::BuiltIn => "built in",
                    ygg_ipc::ProbeSource::Yours => "yours",
                    ygg_ipc::ProbeSource::Extension => "extension",
                };
                let problem = p.problem.as_deref().map_or_else(String::new, |e| format!("  (can't run: {e})"));
                out!("{:<width$}  {source:<8}  {}{problem}", p.id, p.name);
            }
        }
        ProbesCmd::Show { name } => {
            let Some(probe) = client.probe(name.clone())? else {
                bail!("there's no probe called {name}: `yggdrasil probes` lists them");
            };
            let p = &probe.info;
            out!("{} ({})", p.name, p.id);
            if !p.about.is_empty() {
                out!("{}", p.about);
            }
            if let Some(extension) = &p.extension {
                out!("From the {extension} extension: read-only here.");
            }
            match (p.job, p.every_secs) {
                (Some(job), _) => out!(
                    "Built in: runs with the {}, at their timing on the Schedules page{}.",
                    job.label().to_lowercase(),
                    if p.on_runs { ", and is recorded on Runs" } else { "" }
                ),
                (None, Some(every)) => out!(
                    "Its header suggests running it every {} with {}, for at most {} on each host.",
                    ygg_core::health::short_duration(every),
                    p.interpreter,
                    ygg_core::health::short_duration(p.timeout_secs.unwrap_or_default())
                ),
                (None, None) => {}
            }
            if let Some(problem) = &p.problem {
                out!("Can't run: {problem}");
            }
            if p.source != ygg_ipc::ProbeSource::BuiltIn {
                let hosts = client.hosts()?;
                let mut on: Vec<String> = p.schedule.groups.iter().map(|g| format!("group {g}")).collect();
                on.extend(p.schedule.hosts.iter().map(|ip| hosts.iter().find(|h| h.ip == *ip).map_or_else(|| ip.to_string(), ToString::to_string)));
                let how = match (p.schedule.off, p.schedule.every_secs) {
                    (true, _) => ", only when checked (off)".to_owned(),
                    (false, Some(every)) => format!(", every {}", ygg_core::health::short_duration(every)),
                    (false, None) => String::new(),
                };
                out!(
                    "{}",
                    if on.is_empty() {
                        format!("No hosts yet (the Schedules page, or yggdrasil probes hosts {} <hosts>), so it doesn't run.", p.id)
                    } else {
                        format!("Runs on: {}{how}.", on.join(", "))
                    }
                );
            }
            print_readings(&probe.readings)?;
            out!("");
            out!("{}", probe.script.trim_end());
        }
        ProbesCmd::Check { name } => {
            let readings = client.check_probe(name)?;
            print_readings(&readings)?;
        }
        ProbesCmd::Hosts { name, hosts: wanted, every, off } => {
            let hosts = client.hosts()?;
            let mut schedule = ygg_core::probe::ProbeSchedule { off, ..Default::default() };
            for w in &wanted {
                if hosts.iter().any(|h| h.groups.contains(w)) {
                    schedule.groups.insert(w.clone());
                } else {
                    let h = ygg_core::find_host(&hosts, w).with_context(|| format!("no host or group called {w} (`yggdrasil inventory list` shows them)"))?;
                    schedule.hosts.insert(h.ip);
                }
            }
            if let Some(every) = &every {
                let secs = ygg_core::probe::parse_duration(every)
                    .filter(|s| ygg_core::probe::EVERY_RANGE.contains(s))
                    .with_context(|| format!("`{every}` isn't how often a probe can run: 1m to 24h, like 5m or 1h"))?;
                schedule.every_secs = Some(secs);
            }
            client.set_probe_schedule(name.clone(), schedule)?;
            let Some(probe) = client.probe(name.clone())? else { return Ok(()) };
            let s = &probe.info.schedule;
            let mut on: Vec<String> = s.groups.iter().map(|g| format!("group {g}")).collect();
            on.extend(s.hosts.iter().map(|ip| hosts.iter().find(|h| h.ip == *ip).map_or_else(|| ip.to_string(), ToString::to_string)));
            if on.is_empty() {
                out!("{name} runs on no hosts now, so it doesn't run.");
            } else {
                let every = s.every_secs.or(probe.info.every_secs).map(ygg_core::health::short_duration).unwrap_or_default();
                let how = if s.off { "only when checked (yggdrasil probes check)".to_owned() } else { format!("every {every}") };
                out!("{name} runs on {}, {how}.", on.join(", "));
            }
        }
        ProbesCmd::Add { name, file } => save_probe(client, name, file, true)?,
        ProbesCmd::Update { name, file } => save_probe(client, name, file, false)?,
        ProbesCmd::Remove { name } => {
            client.delete_probe(name.clone())?;
            out!("Deleted {name}: its script is kept, hidden, beside your probes.");
        }
        ProbesCmd::History { name, value, days } => {
            let since = ygg_core::health::now_unix().saturating_sub(days.saturating_mul(86_400));
            let points = client.probe_history(name.clone(), value.clone(), since)?;
            if points.is_empty() {
                out!("No {value} from {name} in the last {}.", count(days, "day", "days"));
            }
            for p in &points {
                out!("{}  {:<15}  {}", ygg_core::schedule::local_time(p.at), p.ip, p.value);
            }
        }
    }
    Ok(())
}

fn certs(client: &mut Client, cmd: CertsCmd) -> Result<()> {
    use ygg_core::cert::Watched;
    let list = match cmd {
        CertsCmd::List => client.certs()?,
        CertsCmd::Check => client.check_certs()?,
        CertsCmd::Watch { name } => {
            let w = Watched::parse(&name).map_err(anyhow::Error::msg)?;
            client.watch_cert(&w)?;
            out!("Watching {}: it's checked with the daily vulnerability check, or now with `yggdrasil certs check`.", w.label());
            return Ok(());
        }
        CertsCmd::Unwatch { name } => {
            let w = Watched::parse(&name).map_err(anyhow::Error::msg)?;
            client.unwatch_cert(&w)?;
            out!("Stopped watching {}.", w.label());
            return Ok(());
        }
    };
    let now = ygg_core::health::now_unix();
    let hosts: std::collections::HashMap<std::net::IpAddr, String> =
        client.hosts()?.into_iter().map(|h| (h.ip, h.name.as_deref().map_or_else(|| h.ip.to_string(), |n| format!("{n} ({})", h.ip)))).collect();
    // Days left (none for one not read), where, who it's for, issuer, status.
    let mut rows: Vec<(Option<i64>, String, String, String, String)> = Vec::new();
    let left = |c: &ygg_core::abom::Cert| (c.not_after as i64 - now as i64).div_euclid(86_400);
    for w in &list.watched {
        let place = format!("{} (watched)", w.watch.label());
        match &w.check {
            None => rows.push((None, place, String::new(), String::new(), "not checked yet".into())),
            Some(c) => {
                let status = c.problem(now).unwrap_or_else(|| "valid".into());
                match &c.cert {
                    Some(cert) => rows.push((Some(left(cert)), place, cert.name().to_owned(), cert.issued_by(), status)),
                    None => rows.push((None, place, String::new(), String::new(), status)),
                }
            }
        }
    }
    for h in &list.hosts {
        let place = format!("{} port {}", hosts.get(&h.ip).cloned().unwrap_or_else(|| h.ip.to_string()), h.cert.port);
        let days = left(&h.cert);
        let status = if days < 0 {
            "has expired".to_owned()
        } else if (days as u64) < ygg_core::abom::CERT_WARN_DAYS {
            format!("expires in {}", count(days, "day", "days"))
        } else {
            "valid".to_owned()
        };
        rows.push((Some(days), place, h.cert.name().to_owned(), h.cert.issued_by(), status));
    }
    if rows.is_empty() {
        out!("No certificates yet: hosts' scans find the ones they serve, and `yggdrasil certs watch <name>` watches a name.");
        return Ok(());
    }
    // One that can't be checked first, then by days left, then the ones not checked yet (as the window).
    let rank = |r: &(Option<i64>, String, String, String, String)| match r.0 {
        Some(_) => 1,
        None if r.4 == "not checked yet" => 2,
        None => 0,
    };
    rows.sort_by(|a, b| (rank(a), a.0, &a.1).cmp(&(rank(b), b.0, &b.1)));
    let width = |i: usize| rows.iter().map(|r| [&r.1, &r.2, &r.3][i].chars().count()).max().unwrap_or(0);
    let (w1, w2, w3) = (width(0), width(1), width(2));
    for (days, place, for_, issuer, status) in &rows {
        let days = match days {
            None => "—".to_owned(),
            Some(d) if *d < 0 => "expired".to_owned(),
            Some(d) => count(d, "day", "days"),
        };
        out!("{days:>9}  {place:<w1$}  {for_:<w2$}  {issuer:<w3$}  {status}");
    }
    Ok(())
}

fn ca(client: &mut Client, cmd: CaCmd) -> Result<()> {
    use std::io::IsTerminal;
    let status = match cmd {
        CaCmd::Cert => {
            let Some(ca) = client.ca()?.ca else { bail!("there's no CA yet: an admin makes one with `yggdrasil ca create`") };
            print!("{}", ca.pem);
            return Ok(());
        }
        CaCmd::Sign { chain } => {
            if std::io::stdin().is_terminal() {
                bail!("pipe the certificate request in: yggdrasil ca sign < nas.csr");
            }
            let signed = client.sign_csr(&std::io::read_to_string(std::io::stdin())?)?;
            print!("{}", signed.cert);
            if chain {
                print!("{}", signed.ca);
            }
            return Ok(());
        }
        CaCmd::Create { name, domains } => client.create_ca(&name, &domains)?,
        CaCmd::Show => client.ca()?,
    };
    let Some(ca) = status.ca else {
        out!("No CA yet. An admin makes one, limited to your internal domains: yggdrasil ca create --name \"Home Lab CA\" --domain example.lan");
        return Ok(());
    };
    let date = ygg_core::abom::date;
    out!("{}, for {} and everything under them", ca.name, ca.domains.join(", "));
    out!("Made {}, valid until {}", date(ca.created_at), date(ca.not_after));
    out!("SHA-256 fingerprint: {}", ca.fingerprint);
    out!("Its certificate, to trust on devices: yggdrasil ca cert > ca.crt (compare the fingerprint first)");
    if status.issued.is_empty() {
        out!("It hasn't issued any certificates yet.");
    } else {
        out!("Issued:");
        for i in status.issued.iter().rev() {
            let by = i.by.as_deref().map_or_else(String::new, |d| format!(", asked by {d}"));
            out!("  {}  until {}  serial {}{by}", i.names.join(", "), date(i.not_after), i.serial);
        }
    }
    Ok(())
}

fn extensions(client: &mut Client, cmd: ExtensionsCmd) -> Result<()> {
    match cmd {
        ExtensionsCmd::List => {
            let list = client.extensions()?;
            if list.is_empty() {
                out!("No extensions. Add one on the server: sudo yggdrasil-admin extensions add <folder>");
            }
            let width = list.iter().map(|e| e.id.len()).max().unwrap_or(0);
            for e in &list {
                let problem = e.problem.as_deref().map_or_else(String::new, |p| format!("  (not loaded: {p})"));
                out!("{:<width$}  {:<10}  {}{problem}", e.id, e.version, e.name);
            }
        }
        ExtensionsCmd::Check { folder } | ExtensionsCmd::Add { folder } if !folder.is_dir() => bail!("there's no folder {}", folder.display()),
        ExtensionsCmd::Check { folder } => {
            let folder = std::path::absolute(&folder)?;
            match client.check_extension(folder, false)? {
                (Some(id), problems) if problems.is_empty() => out!("{id} passes the check."),
                (_, problems) => {
                    for p in &problems {
                        eprintln!("{p}");
                    }
                    bail!("it doesn't pass the check");
                }
            }
        }
        ExtensionsCmd::Add { folder } => {
            let folder = std::path::absolute(&folder)?;
            match client.check_extension(folder, true)? {
                (Some(id), problems) if problems.is_empty() => {
                    out!("Added {id}: pick its hosts and settings in Settings on its page.");
                }
                (_, problems) => {
                    for p in &problems {
                        eprintln!("{p}");
                    }
                    bail!("not added: it doesn't pass the check");
                }
            }
        }
        ExtensionsCmd::Remove { id } => {
            client.remove_extension(id.clone())?;
            out!("Removed {id}: its folder is kept, hidden, as .{id}.removed in the extensions folder.");
        }
    }
    Ok(())
}

/// Creates or updates a probe from `file` or standard input; refused with the check's problems.
fn save_probe(client: &mut Client, name: String, file: Option<PathBuf>, create: bool) -> Result<()> {
    let text = match &file {
        Some(f) => std::fs::read_to_string(f).with_context(|| format!("reading {}", f.display()))?,
        None if std::io::stdin().is_terminal() => bail!("give the probe's file, or pipe it in"),
        None => std::io::read_to_string(std::io::stdin())?,
    };
    let problems = client.save_probe(name.clone(), text, create)?;
    if !problems.is_empty() {
        for p in &problems {
            eprintln!("{p}");
        }
        bail!("not saved: it doesn't pass the check");
    }
    out!("{} {name}: it passes the check.", if create { "Created" } else { "Saved" });
    Ok(())
}

/// Each host's reading: its values, or why it failed.
fn print_readings(readings: &[ygg_core::probe::Reading]) -> Result<()> {
    let now = ygg_core::health::now_unix();
    for r in readings {
        let what = match (&r.values, &r.error) {
            (Some(values), _) => serde_json::Value::Object(values.clone()).to_string(),
            (None, Some(e)) => format!("failed: {e}"),
            (None, None) => "nothing".into(),
        };
        out!("{:<15}  {}  ({} ago)", r.ip, what, ygg_core::health::short_duration(now.saturating_sub(r.at)));
    }
    Ok(())
}

fn playbook(client: &mut Client, cmd: PlaybookCmd) -> Result<()> {
    match cmd {
        PlaybookCmd::Add { name, file } => {
            let text = match &file {
                Some(f) => std::fs::read_to_string(f).with_context(|| format!("reading {}", f.display()))?,
                None if std::io::stdin().is_terminal() => bail!("give the playbook's file, or pipe it in"),
                None => std::io::read_to_string(std::io::stdin())?,
            };
            match client.create_playbook(name, text)? {
                Ok(path) => out!("Created {}: it passes the syntax check.", path.display()),
                Err(problems) => {
                    for p in &problems {
                        eprintln!("{p}");
                    }
                    bail!("not saved: it doesn't pass the check");
                }
            }
        }
        PlaybookCmd::Remove { playbook } => {
            let found = client.playbooks()?;
            let want = playbook.trim();
            let matches: Vec<&ygg_ipc::PlaybookInfo> = found
                .iter()
                .filter(|p| {
                    let file = p.path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
                    let stem = p.path.file_stem().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
                    p.path.as_os_str() == want || file == want || stem == want || ygg_core::playbook_file_name(want).is_ok_and(|f| f == file)
                })
                .collect();
            let p = match matches.as_slice() {
                [] => bail!("no playbook called {want} (`yggdrasil playbook list` shows them)"),
                [one] => *one,
                many => bail!("{want} could be: {}", many.iter().map(|p| p.path.display().to_string()).collect::<Vec<_>>().join(", ")),
            };
            client.delete_playbook(p.path.clone())?;
            let file = p.path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
            out!("Deleted {}. A copy is kept beside it as .{file}.deleted.", p.path.display());
        }
        PlaybookCmd::List => {
            let dirs = client.playbook_dirs()?;
            if dirs.is_empty() {
                out!("No playbook directories yet. Add one with `yggdrasil playbook dirs add <path>`.");
                return Ok(());
            }
            let found = client.playbooks()?;
            if found.is_empty() {
                out!("No playbooks found in: {}", dirs.iter().map(|d| d.display().to_string()).collect::<Vec<_>>().join(", "));
            }
            let width = found
                .iter()
                .map(|p| p.path.file_stem().map_or(0, |s| s.len()))
                .max()
                .unwrap_or(0);
            for p in &found {
                out!(
                    "{:<width$}  {}  {}",
                    p.path.file_stem().unwrap_or_default().to_string_lossy(),
                    p.title.as_deref().unwrap_or("-"),
                    p.path.display()
                );
            }
        }
        PlaybookCmd::Dirs { cmd } => {
            let mut dirs = client.playbook_dirs()?;
            match cmd {
                None => {
                    for d in &dirs {
                        out!("{}", d.display());
                    }
                    if dirs.is_empty() {
                        out!("None. Add one with `yggdrasil playbook dirs add <path>`.");
                    }
                }
                Some(DirsCmd::Add { path }) => {
                    let path = std::fs::canonicalize(&path)
                        .with_context(|| format!("{}", path.display()))?;
                    if !path.is_dir() {
                        bail!("{} is not a directory", path.display());
                    }
                    if !dirs.contains(&path) {
                        dirs.push(path.clone());
                        client.set_playbook_dirs(dirs)?;
                    }
                    out!("Added {}", path.display());
                }
                Some(DirsCmd::Rm { path }) => {
                    let canon = std::fs::canonicalize(&path).unwrap_or(path.clone());
                    let before = dirs.len();
                    dirs.retain(|d| d != &path && d != &canon);
                    if dirs.len() == before {
                        bail!("{} isn't in the list", path.display());
                    }
                    client.set_playbook_dirs(dirs)?;
                    out!("Removed {}", path.display());
                }
            }
        }
    }
    Ok(())
}

fn print_status(st: &ygg_ipc::AppStatus) -> Result<()> {
    let now = now_unix();
    let ago = |t: u64| format!("{} ago", short_duration(now.saturating_sub(t)));
    out!("Service");
    out!("  version    {} (protocol v{}, build {})", st.version, st.protocol, st.build);
    if st.build == ygg_core::BUILD_ID {
        out!("  this CLI   build {}, the same as the service", ygg_core::BUILD_ID);
    } else {
        out!(
            "  this CLI   build {}: DIFFERENT from the service. Reinstall both from the same source and restart the service.",
            ygg_core::BUILD_ID
        );
    }
    if !st.hostname.is_empty() {
        out!("  machine    {}{}", st.hostname, if st.os.is_empty() { String::new() } else { format!(", {}", st.os) });
    }
    out!("  up for     {}  (pid {}, user {})", short_duration(now.saturating_sub(st.started_at)), st.pid, st.user);
    out!("  runs       {} in progress", st.running_runs);
    out!(
        "  checks     {} (Schedules page, built in), last round {}",
        if st.health_schedule.is_empty() { "?" } else { st.health_schedule.as_str() },
        st.last_health_round.map_or("not yet".into(), ago)
    );
    let db = &st.database;
    out!("\nDatabase");
    out!("  file       {}  ({})", db.path.display(), human_kb(db.size_bytes / 1024));
    out!("  schema     v{}", db.schema_version);
    out!(
        "  holds      {}, {}, {}, {}, {}",
        count(db.hosts, "host", "hosts"),
        count(db.groups, "group", "groups"),
        count(db.health_records, "health record", "health records"),
        count(db.runs, "run", "runs"),
        count(db.run_events, "log event", "log events")
    );
    out!("  secrets    {}", st.secrets);
    let a = &st.ansible;
    out!("\nAnsible");
    out!("  core       {}", a.core_version.as_deref().unwrap_or("not found"));
    out!("  posix      {}", a.posix_version.as_deref().unwrap_or("not installed (ansible-galaxy collection install ansible.posix)"));
    out!("  inventory  {}", a.inventory_script.display());
    for d in &a.playbook_dirs {
        if d.exists {
            out!("  playbooks  {} ({})", d.path.display(), d.playbooks);
        } else {
            out!("  playbooks  {} (missing)", d.path.display());
        }
    }
    out!("\nFiles and permissions, on the server");
    let width = st.files.iter().map(|f| f.label.len()).max().unwrap_or(0);
    for f in &st.files {
        let mode = f.mode.map_or("—".into(), |m| format!("{m:o}"));
        match (&f.problem, &f.note) {
            (None, None) => out!("  ok    {:<width$}  {:>3}  {}", f.label, mode, f.path.display()),
            // Not a problem, but worth saying ("not set up").
            (None, Some(note)) => out!("  —     {:<width$}  {:>3}  {}  ({note})", f.label, mode, f.path.display()),
            (Some(p), _) => {
                out!("  FIX   {:<width$}  {:>3}  {}  ({p})", f.label, mode, f.path.display());
                if let Some(fix) = &f.fix {
                    out!("        {:<width$}       $ {fix}", "");
                }
            }
        }
    }
    let problems = st.files.iter().filter(|f| f.problem.is_some()).count();
    out!(
        "\n{}",
        match problems {
            0 => "All checks passed.".to_owned(),
            1 => "1 file on the server needs attention.".to_owned(),
            n => format!("{n} files on the server need attention."),
        }
    );
    Ok(())
}

fn secret(paths: &Paths, cmd: SecretCmd) -> Result<()> {
    let vault = Vault::open(paths)?;
    match cmd {
        SecretCmd::Set { name, file } => {
            ygg_secrets::validate_name(&name)?;
            let value = read_secret_value(&name, file)?;
            vault.set(&name, &value)?;
            eprintln!("Stored `{name}`.");
        }
        SecretCmd::Get { name, reveal } => {
            if !reveal {
                bail!("add --reveal to print `{name}` to the terminal");
            }
            let value = vault.get(&name)?;
            let mut stdout = std::io::stdout();
            stdout.write_all(value.expose_secret())?;
            // Piped, it's the value exactly; at a terminal, the prompt goes on a line of its own.
            if stdout.is_terminal() {
                stdout.write_all(b"\n")?;
            }
        }
        SecretCmd::List => {
            let names = vault.list()?;
            if names.is_empty() && std::io::stdout().is_terminal() {
                out!("No secrets yet. Store one: yggdrasil secret set <name>");
            }
            for name in names {
                out!("{name}");
            }
        }
        SecretCmd::Rm { name } => {
            vault.remove(&name)?;
            eprintln!("Removed `{name}`.");
        }
    }
    Ok(())
}

fn read_secret_value(name: &str, file: Option<PathBuf>) -> Result<SecretBox<[u8]>> {
    let bytes: Zeroizing<Vec<u8>> = if let Some(path) = file {
        Zeroizing::new(std::fs::read(&path).with_context(|| format!("reading {}", path.display()))?)
    } else if std::io::stdin().is_terminal() {
        let first = Zeroizing::new(rpassword::prompt_password(format!("Value for `{name}`: "))?);
        let again = Zeroizing::new(rpassword::prompt_password("Again: ")?);
        if *first != *again {
            bail!("values didn't match");
        }
        Zeroizing::new(first.as_bytes().to_vec())
    } else {
        let mut buf = Zeroizing::new(Vec::new());
        std::io::stdin().read_to_end(&mut buf)?;
        // `echo token | yggdrasil secret set x` adds a newline nobody wants.
        while buf.last().is_some_and(|b| *b == b'\n' || *b == b'\r') {
            buf.pop();
        }
        buf
    };
    if bytes.is_empty() {
        bail!("refusing to store an empty secret");
    }
    Ok(SecretBox::new(bytes.as_slice().into()))
}

fn inventory(client: &mut Client, cmd: InventoryCmd) -> Result<()> {
    match cmd {
        InventoryCmd::Add { ip, name, user, key, groups, defaults } => {
            let (user, key, groups) = new_host_login(client, false, user, key, groups, defaults)?;
            let mut host = Host::new(ip);
            host.name = name;
            host.ansible_user = Some(user);
            host.ssh_key = key;
            host.groups = groups.into_iter().collect();
            client.add_host(host.clone())?;
            out!("Added {host}");
        }
        InventoryCmd::Export { file, force } => {
            let yaml = client.export_seed()?;
            match file {
                None => out!("{}", yaml.trim_end()),
                Some(path) => {
                    let mut f = std::fs::OpenOptions::new()
                        .write(true)
                        .create(true)
                        .create_new(!force)
                        .truncate(true)
                        .open(&path)
                        .map_err(|e| match e.kind() {
                            std::io::ErrorKind::AlreadyExists => anyhow::anyhow!("{} already exists; add --force to replace it", path.display()),
                            _ => anyhow::Error::new(e).context(format!("writing {}", path.display())),
                        })?;
                    std::io::Write::write_all(&mut f, yaml.as_bytes())?;
                    let n = client.hosts()?.len();
                    out!("Wrote {} to {}. Load edits back with: yggdrasil inventory import {}", count(n, "host", "hosts"), path.display(), path.display());
                }
            }
        }
        InventoryCmd::Import { file } => {
            let yaml = std::fs::read_to_string(&file)
                .with_context(|| format!("reading {}", file.display()))?;
            let r = client.import_seed(yaml)?;
            out!("{} added, {} updated, {}.", count(r.added, "host", "hosts"), r.updated, count(r.groups, "group", "groups"));
            if !r.unnamed.is_empty() {
                out!("Still unnamed ({}):", r.unnamed.len());
                for ip in r.unnamed {
                    out!("  {ip}");
                }
                out!("Name them with `yggdrasil inventory name <ip> <name>` or in the seed file.");
            }
        }
        InventoryCmd::List => {
            let hosts = client.hosts()?;
            let health: HashMap<IpAddr, HostHealth> =
                client.health()?.into_iter().map(|h| (h.ip, h)).collect();
            if hosts.is_empty() {
                out!("No hosts yet. Add one: yggdrasil inventory add <ip>");
                return Ok(());
            }
            let rows: Vec<[String; 4]> = hosts
                .iter()
                .map(|h| {
                    [
                        h.to_string(),
                        h.ansible_user.clone().unwrap_or_else(|| "-".into()),
                        h.groups.iter().map(String::as_str).collect::<Vec<_>>().join(","),
                        health.get(&h.ip).map_or("not checked", |r| r.status.label()).to_owned(),
                    ]
                })
                .collect();
            let w = |i: usize| rows.iter().map(|r| r[i].chars().count()).max().unwrap_or(0);
            let (w0, w1, w2) = (w(0), w(1), w(2));
            for [host, user, groups, status] in &rows {
                out!("{host:<w0$}  {user:<w1$}  {groups:<w2$}  {status}");
            }
            out!("\n{}", count(hosts.len(), "host", "hosts"));
        }
        InventoryCmd::Group { group, action, hosts: wanted } => {
            ygg_core::validate_group_name(&group).map_err(anyhow::Error::msg)?;
            let hosts = client.hosts()?;
            let mut picked: Vec<Host> = Vec::new();
            for w in &wanted {
                let found: Vec<&Host> = match ygg_core::find_host(&hosts, w) {
                    Some(h) => vec![h],
                    None => hosts.iter().filter(|h| h.matches_pattern(w)).collect(),
                };
                if found.is_empty() {
                    bail!("no host matches {w} (a name, short name, IP, group or * wildcard)");
                }
                for h in found {
                    if !picked.iter().any(|p| p.ip == h.ip) {
                        picked.push(h.clone());
                    }
                }
            }
            let add = action == "add";
            let (mut changed, mut already) = (Vec::new(), Vec::new());
            for mut h in picked {
                let did = if add { h.groups.insert(group.clone()) } else { h.groups.remove(&group) };
                if did {
                    client.update_host(h.clone())?;
                    changed.push(h.to_string());
                } else {
                    already.push(h.to_string());
                }
            }
            if !changed.is_empty() {
                out!("{} {group}: {}.", if add { "Added to" } else { "Taken out of" }, changed.join(", "));
            }
            if !already.is_empty() {
                out!("{} {group} already: {}.", if add { "In" } else { "Not in" }, already.join(", "));
            }
        }
        InventoryCmd::Name { ip, name } => {
            let host = client.set_name(ip, name)?;
            out!("{host}");
        }
        InventoryCmd::HostKey { ip, trust } => key::host_key(client, ip, trust)?,
        InventoryCmd::Scan { range, add, user, key, groups, defaults } => {
            scan::scan(client, &range, add.then_some(scan::Login { user, key, groups, defaults }))?
        }
        InventoryCmd::Exposure { ip, set } => {
            use ygg_core::vuln::Exposure;
            let mut host = client.hosts()?.into_iter().find(|h| h.ip == ip).with_context(|| format!("no host {ip}"))?;
            if let Some(set) = set {
                let e = match set.trim().to_ascii_lowercase().as_str() {
                    "internal" | "none" | "no" => Exposure::Internal,
                    "public" | "all" => Exposure::Public,
                    ports => {
                        let mut list = Vec::new();
                        for p in ports.split([',', ' ']).filter(|p| !p.is_empty()) {
                            list.push(p.parse::<u16>().ok().filter(|p| *p > 0).with_context(|| format!("`{p}` isn't a port (1 to 65535), internal or public"))?);
                        }
                        anyhow::ensure!(!list.is_empty(), "give internal, public, or the forwarded ports");
                        Exposure::Ports(list)
                    }
                };
                e.apply(&mut host);
                client.update_host(host.clone())?;
            }
            out!("{host}: reachable from the internet: {}", Exposure::of(&host).describe().to_lowercase());
        }
        InventoryCmd::Rm { ip } => {
            let host = client.hosts()?.into_iter().find(|h| h.ip == ip);
            if !client.remove_host(ip)? {
                bail!("no host {ip}");
            }
            out!("Removed {}, with its health, ABOM and Docker records.", host.map_or_else(|| ip.to_string(), |h| h.to_string()));
        }
        InventoryCmd::Ansible { host } => {
            let v = match host {
                Some(h) => client.ansible_host(h)?,
                None => client.ansible_list()?,
            };
            out!("{}", serde_json::to_string_pretty(&v)?);
        }
    }
    Ok(())
}

fn show_health(host: &Host, r: Option<&HostHealth>) -> Result<()> {
    out!("{host}");
    let Some(r) = r else {
        out!("  not checked yet; run `yggdrasil health check {}`", host.ip);
        return Ok(());
    };
    let now = now_unix();
    out!("  status     {}", r.status.label());
    if let Some(d) = &r.detail {
        out!("  detail     {d}");
    }
    out!("  checked    {} ago", short_duration(now.saturating_sub(r.checked_at)));
    match r.last_seen {
        Some(t) if t != r.checked_at => out!("  last ok    {} ago", short_duration(now.saturating_sub(t))),
        None => out!("  last ok    never"),
        _ => {}
    }
    if let Some(ms) = r.latency_ms {
        out!("  latency    {ms} ms");
    }
    if let Some(up) = r.uptime_secs {
        out!("  uptime     {}", short_duration(up));
    }
    if let Some(kind) = &r.container {
        out!("  type       {kind} container");
    }
    match (r.load_percent(), r.cpus, r.load) {
        _ if r.container.is_some() => out!("  load       —  (a container sees its host's load average)"),
        (Some([a, b, c]), Some(n), _) => out!("  load       {a}% {b}% {c}% of {n} CPUs  (1, 5, 15 min)"),
        (_, _, Some([a, b, c])) => out!("  load       {a:.2} {b:.2} {c:.2}  (1, 5, 15 min)"),
        _ => {}
    }
    if let Some(m) = r.memory {
        out!("  memory     {} used", m.display_gb());
        if let Some(note) = m.vm_note() {
            out!("             {note}");
        }
    }
    if r.filesystems.is_empty() {
        return Ok(());
    }

    out!("\n  Filesystems");
    let width = r.filesystems.iter().map(|f| f.mount.len()).max().unwrap_or(0).max(5);
    out!("  {:<width$}  {:>8}  {:>8}  {:>8}  {:>4}", "MOUNT", "SIZE", "USED", "FREE", "USE");
    for f in &r.filesystems {
        let note = if is_mnt(&f.mount) {
            "  (mount: not in summary or alerts)"
        } else if f.use_percent >= ygg_core::health::DISK_WARN_PERCENT {
            "  ⚠"
        } else {
            ""
        };
        out!(
            "  {:<width$}  {:>8}  {:>8}  {:>8}  {:>3}%{note}",
            f.mount,
            human_kb(f.size_kb),
            human_kb(f.used_kb),
            human_kb(f.avail_kb),
            f.use_percent,
        );
    }
    Ok(())
}

/// 1 KiB blocks → `512M`, `94G`, `1.8T`.
fn human_kb(kb: u64) -> String {
    const UNITS: [&str; 4] = ["K", "M", "G", "T"];
    let mut value = kb as f64;
    let mut unit = 0;
    while value >= 1024.0 && unit < UNITS.len() - 1 {
        value /= 1024.0;
        unit += 1;
    }
    if value < 10.0 && unit > 0 {
        format!("{value:.1}{}", UNITS[unit])
    } else {
        format!("{value:.0}{}", UNITS[unit])
    }
}

fn print_health(hosts: &[Host], results: &[HostHealth]) -> Result<()> {
    if results.is_empty() {
        out!("No health results yet. Run `yggdrasil health check`.");
        return Ok(());
    }
    let names: HashMap<IpAddr, String> = hosts.iter().map(|h| (h.ip, h.to_string())).collect();
    let label = |r: &HostHealth| names.get(&r.ip).cloned().unwrap_or_else(|| r.ip.to_string());
    let width = results.iter().map(|r| label(r).len()).max().unwrap_or(0);
    let now = now_unix();

    for r in results {
        let summary = match r.status {
            Status::Ok | Status::Degraded => {
                let mut parts = Vec::new();
                if let Some(up) = r.uptime_secs {
                    parts.push(format!("up {}", short_duration(up)));
                }
                if let Some(load) = r.load_display() {
                    parts.push(format!("load {load}"));
                } else if let Some([l1, ..]) = r.load {
                    parts.push(format!("load {l1:.2}"));
                }
                if let Some(m) = r.memory {
                    parts.push(format!("mem {}", m.display_gb()));
                }
                if let Some(fs) =
                    r.filesystems.iter().filter(|f| !is_mnt(&f.mount)).max_by_key(|f| f.use_percent)
                {
                    parts.push(format!("fullest {} {}%", fs.mount, fs.use_percent));
                }
                if let Some(d) = &r.detail {
                    parts.push(format!("⚠ {d}"));
                }
                parts.join(" · ")
            }
            _ => r.detail.clone().unwrap_or_default(),
        };
        out!(
            "{:<width$}  {:<16}  {:<8}  {}",
            label(r),
            r.status.label(),
            format!("{} ago", short_duration(now.saturating_sub(r.checked_at))),
            summary
        );
    }
    Ok(())
}

/// How a new host signs in (user, key) and its groups: what's given, your
/// saved defaults with `--defaults`, or asked at the terminal with suggestions
/// (`inventory add`, and `inventory scan --add` for `many`).
pub(crate) fn new_host_login(
    client: &mut Client,
    many: bool,
    user: Option<String>,
    key: Option<PathBuf>,
    groups: Vec<String>,
    defaults: bool,
) -> Result<(String, Option<PathBuf>, Vec<String>)> {
    let info = client.setup()?;
    let hosts = client.hosts()?;
    let d = &info.defaults;
    let user = match user {
        Some(u) => u,
        None if defaults && d.login_user.is_some() => d.login_user.clone().unwrap_or_default(),
        None => {
            let known: Vec<String> = ygg_core::setup::users_in_use(&hosts).into_iter().map(|(u, n)| format!("{u} ({})", count(n, "host", "hosts"))).collect();
            let mut options: Vec<String> = d.login_user.iter().cloned().collect();
            options.extend(ygg_core::setup::users_in_use(&hosts).into_iter().map(|(u, _)| u).filter(|u| Some(u) != d.login_user.as_ref()));
            ask(if many { "Who do they sign in as?" } else { "Who does it sign in as?" }, "--user", &options, d.login_user.as_deref(), &known)?
                .context("a login user is needed")?
        }
    };
    let key = match key {
        Some(k) => Some(k),
        None if defaults => d.ssh_key.clone(),
        None => {
            let mut options: Vec<String> = d.ssh_key.iter().map(|k| k.display().to_string()).collect();
            for (k, _) in ygg_core::setup::keys_in_use(&hosts) {
                if !options.contains(&k) {
                    options.push(k);
                }
            }
            // The service's keys: a host's key must be one of them (each once,
            // however it's written: ~/.ssh/k and its full path are the same key).
            for k in client.ssh_keys()? {
                let path = format!("~/.ssh/{k}");
                if !options.iter().any(|o| *o == path || o.ends_with(&format!("/.ssh/{k}"))) {
                    options.push(path);
                }
            }
            let shown = d.ssh_key.as_ref().map(|k| k.display().to_string());
            ask("Which private key? (empty: ssh's own default keys)", "--key", &options, shown.as_deref(), &[])?.map(PathBuf::from)
        }
    };
    let groups: Vec<String> = if !groups.is_empty() {
        groups
    } else if defaults {
        d.groups.clone()
    } else if d.groups.is_empty() && !std::io::stdin().is_terminal() {
        // Nothing to ask at and no default to offer: in no group, as an empty answer would be.
        Vec::new()
    } else {
        let known: Vec<String> = ygg_core::setup::groups_in_use(&hosts).into_iter().map(|(g, n)| format!("{g} ({})", count(n, "host", "hosts"))).collect();
        let default = (!d.groups.is_empty()).then(|| d.groups.join(","));
        let answer = ask("Which groups? Separated by commas (empty: none).", "--group", &[], default.as_deref(), &known)?;
        answer.map(|a| a.split(',').map(|g| g.trim().to_owned()).filter(|g| !g.is_empty()).collect()).unwrap_or_default()
    };
    Ok((user, key, groups))
}

/// Asks at the terminal, offering numbered choices and a default (Enter).
/// Without a terminal (a script), it doesn't guess: it says which option to pass.
/// `None` for an empty answer with no default.
pub(crate) fn ask(question: &str, flag: &str, options: &[String], default: Option<&str>, known: &[String]) -> Result<Option<String>> {
    use std::io::{BufRead, IsTerminal, Write as _};
    if !std::io::stdin().is_terminal() {
        let hint = if options.is_empty() { String::new() } else { format!(" (e.g. {})", options.join(", ")) };
        bail!("{question} Give {flag}{hint}, or run it at a terminal to be asked.");
    }
    let mut err = std::io::stderr();
    writeln!(err, "{question}")?;
    if !known.is_empty() {
        writeln!(err, "  in use: {}", known.join(", "))?;
    }
    for (i, o) in options.iter().enumerate() {
        writeln!(err, "  {}) {o}{}", i + 1, if Some(o.as_str()) == default { "   (your default)" } else { "" })?;
    }
    match default {
        Some(d) => write!(err, "Number, or type one [{d}]: ")?,
        None => write!(err, "Number, or type one: ")?,
    }
    err.flush()?;
    let mut line = String::new();
    std::io::stdin().lock().read_line(&mut line)?;
    let a = line.trim();
    Ok(if a.is_empty() {
        default.map(str::to_owned)
    } else if let Some(o) = a.parse::<usize>().ok().and_then(|n| options.get(n.wrapping_sub(1))) {
        Some(o.clone())
    } else {
        Some(a.to_owned())
    })
}

/// `yggdrasil setup`: shows what it finds, asks for each default, saves.
fn setup(
    client: &mut Client,
    user: Option<String>,
    key: Option<PathBuf>,
    groups: Vec<String>,
    networks: Vec<String>,
    show: bool,
    clear: bool,
) -> Result<()> {
    let info = client.setup()?;
    let hosts = client.hosts()?;
    let print = |d: &ygg_core::setup::SetupDefaults| -> Result<()> {
        out!("Login user   {}", d.login_user.as_deref().unwrap_or("(none: always asked)"));
        out!("Key          {}", d.ssh_key.as_ref().map_or_else(|| "(none: always asked)".into(), |k| k.display().to_string()));
        out!("Groups       {}", if d.groups.is_empty() { "(none)".into() } else { d.groups.join(", ") });
        out!("Networks     {}", if d.networks.is_empty() { "(none)".into() } else { d.networks.join(", ") });
        Ok(())
    };
    if show {
        return print(&info.defaults);
    }
    if clear {
        client.save_setup(Default::default())?;
        out!("Defaults cleared: everything is asked for, with suggestions.");
        return Ok(());
    }
    let mut d = info.defaults.clone();
    let given = user.is_some() || key.is_some() || !groups.is_empty() || !networks.is_empty();
    if given {
        if user.is_some() {
            d.login_user = user;
        }
        if key.is_some() {
            d.ssh_key = key;
        }
        if !groups.is_empty() {
            d.groups = groups;
        }
        if !networks.is_empty() {
            d.networks = networks;
        }
    } else {
        // What's known, so the questions come with real choices.
        eprintln!("The service runs as {}; its machine is on {}.", info.local_user, if info.networks.is_empty() { "no network it could see".into() } else { info.networks.join(", ") });
        let users: Vec<String> = ygg_core::setup::users_in_use(&hosts).into_iter().map(|(u, _)| u).collect();
        let mut user_opts = users.clone();
        if !info.local_user.is_empty() && !user_opts.contains(&info.local_user) {
            user_opts.push(info.local_user.clone());
        }
        let known: Vec<String> = ygg_core::setup::users_in_use(&hosts).into_iter().map(|(u, n)| format!("{u} ({})", count(n, "host", "hosts"))).collect();
        d.login_user = ask("Default login user for new hosts? (empty: none)", "--user", &user_opts, d.login_user.as_deref(), &known)?;
        let mut key_opts: Vec<String> = ygg_core::setup::keys_in_use(&hosts).into_iter().map(|(k, _)| k).collect();
        for k in client.ssh_keys()? {
            let p = format!("~/.ssh/{k}");
            if !key_opts.contains(&p) {
                key_opts.push(p);
            }
        }
        let cur = d.ssh_key.as_ref().map(|k| k.display().to_string());
        d.ssh_key = ask("Default private key? (empty: none)", "--key", &key_opts, cur.as_deref(), &[])?.map(PathBuf::from);
        let gk: Vec<String> = ygg_core::setup::groups_in_use(&hosts).into_iter().map(|(g, n)| format!("{g} ({})", count(n, "host", "hosts"))).collect();
        let cur = (!d.groups.is_empty()).then(|| d.groups.join(","));
        d.groups = ask("Default groups, separated by commas? (empty: none)", "--group", &[], cur.as_deref(), &gk)?
            .map(|a| a.split(',').map(|g| g.trim().to_owned()).filter(|g| !g.is_empty()).collect())
            .unwrap_or_default();
        let cur = (!d.networks.is_empty()).then(|| d.networks.join(","));
        d.networks = ask("Your home networks (CIDR, separated by commas)? These are what lock-downs allow.", "--network", &info.networks, cur.as_deref(), &[])?
            .map(|a| a.split(',').map(|n| n.trim().to_owned()).filter(|n| !n.is_empty()).collect())
            .unwrap_or_default();
    }
    client.save_setup(d.clone())?;
    out!("Saved. Adding a host offers these first (Enter takes them); nothing is used without asking.");
    print(&d)
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::CommandFactory;

    /// Every command is in docs/cli.md, so the docs can't fall behind.
    #[test]
    fn every_command_is_documented() {
        let doc = include_str!("../../../docs/cli.md");
        let missing: Vec<String> = Cli::command()
            .get_subcommands()
            .map(|c| c.get_name().to_owned())
            .filter(|n| !doc.contains(&format!("`yggdrasil {n}")))
            .collect();
        assert!(missing.is_empty(), "commands missing from docs/cli.md: {missing:?}");
    }
}
