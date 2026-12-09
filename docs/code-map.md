# Code map

Part of [How Yggdrasil works](how-it-works.md). **Generated** by `scripts/code-map.py`
from [Graphify](https://github.com/Graphify-Labs/graphify)'s graph of the code (a local
parse; nothing sent anywhere); don't edit it by hand, run the script again.

3677 nodes and 9775 connections in the graph; each file lists
its 6 most connected types and functions (tests left out), most connected first.

## Crates

```mermaid
flowchart LR
    ygg_inventory[ygg-inventory] --> ygg_core[ygg-core]
    ygg_inventory[ygg-inventory] --> ygg_store[ygg-store]
    ygg_ipc[ygg-ipc] --> ygg_core[ygg-core]
    ygg_secrets[ygg-secrets] --> ygg_core[ygg-core]
    ygg_service[ygg-service] --> ygg_core[ygg-core]
    ygg_service[ygg-service] --> ygg_inventory[ygg-inventory]
    ygg_service[ygg-service] --> ygg_ipc[ygg-ipc]
    ygg_service[ygg-service] --> ygg_store[ygg-store]
    ygg_store[ygg-store] --> ygg_core[ygg-core]
    ygg_ui[ygg-ui] --> ygg_core[ygg-core]
    ygg_ui[ygg-ui] --> ygg_ipc[ygg-ipc]
    yggdrasil[yggdrasil] --> ygg_core[ygg-core]
    yggdrasil[yggdrasil] --> ygg_ipc[ygg-ipc]
    yggdrasil[yggdrasil] --> ygg_secrets[ygg-secrets]
```

## ygg-core

| File | Main pieces |
|---|---|
| [build.rs](../crates/ygg-core/build.rs) | [`collect()`](../crates/ygg-core/build.rs#L10), [`main()`](../crates/ygg-core/build.rs#L26) |
| [src/abom.rs](../crates/ygg-core/src/abom.rs) | [`Abom`](../crates/ygg-core/src/abom.rs#L10), [`AbomSummary`](../crates/ygg-core/src/abom.rs#L270), [`Port`](../crates/ygg-core/src/abom.rs#L244), [`Advisory`](../crates/ygg-core/src/abom.rs#L71), [`Cert`](../crates/ygg-core/src/abom.rs#L117), [`SshConfig`](../crates/ygg-core/src/abom.rs#L90) |
| [src/accept.rs](../crates/ygg-core/src/accept.rs) | [`Acceptance`](../crates/ygg-core/src/accept.rs#L55), [`candidates()`](../crates/ygg-core/src/accept.rs#L252), [`Scope`](../crates/ygg-core/src/accept.rs#L32), [`apply_health()`](../crates/ygg-core/src/accept.rs#L327), [`Accepted`](../crates/ygg-core/src/accept.rs#L213), [`Group`](../crates/ygg-core/src/accept.rs#L36) |
| [src/appbom.rs](../crates/ygg-core/src/appbom.rs) | [`Crate`](../crates/ygg-core/src/appbom.rs#L18), [`crates()`](../crates/ygg-core/src/appbom.rs#L118), [`parse_cargo_lock()`](../crates/ygg-core/src/appbom.rs#L77), [`AppBom`](../crates/ygg-core/src/appbom.rs#L27), [`APP_IP`](../crates/ygg-core/src/appbom.rs#L14), [`CARGO_LOCK`](../crates/ygg-core/src/appbom.rs#L11) |
| [src/device.rs](../crates/ygg-core/src/device.rs) | [`Role`](../crates/ygg-core/src/device.rs#L19), [`Device`](../crates/ygg-core/src/device.rs#L51), [`parse_public_key()`](../crates/ygg-core/src/device.rs#L84), [`authorized_keys_line()`](../crates/ygg-core/src/device.rs#L119), [`base64_decode()`](../crates/ygg-core/src/device.rs#L153), [`fingerprint()`](../crates/ygg-core/src/device.rs#L131) |
| [src/docker.rs](../crates/ygg-core/src/docker.rs) | [`Docker`](../crates/ygg-core/src/docker.rs#L10), [`Action`](../crates/ygg-core/src/docker.rs#L211), [`Target`](../crates/ygg-core/src/docker.rs#L272), [`Container`](../crates/ygg-core/src/docker.rs#L82), [`DockerHost`](../crates/ygg-core/src/docker.rs#L112), [`extra_vars()`](../crates/ygg-core/src/docker.rs#L288) |
| [src/extension.rs](../crates/ygg-core/src/extension.rs) | [`Manifest`](../crates/ygg-core/src/extension.rs#L49), [`ExtensionSettings`](../crates/ygg-core/src/extension.rs#L107), [`Widget`](../crates/ygg-core/src/extension.rs#L127), [`split()`](../crates/ygg-core/src/extension.rs#L278), [`Setting`](../crates/ygg-core/src/extension.rs#L88), [`chart_lines()`](../crates/ygg-core/src/extension.rs#L172) |
| [src/fleet.rs](../crates/ygg-core/src/fleet.rs) | [`FleetKey`](../crates/ygg-core/src/fleet.rs#L14), [`Key`](../crates/ygg-core/src/fleet.rs#L24), [`comment()`](../crates/ygg-core/src/fleet.rs#L61), [`new_name()`](../crates/ygg-core/src/fleet.rs#L34), [`valid_name()`](../crates/ygg-core/src/fleet.rs#L46), [`SETTING`](../crates/ygg-core/src/fleet.rs#L9) |
| [src/health.rs](../crates/ygg-core/src/health.rs) | [`now_unix()`](../crates/ygg-core/src/health.rs#L255), [`HostHealth`](../crates/ygg-core/src/health.rs#L57), [`short_duration()`](../crates/ygg-core/src/health.rs#L263), [`Status`](../crates/ygg-core/src/health.rs#L13), [`is_mnt()`](../crates/ygg-core/src/health.rs#L251), [`Memory`](../crates/ygg-core/src/health.rs#L143) |
| [src/history.rs](../crates/ygg-core/src/history.rs) | [`trends()`](../crates/ygg-core/src/history.rs#L208), [`Hourly`](../crates/ygg-core/src/history.rs#L84), [`Sample`](../crates/ygg-core/src/history.rs#L31), [`roll_up()`](../crates/ygg-core/src/history.rs#L146), [`Trends`](../crates/ygg-core/src/history.rs#L187), [`HOUR`](../crates/ygg-core/src/history.rs#L19) |
| [src/hostkey.rs](../crates/ygg-core/src/hostkey.rs) | [`decide()`](../crates/ygg-core/src/hostkey.rs#L22), [`Decision`](../crates/ygg-core/src/hostkey.rs#L13), [`Key`](../crates/ygg-core/src/hostkey.rs#L10), [`parse_found()`](../crates/ygg-core/src/hostkey.rs#L55), [`parse_keyscan()`](../crates/ygg-core/src/hostkey.rs#L38), [`known_hosts_name()`](../crates/ygg-core/src/hostkey.rs#L80) |
| [src/lib.rs](../crates/ygg-core/src/lib.rs) | [`Host`](../crates/ygg-core/src/lib.rs#L40), [`Group`](../crates/ygg-core/src/lib.rs#L165), [`Vars`](../crates/ygg-core/src/lib.rs#L35), [`guests()`](../crates/ygg-core/src/lib.rs#L145), [`resolve_pattern()`](../crates/ygg-core/src/lib.rs#L238), [`find_host()`](../crates/ygg-core/src/lib.rs#L130) |
| [src/paths.rs](../crates/ygg-core/src/paths.rs) | [`Paths`](../crates/ygg-core/src/paths.rs#L16), [`expand_tilde()`](../crates/ygg-core/src/paths.rs#L73), [`HEARTWOOD_FILE`](../crates/ygg-core/src/paths.rs#L10), [`SAPLINGS_DEFAULT`](../crates/ygg-core/src/paths.rs#L8), [`SERVER_ENV`](../crates/ygg-core/src/paths.rs#L13) |
| [src/probe.rs](../crates/ygg-core/src/probe.rs) | [`Reading`](../crates/ygg-core/src/probe.rs#L75), [`ProbeSchedule`](../crates/ygg-core/src/probe.rs#L19), [`Point`](../crates/ygg-core/src/probe.rs#L108), [`Sum`](../crates/ygg-core/src/probe.rs#L100), [`numbers()`](../crates/ygg-core/src/probe.rs#L94), [`LastRound`](../crates/ygg-core/src/probe.rs#L50) |
| [src/run.rs](../crates/ygg-core/src/run.rs) | [`RunRecord`](../crates/ygg-core/src/run.rs#L198), [`RunId`](../crates/ygg-core/src/run.rs#L9), [`RunEvent`](../crates/ygg-core/src/run.rs#L335), [`RunKind`](../crates/ygg-core/src/run.rs#L14), [`RunStatus`](../crates/ygg-core/src/run.rs#L153), [`Outcome`](../crates/ygg-core/src/run.rs#L301) |
| [src/schedule.rs](../crates/ygg-core/src/schedule.rs) | [`ScheduleId`](../crates/ygg-core/src/schedule.rs#L16), [`Schedule`](../crates/ygg-core/src/schedule.rs#L19), [`SystemJob`](../crates/ygg-core/src/schedule.rs#L130), [`local_time()`](../crates/ygg-core/src/schedule.rs#L65), [`unattended()`](../crates/ygg-core/src/schedule.rs#L103), [`SystemSchedules`](../crates/ygg-core/src/schedule.rs#L188) |
| [src/setup.rs](../crates/ygg-core/src/setup.rs) | [`in_use()`](../crates/ygg-core/src/setup.rs#L50), [`cidr_contains()`](../crates/ygg-core/src/setup.rs#L87), [`groups_in_use()`](../crates/ygg-core/src/setup.rs#L73), [`parse_cidr()`](../crates/ygg-core/src/setup.rs#L78), [`users_in_use()`](../crates/ygg-core/src/setup.rs#L63), [`SetupInfo`](../crates/ygg-core/src/setup.rs#L36) |
| [src/vuln.rs](../crates/ygg-core/src/vuln.rs) | [`Tier`](../crates/ygg-core/src/vuln.rs#L66), [`Fix`](../crates/ygg-core/src/vuln.rs#L40), [`Severity`](../crates/ygg-core/src/vuln.rs#L24), [`Exposure`](../crates/ygg-core/src/vuln.rs#L87), [`HostVulns`](../crates/ygg-core/src/vuln.rs#L231), [`OsvRecord`](../crates/ygg-core/src/vuln.rs#L266) |

## ygg-inventory

| File | Main pieces |
|---|---|
| [src/ansible.rs](../crates/ygg-inventory/src/ansible.rs) | [`dynamic_inventory()`](../crates/ygg-inventory/src/ansible.rs#L31), [`host_vars()`](../crates/ygg-inventory/src/ansible.rs#L12) |
| [src/lib.rs](../crates/ygg-inventory/src/lib.rs) | [`Result`](../crates/ygg-inventory/src/lib.rs#L23), [`Error`](../crates/ygg-inventory/src/lib.rs#L10), [`BadGroup`](../crates/ygg-inventory/src/lib.rs#L18), [`BadIp`](../crates/ygg-inventory/src/lib.rs#L16), [`Io`](../crates/ygg-inventory/src/lib.rs#L12), [`Store`](../crates/ygg-inventory/src/lib.rs#L20) |
| [src/seed.rs](../crates/ygg-inventory/src/seed.rs) | [`import()`](../crates/ygg-inventory/src/seed.rs#L86), [`Seed`](../crates/ygg-inventory/src/seed.rs#L20), [`export()`](../crates/ygg-inventory/src/seed.rs#L160), [`HostSeed`](../crates/ygg-inventory/src/seed.rs#L46), [`apply()`](../crates/ygg-inventory/src/seed.rs#L198), [`GroupSeed`](../crates/ygg-inventory/src/seed.rs#L36) |

## ygg-ipc

| File | Main pieces |
|---|---|
| [src/lib.rs](../crates/ygg-ipc/src/lib.rs) | [`Client`](../crates/ygg-ipc/src/lib.rs#L979), [`Request`](../crates/ygg-ipc/src/lib.rs#L459), [`Response`](../crates/ygg-ipc/src/lib.rs#L795), [`Result`](../crates/ygg-ipc/src/lib.rs#L957), [`unexpected()`](../crates/ygg-ipc/src/lib.rs#L1622), [`Password`](../crates/ygg-ipc/src/lib.rs#L39) |
| [src/transport.rs](../crates/ygg-ipc/src/transport.rs) | [`Target`](../crates/ygg-ipc/src/transport.rs#L17), [`SshServer`](../crates/ygg-ipc/src/transport.rs#L36), [`Servers`](../crates/ygg-ipc/src/transport.rs#L214), [`explain_ssh()`](../crates/ygg-ipc/src/transport.rs#L160), [`TimedRead`](../crates/ygg-ipc/src/transport.rs#L186), [`LOCAL`](../crates/ygg-ipc/src/transport.rs#L223) |

## ygg-secrets

| File | Main pieces |
|---|---|
| [src/lib.rs](../crates/ygg-secrets/src/lib.rs) | [`Result`](../crates/ygg-secrets/src/lib.rs#L51), [`Error`](../crates/ygg-secrets/src/lib.rs#L26), [`Vault`](../crates/ygg-secrets/src/lib.rs#L146), [`io_err()`](../crates/ygg-secrets/src/lib.rs#L53), [`init()`](../crates/ygg-secrets/src/lib.rs#L123), [`check_private_dir()`](../crates/ygg-secrets/src/lib.rs#L71) |

## ygg-service

| File | Main pieces |
|---|---|
| [src/abom.rs](../crates/ygg-service/src/abom.rs) | [`parse()`](../crates/ygg-service/src/abom.rs#L418), [`scan()`](../crates/ygg-service/src/abom.rs#L165), [`scan_hosts()`](../crates/ygg-service/src/abom.rs#L235), [`scan_host()`](../crates/ygg-service/src/abom.rs#L336), [`parse_advisories()`](../crates/ygg-service/src/abom.rs#L755), [`parse_firewall()`](../crates/ygg-service/src/abom.rs#L695) |
| [src/devices.rs](../crates/ygg-service/src/devices.rs) | [`ssh_dir()`](../crates/ygg-service/src/devices.rs#L108), [`add()`](../crates/ygg-service/src/devices.rs#L32), [`by_key()`](../crates/ygg-service/src/devices.rs#L26), [`set_role()`](../crates/ygg-service/src/devices.rs#L47), [`remove()`](../crates/ygg-service/src/devices.rs#L55), [`sync_authorized_keys()`](../crates/ygg-service/src/devices.rs#L81) |
| [src/events.rs](../crates/ygg-service/src/events.rs) | [`Parser`](../crates/ygg-service/src/events.rs#L22), [`Parsed`](../crates/ygg-service/src/events.rs#L15), [`classify_unreachable()`](../crates/ygg-service/src/events.rs#L156), [`Events`](../crates/ygg-service/src/events.rs#L16), [`Stats`](../crates/ygg-service/src/events.rs#L18), [`MAX_TEXT`](../crates/ygg-service/src/events.rs#L13) |
| [src/extensions.rs](../crates/ygg-service/src/extensions.rs) | [`page()`](../crates/ygg-service/src/extensions.rs#L549), [`settings()`](../crates/ygg-service/src/extensions.rs#L122), [`examine()`](../crates/ygg-service/src/extensions.rs#L194), [`Extension`](../crates/ygg-service/src/extensions.rs#L32), [`find()`](../crates/ygg-service/src/extensions.rs#L113), [`icon()`](../crates/ygg-service/src/extensions.rs#L315) |
| [src/fleet.rs](../crates/ygg-service/src/fleet.rs) | [`install_one()`](../crates/ygg-service/src/fleet.rs#L433), [`install()`](../crates/ygg-service/src/fleet.rs#L181), [`Failed`](../crates/ygg-service/src/fleet.rs#L405), [`rotate_hosts()`](../crates/ygg-service/src/fleet.rs#L337), [`start_rotation()`](../crates/ygg-service/src/fleet.rs#L232), [`Run`](../crates/ygg-service/src/fleet.rs#L902) |
| [src/health.rs](../crates/ygg-service/src/health.rs) | [`run()`](../crates/ygg-service/src/health.rs#L31), [`record()`](../crates/ygg-service/src/health.rs#L133), [`watched_only()`](../crates/ygg-service/src/health.rs#L125), [`check()`](../crates/ygg-service/src/health.rs#L189), [`probe()`](../crates/ygg-service/src/health.rs#L195), [`count_vm_use()`](../crates/ygg-service/src/health.rs#L159) |
| [src/hostkeys.rs](../crates/ygg-service/src/hostkeys.rs) | [`trust()`](../crates/ygg-service/src/hostkeys.rs#L34), [`scan()`](../crates/ygg-service/src/hostkeys.rs#L27), [`trusted()`](../crates/ygg-service/src/hostkeys.rs#L90), [`keyscan()`](../crates/ygg-service/src/hostkeys.rs#L69), [`append()`](../crates/ygg-service/src/hostkeys.rs#L101), [`offers()`](../crates/ygg-service/src/hostkeys.rs#L60) |
| [src/main.rs](../crates/ygg-service/src/main.rs) | [`State`](../crates/ygg-service/src/main.rs#L37), [`main()`](../crates/ygg-service/src/main.rs#L94), [`Args`](../crates/ygg-service/src/main.rs#L91) |
| [src/playbooks.rs](../crates/ygg-service/src/playbooks.rs) | [`find()`](../crates/ygg-service/src/playbooks.rs#L36), [`check()`](../crates/ygg-service/src/playbooks.rs#L129), [`editable()`](../crates/ygg-service/src/playbooks.rs#L110), [`builtin()`](../crates/ygg-service/src/playbooks.rs#L12), [`create()`](../crates/ygg-service/src/playbooks.rs#L195), [`create_with()`](../crates/ygg-service/src/playbooks.rs#L199) |
| [src/probes.rs](../crates/ygg-service/src/probes.rs) | [`round()`](../crates/ygg-service/src/probes.rs#L431), [`tick()`](../crates/ygg-service/src/probes.rs#L380), [`schedules()`](../crates/ygg-service/src/probes.rs#L493), [`take_reading()`](../crates/ygg-service/src/probes.rs#L531), [`every()`](../crates/ygg-service/src/probes.rs#L65), [`check()`](../crates/ygg-service/src/probes.rs#L357) |
| [src/reach.rs](../crates/ygg-service/src/reach.rs) | [`Reach`](../crates/ygg-service/src/reach.rs#L16), [`Stopped`](../crates/ygg-service/src/reach.rs#L39), [`ssh()`](../crates/ygg-service/src/reach.rs#L99), [`Ran`](../crates/ygg-service/src/reach.rs#L29), [`Io`](../crates/ygg-service/src/reach.rs#L41), [`Local`](../crates/ygg-service/src/reach.rs#L21) |
| [src/runner.rs](../crates/ygg-service/src/runner.rs) | [`start_as()`](../crates/ygg-service/src/runner.rs#L113), [`Live`](../crates/ygg-service/src/runner.rs#L67), [`drive()`](../crates/ygg-service/src/runner.rs#L447), [`Runner`](../crates/ygg-service/src/runner.rs#L37), [`operator_terms()`](../crates/ygg-service/src/runner.rs#L215), [`flush_events()`](../crates/ygg-service/src/runner.rs#L553) |
| [src/schedules.rs](../crates/ygg-service/src/schedules.rs) | [`system()`](../crates/ygg-service/src/schedules.rs#L200), [`fire_inner()`](../crates/ygg-service/src/schedules.rs#L93), [`Scheduler`](../crates/ygg-service/src/schedules.rs#L28), [`system_timings()`](../crates/ygg-service/src/schedules.rs#L190), [`fire()`](../crates/ygg-service/src/schedules.rs#L84), [`run()`](../crates/ygg-service/src/schedules.rs#L48) |
| [src/server.rs](../crates/ygg-service/src/server.rs) | [`handle()`](../crates/ygg-service/src/server.rs#L324), [`connection()`](../crates/ygg-service/src/server.rs#L127), [`Peer`](../crates/ygg-service/src/server.rs#L25), [`blocking()`](../crates/ygg-service/src/server.rs#L315), [`listed_playbooks()`](../crates/ygg-service/src/server.rs#L808), [`follow()`](../crates/ygg-service/src/server.rs#L283) |
| [src/status.rs](../crates/ygg-service/src/status.rs) | [`collect()`](../crates/ygg-service/src/status.rs#L74), [`check()`](../crates/ygg-service/src/status.rs#L189), [`Fixes`](../crates/ygg-service/src/status.rs#L172), [`file_checks()`](../crates/ygg-service/src/status.rs#L257), [`refresh_ansible()`](../crates/ygg-service/src/status.rs#L28), [`Owner`](../crates/ygg-service/src/status.rs#L158) |
| [src/vulns.rs](../crates/ygg-service/src/vulns.rs) | [`refresh()`](../crates/ygg-service/src/vulns.rs#L215), [`check()`](../crates/ygg-service/src/vulns.rs#L52), [`deb_findings()`](../crates/ygg-service/src/vulns.rs#L650), [`fedora_findings()`](../crates/ygg-service/src/vulns.rs#L714), [`evaluate()`](../crates/ygg-service/src/vulns.rs#L596), [`osv()`](../crates/ygg-service/src/vulns.rs#L409) |

## ygg-store

| File | Main pieces |
|---|---|
| [src/lib.rs](../crates/ygg-store/src/lib.rs) | [`Store`](../crates/ygg-store/src/lib.rs#L105), [`Result`](../crates/ygg-store/src/lib.rs#L93), [`decode()`](../crates/ygg-store/src/lib.rs#L780), [`Error`](../crates/ygg-store/src/lib.rs#L66), [`ABOM`](../crates/ygg-store/src/lib.rs#L45), [`GROUPS`](../crates/ygg-store/src/lib.rs#L26) |

## ygg-ui

| File | Main pieces |
|---|---|
| [src/abom.rs](../crates/ygg-ui/src/abom.rs) | [`security_panel()`](../crates/ygg-ui/src/abom.rs#L388), [`detail()`](../crates/ygg-ui/src/abom.rs#L217), [`State`](../crates/ygg-ui/src/abom.rs#L17), [`app_panel()`](../crates/ygg-ui/src/abom.rs#L288), [`hosts_table()`](../crates/ygg-ui/src/abom.rs#L152), [`view()`](../crates/ygg-ui/src/abom.rs#L99) |
| [src/accepted.rs](../crates/ygg-ui/src/accepted.rs) | [`dialog()`](../crates/ygg-ui/src/accepted.rs#L256), [`button()`](../crates/ygg-ui/src/accepted.rs#L115), [`view()`](../crates/ygg-ui/src/accepted.rs#L445), [`AcceptForm`](../crates/ygg-ui/src/accepted.rs#L45), [`note()`](../crates/ygg-ui/src/accepted.rs#L171), [`State`](../crates/ygg-ui/src/accepted.rs#L105) |
| [src/data.rs](../crates/ygg-ui/src/data.rs) | [`Cmd`](../crates/ygg-ui/src/data.rs#L25), [`Msg`](../crates/ygg-ui/src/data.rs#L99), [`handle()`](../crates/ygg-ui/src/data.rs#L243), [`Snapshot`](../crates/ygg-ui/src/data.rs#L165), [`refresh()`](../crates/ygg-ui/src/data.rs#L616), [`start()`](../crates/ygg-ui/src/data.rs#L210) |
| [src/docker.rs](../crates/ygg-ui/src/docker.rs) | [`details()`](../crates/ygg-ui/src/docker.rs#L628), [`State`](../crates/ygg-ui/src/docker.rs#L144), [`table()`](../crates/ygg-ui/src/docker.rs#L402), [`several()`](../crates/ygg-ui/src/docker.rs#L892), [`action()`](../crates/ygg-ui/src/docker.rs#L565), [`project_actions()`](../crates/ygg-ui/src/docker.rs#L802) |
| [src/extensions.rs](../crates/ygg-ui/src/extensions.rs) | [`widget()`](../crates/ygg-ui/src/extensions.rs#L329), [`view()`](../crates/ygg-ui/src/extensions.rs#L168), [`table()`](../crates/ygg-ui/src/extensions.rs#L380), [`setting_field()`](../crates/ygg-ui/src/extensions.rs#L689), [`settings_dialog()`](../crates/ygg-ui/src/extensions.rs#L589), [`tile()`](../crates/ygg-ui/src/extensions.rs#L434) |
| [src/hosts.rs](../crates/ygg-ui/src/hosts.rs) | [`State`](../crates/ygg-ui/src/hosts.rs#L31), [`view()`](../crates/ygg-ui/src/hosts.rs#L256), [`details()`](../crates/ygg-ui/src/hosts.rs#L1996), [`host_dialog()`](../crates/ygg-ui/src/hosts.rs#L1180), [`red_button()`](../crates/ygg-ui/src/hosts.rs#L921), [`several()`](../crates/ygg-ui/src/hosts.rs#L427) |
| [src/main.rs](../crates/ygg-ui/src/main.rs) | [`State`](../crates/ygg-ui/src/main.rs#L72), [`init()`](../crates/ygg-ui/src/main.rs#L1030), [`view()`](../crates/ygg-ui/src/main.rs#L1404), [`PageView`](../crates/ygg-ui/src/main.rs#L1396), [`status_text()`](../crates/ygg-ui/src/main.rs#L1289), [`Page`](../crates/ygg-ui/src/main.rs#L54) |
| [src/nav.rs](../crates/ygg-ui/src/nav.rs) | [`rail()`](../crates/ygg-ui/src/nav.rs#L335), [`alerts()`](../crates/ygg-ui/src/nav.rs#L127), [`ICON`](../crates/ygg-ui/src/nav.rs#L18), [`nav_entry()`](../crates/ygg-ui/src/nav.rs#L293), [`security_alerts()`](../crates/ygg-ui/src/nav.rs#L171), [`nav_row()`](../crates/ygg-ui/src/nav.rs#L267) |
| [src/overview.rs](../crates/ygg-ui/src/overview.rs) | [`performance()`](../crates/ygg-ui/src/overview.rs#L271), [`health()`](../crates/ygg-ui/src/overview.rs#L160), [`line_chart()`](../crates/ygg-ui/src/overview.rs#L414), [`needs_you()`](../crates/ygg-ui/src/overview.rs#L61), [`runs_chart()`](../crates/ygg-ui/src/overview.rs#L546), [`view()`](../crates/ygg-ui/src/overview.rs#L24) |
| [src/playbooks.rs](../crates/ygg-ui/src/playbooks.rs) | [`view()`](../crates/ygg-ui/src/playbooks.rs#L303), [`probe_row()`](../crates/ygg-ui/src/playbooks.rs#L439), [`editor()`](../crates/ygg-ui/src/playbooks.rs#L74), [`fields()`](../crates/ygg-ui/src/playbooks.rs#L855), [`readings_list()`](../crates/ygg-ui/src/playbooks.rs#L701), [`form()`](../crates/ygg-ui/src/playbooks.rs#L806) |
| [src/prefs.rs](../crates/ygg-ui/src/prefs.rs) | [`read()`](../crates/ygg-ui/src/prefs.rs#L16), [`save_details_width()`](../crates/ygg-ui/src/prefs.rs#L30), [`details_width()`](../crates/ygg-ui/src/prefs.rs#L25), [`path()`](../crates/ygg-ui/src/prefs.rs#L8) |
| [src/rows.rs](../crates/ygg-ui/src/rows.rs) | [`text()`](../crates/ygg-ui/src/rows.rs#L35), [`el()`](../crates/ygg-ui/src/rows.rs#L52), [`muted()`](../crates/ygg-ui/src/rows.rs#L39), [`ruled()`](../crates/ygg-ui/src/rows.rs#L16), [`label()`](../crates/ygg-ui/src/rows.rs#L25), [`muted_end()`](../crates/ygg-ui/src/rows.rs#L48) |
| [src/runs.rs](../crates/ygg-ui/src/runs.rs) | [`view()`](../crates/ygg-ui/src/runs.rs#L110), [`log_panel()`](../crates/ygg-ui/src/runs.rs#L425), [`blocks()`](../crates/ygg-ui/src/runs.rs#L482), [`host_result()`](../crates/ygg-ui/src/runs.rs#L550), [`retry_dialog()`](../crates/ygg-ui/src/runs.rs#L225), [`retry_panel()`](../crates/ygg-ui/src/runs.rs#L345) |
| [src/schedules.rs](../crates/ygg-ui/src/schedules.rs) | [`schedules_view()`](../crates/ygg-ui/src/schedules.rs#L589), [`details()`](../crates/ygg-ui/src/schedules.rs#L692), [`form_dialog()`](../crates/ygg-ui/src/schedules.rs#L886), [`probes_section()`](../crates/ygg-ui/src/schedules.rs#L411), [`built_in()`](../crates/ygg-ui/src/schedules.rs#L147), [`view()`](../crates/ygg-ui/src/schedules.rs#L311) |
| [src/servers.rs](../crates/ygg-ui/src/servers.rs) | [`form()`](../crates/ygg-ui/src/servers.rs#L494), [`let_in_step()`](../crates/ygg-ui/src/servers.rs#L800), [`host_key_step()`](../crates/ygg-ui/src/servers.rs#L584), [`unlock_card()`](../crates/ygg-ui/src/servers.rs#L236), [`saved()`](../crates/ygg-ui/src/servers.rs#L315), [`view()`](../crates/ygg-ui/src/servers.rs#L189) |
| [src/ssh_local.rs](../crates/ygg-ui/src/ssh_local.rs) | [`device_checks()`](../crates/ygg-ui/src/ssh_local.rs#L337), [`device_checks_in()`](../crates/ygg-ui/src/ssh_local.rs#L342), [`make_key()`](../crates/ygg-ui/src/ssh_local.rs#L125), [`LocalKey`](../crates/ygg-ui/src/ssh_local.rs#L18), [`scan()`](../crates/ygg-ui/src/ssh_local.rs#L250), [`HostKeys`](../crates/ygg-ui/src/ssh_local.rs#L238) |
| [src/status.rs](../crates/ygg-ui/src/status.rs) | [`content()`](../crates/ygg-ui/src/status.rs#L121), [`view()`](../crates/ygg-ui/src/status.rs#L13), [`file_row()`](../crates/ygg-ui/src/status.rs#L470), [`lost()`](../crates/ygg-ui/src/status.rs#L100), [`server()`](../crates/ygg-ui/src/status.rs#L402), [`this_computer()`](../crates/ygg-ui/src/status.rs#L457) |
| [src/theme.rs](../crates/ygg-ui/src/theme.rs) | [`muted()`](../crates/ygg-ui/src/theme.rs#L103), [`color()`](../crates/ygg-ui/src/theme.rs#L37), [`panel()`](../crates/ygg-ui/src/theme.rs#L99), [`table_style()`](../crates/ygg-ui/src/theme.rs#L42), [`count()`](../crates/ygg-ui/src/theme.rs#L154), [`run_status_color()`](../crates/ygg-ui/src/theme.rs#L143) |
| [src/vulns.rs](../crates/ygg-ui/src/vulns.rs) | [`details()`](../crates/ygg-ui/src/vulns.rs#L391), [`view()`](../crates/ygg-ui/src/vulns.rs#L215), [`table()`](../crates/ygg-ui/src/vulns.rs#L335), [`rows()`](../crates/ygg-ui/src/vulns.rs#L93), [`short()`](../crates/ygg-ui/src/vulns.rs#L380), [`security_view()`](../crates/ygg-ui/src/vulns.rs#L180) |

## yggdrasil

| File | Main pieces |
|---|---|
| [src/bin/yggdrasil-inventory.rs](../crates/yggdrasil/src/bin/yggdrasil-inventory.rs) | [`main()`](../crates/yggdrasil/src/bin/yggdrasil-inventory.rs#L45), [`run()`](../crates/yggdrasil/src/bin/yggdrasil-inventory.rs#L29), [`HELP`](../crates/yggdrasil/src/bin/yggdrasil-inventory.rs#L12) |
| [src/key.rs](../crates/yggdrasil/src/key.rs) | [`key()`](../crates/yggdrasil/src/key.rs#L15), [`pick()`](../crates/yggdrasil/src/key.rs#L55), [`names()`](../crates/yggdrasil/src/key.rs#L74), [`follow()`](../crates/yggdrasil/src/key.rs#L46), [`host_key()`](../crates/yggdrasil/src/key.rs#L105), [`show()`](../crates/yggdrasil/src/key.rs#L81) |
| [src/main.rs](../crates/yggdrasil/src/main.rs) | [`Command`](../crates/yggdrasil/src/main.rs#L54), [`run()`](../crates/yggdrasil/src/main.rs#L972), [`out!`](../crates/yggdrasil/src/main.rs#L951), [`InventoryCmd`](../crates/yggdrasil/src/main.rs#L790), [`accept()`](../crates/yggdrasil/src/main.rs#L1471), [`ProbesCmd`](../crates/yggdrasil/src/main.rs#L642) |
| [src/remote.rs](../crates/yggdrasil/src/remote.rs) | [`relay()`](../crates/yggdrasil/src/remote.rs#L33), [`devices()`](../crates/yggdrasil/src/remote.rs#L151), [`bridge()`](../crates/yggdrasil/src/remote.rs#L17), [`servers()`](../crates/yggdrasil/src/remote.rs#L81) |
| [src/runs.rs](../crates/yggdrasil/src/runs.rs) | [`execute()`](../crates/yggdrasil/src/runs.rs#L164), [`retry()`](../crates/yggdrasil/src/runs.rs#L264), [`Printer`](../crates/yggdrasil/src/runs.rs#L25), [`prompt_passwords()`](../crates/yggdrasil/src/runs.rs#L142), [`say!`](../crates/yggdrasil/src/runs.rs#L15), [`list()`](../crates/yggdrasil/src/runs.rs#L216) |
| [tests/bridge.rs](../crates/yggdrasil/tests/bridge.rs) | [`the_bridge_needs_nothing_but_its_socket()`](../crates/yggdrasil/tests/bridge.rs#L8) |
