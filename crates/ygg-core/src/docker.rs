//! Docker on a host, as found by the ABOM scan: every container (running or
//! not) and the Compose projects they belong to, plus the actions the Docker
//! page runs through `playbooks/docker-container-functions.yaml`.

use std::net::IpAddr;

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Docker {
    /// The daemon's version (empty when it couldn't be asked).
    #[serde(default)]
    pub version: Option<String>,
    #[serde(default)]
    pub compose_version: Option<String>,
    /// Every container, stopped ones included (`docker ps -a`).
    #[serde(default)]
    pub containers: Vec<Container>,
    /// Compose projects seen now or in earlier scans. One taken `down` has no
    /// containers left, but is remembered so it can be brought back `up`.
    #[serde(default)]
    pub projects: Vec<ComposeProject>,
    /// Why the containers couldn't be listed ("permission denied …").
    #[serde(default)]
    pub error: Option<String>,
    /// What health-docker-containers.yaml last found about the running
    /// containers' images. Scans don't touch it; it's kept across them.
    #[serde(default)]
    pub images: Vec<ImageCheck>,
    /// Unix seconds of that check; `None` if it has never run.
    #[serde(default)]
    pub images_checked_at: Option<u64>,
}

/// One running container's image compared with its registry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImageCheck {
    /// The full ID of the container it was checked on. Recreating a container
    /// (which is how it gets a new image) gives it a new ID, so the check stops
    /// applying by itself.
    pub container_id: String,
    pub container: String,
    /// The image reference it runs: "lscr.io/linuxserver/sabnzbd:latest".
    pub image: String,
    pub verdict: ImageVerdict,
    /// A newer image here is an accepted risk (set by the service, never stored).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub accepted: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ImageVerdict {
    /// The registry has nothing newer.
    Current,
    /// The registry has a newer image for its tag.
    Newer,
    /// A newer image is already pulled; the container runs it once recreated.
    Pulled,
    /// Couldn't be compared: built on the host, private, or no answer.
    Unknown,
}

impl ImageVerdict {
    /// A newer image is waiting.
    pub fn outdated(self) -> bool {
        matches!(self, ImageVerdict::Newer | ImageVerdict::Pulled)
    }

    /// For people: "newer image on the registry".
    pub fn describe(self) -> &'static str {
        match self {
            ImageVerdict::Current => "up to date",
            ImageVerdict::Newer => "newer image on the registry",
            ImageVerdict::Pulled => "newer image already pulled, used once recreated",
            ImageVerdict::Unknown => "couldn't be checked (built on the host, private, or no answer)",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Container {
    pub id: String,
    pub name: String,
    pub image: String,
    /// running, exited, created, paused, restarting, removing, dead
    pub state: String,
    /// Docker's own words: "Up 3 days (healthy)", "Exited (0) 2 weeks ago".
    pub status: String,
    /// "0.0.0.0:8080->80/tcp, [::]:8080->80/tcp"
    #[serde(default)]
    pub ports: String,
    /// Compose project and service, when Compose started it.
    #[serde(default)]
    pub project: Option<String>,
    #[serde(default)]
    pub service: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ComposeProject {
    pub name: String,
    /// Where `docker compose` runs from.
    pub working_dir: String,
    pub config_files: Vec<String>,
    /// Unix seconds of the last scan that found containers for it.
    pub last_seen: u64,
}

/// One Docker host for the Docker page.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DockerHost {
    pub ip: IpAddr,
    pub scanned_at: u64,
    /// The scan itself failed (what's shown is from before).
    #[serde(default)]
    pub scan_error: Option<String>,
    pub docker: Docker,
}

impl Container {
    pub fn running(&self) -> bool {
        self.state == "running"
    }

    /// Unhealthy by its own health check.
    pub fn unhealthy(&self) -> bool {
        self.status.contains("(unhealthy)")
    }

    /// The published ports, short: "8080→80, 15637→15637/udp" (TCP is the
    /// default, so it isn't spelled out). IPv4 and IPv6 bindings of the same port
    /// show once; unpublished (`80/tcp`) ones are left out.
    pub fn published(&self) -> String {
        let mut out: Vec<String> = Vec::new();
        for p in self.ports.split(", ").filter(|p| p.contains("->")) {
            let (host, inside) = p.split_once("->").unwrap_or((p, ""));
            let host_port = host.rsplit_once(':').map_or(host, |(_, port)| port);
            let short = format!("{host_port}→{}", inside.trim_end_matches("/tcp"));
            if !out.contains(&short) {
                out.push(short);
            }
        }
        out.join(", ")
    }
}

impl Docker {
    pub fn project(&self, name: &str) -> Option<&ComposeProject> {
        self.projects.iter().find(|p| p.name == name)
    }

    pub fn containers_of<'a>(&'a self, project: &'a str) -> impl Iterator<Item = &'a Container> + 'a {
        self.containers.iter().filter(move |c| c.project.as_deref() == Some(project))
    }

    pub fn container(&self, name: &str) -> Option<&Container> {
        self.containers.iter().find(|c| c.name == name)
    }

    pub fn running(&self) -> usize {
        self.containers.iter().filter(|c| c.running()).count()
    }

    /// The image check for this container, if it was checked as it is now
    /// (same container ID; scans list short IDs, the check keeps full ones).
    pub fn image_check(&self, c: &Container) -> Option<&ImageCheck> {
        if c.id.is_empty() {
            return None;
        }
        self.images.iter().find(|i| i.container_id.starts_with(&c.id))
    }

    /// Running containers with a newer image waiting.
    pub fn outdated(&self) -> Vec<(&Container, ImageVerdict)> {
        self.containers
            .iter()
            .filter(|c| c.running())
            .filter_map(|c| self.image_check(c).filter(|i| i.verdict.outdated() && !i.accepted).map(|i| (c, i.verdict)))
            .collect()
    }

    /// The docker command is there but its service isn't running, and nothing
    /// has ever been seen on it (TrueNAS ships Docker before Apps are set up).
    /// Not a Docker host in any useful sense.
    pub fn unused(&self) -> bool {
        self.containers.is_empty()
            && self.projects.is_empty()
            && self.error.as_deref().is_some_and(|e| e.contains("Cannot connect to the Docker daemon"))
    }

    /// Keeps projects from an earlier scan that this one didn't see (they were
    /// taken down), so they can still be brought up.
    pub fn remember(&mut self, earlier: &Docker) {
        for p in &earlier.projects {
            if self.project(&p.name).is_none() {
                self.projects.push(p.clone());
            }
        }
        self.projects.sort_by(|a, b| a.name.cmp(&b.name));
        // Scans don't check images; keep the last check.
        if self.images_checked_at.is_none() {
            self.images = earlier.images.clone();
            self.images_checked_at = earlier.images_checked_at;
        }
    }
}

/// What the Docker page can do. Each is one task in `playbooks/docker-container-functions.yaml`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Action {
    /// docker compose up -d
    Up,
    /// docker compose down
    Down,
    /// docker compose up -d --pull always
    PullUp,
    /// docker compose up -d --pull always --build
    Rebuild,
    /// docker compose pull <services>, then up -d the running ones among them:
    /// newer images for just those services; stopped ones stay stopped (the
    /// Docker page's Update).
    Update,
    /// docker start <container>
    Start,
    /// docker stop <container>
    Stop,
    /// docker restart <container>
    Restart,
    /// docker image prune -f
    PruneImages,
}

impl Action {
    /// The `docker_action` value docker-container-functions.yaml expects.
    pub fn id(self) -> &'static str {
        match self {
            Action::Up => "up",
            Action::Down => "down",
            Action::PullUp => "pull-up",
            Action::Rebuild => "rebuild",
            Action::Update => "update",
            Action::Start => "start",
            Action::Stop => "stop",
            Action::Restart => "restart",
            Action::PruneImages => "prune",
        }
    }

    /// The command it runs, as you'd type it.
    pub fn command(self) -> &'static str {
        match self {
            Action::Up => "docker compose up -d",
            Action::Down => "docker compose down",
            Action::PullUp => "docker compose up -d --pull always",
            Action::Rebuild => "docker compose up -d --pull always --build",
            Action::Update => "docker compose pull, then up -d the running ones",
            Action::Start => "docker start",
            Action::Stop => "docker stop",
            Action::Restart => "docker restart",
            Action::PruneImages => "docker image prune -f",
        }
    }

    pub fn is_compose(self) -> bool {
        matches!(self, Action::Up | Action::Down | Action::PullUp | Action::Rebuild | Action::Update)
    }
}

/// What an action works on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Target<'a> {
    Project(&'a ComposeProject),
    Container(&'a str),
    /// Several containers on one host (start, stop, restart).
    Containers(&'a [String]),
    /// Some services of Compose projects on one host (update).
    Services(&'a [(ComposeProject, Vec<String>)]),
    Host,
}

/// The `--extra-vars` JSON for docker-container-functions.yaml.
///
/// Every value comes from the host's own scan, so it's checked before it gets
/// near Ansible: names must look like Docker/Compose names, and nothing may
/// contain `{` or `}`, which Ansible would treat as a template and evaluate
/// on this machine.
pub fn extra_vars(action: Action, target: &Target) -> Result<String, String> {
    let mut vars = serde_json::Map::new();
    vars.insert("docker_action".into(), action.id().into());
    match (action, target) {
        // Update names its services (Target::Services).
        (a, Target::Project(p)) if a.is_compose() && a != Action::Update => {
            check_name("Compose project", &p.name)?;
            check_path(&p.working_dir)?;
            for f in &p.config_files {
                check_path(f)?;
            }
            vars.insert("compose_project".into(), p.name.clone().into());
            vars.insert("compose_dir".into(), p.working_dir.clone().into());
            vars.insert("compose_files".into(), p.config_files.clone().into());
        }
        (Action::Update, Target::Services(list)) if !list.is_empty() => {
            let mut updates = Vec::new();
            for (p, services) in *list {
                check_name("Compose project", &p.name)?;
                check_path(&p.working_dir)?;
                for f in &p.config_files {
                    check_path(f)?;
                }
                if services.is_empty() {
                    return Err(format!("no services of {} to update", p.name));
                }
                for svc in services {
                    check_name("Compose service", svc)?;
                }
                updates.push(serde_json::json!({
                    "project": p.name, "dir": p.working_dir, "files": p.config_files, "services": services,
                }));
            }
            vars.insert("compose_updates".into(), updates.into());
        }
        (Action::Start | Action::Stop | Action::Restart, Target::Container(name)) => {
            check_name("container", name)?;
            vars.insert("container".into(), (*name).into());
        }
        (Action::Start | Action::Stop | Action::Restart, Target::Containers(names)) if !names.is_empty() => {
            for name in *names {
                check_name("container", name)?;
            }
            vars.insert("containers".into(), names.to_vec().into());
        }
        (Action::PruneImages, Target::Host) => {}
        (a, t) => return Err(format!("{} doesn't apply to {t:?}", a.command())),
    }
    Ok(serde_json::Value::Object(vars).to_string())
}

/// What a docker-container-functions.yaml run's `--extra-vars` asked for: "up dockarr_configs",
/// "restart sonarr", "stop sonarr, radarr", "update arr (sonarr, radarr)", "prune".
pub fn describe(vars: &str) -> String {
    let Ok(v) = serde_json::from_str::<serde_json::Value>(vars) else { return String::new() };
    let s = |k: &str| v.get(k).and_then(|x| x.as_str()).unwrap_or("").to_owned();
    let names = |x: Option<&serde_json::Value>| -> Vec<String> {
        x.and_then(|x| x.as_array()).map(|a| a.iter().filter_map(|n| n.as_str().map(str::to_owned)).collect()).unwrap_or_default()
    };
    let mut what = vec![s("compose_project"), s("container"), names(v.get("containers")).join(", ")];
    if let Some(updates) = v.get("compose_updates").and_then(|u| u.as_array()) {
        what.extend(updates.iter().map(|u| {
            let project = u.get("project").and_then(|p| p.as_str()).unwrap_or("?");
            format!("{project} ({})", names(u.get("services")).join(", "))
        }));
    }
    what.retain(|w| !w.is_empty());
    format!("{} {}", s("docker_action"), what.join(", ")).trim().to_owned()
}

/// Docker container names and Compose project names: letters, digits, `_ . -`.
fn check_name(what: &str, name: &str) -> Result<(), String> {
    let ok = name.chars().next().is_some_and(|c| c.is_ascii_alphanumeric())
        && name.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-'));
    if ok { Ok(()) } else { Err(format!("unexpected {what} name {name:?}")) }
}

fn check_path(path: &str) -> Result<(), String> {
    let ok = path.starts_with('/') && !path.chars().any(|c| c == '{' || c == '}' || c.is_control());
    if ok { Ok(()) } else { Err(format!("unexpected Compose path {path:?}")) }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn project(name: &str, dir: &str) -> ComposeProject {
        ComposeProject { name: name.into(), working_dir: dir.into(), config_files: vec![format!("{dir}/compose.yml")], last_seen: 0 }
    }

    #[test]
    fn vars_for_each_kind_of_target() {
        let p = project("zomboid", "/opt/zomboid");
        let v: serde_json::Value = serde_json::from_str(&extra_vars(Action::PullUp, &Target::Project(&p)).unwrap()).unwrap();
        assert_eq!(v["docker_action"], "pull-up");
        assert_eq!(v["compose_dir"], "/opt/zomboid");
        assert_eq!(v["compose_files"][0], "/opt/zomboid/compose.yml");

        let v = extra_vars(Action::Restart, &Target::Container("plex")).unwrap();
        assert_eq!(v, r#"{"container":"plex","docker_action":"restart"}"#);
        assert_eq!(extra_vars(Action::PruneImages, &Target::Host).unwrap(), r#"{"docker_action":"prune"}"#);

        assert!(extra_vars(Action::Up, &Target::Host).is_err(), "compose needs a project");
        assert!(extra_vars(Action::Stop, &Target::Project(&p)).is_err());

        assert_eq!(describe(&extra_vars(Action::PullUp, &Target::Project(&p)).unwrap()), "pull-up zomboid");
        assert_eq!(describe(r#"{"docker_action":"prune"}"#), "prune");
    }

    #[test]
    fn vars_for_several_containers_and_services() {
        let names = ["sonarr".to_owned(), "radarr".to_owned()];
        let v = extra_vars(Action::Stop, &Target::Containers(&names)).unwrap();
        assert_eq!(v, r#"{"containers":["sonarr","radarr"],"docker_action":"stop"}"#);
        assert_eq!(describe(&v), "stop sonarr, radarr");
        assert!(extra_vars(Action::Stop, &Target::Containers(&[])).is_err(), "at least one");
        assert!(extra_vars(Action::Start, &Target::Containers(&["ok".into(), "{{ x }}".into()])).is_err());

        let arr = project("arr", "/opt/arr");
        let list = [(arr.clone(), vec!["sonarr".to_owned(), "radarr".to_owned()]), (project("games", "/srv/games"), vec!["zomboid".to_owned()])];
        let v = extra_vars(Action::Update, &Target::Services(&list)).unwrap();
        let json: serde_json::Value = serde_json::from_str(&v).unwrap();
        assert_eq!(json["docker_action"], "update");
        assert_eq!(json["compose_updates"][0]["dir"], "/opt/arr");
        assert_eq!(json["compose_updates"][0]["files"][0], "/opt/arr/compose.yml");
        assert_eq!(json["compose_updates"][1]["services"][0], "zomboid");
        assert_eq!(describe(&v), "update arr (sonarr, radarr), games (zomboid)");
        assert!(extra_vars(Action::Update, &Target::Services(&[(arr.clone(), vec![])])).is_err(), "no services");
        assert!(extra_vars(Action::Update, &Target::Services(&[(arr, vec!["a b".into()])])).is_err());
        assert!(extra_vars(Action::Update, &Target::Project(&project("x", "/opt/x"))).is_err(), "update names its services");
    }

    #[test]
    fn refuses_templates_and_odd_names() {
        assert!(extra_vars(Action::Up, &Target::Project(&project("x", "/opt/{{ lookup('pipe','id') }}"))).is_err());
        assert!(extra_vars(Action::Up, &Target::Project(&project("x", "relative/dir"))).is_err());
        assert!(extra_vars(Action::Up, &Target::Project(&project("-p", "/opt/x"))).is_err());
        assert!(extra_vars(Action::Stop, &Target::Container("a b")).is_err());
    }

    #[test]
    fn published_ports() {
        let c = Container {
            id: "1".into(),
            name: "web".into(),
            image: "nginx".into(),
            state: "running".into(),
            status: "Up 2 hours".into(),
            ports: "0.0.0.0:8080->80/tcp, [::]:8080->80/tcp, 443/tcp, 0.0.0.0:15637->15637/udp".into(),
            project: None,
            service: None,
        };
        assert_eq!(c.published(), "8080→80, 15637→15637/udp");
    }

    #[test]
    fn a_stopped_daemon_with_nothing_on_it_is_unused() {
        let down = Docker { error: Some("Cannot connect to the Docker daemon at unix:///var/run/docker.sock.".into()), ..Default::default() };
        assert!(down.unused());
        let denied = Docker { error: Some("permission denied while trying to connect to the Docker daemon socket".into()), ..Default::default() };
        assert!(!denied.unused(), "can't read it, but it may well be in use");
    }

    #[test]
    fn remembers_projects_taken_down() {
        let mut now = Docker { projects: vec![project("arr", "/opt/arr")], ..Default::default() };
        let before = Docker { projects: vec![project("arr", "/old"), project("zomboid", "/opt/zomboid")], ..Default::default() };
        now.remember(&before);
        assert_eq!(now.projects.iter().map(|p| p.name.as_str()).collect::<Vec<_>>(), ["arr", "zomboid"]);
        assert_eq!(now.project("arr").unwrap().working_dir, "/opt/arr", "the current scan wins");
    }

    #[test]
    fn image_checks_follow_the_container_and_survive_scans() {
        let c = |id: &str, name: &str, state: &str| Container {
            id: id.into(),
            name: name.into(),
            image: format!("example/{name}"),
            state: state.into(),
            status: String::new(),
            ports: String::new(),
            project: None,
            service: None,
        };
        let check = |id: &str, name: &str, verdict| ImageCheck { container_id: id.into(), container: name.into(), image: format!("example/{name}"), verdict, accepted: false };
        let checked = Docker {
            containers: vec![c("aaaaaaaaaaaa", "sabnzbd", "running"), c("bbbbbbbbbbbb", "sonarr", "running"), c("cccccccccccc", "old", "exited")],
            images: vec![
                check("aaaaaaaaaaaa1111", "sabnzbd", ImageVerdict::Newer),
                check("bbbbbbbbbbbb2222", "sonarr", ImageVerdict::Current),
                check("cccccccccccc3333", "old", ImageVerdict::Pulled),
            ],
            images_checked_at: Some(5),
            ..Default::default()
        };
        let names = |d: &Docker| d.outdated().iter().map(|(c, _)| c.name.clone()).collect::<Vec<_>>();
        assert_eq!(names(&checked), ["sabnzbd"], "only running containers, only newer images");

        // A later scan keeps the check; sabnzbd was recreated (new ID) by an update.
        let mut scanned = Docker { containers: vec![c("dddddddddddd", "sabnzbd", "running"), c("bbbbbbbbbbbb", "sonarr", "running")], ..Default::default() };
        scanned.remember(&checked);
        assert_eq!(scanned.images_checked_at, Some(5));
        assert!(names(&scanned).is_empty(), "the recreated container isn't the one that was checked");
        assert!(scanned.image_check(&scanned.containers[0]).is_none());
        assert_eq!(scanned.image_check(&scanned.containers[1]).unwrap().verdict, ImageVerdict::Current);
    }
}
