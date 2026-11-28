# Docker

Part of [How Yggdrasil works](../how-it-works.md).

## Docker actions (Docker page)

```mermaid
sequenceDiagram
    participant U as You (Docker page)
    participant W as Window
    participant S as yggdrasild
    participant H as Docker host
    U->>W: e.g. "Pull and up" on a Compose project
    W->>W: extra_vars(action, target): names must look like<br/>Docker/Compose names, paths absolute, no { }
    W->>S: StartRun docker-container-functions.yaml, limit = host, -e {docker_action, compose_*/containers/compose_updates}<br/>(ticked containers on several hosts: one run per host, together)
    S->>H: docker-container-functions.yaml (as 6.2)
    H-->>S: result
    alt every action except prune
        S->>S: abom_scan role runs yggdrasil abom scan for the host (parent = this run)
    end
    W-->>U: Busy while it runs; "Failed: … Show log" if it fails
```

| Button | Runs on the host |
|---|---|
| Up | `docker compose up -d <running services>` (all services if none are running) |
| Pull and up | `… up -d --pull always <running services>` |
| Rebuild | `… up -d --pull always --build <running services>` |
| Down (asks first) | `docker compose down` |
| Start / Stop / Restart | `docker start\|stop\|restart <containers>`: one, or every ticked one on that host |
| Update (a Compose container; several ticked: asks first) | `docker compose pull <services>` in each of their projects, then `up -d` the running ones among them: their newer images, and nothing else in the project. Stopped ones stay stopped, their newer image ready for when Compose next starts them (`compose_updates`) |
| Prune images | `docker image prune -f` (no rescan afterwards) |

**Several containers.** Tick them (a project's box ticks all its containers):
the panel on the right starts, stops, restarts or updates them all, one run per
host at the same time. Stop, Restart and Update ask first, listing them; untick
any to leave it out. Update leaves out containers outside Compose (it works on
Compose services) and says which. Ticked containers with a newer image can have
it accepted all at once ([Accepted risks](accepted-risks.md)).

- Stopped containers stay stopped: the Compose buttons only touch the project's
  running services.
- Compose projects are **remembered** between scans, so one taken down (no
  containers left) still shows, with Up. "Remove from list" removes it from the list only.
- Hosts where Docker is installed but its service isn't running, with nothing ever
  seen on them, aren't listed.

## Docker updates (scheduled)

`update-running-docker-containers.yaml` (role `docker_update`) on each host: list Compose projects
(`docker compose ls`), skip any with nothing running or in `docker_update_skip`;
for each, find the running services, `docker compose pull --ignore-buildable`
them, `docker compose up -d` them (only containers whose image changed are
recreated), then prune old images (unless `docker_update_prune: false`) and rescan.
One project failing doesn't stop the others; the run then reports which failed.

## Docker health (read-only)

`health-docker-containers.yaml` on each host: `command -v docker` without sudo
(no Docker → says so and stops, so sudo-password hosts without Docker don't
fail); `docker version` (not answering → fine if `docker.service`/`docker.socket`
aren't enabled, a failure if they are); `docker ps -aq` + `docker inspect` →
sorted into problems, notes and stopped. For each running container it asks the
registry for its tag's digest (`docker buildx imagetools inspect --format
'{{.Manifest.Digest}}'`, ~2 s each, nothing downloaded) and compares it with the
running image's `RepoDigests`; a different image already pulled under the tag
means "pulled, used once recreated". Problems fail the host; everything else is
the report line. At the end it sends the image findings (container ID, name,
image, verdict `current`/`newer`/`pulled`/`unknown`) to
`yggdrasil docker report-images <ip>` on this machine → `DockerImages` → stored
in the host's ABOM as `docker.images` + `images_checked_at`. Scans keep it
(`Docker::remember`). A check applies only while the same container ID runs, so
recreating a container (an update) clears its alert by itself. Newer images show
as one alert per host (opens the container on the Docker page), a gold "Newer
image available" in the Docker table's Image column, an Image check line in the
container's details, and a note in `yggdrasil docker`. Hosts with no Docker data
yet get an error from that last step (scan them first).
