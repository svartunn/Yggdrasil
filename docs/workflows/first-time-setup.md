# First-time setup (first-time-server-setup.yaml, the init playbook)

Part of [How Yggdrasil works](../how-it-works.md).

For a new machine, Add host now does the first part itself: it verifies the
host key with you, then signs in once with a password and adds Yggdrasil's own
key ([Adding hosts](hosts.md)). This playbook is still there to add one of the
server's other keys with its `ssh_access` role, and for the first ABOM scan.
Either way, the host key is verified first: signing in to the host by hand
doesn't help, since the service only trusts the keys in its own `known_hosts`.

```mermaid
sequenceDiagram
    participant U as You
    participant S as yggdrasild
    participant H as New server
    U->>S: Add host (Hosts page "+", or CLI)
    U->>S: verify its host key (Fetch host key, or yggdrasil inventory hostkey)
    U->>S: run first-time-server-setup, limited to the host, -k (password typed, not stored)
    S->>H: sign in with the password
    S->>H: ssh_access: add your public key to authorized_keys
    S->>H: confirm key login works (BatchMode, no password)
    S->>S: abom_scan → the ABOM init scan
```
