//! Reaching Yggdrasil from another computer (docs/adr/0001): the bridge a
//! device's SSH key runs on the server, the servers saved on a device, and the
//! devices a server allows.

use std::io::{BufReader, Read, Write};
use std::os::unix::net::UnixStream;
use std::path::Path;

use anyhow::{Context, Result, bail};
use ygg_core::device::{Role, keys_from_ssh_user_auth, parse_public_key};
use ygg_ipc::{Client, Envelope, PROTOCOL_VERSION, Request, Response, Servers, SshServer, read_line};

/// `yggdrasil bridge`: what a device's SSH key may run on the server. It tells
/// the service which key sshd accepted (from the `SSH_USER_AUTH` file that
/// `ExposeAuthInfo` gives the session), then relays the device's requests to
/// the service's socket and the answers back, untouched.
pub fn bridge(socket: &Path) -> Result<()> {
    let auth = std::env::var_os("SSH_USER_AUTH").context(
        "no SSH_USER_AUTH: the bridge only runs from an SSH login with ExposeAuthInfo on (see docs/remote-access.md)",
    )?;
    let text = std::fs::read_to_string(&auth).with_context(|| format!("reading {}", Path::new(&auth).display()))?;
    let key = match keys_from_ssh_user_auth(&text).as_slice() {
        [key] => key.clone(),
        [] => bail!("this login didn't use a key Yggdrasil takes (ssh-ed25519, ecdsa, or their -sk hardware kinds)"),
        _ => bail!("this sign-in used more than one key; a device signs in with one"),
    };
    relay(socket, &key, std::io::stdin(), std::io::stdout())
}

/// Greets the service as the device with `key`, then copies bytes both ways
/// until either side is done. The greeting goes first, before anything the
/// device sent is read, so the device can never speak before it's known.
pub fn relay(socket: &Path, key: &str, input: impl Read + Send + 'static, mut output: impl Write) -> Result<()> {
    // The device sees this, so it says what to do on the server.
    let stream = UnixStream::connect(socket).with_context(|| {
        format!("the service on the server isn't running (on the server: systemctl start yggdrasild; it listens at {})", socket.display())
    })?;
    let mut to_service = stream.try_clone()?;
    let mut from_service = BufReader::new(stream.try_clone()?);

    let mut hello = serde_json::to_vec(&Envelope { v: PROTOCOL_VERSION, req: Request::Hello { key: key.to_owned() } })?;
    hello.push(b'\n');
    to_service.write_all(&hello)?;
    let reply = read_line(&mut from_service)?.context("the service closed the connection")?;
    match serde_json::from_slice::<Response>(&reply)? {
        Response::Hello { .. } => {}
        // Not a device (or another problem): that's the answer to whatever the
        // device asks first, so it sees why.
        Response::Error(_) => {
            output.write_all(&reply)?;
            output.write_all(b"\n")?;
            output.flush()?;
            return Ok(());
        }
        other => bail!("unexpected greeting from the service: {other:?}"),
    }

    // Device → service on its own thread; when the device is done, say so.
    let upstream = std::thread::spawn(move || {
        let mut input = input;
        let copied = std::io::copy(&mut input, &mut to_service);
        let _ = to_service.shutdown(std::net::Shutdown::Write);
        copied
    });
    // Service → device here, passed on as it comes (a followed run streams).
    let mut buf = [0u8; 16 * 1024];
    loop {
        let n = from_service.read(&mut buf)?;
        if n == 0 {
            break;
        }
        output.write_all(&buf[..n])?;
        output.flush()?;
    }
    let _ = stream.shutdown(std::net::Shutdown::Both);
    let _ = upstream.join();
    Ok(())
}

/// `yggdrasil servers …`: the servers this device knows.
pub fn servers(cmd: Option<crate::ServersCmd>) -> Result<()> {
    use crate::ServersCmd;
    let mut saved = Servers::load().map_err(anyhow::Error::msg)?;
    match cmd {
        None => {
            if saved.servers.is_empty() {
                crate::out!("No servers saved; this computer's service is used. Add one: yggdrasil servers add <name> <user@host>");
            }
            for s in &saved.servers {
                let default = if saved.default.as_deref() == Some(&s.name) { "  (default)" } else { "" };
                let port = s.port.map(|p| format!(" port {p}")).unwrap_or_default();
                let key = s.identity.as_ref().map(|k| format!(", key {}", k.display())).unwrap_or_default();
                crate::out!("{}  {}{port}{key}{default}", s.name, s.destination);
            }
            if saved.default.is_none() && !saved.servers.is_empty() {
                crate::out!("No default: commands use this computer's service unless you pass --server <name>.");
            }
        }
        Some(ServersCmd::Add { name, destination, port, identity, default }) => {
            let server = SshServer { name: name.clone(), destination, port, identity };
            server.validate().map_err(anyhow::Error::msg)?;
            if name == ygg_ipc::LOCAL {
                bail!("`local` always means this computer; pick another name");
            }
            if let Some(key) = server.identity.as_ref().filter(|k| !k.is_file()) {
                bail!("there's no key file {}: give this device's private key (ssh-keygen -t ed25519 makes one)", key.display());
            }
            let replaced = saved.servers.iter().any(|s| s.name == name);
            saved.servers.retain(|s| s.name != name);
            saved.servers.push(server);
            if default || saved.servers.len() == 1 {
                saved.default = Some(name.clone());
            }
            saved.save().map_err(anyhow::Error::msg)?;
            crate::out!("{} {name}{}.", if replaced { "Replaced" } else { "Saved" }, if saved.default.as_deref() == Some(&name) { " as the default" } else { "" });
            crate::out!("Check it: yggdrasil servers test {name}");
        }
        Some(ServersCmd::Remove { name }) => {
            let before = saved.servers.len();
            saved.servers.retain(|s| s.name != name);
            if saved.servers.len() == before {
                bail!("no server called {name}");
            }
            if saved.default.as_deref() == Some(&name) {
                saved.default = None;
            }
            saved.save().map_err(anyhow::Error::msg)?;
            crate::out!("Removed {name}.");
        }
        Some(ServersCmd::Default { name }) => {
            if name == ygg_ipc::LOCAL {
                saved.default = None;
            } else if saved.get(&name).is_some() {
                saved.default = Some(name.clone());
            } else {
                bail!("no server called {name}");
            }
            saved.save().map_err(anyhow::Error::msg)?;
            crate::out!("Commands now use {} unless you pass --server.", if name == ygg_ipc::LOCAL { "this computer's service".to_owned() } else { name });
        }
        Some(ServersCmd::Test { name }) => {
            let target = saved.target(Some(&name), None).map_err(anyhow::Error::msg)?;
            let mut client = Client::open(&target)?;
            let (device, role) = client.who_am_i()?;
            match device {
                Some(d) => crate::out!("Connected to {} as device {d} ({}).", target.describe(), role.label()),
                None => crate::out!("Connected to {} (on the server itself).", target.describe()),
            }
        }
    }
    Ok(())
}

/// `yggdrasil devices …`: the devices this server allows.
pub fn devices(client: &mut Client, cmd: Option<crate::DevicesCmd>) -> Result<()> {
    use crate::DevicesCmd;
    let list = match cmd {
        None => client.devices()?,
        Some(DevicesCmd::Add { name, role, key, key_file }) => {
            let key = match (key, key_file) {
                (Some(k), None) => k,
                (None, Some(f)) => std::fs::read_to_string(&f).with_context(|| format!("reading {}", f.display()))?,
                _ => bail!("give the device's public key with --key \"ssh-ed25519 AAAA…\" or --key-file its.pub"),
            };
            parse_public_key(&key).map_err(anyhow::Error::msg)?;
            let list = client.add_device(&name, Role::parse(&role).map_err(anyhow::Error::msg)?, &key)?;
            crate::out!("{name} may now connect (its key may only run the bridge).");
            list
        }
        Some(DevicesCmd::Role { name, role }) => {
            let list = client.set_device_role(&name, Role::parse(&role).map_err(anyhow::Error::msg)?)?;
            crate::out!("{name} is now {role}; its open connections were closed.");
            list
        }
        Some(DevicesCmd::Remove { name }) => {
            let list = client.remove_device(&name)?;
            crate::out!("{name} may no longer connect; its open connections were closed.");
            list
        }
    };
    if list.is_empty() {
        crate::out!("No devices yet. Add one on the server: yggdrasil devices add <name> --role viewer|operator|admin --key-file its.pub");
    }
    for d in &list {
        let kind = d.key.split_whitespace().next().unwrap_or("?");
        crate::out!("{:<16} {:<9} {kind}, added {}", d.name, d.role.label(), ygg_core::abom::date(d.added_at));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::BufRead;
    use std::os::unix::net::UnixListener;

    const ED: &str = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGwNdHnI7wKxDKcuK3T3nKt8m9yL0sMrAXRr2Nc8ZdYr";

    /// A pretend service: checks the first line is the greeting with the key,
    /// answers it, then echoes one request back as an error so we can see it.
    fn fake_service(accept: bool) -> (tempfile::TempDir, std::path::PathBuf, std::thread::JoinHandle<String>) {
        let dir = tempfile::tempdir().unwrap();
        let sock = dir.path().join("s.sock");
        let listener = UnixListener::bind(&sock).unwrap();
        let h = std::thread::spawn(move || {
            let (s, _) = listener.accept().unwrap();
            let mut r = std::io::BufReader::new(s.try_clone().unwrap());
            let mut w = s;
            let mut first = String::new();
            r.read_line(&mut first).unwrap();
            let reply = if accept {
                Response::Hello { device: "laptop".into(), role: Role::Viewer }
            } else {
                Response::Error("this key isn't a device here".into())
            };
            writeln!(w, "{}", serde_json::to_string(&reply).unwrap()).unwrap();
            if accept {
                let mut next = String::new();
                r.read_line(&mut next).unwrap();
                writeln!(w, "{}", serde_json::to_string(&Response::Error(format!("got {}", next.trim()))).unwrap()).unwrap();
            }
            first
        });
        (dir, sock, h)
    }

    #[test]
    fn the_greeting_goes_first_then_bytes_are_relayed() {
        let (_dir, sock, service) = fake_service(true);
        let mut out = Vec::new();
        relay(&sock, ED, std::io::Cursor::new(b"{\"v\":24,\"req\":{\"op\":\"hosts\"}}\n".to_vec()), &mut out).unwrap();
        let first = service.join().unwrap();
        assert!(first.contains("\"op\":\"hello\"") && first.contains("AAAAC3Nza"), "the greeting carries the key: {first}");
        let text = String::from_utf8(out).unwrap();
        assert!(text.contains("got {\\\"v\\\":24,\\\"req\\\":{\\\"op\\\":\\\"hosts\\\"}}"), "the device's request reached the service: {text}");
        assert!(!text.contains("laptop"), "the greeting's answer isn't passed on to the device");
    }

    #[test]
    fn an_unknown_key_hears_why_and_nothing_is_relayed() {
        let (_dir, sock, service) = fake_service(false);
        let mut out = Vec::new();
        relay(&sock, ED, std::io::Cursor::new(b"{\"v\":24,\"req\":{\"op\":\"hosts\"}}\n".to_vec()), &mut out).unwrap();
        service.join().unwrap();
        let text = String::from_utf8(out).unwrap();
        assert!(text.contains("isn't a device here"));
        assert_eq!(text.lines().count(), 1);
    }
}
