//! The bridge is what sshd runs for a device's key, in whatever environment
//! sshd's session gives it (no XDG_RUNTIME_DIR, no HOME, maybe): given its
//! socket, it must need nothing else.

use std::process::{Command, Stdio};

#[test]
fn the_bridge_needs_nothing_but_its_socket() {
    let out = Command::new(env!("CARGO_BIN_EXE_yggdrasil"))
        .args(["bridge", "--socket", "/nonexistent/yggdrasil.sock"])
        .env_clear()
        .stdin(Stdio::null())
        .output()
        .unwrap();
    let said = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success());
    // It got as far as its own check: who sshd let in.
    assert!(said.contains("no SSH_USER_AUTH"), "{said}");
}
