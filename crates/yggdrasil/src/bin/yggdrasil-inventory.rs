//! Ansible dynamic inventory script, answered by the Yggdrasil service.
//!
//!     ansible-playbook -i "$(command -v yggdrasil-inventory)" playbook.yml
//!
//! Ansible calls it with `--list` (everything) or `--host <name>` (one host's vars).

use std::process::ExitCode;

use ygg_core::paths::Paths;
use ygg_ipc::Client;

const HELP: &str = "\
Ansible dynamic inventory backed by the Yggdrasil service.

Usage:
  yggdrasil-inventory --list         all hosts and groups, as Ansible inventory JSON
  yggdrasil-inventory --host <ip>    one host's variables
  yggdrasil-inventory --help         this message

Ansible runs this for you; you don't normally call it by hand:
  ansible all -i \"$(command -v yggdrasil-inventory)\" -m ping

Or set it once in ansible.cfg:
  [defaults]
  inventory = /usr/bin/yggdrasil-inventory

Needs the service running (systemctl status yggdrasild).";

fn run() -> Result<serde_json::Value, String> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.iter().any(|a| a == "--help" || a == "-h") {
        println!("{HELP}");
        std::process::exit(0);
    }
    let paths = Paths::from_env()?;
    let connect = || Client::connect(&paths.socket).map_err(|e| e.to_string());

    match args.iter().map(String::as_str).collect::<Vec<_>>().as_slice() {
        ["--list"] => connect()?.ansible_list().map_err(|e| e.to_string()),
        ["--host", name] => connect()?.ansible_host((*name).to_owned()).map_err(|e| e.to_string()),
        _ => Err("usage: yggdrasil-inventory --list | --host <ip>   (see --help)".into()),
    }
}

fn main() -> ExitCode {
    match run() {
        Ok(v) => {
            println!("{v}");
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("yggdrasil-inventory: {e}");
            ExitCode::FAILURE
        }
    }
}
