#[cfg(windows)]
mod client;
#[cfg(windows)]
mod credential;
#[cfg(windows)]
mod inventory;
#[cfg(windows)]
mod mcp;
#[cfg(windows)]
mod proxy;
#[cfg(windows)]
mod tunnels;
#[cfg(windows)]
mod windows;

#[cfg(windows)]
fn main() -> Result<(), Box<dyn std::error::Error>> {
    match std::env::args_os().skip(1).collect::<Vec<_>>().as_slice() {
        [cmd, consent, path] if cmd == "key-import" && consent == "--allow-unattended" => {
            credential::import(std::path::Path::new(path))
        }
        [cmd, op] if cmd == "service" => {
            println!(
                "{}",
                portweave::ipc::maintenance(op.to_str().ok_or("invalid action")?)?
            );
            Ok(())
        }
        [cmd] if cmd == "routes-service" => windows::run_routes(),
        [cmd] if cmd == "service" => windows::run(),
        [cmd, ..]
            if matches!(
                cmd.to_str(),
                Some(
                    "ssh"
                        | "key-info"
                        | "snapshot"
                        | "mcp"
                        | "group"
                        | "mode"
                        | "priority"
                        | "associate"
                        | "unbind"
                        | "wifi"
                        | "interfaces"
                        | "vault-check"
                        | "status"
                        | "retire"
                        | "list"
                        | "set"
                        | "enable"
                        | "disable"
                        | "remove"
                )
            ) =>
        {
            windows::request(&std::env::args().skip(1).collect::<Vec<_>>().join(" "))
        }
        _ => Err(
            "usage: portweave status | list | set PORT IPv4:PORT | enable/disable/remove PORT"
                .into(),
        ),
    }
}

#[cfg(not(windows))]
fn main() {
    eprintln!("PortWeave service requires Windows");
    std::process::exit(1);
}
