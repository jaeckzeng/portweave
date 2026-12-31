#[cfg(windows)]
mod client;
#[cfg(windows)]
mod credential;
#[cfg(windows)]
mod history;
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
        [cmd, path] if cmd == "export" => export(std::path::Path::new(path), false),
        [cmd, flag, path] if cmd == "export" && flag == "--include-network" => {
            export(std::path::Path::new(path), true)
        }
        [cmd, path] if cmd == "import" => {
            use std::io::Read;
            let mut data = String::new();
            std::fs::File::open(path)?
                .take(1048577)
                .read_to_string(&mut data)?;
            if data.len() > 1048576 {
                return Err("backup exceeds 1 MiB".into());
            }
            let current =
                portweave_core::backup::Backup::capture(&portweave::ipc::exchange(b"snapshot")?)?;
            let commands = current.plan(&data)?;
            for (i, cmd) in commands.iter().enumerate() {
                if let Err(e) = portweave::ipc::exchange(cmd.as_bytes()) {
                    return Err(format!(
                        "restored {i} disabled rules; stopped at record {}: {e}",
                        i + 1
                    )
                    .into());
                }
            }
            println!("restored {} disabled rules", commands.len());
            Ok(())
        }
        [cmd, consent, path]
            if cmd == "key-import"
                && (consent == "--allow-unattended" || consent == "--session") =>
        {
            credential::import(std::path::Path::new(path), consent == "--session")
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
                        | "label"
                        | "associate"
                        | "unbind"
                        | "wifi"
                        | "interfaces"
                        | "vault-check"
                        | "status"
                        | "retire"
                        | "list"
                        | "events"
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

#[cfg(windows)]
fn export(path: &std::path::Path, network: bool) -> Result<(), Box<dyn std::error::Error>> {
    use std::io::Write;
    let data = portweave_core::backup::Backup::capture(&portweave::ipc::exchange(b"snapshot")?)?
        .export(network)?;
    let mut file = std::fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .open(path)?;
    file.write_all(data.as_bytes())?;
    file.sync_all()?;
    Ok(())
}
