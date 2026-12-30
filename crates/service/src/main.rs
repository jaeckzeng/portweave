#[cfg(windows)]
mod proxy;
#[cfg(windows)]
mod windows;

#[cfg(windows)]
fn main() -> Result<(), Box<dyn std::error::Error>> {
    match std::env::args_os().skip(1).collect::<Vec<_>>().as_slice() {
        [cmd] if cmd == "service" => windows::run(),
        [cmd, ..]
            if matches!(
                cmd.to_str(),
                Some("vault-check" | "status" | "list" | "set" | "enable" | "disable" | "remove")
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
