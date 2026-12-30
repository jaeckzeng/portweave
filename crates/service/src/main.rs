#[cfg(windows)]
mod proxy;
#[cfg(windows)]
mod windows;

#[cfg(windows)]
fn main() -> Result<(), Box<dyn std::error::Error>> {
    match std::env::args_os().skip(1).collect::<Vec<_>>().as_slice() {
        [cmd] if cmd == "service" => windows::run(),
        [cmd] if cmd == "status" => windows::status(),
        _ => Err("usage: portweave status | service".into()),
    }
}

#[cfg(not(windows))]
fn main() {
    eprintln!("PortWeave service requires Windows");
    std::process::exit(1);
}
