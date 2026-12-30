//! Local authenticated client shared by CLI and GUI.
use std::{
    fs::OpenOptions,
    io::{self, Read, Write},
    os::windows::{fs::OpenOptionsExt, io::AsRawHandle},
    time::{Duration, Instant},
};
use windows_service::{
    service::{ServiceAccess, ServiceState},
    service_manager::{ServiceManager, ServiceManagerAccess},
};
use windows_sys::Win32::{
    Foundation::ERROR_PIPE_BUSY,
    Storage::FileSystem::{SECURITY_IDENTIFICATION, SECURITY_SQOS_PRESENT},
    System::Pipes::GetNamedPipeServerProcessId,
};
pub const NAME: &str = "PortWeave";
pub const PIPE: &str = r"\\.\pipe\PortWeave.Control.v2";
pub const ROUTES: &str = "PortWeaveRoutes";
pub const ROUTE_PIPE: &str = r"\\.\pipe\PortWeave.Routes.v1";
pub const FRAME: usize = 65536;
pub const REQUEST: usize = 4096;
pub fn exchange(command: &[u8]) -> Result<String, Box<dyn std::error::Error>> {
    exchange_with(NAME, PIPE, command)
}
pub fn routes(command: &str) -> Result<String, Box<dyn std::error::Error>> {
    exchange_with(ROUTES, ROUTE_PIPE, command.as_bytes())
}
fn exchange_with(
    name: &str,
    pipe: &str,
    command: &[u8],
) -> Result<String, Box<dyn std::error::Error>> {
    let manager = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)?;
    let service = manager.open_service(name, ServiceAccess::QUERY_STATUS)?;
    if command.len() >= REQUEST {
        return Err("invalid request".into());
    }
    let start = Instant::now();
    let mut file = loop {
        match OpenOptions::new()
            .write(true)
            .read(true)
            .custom_flags(SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION)
            .open(pipe)
        {
            Ok(f) => break f,
            Err(e)
                if e.raw_os_error() == Some(ERROR_PIPE_BUSY as i32)
                    && start.elapsed() < Duration::from_secs(4) =>
            {
                std::thread::sleep(Duration::from_millis(25))
            }
            Err(e) => return Err(e.into()),
        }
    };
    let mut pid = 0;
    // SAFETY: file and output storage remain live during the call.
    if unsafe { GetNamedPipeServerProcessId(file.as_raw_handle(), &mut pid) } == 0 {
        return Err(io::Error::last_os_error().into());
    }
    let state = service.query_status()?;
    if state.current_state != ServiceState::Running || state.process_id != Some(pid) {
        return Err("unexpected pipe server".into());
    }
    let mut req = zeroize::Zeroizing::new([0u8; REQUEST]);
    req[..command.len()].copy_from_slice(command);
    file.write_all(req.as_ref())?;
    let mut bytes = vec![0; FRAME];
    file.read_exact(&mut bytes)?;
    let line = std::str::from_utf8(&bytes)?.trim_end_matches(char::from(0));
    if line.chars().any(|c| c.is_control() && c != '\n') {
        return Err("invalid response".into());
    }
    if line.starts_with("error ") {
        return Err(line.to_owned().into());
    }
    Ok(line.to_string())
}

/// Local SCM operations are deliberately separate from both network transports.
pub fn maintenance(action: &str) -> Result<String, Box<dyn std::error::Error>> {
    if !matches!(action, "status" | "start" | "stop" | "restart") {
        return Err("unsupported service action".into());
    }
    let manager = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)?;
    let mut access = ServiceAccess::QUERY_STATUS | ServiceAccess::QUERY_CONFIG;
    if matches!(action, "stop" | "restart") {
        access |= ServiceAccess::STOP;
    }
    if matches!(action, "start" | "restart") {
        access |= ServiceAccess::START;
    }
    let main = manager.open_service(NAME, access)?;
    let routes = manager.open_service(ROUTES, access)?;
    for (service, suffix) in [(&main, " service"), (&routes, " routes-service")] {
        let config = service.query_config()?;
        let raw = config.executable_path.to_string_lossy().to_lowercase();
        if action != "status" && !raw.ends_with(&format!("portweave.exe\"{suffix}")) {
            return Err("unexpected service path".into());
        }
    }
    let wait = |svc: &windows_service::service::Service,
                wanted: ServiceState|
     -> Result<(), Box<dyn std::error::Error>> {
        let at = Instant::now();
        while svc.query_status()?.current_state != wanted {
            if at.elapsed() > Duration::from_secs(60) {
                return Err("service timeout".into());
            }
            std::thread::sleep(Duration::from_millis(150));
        }
        Ok(())
    };
    if matches!(action, "stop" | "restart") {
        for service in [&main, &routes] {
            if service.query_status()?.current_state == ServiceState::Running {
                service.stop()?;
            }
            wait(service, ServiceState::Stopped)?;
        }
    }
    if matches!(action, "start" | "restart") {
        for service in [&routes, &main] {
            if service.query_status()?.current_state == ServiceState::Stopped {
                service.start::<&str>(&[])?;
            }
            wait(service, ServiceState::Running)?;
        }
    }
    let mut lines = Vec::new();
    for svc in [&main, &routes] {
        let info = svc.query_config()?;
        lines.push(format!(
            "{:?} · {:?} · {}\n{}",
            svc.query_status()?.current_state,
            info.start_type,
            info.account_name.unwrap_or_default().to_string_lossy(),
            info.executable_path.display()
        ));
    }
    Ok(lines.join("\n"))
}
