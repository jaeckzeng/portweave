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
