use std::{
    ffi::OsString,
    fs::File,
    io::{self, Read, Write},
    os::windows::io::{AsRawHandle, FromRawHandle},
    ptr::null_mut,
    sync::mpsc,
    time::{Duration, Instant},
};
use windows_service::{
    define_windows_service,
    service::*,
    service_control_handler::{self, ServiceControlHandlerResult as Reply},
    service_dispatcher,
};
use windows_sys::Win32::{
    Foundation::*,
    Security::{
        Authorization::ConvertStringSecurityDescriptorToSecurityDescriptorW, SECURITY_ATTRIBUTES,
    },
    Storage::FileSystem::*,
    System::Pipes::*,
};

use portweave::ipc::{FRAME, NAME, PIPE, REQUEST, ROUTES, ROUTE_PIPE};
type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;
define_windows_service!(dispatch, service_main);

define_windows_service!(dispatch_routes, routes_main);
pub fn run_routes() -> Result<()> {
    service_dispatcher::start(ROUTES, dispatch_routes)?;
    Ok(())
}
fn routes_main(_: Vec<OsString>) {
    let (tx, rx) = mpsc::channel();
    let Ok(handle) = service_control_handler::register(ROUTES, move |control| match control {
        ServiceControl::Stop | ServiceControl::Shutdown => {
            let _ = tx.send(());
            Reply::NoError
        }
        ServiceControl::Interrogate => Reply::NoError,
        _ => Reply::NotImplemented,
    }) else {
        return;
    };
    let serve = || -> Result<()> {
        use winreg::{enums::HKEY_LOCAL_MACHINE, RegKey};
        let sid: String = RegKey::predef(HKEY_LOCAL_MACHINE)
            .open_subkey(r"SYSTEM\CurrentControlSet\Services\PortWeaveRoutes")?
            .get_value("ControllerSid")?;
        if !sid.starts_with("S-1-5-80-")
            || !sid[2..].bytes().all(|b| b == b'-' || b.is_ascii_digit())
        {
            return Err("invalid service SID".into());
        }
        let mut pipe = create(ROUTE_PIPE, &format!("D:P(A;;GA;;;SY)(A;;GRGW;;;{sid})"))?;
        let mut manager =
            crate::proxy::Manager::start().map_err(|_| "route configuration unavailable")?;
        handle.set_service_status(report(ServiceState::Running, 0))?;
        let mut session = Session::default();
        while let Err(mpsc::RecvTimeoutError::Timeout) = rx.recv_timeout(Duration::from_millis(10))
        {
            tick(&mut pipe, &mut session, true, |req| {
                manager
                    .command(req)
                    .unwrap_or_else(|e| format!("error {e:?}"))
            })?;
        }
        let mut pending = report(ServiceState::StopPending, 0);
        pending.wait_hint = Duration::from_secs(60);
        pending.checkpoint = 1;
        handle.set_service_status(pending)?;
        manager
            .withdraw(false)
            .map_err(|_| "route withdrawal incomplete")?;
        Ok(())
    };
    let code = if serve().is_ok() { 0 } else { 31 };
    let _ = handle.set_service_status(report(ServiceState::Stopped, code));
}
fn authorized_controller(pipe: &File) -> bool {
    use windows_service::service_manager::{ServiceManager, ServiceManagerAccess};
    let mut pid = 0;
    // SAFETY: connected pipe handle is held until the current request completes.
    if unsafe { GetNamedPipeClientProcessId(pipe.as_raw_handle(), &mut pid) } == 0 {
        return false;
    }
    ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)
        .and_then(|m| m.open_service(NAME, ServiceAccess::QUERY_STATUS))
        .and_then(|s| s.query_status())
        .is_ok_and(|s| s.current_state == ServiceState::Running && s.process_id == Some(pid))
}
enum Proxy {
    Local(crate::proxy::Manager),
    Remote,
}
impl Proxy {
    fn command(&mut self, text: &str) -> std::result::Result<String, String> {
        match self {
            Self::Local(m) => m.command(text).map_err(|e| format!("{e:?}")),
            Self::Remote => portweave::ipc::routes(text).map_err(|e| e.to_string()),
        }
    }
}
pub fn run() -> Result<()> {
    service_dispatcher::start(NAME, dispatch)?;
    Ok(())
}

fn report(state: ServiceState, code: u32) -> ServiceStatus {
    ServiceStatus {
        service_type: ServiceType::OWN_PROCESS,
        current_state: state,
        controls_accepted: if state == ServiceState::Running {
            ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN
        } else {
            ServiceControlAccept::empty()
        },
        exit_code: ServiceExitCode::Win32(code),
        checkpoint: 0,
        wait_hint: Duration::ZERO,
        process_id: None,
    }
}
fn service_main(_: Vec<OsString>) {
    let (tx, rx) = mpsc::channel();
    let Ok(handle) = service_control_handler::register(NAME, move |control| match control {
        ServiceControl::Stop | ServiceControl::Shutdown => {
            let _ = tx.send(());
            Reply::NoError
        }
        ServiceControl::Interrogate => Reply::NoError,
        _ => Reply::NotImplemented,
    }) else {
        return;
    };
    let serve = || -> Result<()> {
        let mut pending = report(ServiceState::StartPending, 0);
        pending.wait_hint = Duration::from_secs(25);
        pending.checkpoint = 1;
        handle.set_service_status(pending)?;
        let mut policy = String::from("D:P(A;;GA;;;SY)(A;;GRGW;;;BA)");
        if let Ok(sid) = winreg::RegKey::predef(winreg::enums::HKEY_LOCAL_MACHINE)
            .open_subkey(r"SYSTEM\CurrentControlSet\Services\PortWeave")
            .and_then(|k| k.get_value::<String, _>("OperatorSid"))
        {
            if let Some(rest) = sid.strip_prefix("S-1-5-21-") {
                if rest.split('-').count() == 4
                    && rest.split('-').all(|component| {
                        component
                            .parse::<u32>()
                            .is_ok_and(|n| n.to_string() == component)
                    })
                {
                    policy.push_str(&format!("(A;;GRGW;;;{sid})"));
                }
            }
        }
        let mut pipe = create(PIPE, &policy)?;
        let isolated = portweave::vault::service_sid()?.starts_with("S-1-5-80-");
        let (state, mut manager) = if isolated {
            ("broker".to_owned(), Ok(Proxy::Remote))
        } else {
            let state = crate::proxy::startup()
                .map(str::to_owned)
                .unwrap_or_else(|e| format!("error-{e:?}"));
            (state, crate::proxy::Manager::start().map(Proxy::Local))
        };
        let mut history = crate::history::History::restore();
        let mut sample_time = None;
        let mut cached = None;
        let mut mcp = crate::mcp::Manager::restore();
        let mut ssh = crate::tunnels::Manager::restore();
        let line = format!("PortWeave/1 service=running forwarding={state}");
        handle.set_service_status(report(ServiceState::Running, 0))?;
        let mut session = Session::default();
        while let Err(mpsc::RecvTimeoutError::Timeout) = rx.recv_timeout(Duration::from_millis(25))
        {
            if sample_time.is_none_or(|t: Instant| t.elapsed() >= Duration::from_secs(1)) {
                cached = (|| {
                    let proxy = manager.as_mut().ok()?;
                    let rules = proxy.command("list").ok()?;
                    let tunnels = ssh.command("list").ok()?;
                    history.sample(&rules, &tunnels);
                    Some((rules, tunnels, proxy.command("interfaces").ok()?))
                })();
                sample_time = Some(Instant::now());
            }
            mcp.poll(|| cached.clone());
            tick(&mut pipe, &mut session, false, |req| {
                if req == "events" {
                    return history.list();
                }
                if !matches!(
                    req,
                    "snapshot"
                        | "list"
                        | "interfaces"
                        | "status"
                        | "ssh list"
                        | "ssh profiles"
                        | "mcp status"
                ) {
                    sample_time = None
                }
                if let Some(command) = req.strip_prefix("mcp ") {
                    return mcp
                        .command(command)
                        .unwrap_or_else(|e| format!("error {e}"));
                }
                if let Err(e) = mcp.invalidate(req) {
                    return format!("error {e}");
                }
                if req == "snapshot" {
                    return match (&cached, ssh.command("profiles")) {
                        (Some((rules, tunnels, _)), Ok(profiles)) => {
                            format!("{rules}\n{tunnels}\n{profiles}")
                        }
                        _ => "error snapshot unavailable".into(),
                    };
                }
                if matches!(req, "list" | "ssh list") {
                    return cached
                        .as_ref()
                        .map(|(rules, tunnels, _)| if req == "list" { rules } else { tunnels })
                        .cloned()
                        .unwrap_or_else(|| "error snapshot unavailable".into());
                }
                if req == "interfaces" {
                    return cached
                        .as_ref()
                        .map(|(_, _, nic)| nic.clone())
                        .unwrap_or_else(|| "error inventory unavailable".into());
                }
                if let Some(command) = req.strip_prefix("ssh ") {
                    return ssh
                        .command(command)
                        .unwrap_or_else(|e| format!("error {e}"));
                }
                if let Some(id) = req.strip_prefix("key-info ") {
                    return crate::credential::info(id)
                        .unwrap_or_else(|_| "error credential unavailable".into());
                }
                if req == "vault-check" {
                    return check_vault().map(str::to_owned).unwrap_or_else(|e| {
                        format!("error vault {:?} {:?}", e.kind(), e.raw_os_error())
                    });
                }
                if req == "status" {
                    return line.clone();
                }
                match manager.as_mut() {
                    Ok(m) => m.command(req).unwrap_or_else(|e| format!("error {e}")),
                    Err(e) => format!("error {e:?}"),
                }
            })?;
        }
        Ok(())
    };
    let code = match serve() {
        Ok(()) => 0,
        Err(e) => e
            .downcast_ref::<io::Error>()
            .and_then(io::Error::raw_os_error)
            .unwrap_or(31) as u32,
    };
    let _ = handle.set_service_status(report(ServiceState::Stopped, code));
}

fn create(pipe: &str, policy: &str) -> io::Result<File> {
    let policy: Vec<_> = policy.encode_utf16().chain([0]).collect();
    let mut descriptor = null_mut();
    // SAFETY: the descriptor is owned until CreateNamedPipe returns. Handles are not inherited.
    unsafe {
        if ConvertStringSecurityDescriptorToSecurityDescriptorW(
            policy.as_ptr(),
            1,
            &mut descriptor,
            null_mut(),
        ) == 0
        {
            return Err(io::Error::last_os_error());
        }
        let attrs = SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: descriptor,
            bInheritHandle: 0,
        };
        let name: Vec<_> = pipe.encode_utf16().chain([0]).collect();
        let raw = CreateNamedPipeW(
            name.as_ptr(),
            PIPE_ACCESS_DUPLEX | FILE_FLAG_FIRST_PIPE_INSTANCE,
            PIPE_NOWAIT | PIPE_REJECT_REMOTE_CLIENTS,
            1,
            FRAME as u32,
            REQUEST as u32,
            0,
            &attrs,
        );
        let error = io::Error::last_os_error();
        LocalFree(descriptor);
        if raw == INVALID_HANDLE_VALUE {
            return Err(error);
        }
        Ok(File::from_raw_handle(raw))
    }
}

#[derive(Default)]
struct Session {
    start: Option<Instant>,
    sent: bool,
}
fn tick(
    pipe: &mut File,
    session: &mut Session,
    broker: bool,
    reply: impl FnOnce(&str) -> String,
) -> io::Result<()> {
    let raw = pipe.as_raw_handle();
    // SAFETY: the file remains open, with synchronous, nonwaiting I/O.
    let connected = unsafe { ConnectNamedPipe(raw, null_mut()) };
    let state = if connected != 0 {
        ERROR_PIPE_CONNECTED
    } else {
        unsafe { GetLastError() }
    };
    match state {
        ERROR_PIPE_LISTENING => return Ok(()),
        ERROR_PIPE_CONNECTED
            if session.start.get_or_insert_with(Instant::now).elapsed()
                < Duration::from_secs(3) =>
        {
            if session.sent {
                return Ok(());
            }
            if broker && !authorized_controller(pipe) {
                unsafe {
                    DisconnectNamedPipe(raw);
                }
                *session = Session::default();
                return Ok(());
            }
            let mut available = 0;
            // SAFETY: pipe remains open; only the available byte count is requested.
            if unsafe { PeekNamedPipe(raw, null_mut(), 0, null_mut(), &mut available, null_mut()) }
                != 0
            {
                if available < REQUEST as u32 {
                    return Ok(());
                }
                let mut req = zeroize::Zeroizing::new([0u8; REQUEST]);
                if pipe.read_exact(req.as_mut()).is_ok() {
                    let answer = if broker && req[0] == 0xff {
                        "error unsupported".into()
                    } else if req.starts_with(crate::credential::IMPORT)
                        || req.starts_with(crate::credential::SESSION)
                    {
                        crate::credential::store(
                            &req[4..],
                            req.starts_with(crate::credential::SESSION),
                        )
                        .unwrap_or_else(|_| "error credential storage failed".into())
                    } else {
                        let text = std::str::from_utf8(req.as_ref())
                            .unwrap_or("")
                            .trim_end_matches(char::from(0));
                        reply(text)
                    };
                    let answer = if answer.len() > FRAME {
                        "error frame-limit"
                    } else {
                        &answer
                    };
                    let mut buf = vec![0; FRAME];
                    buf[..answer.len()].copy_from_slice(answer.as_bytes());
                    if pipe.write_all(&buf).is_ok() {
                        session.sent = true;
                        return Ok(());
                    }
                }
            }
        }
        ERROR_PIPE_CONNECTED | ERROR_NO_DATA | ERROR_BROKEN_PIPE => (),
        other => return Err(io::Error::from_raw_os_error(other as i32)),
    }
    unsafe { DisconnectNamedPipe(raw) };
    *session = Session::default();
    Ok(())
}

pub fn request(command: &str) -> Result<()> {
    if !command.is_ascii() {
        return Err("invalid command".into());
    }
    exchange(command.as_bytes())
}
pub fn exchange(command: &[u8]) -> Result<()> {
    let line = portweave::ipc::exchange(command)?;
    println!("{line}");
    Ok(())
}

// The probe only handles a fixed public marker. No caller-provided path or secret.
pub(crate) const MARKER: &[u8] = b"PortWeave/v1/service-profile-check";
fn check_vault() -> io::Result<&'static str> {
    use portweave::vault::Vault;
    use winreg::{enums::*, RegKey};
    use zeroize::Zeroizing;
    let vault = Vault::service()?;
    let (key, _) = RegKey::predef(HKEY_LOCAL_MACHINE).create_subkey(r"SOFTWARE\PortWeave")?;
    let (id, report) = match key.get_value::<String, _>("ProfileCheckV1") {
        Ok(id) => (
            u128::from_str_radix(&id, 16)
                .map_err(|_| io::ErrorKind::InvalidData)?
                .to_be_bytes(),
            "vault reopened",
        ),
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            let id = vault.store(Zeroizing::new(MARKER.to_vec()))?;
            key.set_value(
                "ProfileCheckV1",
                &format!("{:032x}", u128::from_be_bytes(id)),
            )?;
            (id, "vault initialized")
        }
        Err(e) => return Err(e),
    };
    if vault.load(&id)?.as_slice() != MARKER {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok(report)
}
