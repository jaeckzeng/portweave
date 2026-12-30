use std::{
    ffi::OsString,
    fs::{File, OpenOptions},
    io::{self, Read, Write},
    os::windows::{
        fs::OpenOptionsExt,
        io::{AsRawHandle, FromRawHandle},
    },
    ptr::null_mut,
    sync::mpsc,
    time::{Duration, Instant},
};
use windows_service::{
    define_windows_service,
    service::*,
    service_control_handler::{self, ServiceControlHandlerResult as Reply},
    service_dispatcher,
    service_manager::{ServiceManager, ServiceManagerAccess},
};
use windows_sys::{
    core::w,
    Win32::{
        Foundation::*,
        Security::{
            Authorization::ConvertStringSecurityDescriptorToSecurityDescriptorW,
            SECURITY_ATTRIBUTES,
        },
        Storage::FileSystem::*,
        System::Pipes::*,
    },
};

const NAME: &str = "PortWeave";
const PIPE: &str = r"\\.\pipe\PortWeave.Control.v2";
const FRAME: usize = 65536;
const REQUEST: usize = 4096;
type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;
define_windows_service!(dispatch, service_main);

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
        let mut pipe = create()?;
        let state = crate::proxy::startup()
            .map(str::to_owned)
            .unwrap_or_else(|e| format!("error-{e:?}"));
        let mut manager = crate::proxy::Manager::start();
        let mut ssh = crate::tunnels::Manager::restore();
        let line = format!("PortWeave/1 service=running forwarding={state}");
        handle.set_service_status(report(ServiceState::Running, 0))?;
        let mut session = Session::default();
        while let Err(mpsc::RecvTimeoutError::Timeout) = rx.recv_timeout(Duration::from_millis(25))
        {
            tick(&mut pipe, &mut session, |req| {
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
                    Ok(m) => m.command(req).unwrap_or_else(|e| format!("error {e:?}")),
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

fn create() -> io::Result<File> {
    let mut descriptor = null_mut();
    // SAFETY: the descriptor is owned until CreateNamedPipe returns. Handles are not inherited.
    unsafe {
        if ConvertStringSecurityDescriptorToSecurityDescriptorW(
            w!("D:P(A;;GA;;;SY)(A;;GRGW;;;BA)"),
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
        let name: Vec<_> = PIPE.encode_utf16().chain([0]).collect();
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
                    let answer = if let Some(data) = req.strip_prefix(crate::credential::IMPORT) {
                        crate::credential::store(data)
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
    let manager = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)?;
    let service = manager.open_service(NAME, ServiceAccess::QUERY_STATUS)?;
    if command.len() >= REQUEST {
        return Err("invalid request".into());
    }
    let start = Instant::now();
    let mut file = loop {
        match OpenOptions::new()
            .write(true)
            .read(true)
            .custom_flags(SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION)
            .open(PIPE)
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
    println!("{line}");
    Ok(())
}

// The probe only handles a fixed public marker. No caller-provided path or secret.
fn check_vault() -> io::Result<&'static str> {
    use portweave::vault::Vault;
    use winreg::{enums::*, RegKey};
    use zeroize::Zeroizing;
    const MARKER: &[u8] = b"PortWeave/v1/service-profile-check";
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
