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
const PIPE: &str = r"\\.\pipe\PortWeave.Status.v1";
const FRAME: usize = 96;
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
        let mut frame = [0u8; FRAME];
        let line = format!("PortWeave/1 service=running forwarding={state}");
        frame[..line.len()].copy_from_slice(line.as_bytes());
        handle.set_service_status(report(ServiceState::Running, 0))?;
        let mut sent = None;
        while let Err(mpsc::RecvTimeoutError::Timeout) = rx.recv_timeout(Duration::from_millis(25))
        {
            tick(&mut pipe, &mut sent, &frame)?;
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
            w!("D:P(A;;GA;;;SY)(A;;GR;;;BA)"),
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
            PIPE_ACCESS_OUTBOUND | FILE_FLAG_FIRST_PIPE_INSTANCE,
            PIPE_NOWAIT | PIPE_REJECT_REMOTE_CLIENTS,
            1,
            512,
            0,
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

fn tick(pipe: &mut File, sent: &mut Option<Instant>, frame: &[u8]) -> io::Result<()> {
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
        ERROR_PIPE_CONNECTED if sent.is_none() => match pipe.write_all(frame) {
            Ok(()) => {
                *sent = Some(Instant::now());
                return Ok(());
            }
            Err(e) if e.kind() == io::ErrorKind::BrokenPipe => (),
            Err(e) => return Err(e),
        },
        ERROR_PIPE_CONNECTED if sent.is_some_and(|t| t.elapsed() < Duration::from_secs(2)) => {
            return Ok(())
        }
        ERROR_PIPE_CONNECTED | ERROR_NO_DATA | ERROR_BROKEN_PIPE => (),
        other => return Err(io::Error::from_raw_os_error(other as i32)),
    }
    unsafe { DisconnectNamedPipe(raw) };
    *sent = None;
    Ok(())
}

pub fn status() -> Result<()> {
    let manager = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)?;
    let service = manager.open_service(NAME, ServiceAccess::QUERY_STATUS)?;
    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION)
        .open(PIPE)?;
    let mut pid = 0;
    // SAFETY: file and output storage remain live during the call.
    if unsafe { GetNamedPipeServerProcessId(file.as_raw_handle(), &mut pid) } == 0 {
        return Err(io::Error::last_os_error().into());
    }
    let state = service.query_status()?;
    if state.current_state != ServiceState::Running || state.process_id != Some(pid) {
        return Err("unexpected pipe server".into());
    }
    let mut bytes = vec![0; FRAME];
    file.read_exact(&mut bytes)?;
    let line = std::str::from_utf8(&bytes)?.trim_end_matches(char::from(0));
    if !line.starts_with("PortWeave/1 service=running forwarding=")
        || line.chars().any(char::is_control)
    {
        return Err("unexpected status frame".into());
    }
    println!("{line}");
    Ok(())
}
