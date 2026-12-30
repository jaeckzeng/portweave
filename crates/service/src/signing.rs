//! Private, single-process SSH agent transport. Bind before starting ssh.exe.
use crate::vault::{random_id, service_sid};
use portweave_core::agent::{Agent, MAX_FRAME};
use std::{
    fs::File,
    io::{self, Read, Write},
    os::windows::io::{AsRawHandle, FromRawHandle},
    process::{Child, Command},
    ptr::null_mut,
    thread,
    time::{Duration, Instant},
};
use windows_sys::Win32::{
    Foundation::*,
    Security::{
        Authorization::ConvertStringSecurityDescriptorToSecurityDescriptorW, SECURITY_ATTRIBUTES,
    },
    Storage::FileSystem::*,
    System::Pipes::*,
};

pub struct PrivatePipe {
    file: File,
    path: String,
}
impl PrivatePipe {
    pub fn new() -> io::Result<Self> {
        let path = format!(
            r"\\.\pipe\PortWeave.Key.{:032x}",
            u128::from_be_bytes(random_id()?)
        );
        let name: Vec<_> = path.encode_utf16().chain([0]).collect();
        let policy: Vec<_> = format!("D:P(A;;GA;;;{})\0", service_sid()?)
            .encode_utf16()
            .collect();
        // SAFETY: descriptor lives through pipe creation. The local file exclusively owns the resulting handle.
        let file = unsafe {
            let mut descriptor = null_mut();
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
            let raw = CreateNamedPipeW(
                name.as_ptr(),
                PIPE_ACCESS_DUPLEX | FILE_FLAG_FIRST_PIPE_INSTANCE,
                PIPE_NOWAIT | PIPE_REJECT_REMOTE_CLIENTS,
                1,
                4096,
                MAX_FRAME as u32 + 4,
                0,
                &attrs,
            );
            let error = io::Error::last_os_error();
            LocalFree(descriptor);
            if raw == INVALID_HANDLE_VALUE {
                return Err(error);
            }
            File::from_raw_handle(raw)
        };
        Ok(Self { file, path })
    }
    pub fn configure(&self, cmd: &mut Command) {
        cmd.env("SSH_AUTH_SOCK", &self.path)
            .env_remove("SSH_AGENT_PID")
            .env_remove("SSH_ASKPASS")
            .env("SSH_ASKPASS_REQUIRE", "never");
    }
    pub fn serve(self, child: &mut Child, agent: Agent, timeout: Duration) -> io::Result<()> {
        self.serve_until(child, agent, timeout, || false)
    }
    pub fn serve_until(
        mut self,
        child: &mut Child,
        mut agent: Agent,
        timeout: Duration,
        cancelled: impl Fn() -> bool,
    ) -> io::Result<()> {
        let raw = self.file.as_raw_handle();
        let start = Instant::now();
        let mut connected = false;
        let mut size = None;
        while start.elapsed() < timeout && !cancelled() {
            if child.try_wait()?.is_some() {
                return Err(io::Error::other("SSH exited before signing"));
            }
            thread::sleep(Duration::from_millis(10));
            if !connected {
                // SAFETY: file is live and in synchronous nonwaiting mode.
                if unsafe { ConnectNamedPipe(raw, null_mut()) } == 0 {
                    match unsafe { GetLastError() } {
                        ERROR_PIPE_LISTENING => continue,
                        ERROR_PIPE_CONNECTED => (),
                        other => return Err(io::Error::from_raw_os_error(other as i32)),
                    }
                }
                let mut pid = 0;
                if unsafe { GetNamedPipeClientProcessId(raw, &mut pid) } == 0 || pid != child.id() {
                    return Err(io::ErrorKind::PermissionDenied.into());
                }
                connected = true;
            }
            let mut available = 0;
            // SAFETY: only the byte count is requested; the file remains live.
            if unsafe { PeekNamedPipe(raw, null_mut(), 0, null_mut(), &mut available, null_mut()) }
                == 0
            {
                return Err(io::Error::last_os_error());
            }
            if size.is_none() {
                if available < 4 {
                    continue;
                }
                let mut bytes = [0; 4];
                self.file.read_exact(&mut bytes)?;
                let n = u32::from_be_bytes(bytes);
                if n == 0 || n as usize > MAX_FRAME {
                    return Err(io::ErrorKind::InvalidData.into());
                }
                size = Some(n);
                available -= 4;
            }
            let n = size.unwrap();
            if available < n {
                continue;
            }
            let mut payload = vec![0; n as usize];
            self.file.read_exact(&mut payload)?;
            let answer = agent.reply(&payload);
            let mut frame = (answer.len() as u32).to_be_bytes().to_vec();
            frame.extend_from_slice(&answer);
            self.file.write_all(&frame)?;
            if answer[0] == 14 {
                // Keep the response available until ssh.exe has read it and closed its end.
                while start.elapsed() < timeout && !cancelled() {
                    if unsafe {
                        PeekNamedPipe(raw, null_mut(), 0, null_mut(), &mut available, null_mut())
                    } == 0
                    {
                        return match unsafe { GetLastError() } {
                            ERROR_BROKEN_PIPE | ERROR_NO_DATA => Ok(()),
                            code => Err(io::Error::from_raw_os_error(code as i32)),
                        };
                    }
                    thread::sleep(Duration::from_millis(15));
                }
                return Err(io::ErrorKind::TimedOut.into());
            }
            if answer[0] == 5 {
                return Err(io::ErrorKind::PermissionDenied.into());
            }
            size = None;
        }
        Err(io::ErrorKind::TimedOut.into())
    }
}
