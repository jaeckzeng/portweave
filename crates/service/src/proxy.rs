//! Opt-in single loopback rule. Only the SCM process calls this adapter.
use portweave_core::portproxy::*;
use std::{
    io,
    net::{Ipv4Addr, SocketAddr},
    process::{Command, Stdio},
    thread,
    time::{Duration, Instant},
};
use windows_service::{
    service::ServiceAccess,
    service_manager::{ServiceManager, ServiceManagerAccess},
};
use windows_sys::Win32::{
    NetworkManagement::IpHelper::*,
    System::{Registry::RegFlushKey, SystemInformation::GetSystemDirectoryW},
};
use winreg::{enums::*, types::FromRegValue, RegKey};

type R<T> = Result<T, Failure>;
struct System {
    key: RegKey,
    port: u16,
    revision: u64,
}

fn endpoint(port: u16) -> SocketAddr {
    (Ipv4Addr::LOCALHOST, port).into()
}
fn mapping(text: &str) -> R<Rule> {
    let (l, t) = text.split_once(' ').ok_or(Failure::Invalid)?;
    let port = |s: &str| {
        s.parse::<u16>()
            .ok()
            .filter(|v| *v > 0)
            .ok_or(Failure::Invalid)
    };
    let r = Rule {
        listen: endpoint(port(l)?),
        target: endpoint(port(t)?),
    };
    if r.listen == r.target {
        return Err(Failure::Invalid);
    }
    Ok(r)
}
fn value(key: &RegKey, name: &str) -> R<Option<String>> {
    match key.get_value(name) {
        Ok(s) => Ok(Some(s)),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        _ => Err(Failure::Read),
    }
}

pub fn startup() -> R<&'static str> {
    let key = RegKey::predef(HKEY_LOCAL_MACHINE)
        .open_subkey_with_flags(
            r"SYSTEM\CurrentControlSet\Services\PortWeave",
            KEY_READ | KEY_SET_VALUE,
        )
        .map_err(|_| Failure::Read)?;
    let Some(config) = value(&key, "Desired")? else {
        return Ok("unavailable");
    };
    let desired = if config == "off" {
        None
    } else {
        Some(mapping(&config)?)
    };
    let mut revision = 0;
    let old = match value(&key, "Deployment")? {
        None => None,
        Some(record) => {
            let (seq, state) = record.split_once(' ').ok_or(Failure::Uncertain)?;
            revision = seq.parse().map_err(|_| Failure::Uncertain)?;
            if state == "empty" {
                None
            } else {
                let pair = state.strip_prefix("owned ").ok_or(Failure::Uncertain)?;
                Some(mapping(pair).map_err(|_| Failure::Uncertain)?)
            }
        }
    };
    let Some(rule) = old.or(desired) else {
        return Ok("disabled");
    };
    let mut sys = System {
        key,
        port: rule.listen.port(),
        revision,
    };
    let previous = old.map_or(Ownership::Untracked, Ownership::Confirmed);
    rebuild(&mut sys, rule.listen, previous, desired)?;
    // Retire a vanished mapping too, so later external additions aren't claimed.
    if desired.is_none() && old.is_some() && sys.revision == revision {
        sys.save("empty")?;
    }
    Ok(if desired.is_some() {
        "installed"
    } else {
        "disabled"
    })
}

fn listeners() -> R<Vec<(SocketAddr, u32)>> {
    // IPv4 OWNER_PID rows contain six DWORDs following a count DWORD.
    let mut buf = vec![0u32; 16384];
    for _ in 0..3 {
        let mut size = (buf.len() * 4) as u32;
        // SAFETY: DWORD-aligned writable buffer with the specified byte capacity.
        let code = unsafe {
            GetExtendedTcpTable(
                buf.as_mut_ptr().cast(),
                &mut size,
                0,
                2,
                TCP_TABLE_OWNER_PID_LISTENER,
                0,
            )
        };
        if code == 122 && size < 16 * 1024 * 1024 {
            buf.resize(size as usize / 4 + 32, 0);
            continue;
        }
        let n = buf[0] as usize;
        if code != 0 || n > (buf.len() - 1) / 6 {
            return Err(Failure::Read);
        }
        return Ok(buf[1..]
            .as_chunks::<6>()
            .0
            .iter()
            .take(n)
            .map(|row| {
                let ip = Ipv4Addr::from(row[1].to_ne_bytes());
                ((ip, u16::from_be(row[2] as u16)).into(), row[5])
            })
            .collect());
    }
    Err(Failure::Read)
}

fn helper_pid() -> R<u32> {
    ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)
        .and_then(|m| m.open_service("iphlpsvc", ServiceAccess::QUERY_STATUS))
        .and_then(|s| s.query_status())
        .map_err(|_| Failure::Read)?
        .process_id
        .filter(|p| *p != 0)
        .ok_or(Failure::Read)
}

impl System {
    fn save(&mut self, state: &str) -> R<()> {
        self.revision = self.revision.checked_add(1).ok_or(Failure::Journal)?;
        self.key
            .set_value("Deployment", &format!("{} {state}", self.revision))
            .map_err(|_| Failure::Journal)?;
        // SAFETY: key is open throughout the flush.
        if unsafe { RegFlushKey(self.key.raw_handle().cast()) } != 0 {
            return Err(Failure::Journal);
        }
        Ok(())
    }
    fn mappings(&self) -> R<Vec<Rule>> {
        let mut result = vec![];
        for family in ["v4tov4", "v4tov6", "v6tov4", "v6tov6"] {
            let path = format!(r"SYSTEM\CurrentControlSet\Services\PortProxy\{family}\tcp");
            let key = match RegKey::predef(HKEY_LOCAL_MACHINE).open_subkey(path) {
                Ok(k) => k,
                Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
                _ => return Err(Failure::Read),
            };
            for pair in key.enum_values() {
                let (name, data) = pair.map_err(|_| Failure::Read)?;
                let (host, p) = name.rsplit_once('/').ok_or(Failure::Read)?;
                if p.parse::<u16>().map_err(|_| Failure::Read)? != self.port {
                    continue;
                }
                if family != "v4tov4" || host != "127.0.0.1" {
                    return Err(Failure::Conflict);
                }
                let target = String::from_reg_value(&data).map_err(|_| Failure::Read)?;
                let port = target.strip_prefix("127.0.0.1/").ok_or(Failure::Conflict)?;
                result.push(mapping(&format!("{p} {port}")).map_err(|_| Failure::Conflict)?);
            }
        }
        Ok(result)
    }
}

fn netsh(change: Change) -> R<()> {
    let (action, r, error) = match change {
        Change::Remove(r) => ("delete", r, Failure::Delete),
        Change::Install(r) => ("add", r, Failure::Add),
    };
    let mut dir = [0u16; 512];
    // SAFETY: capacity is supplied in UTF-16 units.
    let n = unsafe { GetSystemDirectoryW(dir.as_mut_ptr(), 512) } as usize;
    if n == 0 || n >= dir.len() {
        return Err(Failure::Invalid);
    }
    let root = String::from_utf16(&dir[..n]).map_err(|_| Failure::Invalid)?;
    let mut cmd = Command::new(format!(r"{root}\netsh.exe"));
    cmd.current_dir(root)
        .args([
            "interface",
            "portproxy",
            action,
            "v4tov4",
            "listenaddress=127.0.0.1",
        ])
        .arg(format!("listenport={}", r.listen.port()));
    if action == "add" {
        cmd.arg("connectaddress=127.0.0.1")
            .arg(format!("connectport={}", r.target.port()));
    }
    let mut child = cmd
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|_| Failure::Journal)?;
    let start = Instant::now();
    loop {
        match child.try_wait() {
            Ok(Some(status)) => return if status.success() { Ok(()) } else { Err(error) },
            Ok(None) if start.elapsed() < Duration::from_secs(4) => {
                thread::sleep(Duration::from_millis(40))
            }
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(error);
            }
        }
    }
}

impl Backend for System {
    fn read(&mut self) -> R<Snapshot> {
        let mappings = self.mappings()?;
        let pid = helper_pid()?;
        let mut snap = Snapshot {
            mappings,
            ..Default::default()
        };
        for (addr, owner) in listeners()? {
            if addr.port() != self.port {
                continue;
            }
            snap.listeners.push(addr);
            if owner == pid {
                snap.verified
                    .extend(snap.mappings.iter().filter(|r| r.listen == addr).copied());
            }
        }
        Ok(snap)
    }
    fn apply(&mut self, c: Change) -> R<()> {
        let (verb, r) = match c {
            Change::Remove(r) => ("remove", r),
            Change::Install(r) => ("add", r),
        };
        self.save(&format!("pending {verb} {} {}", self.port, r.target.port()))?;
        let now = self.read()?;
        match c {
            Change::Remove(_) if now.mappings == [r] => (),
            Change::Install(_) if now.mappings.is_empty() && now.listeners.is_empty() => (),
            _ => return Err(Failure::Conflict),
        }
        netsh(c)?;
        for _ in 0..25 {
            let s = self.read()?;
            match c {
                Change::Remove(_) if s.mappings.is_empty() && s.listeners.is_empty() => break,
                Change::Install(_) if s.verified.contains(&r) => break,
                _ => thread::sleep(Duration::from_millis(100)),
            }
        }
        Ok(())
    }
    fn confirm(&mut self, c: Change) -> R<()> {
        match c {
            Change::Remove(_) => self.save("empty"),
            Change::Install(r) => self.save(&format!("owned {} {}", self.port, r.target.port())),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn loopback_only_distinct_numeric_ports() {
        for input in [
            "0 80",
            "80 80",
            "80 65536",
            "80 -1",
            "127.0.0.1:80 21",
            "80 81 extra",
            "80 81&whoami",
            "80 82\n",
        ] {
            assert_eq!(mapping(input), Err(Failure::Invalid));
        }
        let r = mapping("8080 80").unwrap();
        assert_eq!(r.listen, endpoint(8080));
        assert_eq!(r.target, endpoint(80));
    }
    #[test]
    fn tcp_table_observes_current_process() {
        let listener = std::net::TcpListener::bind(endpoint(0)).unwrap();
        assert!(listeners()
            .unwrap()
            .contains(&(listener.local_addr().unwrap(), std::process::id())));
    }
}
