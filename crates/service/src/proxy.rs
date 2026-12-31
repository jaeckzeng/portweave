//! IPv4 rules with explicit listeners. Only the SCM process calls this adapter.
mod group;
use crate::inventory::{Cache, Inventory};
pub(crate) use group::priority;
use portweave_core::{network::Binding, portproxy::*};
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
    port: Entry,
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
        listen: l.parse::<Entry>()?.address(),
        target: if t.contains(':') {
            let addr = t
                .parse::<std::net::SocketAddrV4>()
                .map_err(|_| Failure::Invalid)?;
            if addr.port() == 0
                || addr.ip().is_unspecified()
                || addr.ip().is_multicast()
                || addr.ip().is_broadcast()
            {
                return Err(Failure::Invalid);
            }
            addr.into()
        } else {
            endpoint(port(t)?)
        },
    };
    if r.listen == r.target
        || (r.listen.ip().is_unspecified()
            && r.listen.port() == r.target.port()
            && r.target.ip().is_loopback())
    {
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

fn target_text(r: Rule) -> String {
    if r.target.ip() == Ipv4Addr::LOCALHOST {
        r.target.port().to_string()
    } else {
        r.target.to_string()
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
    deploy(key, desired)
}
fn journal(key: &RegKey) -> R<(u64, Option<Rule>)> {
    let mut revision = 0;
    let old = match value(key, "Deployment")? {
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
    Ok((revision, old))
}
fn deploy(key: RegKey, desired: Option<Rule>) -> R<&'static str> {
    let (revision, old) = journal(&key)?;
    let Some(rule) = old.or(desired) else {
        return Ok("disabled");
    };
    let mut sys = System {
        key,
        port: Entry::new(rule.listen).ok_or(Failure::Invalid)?,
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

pub(crate) fn listeners() -> R<Vec<(SocketAddr, u32)>> {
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
        MappingTable::read()?.select(self.port)
    }
}

// Keep ambiguous records scoped to their port. Never treat malformed or
// unsupported mappings as proof that a listener is free.
#[derive(Default)]
struct MappingTable(BTreeMap<u16, Vec<Option<Rule>>>);
impl MappingTable {
    fn read() -> R<Self> {
        let mut table = Self::default();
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
                let port = p.parse::<u16>().map_err(|_| Failure::Read)?;
                let rule = (family == "v4tov4")
                    .then(|| {
                        let target = String::from_reg_value(&data).ok()?.replace('/', ":");
                        mapping(&format!("{host}:{p} {target}")).ok()
                    })
                    .flatten();
                table.0.entry(port).or_default().push(rule);
            }
        }
        Ok(table)
    }
    fn select(&self, port: Entry) -> R<Vec<Rule>> {
        let addr = port.address();
        let mut result = Vec::new();
        for row in self.0.get(&addr.port()).into_iter().flatten() {
            let rule = row.ok_or(Failure::Conflict)?;
            if overlaps(rule.listen, addr) {
                result.push(rule)
            }
        }
        Ok(result)
    }
}
struct Batch {
    mappings: MappingTable,
    pid: u32,
    sockets: Vec<(SocketAddr, u32)>,
    at: Instant,
}
static OBSERVATIONS: Mutex<Option<Batch>> = Mutex::new(None);
impl Batch {
    fn read() -> R<Self> {
        Ok(Self {
            at: Instant::now(),
            mappings: MappingTable::read()?,
            pid: helper_pid()?,
            sockets: listeners()?,
        })
    }
    fn sample(port: Entry) -> R<Snapshot> {
        let mut data = OBSERVATIONS.lock().map_err(|_| Failure::Read)?;
        if data
            .as_ref()
            .is_none_or(|b| b.at.elapsed() >= Duration::from_millis(850))
        {
            *data = None;
            *data = Some(Self::read()?);
        }
        data.as_ref().ok_or(Failure::Read)?.select(port)
    }
    fn select(&self, port: Entry) -> R<Snapshot> {
        let mut snap = Snapshot {
            mappings: self.mappings.select(port)?,
            ..Default::default()
        };
        for &(addr, owner) in &self.sockets {
            if overlaps(addr, port.address()) {
                snap.listeners.push(addr);
                if owner == self.pid {
                    snap.verified
                        .extend(snap.mappings.iter().filter(|r| r.listen == addr).copied());
                }
            }
        }
        Ok(snap)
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
        .args(["interface", "portproxy", action, "v4tov4"])
        .arg(format!("listenaddress={}", r.listen.ip()))
        .arg(format!("listenport={}", r.listen.port()));
    if action == "add" {
        cmd.arg(format!("connectaddress={}", r.target.ip()))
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
        // Mutation preconditions and confirmation always bypass observation caching.
        Batch::read()?.select(self.port)
    }
    fn apply(&mut self, c: Change) -> R<()> {
        let (verb, r) = match c {
            Change::Remove(r) => ("remove", r),
            Change::Install(r) => ("add", r),
        };
        self.save(&format!("pending {verb} {} {}", self.port, target_text(r)))?;
        let now = self.read()?;
        match c {
            Change::Remove(_) if now.mappings == [r] => (),
            Change::Install(_) if now.mappings.is_empty() && now.listeners.is_empty() => (),
            _ => return Err(Failure::Conflict),
        }
        let result = netsh(c);
        *OBSERVATIONS.lock().map_err(|_| Failure::Read)? = None;
        result?;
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
            Change::Install(r) => self.save(&format!("owned {} {}", self.port, target_text(r))),
        }
    }
}

// One worker per active entry keeps a stalled netsh operation off the IPC loop.
use std::{
    collections::BTreeMap,
    sync::{mpsc, Arc, Mutex},
    time::{SystemTime, UNIX_EPOCH},
};
const ROOT: &str = r"SOFTWARE\PortWeaveRoutes\RulesV1";
struct Worker {
    wifi: Vec<u128>,
    stop: mpsc::Sender<()>,
    thread: thread::JoinHandle<()>,
    state: Arc<Mutex<String>>,
}
impl Worker {
    fn shutdown(self) {
        let _ = self.stop.send(());
        let _ = self.thread.join();
    }
}
pub struct Manager {
    inventory: Inventory,
    workers: BTreeMap<Entry, Worker>,
}
impl Drop for Manager {
    fn drop(&mut self) {
        for w in self.workers.values() {
            let _ = w.stop.send(());
        }
        for w in std::mem::take(&mut self.workers).into_values() {
            w.shutdown()
        }
    }
}
pub(crate) fn labels(guid: u128) -> (String, String) {
    let Some(raw) = root()
        .and_then(|k| value(&k, &format!("Label-{guid:032x}")))
        .ok()
        .flatten()
    else {
        return Default::default();
    };
    let Some((alias, purpose)) = raw.split_once(' ') else {
        return Default::default();
    };
    let word = |field: &str| {
        portweave_core::network::label(field)
            .map(|v| portweave_core::network::hex(v.as_bytes()))
            .unwrap_or_default()
    };
    (word(alias), word(purpose))
}
fn root() -> R<RegKey> {
    RegKey::predef(HKEY_LOCAL_MACHINE)
        .create_subkey(ROOT)
        .map(|x| x.0)
        .map_err(|_| Failure::Journal)
}
fn load(key: &RegKey, port: Entry) -> R<(Rule, bool, Option<Binding>)> {
    let text = value(key, "Config")?.ok_or(Failure::Invalid)?;
    let text = text.strip_suffix(" probe=tcp").unwrap_or(&text);
    let (flag, target) = text.split_once(' ').ok_or(Failure::Invalid)?;
    let enabled = match flag {
        "on" => true,
        "off" => false,
        _ => return Err(Failure::Invalid),
    };
    let (target, binding) = match target.split_once(' ') {
        Some((target, data)) => (target, Some(data.parse().map_err(|_| Failure::Invalid)?)),
        None => (target, None),
    };
    Ok((mapping(&format!("{port} {target}"))?, enabled, binding))
}
fn open(port: Entry) -> R<RegKey> {
    root()?
        .open_subkey_with_flags(port.to_string(), KEY_READ | KEY_SET_VALUE)
        .map_err(|_| Failure::Read)
}
pub(crate) fn check_ssh_entry(addr: SocketAddr) -> R<()> {
    if portweave::vault::service_sid()
        .map_err(|_| Failure::Read)?
        .starts_with("S-1-5-80-")
    {
        return portweave::ipc::routes(&format!("available {addr}"))
            .map(|_| ())
            .map_err(|_| Failure::Conflict);
    }
    let port = Entry::new(addr).ok_or(Failure::Invalid)?;
    for key in root()?.enum_keys() {
        let other = key.map_err(|_| Failure::Read)?.parse::<Entry>()?;
        if overlaps(addr, other.address()) && value(&open(other)?, "Config")?.is_some() {
            return Err(Failure::Conflict);
        }
    }
    if listeners()?.iter().any(|(bound, _)| overlaps(*bound, addr)) {
        return Err(Failure::Conflict);
    }
    let system = System {
        key: root()?,
        port,
        revision: 0,
    };
    if system.mappings()?.iter().any(|m| overlaps(m.listen, addr)) {
        return Err(Failure::Conflict);
    }
    Ok(())
}
fn observe(r: Rule, enabled: bool, periodic: bool) -> R<(String, bool)> {
    let port = Entry::new(r.listen).expect("validated IPv4 listener");
    let key = open(port)?;
    let (revision, old) = journal(&key)?;
    if old.is_some_and(|o| o.listen != r.listen) {
        return Err(Failure::Uncertain);
    }
    let mut sys = System {
        key,
        port,
        revision,
    };
    let snap = if periodic {
        Batch::sample(port)?
    } else {
        sys.read()?
    };
    let observed = snap.mappings.first().copied();
    if snap.mappings.len() > 1 {
        return Err(Failure::Conflict);
    }
    let desired = enabled.then_some(r);
    let external = observed.is_some() && observed != old;
    let ready = !external && snap.verified.contains(&r);
    let state = portweave_core::compare(desired, portweave_core::Observation::Read(observed));
    let target = observed
        .map(|m| m.target.to_string())
        .unwrap_or_else(|| "none".into());
    let needs_repair = external || desired != observed || (enabled && !ready) || old != desired;
    Ok((
        format!(
            "observed={target} config_state={state:?} listener_ready={ready} revision={revision} external={external}"
        ),
        needs_repair,
    ))
}
fn monitor(
    r: Rule,
    configured: bool,
    binding: Option<Binding>,
    cache: Cache,
    rx: mpsc::Receiver<()>,
    state: Arc<Mutex<String>>,
) {
    let port = Entry::new(r.listen).expect("validated IPv4 listener");
    let probing = open(port)
        .and_then(|key| value(&key, "Config"))
        .ok()
        .flatten()
        .is_some_and(|s| s.ends_with(" probe=tcp"));
    let mut probe = group::Probe::default();
    let mut next = Instant::now();
    let mut delay = 1;
    let mut startup = true;
    let mut error = None;
    let mut last = None;
    let network = binding
        .as_ref()
        .map_or_else(|| "-".into(), ToString::to_string);
    loop {
        let eligibility = binding
            .as_ref()
            .filter(|_| configured)
            .map_or(Ok(()), |b| cache.check(b, r.target.ip()));
        let reason = eligibility
            .err()
            .map_or_else(|| "none".into(), |e| format!("{e:?}"));
        let enabled = configured && eligibility.is_ok();
        if last != Some(enabled) {
            startup = true;
            next = Instant::now();
            delay = 1;
            last = Some(enabled);
        }
        let mut before = observe(r, enabled, true);
        if (startup || matches!(before, Ok((_, true)))) && Instant::now() >= next {
            let result = open(port).and_then(|key| {
                if load(&key, port)? != (r, configured, binding.clone()) {
                    return Err(Failure::Conflict);
                }
                if journal(&key)?.1.is_some_and(|o| o.listen != r.listen) {
                    return Err(Failure::Uncertain);
                }
                deploy(key, enabled.then_some(r))
            });
            before = observe(r, enabled, false);
            error = result.err();
            if error.is_none() {
                startup = false;
                delay = 1;
            } else {
                next = Instant::now() + Duration::from_secs(delay);
                delay = (delay * 2).min(60);
            }
        }
        let text = match before {
            Ok((line, needs)) => {
                if line.contains("external=true") {
                    error = Some(Failure::Conflict)
                }
                if !needs && !startup {
                    error = None;
                }
                format!("{line} error={error:?}")
            }
            Err(e) => {
                format!("observed=unknown config_state=Unknown listener_ready=unknown error={e:?}")
            }
        };
        let time = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        let target = r.target;
        let (health, _) = probe.sample(target, enabled && probing);
        let desired = if enabled {
            target.to_string()
        } else {
            "none".into()
        };
        let Ok(mut snapshot) = state.lock() else {
            break;
        };
        *snapshot=format!(
            "configured={target} enabled={configured} binding={network} blocked={reason} desired={desired} {text} probe={probing} target_reachability={health} sampled={time}"
        );
        drop(snapshot);
        if !matches!(
            rx.recv_timeout(Duration::from_secs(1)),
            Err(mpsc::RecvTimeoutError::Timeout)
        ) {
            break;
        }
    }
}
impl Manager {
    pub fn start() -> R<Self> {
        let policy = value(&root()?, "WifiPolicy")?.as_deref() == Some("on");
        let mut manager = Self {
            workers: BTreeMap::new(),
            inventory: Inventory::start(policy).map_err(|_| Failure::Read)?,
        };
        for entry in root()?.enum_keys() {
            let name = entry.map_err(|_| Failure::Read)?;
            let port = name.parse::<Entry>()?;
            if port.to_string() != name
                || manager
                    .workers
                    .keys()
                    .any(|other| overlaps(other.address(), port.address()))
            {
                return Err(Failure::Invalid);
            }
            let key = open(port)?;
            let Some(config) = value(&key, "Config")? else {
                continue;
            };
            if let Some((flag, text)) = config.split_once(" group ") {
                manager.spawn_group(
                    port,
                    flag == "on",
                    text.parse().map_err(|_| Failure::Invalid)?,
                )?;
                continue;
            }
            let (r, enabled, binding) = load(&key, port)?;
            manager.spawn(r, enabled, binding)?;
        }
        Ok(manager)
    }
    fn update_demand(&self, policy: bool) {
        self.inventory.configure(
            policy,
            self.workers
                .values()
                .flat_map(|w| w.wifi.iter().copied())
                .collect(),
        )
    }
    fn spawn(&mut self, r: Rule, enabled: bool, binding: Option<Binding>) -> R<()> {
        let wifi = binding
            .as_ref()
            .filter(|b| enabled && b.wifi)
            .map(|b| b.guid)
            .into_iter()
            .collect();
        let cache = self.inventory.cache.clone();
        let (stop, rx) = mpsc::channel();
        let state = Arc::new(Mutex::new("observed=unknown initializing".into()));
        let output = state.clone();
        let thread = thread::Builder::new()
            .spawn(move || monitor(r, enabled, binding, cache, rx, output))
            .map_err(|_| Failure::Read)?;
        self.workers.insert(
            Entry::new(r.listen).ok_or(Failure::Invalid)?,
            Worker {
                wifi,
                stop,
                thread,
                state,
            },
        );
        self.update_demand(self.inventory.cache.policy());
        Ok(())
    }
    pub fn withdraw(&mut self, retire: bool) -> R<()> {
        for w in self.workers.values() {
            let _ = w.stop.send(());
        }
        for w in std::mem::take(&mut self.workers).into_values() {
            w.shutdown()
        }
        self.update_demand(false);
        let mut result = Ok(());
        for entry in root()?.enum_keys() {
            let port = entry.map_err(|_| Failure::Read)?.parse::<Entry>()?;
            let attempt = (|| {
                let key = open(port)?;
                if let Some(text) = value(&key, "Config")? {
                    if retire {
                        let (_, spec) = text.split_once(' ').ok_or(Failure::Invalid)?;
                        key.set_value("Config", &format!("off {spec}"))
                            .map_err(|_| Failure::Journal)?;
                    }
                    if journal(&key)?.1.is_some_and(|r| r.listen != port.address()) {
                        return Err(Failure::Uncertain);
                    }
                    deploy(key, None)?;
                    if journal(&open(port)?)?.1.is_some() {
                        return Err(Failure::Uncertain);
                    }
                }
                Ok(())
            })();
            if attempt.is_err() {
                result = attempt
            }
        }
        result
    }
    pub fn command(&mut self, request: &str) -> R<String> {
        let parts = request.split_ascii_whitespace().collect::<Vec<_>>();
        if let ["label", guid, alias, purpose] = parts.as_slice() {
            if guid.len() != 32
                || !guid.bytes().all(|b| b.is_ascii_hexdigit())
                || [alias, purpose]
                    .iter()
                    .any(|s| portweave_core::network::label(s).is_none())
            {
                return Err(Failure::Invalid);
            }
            root()?
                .set_value(
                    format!("Label-{}", guid.to_ascii_lowercase()),
                    &format!("{alias} {purpose}"),
                )
                .map_err(|_| Failure::Journal)?;
            return Ok("saved".into());
        }
        if let ["priority", guid, number] = parts.as_slice() {
            if guid.len() != 32 || !guid.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err(Failure::Invalid);
            }
            let v = number.parse::<u32>().map_err(|_| Failure::Invalid)?;
            root()?
                .set_value(
                    format!("Priority-{}", guid.to_ascii_lowercase()),
                    &v.to_string(),
                )
                .map_err(|_| Failure::Journal)?;
            return Ok("saved".into());
        }
        if parts == ["retire"] {
            self.withdraw(true)?;
            return Ok("retired".into());
        }
        if parts == ["interfaces"] {
            return Ok(self.inventory.cache.list());
        }
        if let ["wifi", mode @ ("on" | "off")] = parts.as_slice() {
            root()?
                .set_value("WifiPolicy", mode)
                .map_err(|_| Failure::Journal)?;
            self.update_demand(*mode == "on");
            return Ok("accepted".into());
        }
        if let ["available", address] = parts.as_slice() {
            check_ssh_entry(address.parse().map_err(|_| Failure::Invalid)?)?;
            return Ok("available".into());
        }
        if parts == ["list"] {
            let mut out = String::from("rules");
            for (port, w) in &self.workers {
                let state = if w.thread.is_finished() {
                    "observed=unknown worker_failed".into()
                } else {
                    w.state.lock().map_err(|_| Failure::Read)?.clone()
                };
                out.push_str(&format!("\n{} {state}", port.address()));
            }
            return Ok(out);
        }
        let [op, listen, rest @ ..] = parts.as_slice() else {
            return Err(Failure::Invalid);
        };
        let port = listen.parse::<Entry>()?;
        if self
            .workers
            .keys()
            .any(|k| *k != port && overlaps(k.address(), port.address()))
        {
            return Err(Failure::Conflict);
        }
        let current = match root()?.open_subkey(port.to_string()) {
            Ok(key) => value(&key, "Config")?,
            Err(e) if e.kind() == io::ErrorKind::NotFound => None,
            _ => return Err(Failure::Read),
        };
        if matches!(*op, "restore-rule" | "restore-group") && current.is_some() {
            return Err(Failure::Conflict);
        }
        if *op == "restore-group" {
            return self.group_command(port, "group", rest, None);
        }
        if *op == "group" || current.as_deref().is_some_and(|s| s.contains(" group ")) {
            return self.group_command(port, op, rest, current.as_deref());
        }
        let (rest, probing) = match (*op, rest) {
            ("set" | "associate" | "restore-rule", [args @ .., "probe=tcp"]) => (args, true),
            ("enable" | "disable" | "unbind", _) => (
                rest,
                current.as_ref().is_some_and(|s| s.ends_with(" probe=tcp")),
            ),
            _ => (rest, false),
        };
        let (r, enabled, binding) = match (*op, rest) {
            ("restore-rule", [target, raw]) => {
                if crate::tunnels::reserves(port.address()).map_err(|_| Failure::Read)? {
                    return Err(Failure::Conflict);
                }
                let binding = if *raw == "-" {
                    None
                } else {
                    let b = raw.parse::<Binding>().map_err(|_| Failure::Invalid)?;
                    if !self.inventory.cache.validate(&b) {
                        return Err(Failure::Invalid);
                    }
                    Some(b)
                };
                (mapping(&format!("{port} {target}"))?, false, binding)
            }
            ("set", [target]) => {
                let old = match root()?.open_subkey(port.to_string()) {
                    Ok(key) if value(&key, "Config")?.is_some() => load(&key, port)?.2,
                    Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(Failure::Read),
                    _ => None,
                };
                (mapping(&format!("{port} {target}"))?, true, old)
            }
            ("associate", [target, data]) => {
                let binding: Binding = data.parse().map_err(|_| Failure::Invalid)?;
                if binding.expected.is_some_and(|p| !p.address.is_ipv4())
                    || !self.inventory.cache.validate(&binding)
                {
                    return Err(Failure::Invalid);
                }
                (mapping(&format!("{port} {target}"))?, true, Some(binding))
            }
            ("unbind", []) => {
                let (r, on, _) = load(&open(port)?, port)?;
                if on {
                    return Err(Failure::Conflict);
                }
                (r, false, None)
            }
            ("enable" | "disable" | "remove", []) => {
                let (r, on, binding) = load(&open(port)?, port)?;
                if *op == "remove" {
                    if on || observe(r, false, false)?.1 {
                        return Err(Failure::Conflict);
                    }
                    if let Some(worker) = self.workers.remove(&port) {
                        worker.shutdown()
                    }
                    let key = open(port)?;
                    if journal(&key)?.1.is_some() {
                        return Err(Failure::Uncertain);
                    }
                    root()?
                        .delete_subkey(port.to_string())
                        .map_err(|_| Failure::Journal)?;
                    return Ok("removed".into());
                }
                (r, *op == "enable", binding)
            }
            _ => return Err(Failure::Invalid),
        };
        if enabled && crate::tunnels::reserves(r.listen).map_err(|_| Failure::Read)? {
            return Err(Failure::Conflict);
        }
        let (key, _) = root()?
            .create_subkey(port.to_string())
            .map_err(|_| Failure::Journal)?;
        let (_, old) = journal(&key)?;
        if old.is_some_and(|o| o.listen != r.listen) {
            return Err(Failure::Uncertain);
        }
        if enabled {
            let mut sys = System {
                key: open(port)?,
                port,
                revision: 0,
            };
            let snapshot = sys.read()?;
            if snapshot.mappings.iter().any(|m| Some(*m) != old)
                || (snapshot.mappings.is_empty()
                    && snapshot.listeners.iter().any(|s| overlaps(*s, r.listen)))
            {
                return Err(Failure::Conflict);
            }
        }
        if let Some(worker) = self.workers.remove(&port) {
            worker.shutdown()
        }
        let suffix = binding
            .as_ref()
            .map_or_else(String::new, |v| format!(" {v}"));
        let suffix = if probing {
            format!("{suffix} probe=tcp")
        } else {
            suffix
        };
        key.set_value(
            "Config",
            &format!(
                "{} {}{suffix}",
                if enabled { "on" } else { "off" },
                r.target
            ),
        )
        .map_err(|_| Failure::Journal)?;
        self.spawn(r, enabled, binding)?;
        Ok("accepted".into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn batch_filters_by_listener_and_verifies_identity() {
        let rule = mapping("8822 192.0.2.1:80").unwrap();
        let mut batch = Batch {
            mappings: MappingTable::default(),
            pid: 9,
            sockets: vec![(rule.listen, 7)],
            at: Instant::now(),
        };
        batch.mappings.0.insert(8822, vec![Some(rule)]);
        batch.mappings.0.insert(8823, vec![None]);
        let entry = Entry::new(rule.listen).unwrap();
        assert!(batch.select(entry).unwrap().verified.is_empty());
        batch.pid = 7;
        assert!(batch.select(entry).unwrap().verified.contains(&rule));
        assert!(batch.select("8823".parse().unwrap()).is_err());
        assert!(batch
            .select("8824".parse().unwrap())
            .unwrap()
            .mappings
            .is_empty());
    }
    #[test]
    fn distinct_numeric_ports() {
        for input in [
            "0 80",
            "80 80",
            "80 65536",
            "80 -1",
            "0.0.0.0:80 80",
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
