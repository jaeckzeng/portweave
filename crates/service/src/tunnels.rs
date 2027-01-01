//! SSH profiles, durable rules and independent reconnect supervisors.
use crate::{
    client::{self, Client},
    credential, proxy,
};
use portweave::{process::ManagedChild, signing::PrivatePipe, vault::HostDirectory};
use portweave_core::{
    agent::Agent,
    ssh::{Direction, Tunnel},
};
use ssh_key::{HashAlg, PublicKey};
use std::{
    collections::BTreeMap,
    io,
    net::SocketAddr,
    process::Stdio,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex,
    },
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};
use winreg::{enums::HKEY_LOCAL_MACHINE, RegKey};

type Result<T> = std::result::Result<T, &'static str>;
pub(crate) fn root(group: &str) -> Result<RegKey> {
    RegKey::predef(HKEY_LOCAL_MACHINE)
        .create_subkey(format!(r"SOFTWARE\PortWeave\SshV1\{group}"))
        .map(|p| p.0)
        .map_err(|_| "configuration unavailable")
}
fn id(s: &str) -> Result<&str> {
    if s.is_empty()
        || s.len() > 48
        || !s
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"_-.".contains(&b))
    {
        return Err("invalid identifier");
    }
    Ok(s)
}
pub(crate) fn entries(group: &str) -> Result<BTreeMap<String, String>> {
    root(group)?
        .enum_values()
        .map(|pair| {
            let (name, data) = pair.map_err(|_| "configuration read failed")?;
            let text = <String as winreg::types::FromRegValue>::from_reg_value(&data)
                .map_err(|_| "invalid record")?;
            Ok((id(&name)?.to_string(), text))
        })
        .collect()
}
pub(crate) fn insert(group: &str, name: &str, text: &str) -> Result<()> {
    let key = root(group)?;
    match key.get_raw_value(id(name)?) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            key.set_value(name, &text).map_err(|_| "save failed")
        }
        _ => Err("record exists or cannot be read"),
    }
}
#[derive(Clone)]
struct Profile {
    server: String,
    port: u16,
    user: String,
    credential: String,
    host: PublicKey,
}
impl Profile {
    fn parse(text: &str) -> Result<Self> {
        let args = text.split_ascii_whitespace().collect::<Vec<_>>();
        let [host, port, user, key, algorithm, blob] = args.as_slice() else {
            return Err("expected HOST PORT USER CREDENTIAL KEYTYPE HOSTKEY");
        };
        let pin = PublicKey::from_openssh(&format!("{algorithm} {blob}"))
            .map_err(|_| "invalid host key")?;
        let profile = Self {
            server: host.to_ascii_lowercase(),
            port: port.parse().map_err(|_| "invalid server port")?,
            user: user.to_string(),
            credential: key.to_string(),
            host: pin,
        };
        profile
            .sample()
            .authentication_only()
            .map_err(|_| "invalid host or user")?;
        Ok(profile)
    }
    fn sample(&self) -> Tunnel<'_> {
        Tunnel {
            server: &self.server,
            port: self.port,
            user: &self.user,
            direction: Direction::Local,
            listener: ([127, 0, 0, 1], 1).into(),
            target: ([127, 0, 0, 1], 2).into(),
        }
    }
    fn identity(&self) -> String {
        if self.port == 22 {
            self.server.clone()
        } else {
            format!("[{}]:{}", self.server, self.port)
        }
    }
    fn fingerprint(&self) -> String {
        self.host.fingerprint(HashAlg::Sha256).to_string()
    }
}
#[derive(Clone)]
struct Rule {
    profile: String,
    direction: Direction,
    listen: SocketAddr,
    target: SocketAddr,
}
impl Rule {
    fn parse(text: &str) -> Result<Self> {
        let parts = text.split_ascii_whitespace().collect::<Vec<_>>();
        let [profile, direction, listen, target] = parts.as_slice() else {
            return Err("expected PROFILE L|R LISTEN TARGET");
        };
        let direction = match *direction {
            "L" => Direction::Local,
            "R" => Direction::Remote,
            _ => return Err("invalid direction"),
        };
        let rule = Self {
            profile: id(profile)?.into(),
            direction,
            listen: listen.parse().map_err(|_| "invalid listener")?,
            target: target.parse().map_err(|_| "invalid target")?,
        };
        if !rule.listen.is_ipv4() {
            return Err("IPv4 listener required");
        }
        Ok(rule)
    }
    fn tunnel<'a>(&self, p: &'a Profile) -> Tunnel<'a> {
        Tunnel {
            server: &p.server,
            port: p.port,
            user: &p.user,
            direction: self.direction,
            listener: self.listen,
            target: self.target,
        }
    }
}
fn profile(name: &str) -> Result<Profile> {
    let text: String = root("Profiles")?
        .get_value(id(name)?)
        .map_err(|_| "profile unavailable")?;
    Profile::parse(&text)
}

pub(crate) fn reserves(addr: SocketAddr) -> Result<bool> {
    for record in entries("Rules")?.values() {
        let (_, spec) = record.split_once(' ').ok_or("bad rule")?;
        let rule = Rule::parse(spec)?;
        if rule.direction == Direction::Local
            && portweave_core::portproxy::overlaps(addr, rule.listen)
        {
            return Ok(true);
        }
    }
    Ok(false)
}

fn available(rule: &Rule) -> Result<()> {
    if rule.direction == Direction::Local {
        proxy::check_ssh_entry(rule.listen)
            .map_err(|_| "local listener conflict or unavailable")?;
    }
    Ok(())
}

fn references(key: &str) -> Result<Vec<String>> {
    let mut names = Vec::new();
    for (name, data) in entries("Profiles")? {
        if Profile::parse(&data)?.credential.eq_ignore_ascii_case(key) {
            names.push(name)
        }
    }
    Ok(names)
}
fn dependents(name: &str) -> Result<Vec<String>> {
    let mut rules = Vec::new();
    for (rule, data) in entries("Rules")? {
        let (_, spec) = data.split_once(' ').ok_or("invalid rule")?;
        if Rule::parse(spec)?.profile == id(name)? {
            rules.push(rule)
        }
    }
    Ok(rules)
}

struct Control {
    cancel: AtomicBool,
    state: Mutex<String>,
}
impl Control {
    fn update(&self, text: String) {
        *self.state.lock().unwrap() = text
    }
    fn stopped(&self) -> bool {
        self.cancel.load(Ordering::Acquire)
    }
}
struct Worker {
    control: Arc<Control>,
    handle: Option<JoinHandle<()>>,
}
impl Worker {
    fn stop(&self) {
        self.control.cancel.store(true, Ordering::Release);
        if let Some(h) = &self.handle {
            h.thread().unpark()
        }
    }
}
impl Drop for Worker {
    fn drop(&mut self) {
        self.stop();
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}
fn attempt(rule: Option<&Rule>, p: &Profile, control: &Control) -> Result<()> {
    if let Some(r) = rule {
        available(r)?;
    }
    let src = client::source().map_err(|_| "client-selection")?;
    let exe = Client::resolve(&src).map_err(|_| "client-unavailable-or-untrusted")?;
    let (_, key) = credential::load(&p.credential).map_err(|e| {
        if e.to_string() == "credential-locked" {
            "credential-locked"
        } else {
            "credential-decryption"
        }
    })?;
    let agent = Agent::new(key, p.host.clone(), p.user.clone()).map_err(|_| "invalid-identity")?;
    let pin = format!(
        "{} {}",
        p.identity(),
        p.host.to_openssh().map_err(|_| "host-key")?
    );
    let directory = HostDirectory::create(&pin).map_err(|_| "protected-directory")?;
    let pipe = PrivatePipe::new().map_err(|_| "private-agent")?;
    let mut cmd = exe.command().map_err(|_| "client-path")?;
    let args = match rule {
        Some(r) => r.tunnel(p).arguments(),
        None => p.sample().authentication_only(),
    };
    cmd.args(args.map_err(|_| "arguments")?)
        .current_dir(directory.path())
        .stdout(Stdio::null())
        .stderr(Stdio::piped());
    pipe.configure(&mut cmd);
    if control.stopped() {
        return Ok(());
    }
    let mut ssh = ManagedChild::spawn(&mut cmd).map_err(|_| "spawn")?;
    let mut stderr = ssh.child().stderr.take().ok_or("diagnostic-pipe")?;
    let reason = Arc::new(Mutex::new("disconnected"));
    let classify = reason.clone();
    let authenticated = Arc::new(AtomicBool::new(false));
    let confirmed = authenticated.clone();
    let reader = thread::spawn(move || {
        let mut public_key = false;
        use std::io::{BufRead, BufReader};
        for line in BufReader::new(&mut stderr)
            .lines()
            .map_while(std::result::Result::ok)
        {
            if line.starts_with("Authenticated to ") && line.ends_with("using \"publickey\".") {
                public_key = true;
            }
            if public_key && line.starts_with("debug1: Entering interactive session.") {
                confirmed.store(true, Ordering::Release);
            }
            let why = if line.contains("Host key verification failed")
                || line.contains("HOST IDENTIFICATION HAS CHANGED")
            {
                "host-key-rejected"
            } else if line.contains("Permission denied") {
                "authentication-rejected"
            } else if line.contains("forwarding failed")
                || line.contains("cannot listen")
                || line.contains("Could not request")
            {
                "forwarding-rejected"
            } else if line.contains("Connection refused")
                || line.contains("timed out")
                || line.contains("Could not resolve")
            {
                "server-unreachable"
            } else {
                continue;
            };
            *classify.lock().unwrap() = why;
        }
    });
    let result = pipe.serve_until(ssh.child(), agent, Duration::from_secs(15), || {
        control.stopped()
    });
    if control.stopped() {
        return Ok(());
    }
    if result.is_err() {
        drop(ssh);
        let _ = reader.join();
        let why = *reason.lock().unwrap();
        return Err(if why == "disconnected" {
            "agent-or-handshake"
        } else {
            why
        });
    }
    let deadline = Instant::now() + Duration::from_secs(5);
    while !control.stopped() {
        if ssh
            .child()
            .try_wait()
            .map_err(|_| "process-query")?
            .is_some()
        {
            let _ = reader.join();
            return Err(*reason.lock().unwrap());
        }
        let Some(rule) = rule else {
            if authenticated.load(Ordering::Acquire) {
                return Ok(());
            }
            if Instant::now() >= deadline {
                return Err("authentication-unconfirmed");
            }
            thread::park_timeout(Duration::from_millis(50));
            continue;
        };
        let pid = ssh.child().id();
        let ready = match rule.direction {
            Direction::Remote => "unknown",
            Direction::Local => match proxy::listeners() {
                Ok(rows) if rows.contains(&(rule.listen, pid)) => "true",
                Ok(_) => "false",
                Err(_) => "unknown",
            },
        };
        control.update(format!(
            "client={src} pid={pid} signed=true listener_ready={ready} target_reachability=unknown"
        ));
        thread::park_timeout(Duration::from_secs(1));
    }
    Ok(())
}
fn spawn(rule: Rule, p: Profile) -> Result<Worker> {
    let control = Arc::new(Control {
        cancel: AtomicBool::new(false),
        state: Mutex::new("starting".into()),
    });
    let shared = control.clone();
    let handle = thread::Builder::new()
        .spawn(move || {
            let mut delay = 1;
            while !shared.stopped() {
                let since = Instant::now();
                shared.update("connecting listener_ready=unknown".into());
                match attempt(Some(&rule), &p, &shared) {
                    Ok(()) => break,
                    Err(reason) => {
                        if shared.stopped() {
                            break;
                        }
                        if since.elapsed() >= Duration::from_secs(30) {
                            delay = 1;
                        }
                        shared.update(format!(
                            "error={reason} listener_ready=unknown retry_seconds={delay}"
                        ));
                        thread::park_timeout(Duration::from_secs(delay));
                        delay = (delay * 2).min(60)
                    }
                }
            }
        })
        .map_err(|_| "worker-start")?;
    Ok(Worker {
        control,
        handle: Some(handle),
    })
}
#[derive(Default)]
pub struct Manager {
    workers: BTreeMap<String, Worker>,
    failures: BTreeMap<String, &'static str>,
    load_error: bool,
    probe: Option<(String, Worker)>,
}
impl Drop for Manager {
    fn drop(&mut self) {
        for w in self.workers.values() {
            w.stop()
        }
    }
}
impl Manager {
    pub fn restore() -> Self {
        let mut m = Self::default();
        match entries("Rules") {
            Ok(rows) => {
                for (name, text) in rows {
                    if let Some(spec) = text.strip_prefix("on ") {
                        if let Err(e) = m.launch(&name, spec) {
                            m.failures.insert(name, e);
                        }
                    }
                }
            }
            Err(_) => m.load_error = true,
        }
        m
    }
    fn launch(&mut self, name: &str, text: &str) -> Result<()> {
        let rule = Rule::parse(text)?;
        let p = profile(&rule.profile)?;
        rule.tunnel(&p)
            .arguments()
            .map_err(|_| "invalid arguments")?;
        self.workers.insert(name.to_string(), spawn(rule, p)?);
        self.failures.remove(name);
        Ok(())
    }
    fn list(&self) -> Result<String> {
        if self.load_error {
            return Err("startup configuration read failed");
        }
        let mut out = "ssh".to_string();
        for (name, spec) in entries("Rules")? {
            let state = if let Some(w) = self.workers.get(&name) {
                if w.handle.as_ref().is_some_and(|h| h.is_finished()) {
                    "worker-exited".into()
                } else {
                    w.control.state.lock().map_err(|_| "worker-state")?.clone()
                }
            } else {
                self.failures
                    .get(&name)
                    .copied()
                    .unwrap_or("stopped")
                    .to_string()
            };
            out.push_str(&format!("\n{name} {spec} {state}"));
        }
        Ok(out)
    }
    pub fn command(&mut self, s: &str) -> Result<String> {
        let parts = s.split_ascii_whitespace().collect::<Vec<_>>();
        match parts.as_slice() {
            ["test", name] => {
                if self
                    .probe
                    .as_ref()
                    .is_some_and(|(_, w)| w.handle.as_ref().is_some_and(|h| !h.is_finished()))
                {
                    return Err("test busy");
                }
                let p = profile(name)?;
                let token = format!(
                    "{:032x}",
                    u128::from_be_bytes(
                        portweave::vault::random_id().map_err(|_| "random unavailable")?
                    )
                );
                let control = Arc::new(Control {
                    cancel: AtomicBool::new(false),
                    state: Mutex::new("pending".into()),
                });
                let shared = control.clone();
                let handle = thread::Builder::new()
                    .spawn(move || {
                        let outcome = match attempt(None, &p, &shared) {
                            Ok(()) => "authenticated".to_string(),
                            Err(reason) => format!("failed {reason}"),
                        };
                        shared.update(outcome);
                    })
                    .map_err(|_| "worker-start")?;
                self.probe = Some((
                    token.clone(),
                    Worker {
                        control,
                        handle: Some(handle),
                    },
                ));
                Ok(token)
            }
            ["test-result", token] => {
                let (current, w) = self.probe.as_ref().ok_or("no test")?;
                if current != token {
                    return Err("test expired");
                }
                Ok(w.control.state.lock().map_err(|_| "test failed")?.clone())
            }
            ["client"] => {
                let name = client::source().map_err(|_| "selection unavailable")?;
                Client::info(&name).map_err(|_| "client unavailable or untrusted")
            }
            ["client", name] => {
                let info = Client::info(name).map_err(|_| "client unavailable or untrusted")?;
                client::select(name).map_err(|_| "selection failed")?;
                Ok(info)
            }
            ["keys"] => {
                let vault = portweave::vault::Vault::service().map_err(|_| "vault unavailable")?;
                let aliases = entries("Aliases")?;
                let mut result = "keys".to_string();
                for bytes in vault.ids().map_err(|_| "vault enumeration failed")? {
                    let key = format!("{:032x}", u128::from_be_bytes(bytes));
                    if let Some(info) = credential::entry(&vault, bytes) {
                        let alias = aliases.get(&key).map(String::as_str).unwrap_or("-");
                        let refs = references(&key)?;
                        result.push_str(&format!(
                            "\n{info} alias={alias} profiles={} managed=true",
                            refs.join(",")
                        ));
                    }
                }
                for (key, pin) in
                    credential::sessions().map_err(|_| "session catalog unavailable")?
                {
                    let alias = aliases.get(&key).map(String::as_str).unwrap_or("-");
                    result.push_str(&format!("\ncredential {key} ed25519 {pin} alias={alias} profiles={} managed=false unlocked={}",references(&key)?.join(","),credential::unlocked(&key)));
                }
                Ok(result)
            }
            ["alias", key, name] => {
                credential::info(key).map_err(|_| "credential unavailable")?;
                root("Aliases")?
                    .set_value(key.to_ascii_lowercase(), &id(name)?)
                    .map_err(|_| "save failed")?;
                Ok("saved".into())
            }
            ["key-remove", key] => {
                if !references(key)?.is_empty() {
                    return Err("credential in use");
                }
                if !credential::remove_session(key).map_err(|_| "session removal failed")? {
                    let (bytes, _) = credential::load(key).map_err(|_| "credential unavailable")?;
                    portweave::vault::Vault::service()
                        .and_then(|vault| vault.remove(&bytes))
                        .map_err(|_| "delete failed")?;
                }
                let _ = root("Aliases")?.delete_value(key);
                Ok("removed".into())
            }
            ["profile-remove", name] => {
                if !dependents(name)?.is_empty() {
                    return Err("profile in use");
                }
                root("Profiles")?
                    .delete_value(id(name)?)
                    .map_err(|_| "profile remove failed")?;
                Ok("removed".into())
            }
            ["profile-impact", name] => {
                let p = profile(name)?;
                Ok(format!(
                    "profile={name} credential={} rules={}",
                    p.credential,
                    dependents(name)?.join(",")
                ))
            }
            ["profile-rekey", name, previous, new] => {
                let p = profile(name)?;
                if !p.credential.eq_ignore_ascii_case(previous) {
                    return Err("stale credential reference");
                }
                if dependents(name)?
                    .iter()
                    .any(|rule| self.workers.contains_key(rule))
                {
                    return Err("stop dependent rules before replacing credential");
                }
                credential::info(new).map_err(|_| "replacement unavailable")?;
                let text = format!(
                    "{} {} {} {} {}",
                    p.server,
                    p.port,
                    p.user,
                    new,
                    p.host.to_openssh().map_err(|_| "host key")?
                );
                root("Profiles")?
                    .set_value(name, &text)
                    .map_err(|_| "save failed")?;
                Ok("saved".into())
            }
            ["profile", name, rest @ ..] => {
                let text = rest.join(" ");
                let p = Profile::parse(&text)?;
                credential::info(&p.credential).map_err(|_| "credential unavailable")?;
                for other in entries("Profiles")?.values() {
                    let existing = Profile::parse(other)?;
                    if existing.identity() == p.identity() && existing.host != p.host {
                        return Err("host key mismatch");
                    }
                }
                insert("Profiles", name, &text)?;
                Ok(format!("profile {name} {}", p.fingerprint()))
            }
            ["profiles"] => {
                let mut out = "profiles".to_string();
                for (name, data) in entries("Profiles")? {
                    let p = Profile::parse(&data)?;
                    out.push_str(&format!(
                        "\n{name} {} {} {} {}",
                        p.server,
                        p.port,
                        p.user,
                        p.fingerprint()
                    ));
                }
                Ok(out)
            }
            ["add" | "edit", name, rest @ ..] => {
                let editing = parts[0] == "edit";
                if editing {
                    let current: String = root("Rules")?
                        .get_value(id(name)?)
                        .map_err(|_| "missing rule")?;
                    if !current.starts_with("off ") || self.workers.contains_key(*name) {
                        return Err("stop rule first");
                    }
                }
                let text = rest.join(" ");
                let r = Rule::parse(&text)?;
                let p = profile(&r.profile)?;
                r.tunnel(&p).arguments().map_err(|_| "invalid endpoints")?;
                available(&r)?;
                for (key, existing) in entries("Rules")? {
                    if editing && key == *name {
                        continue;
                    }
                    let (_, body) = existing.split_once(' ').ok_or("bad rule")?;
                    let other = Rule::parse(body)?;
                    if other.direction == r.direction
                        && portweave_core::portproxy::overlaps(other.listen, r.listen)
                        && (r.direction == Direction::Local
                            || profile(&other.profile)?.identity() == p.identity())
                    {
                        return Err("listener conflict");
                    }
                }
                if editing {
                    root("Rules")?
                        .set_value(name, &format!("off {text}"))
                        .map_err(|_| "save failed")?;
                } else {
                    insert("Rules", name, &format!("off {text}"))?;
                }
                Ok("saved disabled".into())
            }
            ["start", name] | ["stop", name] => {
                let on = parts[0] == "start";
                let key = root("Rules")?;
                let text: String = key.get_value(id(name)?).map_err(|_| "missing rule")?;
                let (_, spec) = text.split_once(' ').ok_or("bad record")?;
                if on && self.workers.contains_key(*name) {
                    return Ok("already started".into());
                }
                if on {
                    available(&Rule::parse(spec)?)?;
                }
                key.set_value(name, &format!("{} {spec}", if on { "on" } else { "off" }))
                    .map_err(|_| "save failed")?;
                if on {
                    if let Err(e) = self.launch(name, spec) {
                        self.failures.insert(name.to_string(), e);
                        return Err(e);
                    }
                } else {
                    self.workers.remove(*name);
                    self.failures.remove(*name);
                }
                Ok("accepted".into())
            }
            ["remove", name] => {
                let key = root("Rules")?;
                let text: String = key.get_value(id(name)?).map_err(|_| "missing rule")?;
                if !text.starts_with("off ") || self.workers.contains_key(*name) {
                    return Err("stop rule first");
                }
                key.delete_value(name).map_err(|_| "remove failed")?;
                Ok("removed".into())
            }
            ["list"] => self.list(),
            _ => Err("unknown ssh command"),
        }
    }
}
