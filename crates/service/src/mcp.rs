//! Local administration and read-only network serving have separate entry points.
//! No network worker has a service manager, registry or control pipe handle.
use portweave_core::portproxy::Entry;
use portweave_core::{
    mcp::{self, view::Snapshot, Endpoint, Settings},
    network::hex,
};
use schannel::{
    cert_context::HashAlgorithm,
    cert_store::CertStore,
    schannel_cred::{Direction, Protocol, SchannelCred},
    tls_stream,
};
use std::{
    io::{self, Read, Write},
    net::{IpAddr, TcpListener, TcpStream},
    sync::{Arc, RwLock},
    thread,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use winreg::{enums::HKEY_LOCAL_MACHINE, RegKey};
use zeroize::Zeroizing;
type Result<T> = std::result::Result<T, &'static str>;
fn store() -> Result<RegKey> {
    RegKey::predef(HKEY_LOCAL_MACHINE)
        .create_subkey(r"SOFTWARE\PortWeave")
        .map(|v| v.0)
        .map_err(|_| "MCP storage unavailable")
}
fn tls(key: &str) -> Result<SchannelCred> {
    let store = CertStore::open_local_machine("MY").map_err(|_| "certificate store unavailable")?;
    let cert = store
        .certs()
        .find(|c| {
            c.fingerprint(HashAlgorithm::sha256())
                .is_ok_and(|v| hex(&v).eq_ignore_ascii_case(key))
        })
        .ok_or("certificate not found")?;
    SchannelCred::builder()
        .cert(cert)
        .enabled_protocols(&[Protocol::Tls12, Protocol::Tls13])
        .acquire(Direction::Inbound)
        .map_err(|_| "TLS credential unavailable")
}
struct Listener {
    socket: TcpListener,
    tls: Option<SchannelCred>,
}
struct Published {
    policy: Settings,
    snapshot: Arc<Snapshot>,
    updated: Instant,
}
#[derive(Default)]
pub struct Manager {
    policy: Settings,
    server: Option<Listener>,
    state: Arc<RwLock<Option<Published>>>,
    sessions: Arc<()>,
    error: Option<&'static str>,
}
impl Drop for Manager {
    fn drop(&mut self) {
        if let Ok(mut current) = self.state.write() {
            *current = None
        }
    }
}
impl Manager {
    pub fn restore() -> Self {
        let mut m = Self::default();
        let loaded = store().and_then(|k| match k.get_value::<String, _>("McpV1") {
            Ok(data) => serde_json::from_str(&data).map_err(|_| "invalid MCP settings"),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(Settings::default()),
            _ => Err("MCP read failed"),
        });
        if let Err(e) = loaded.and_then(|s| m.replace(s, false)) {
            m.error = Some(e)
        }
        m
    }
    fn replace(&mut self, next: Settings, persist: bool) -> Result<()> {
        next.validate()?;
        let server = if let Some(addr) = next.listen {
            let security = next.certificate.as_deref().map(tls).transpose()?;
            let socket = match &self.server {
                Some(old) if self.policy.listen == Some(addr) => old.socket.try_clone(),
                _ => TcpListener::bind(addr),
            }
            .map_err(|_| "MCP listener conflict")?;
            socket
                .set_nonblocking(true)
                .map_err(|_| "MCP listener unavailable")?;
            Some(Listener {
                socket,
                tls: security,
            })
        } else {
            None
        };
        let mut state = self.state.write().map_err(|_| "publication unavailable")?;
        if persist {
            let data = serde_json::to_string(&next).map_err(|_| "invalid settings")?;
            store()?
                .set_value("McpV1", &data)
                .map_err(|_| "MCP save failed")?;
        }
        // Pending requests keep an empty publication forever after a policy change.
        *state = None;
        drop(state);
        self.state = Arc::new(RwLock::new(None));
        self.policy = next;
        self.server = server;
        self.error = None;
        Ok(())
    }
    pub fn command(&mut self, text: &str) -> Result<String> {
        let args = text.split_ascii_whitespace().collect::<Vec<_>>();
        let mut next = self.policy.clone();
        let mut reply = "accepted".to_string();
        match args.as_slice() {
            ["status"] => {
                let mut status = serde_json::to_value(&next).map_err(|_| "status failed")?;
                status.as_object_mut().unwrap().remove("digest");
                status["has_token"] = next.digest.is_some().into();
                status["running"] = self.server.is_some().into();
                status["error"] = self.error.into();
                return Ok(status.to_string());
            }
            ["rotate"] => {
                let random = || portweave::vault::random_id().map_err(|_| "random unavailable");
                reply = format!("{}{}", hex(&random()?), hex(&random()?));
                next.digest = Some(mcp::token_digest(&reply));
            }
            ["off"] => next.listen = None,
            ["local", addr, sources @ ..] => {
                let socket = addr
                    .parse::<std::net::SocketAddr>()
                    .map_err(|_| "invalid listener")?;
                if !socket.ip().is_loopback() {
                    return Err("loopback required");
                }
                next.listen = Some(socket);
                next.host = socket.ip().to_string();
                next.certificate = None;
                next.sources = if sources.is_empty() {
                    vec![next.host.clone()]
                } else {
                    sources.iter().map(|s| s.to_string()).collect()
                };
            }
            ["lan", addr, host, cert, sources @ ..] => {
                next.listen = Some(addr.parse().map_err(|_| "invalid listener")?);
                next.host = host.to_string();
                next.certificate = Some(cert.to_string());
                next.sources = sources.iter().map(|s| s.to_string()).collect();
            }
            ["grant", id] if valid_id(id) => {
                let snapshot = self.state.read().map_err(|_| "snapshot unavailable")?;
                let current = snapshot
                    .as_ref()
                    .ok_or("enable MCP before granting access")?;
                if !exists(&current.snapshot, id) {
                    return Err("resource unavailable");
                }
                next.grants.insert(id.to_string());
            }
            ["revoke", id] => {
                next.grants.remove(*id);
            }
            ["endpoint", id, host, port, protocol]
                if valid_id(id) && !id.starts_with("nic:") && !id.starts_with("candidate:") =>
            {
                next.endpoints.insert(
                    id.to_string(),
                    Endpoint {
                        host: host.to_string(),
                        port: port.parse().map_err(|_| "invalid port")?,
                        protocol: protocol.to_string(),
                    },
                );
            }
            ["endpoint-remove", id] => {
                next.endpoints.remove(*id);
            }
            _ => return Err("invalid MCP command"),
        }
        self.replace(next, true)?;
        Ok(reply)
    }
    pub fn invalidate(&mut self, req: &str) -> Result<()> {
        let args = req.split_ascii_whitespace().collect::<Vec<_>>();
        let mut next = self.policy.clone();
        let id = match args.as_slice() {
            ["remove" | "group", port, ..] => {
                let port = port
                    .parse::<Entry>()
                    .map_err(|_| "invalid port")?
                    .resource();
                next.grants
                    .retain(|k| !k.starts_with(&format!("candidate:{port}:")));
                next.grants.remove(&format!("group:{port}"));
                next.endpoints.remove(&format!("group:{port}"));
                format!("tcp:{port}")
            }
            ["ssh", "remove" | "edit", name, ..] => format!("ssh:{name}"),
            ["wifi", "off"] => {
                *self.state.write().map_err(|_| "snapshot unavailable")? = None;
                return Ok(());
            }
            _ => return Ok(()),
        };
        next.grants.remove(&id);
        next.endpoints.remove(&id);
        if next.grants != self.policy.grants || next.endpoints.len() != self.policy.endpoints.len()
        {
            self.replace(next, true)?;
        }
        Ok(())
    }
    pub fn poll(&self, frame: impl FnOnce() -> Option<(String, String, String)>) {
        let Some(server) = &self.server else { return };
        let due = self.state.read().is_ok_and(|s| {
            s.as_ref()
                .is_none_or(|p| p.updated.elapsed() >= Duration::from_secs(1))
        });
        if due {
            let snapshot = frame().map(|(rules, ssh, interfaces)| Published {
                policy: self.policy.clone(),
                updated: Instant::now(),
                snapshot: Arc::new(Snapshot {
                    sampled: SystemTime::now()
                        .duration_since(UNIX_EPOCH)
                        .unwrap_or_default()
                        .as_secs(),
                    rules,
                    ssh,
                    interfaces,
                }),
            });
            if let Ok(mut current) = self.state.try_write() {
                *current = snapshot
            }
        }
        if Arc::strong_count(&self.sessions) > 16 {
            return;
        }
        let Ok((socket, addr)) = server.socket.accept() else {
            return;
        };
        if !self.policy.allows(addr.ip()) {
            return;
        }
        let state = self.state.clone();
        let session = self.sessions.clone();
        let security = server.tls.clone();
        let _ = thread::Builder::new().spawn(move || {
            let _guard = session;
            let timeout = Some(Duration::from_secs(3));
            if socket.set_nonblocking(false).is_err()
                || socket.set_read_timeout(timeout).is_err()
                || socket.set_write_timeout(timeout).is_err()
            {
                return;
            }
            let stream = Limited(socket, Instant::now());
            if let Some(credential) = security {
                if let Ok(mut encrypted) = tls_stream::Builder::new().accept(credential, stream) {
                    serve(&mut encrypted, addr.ip(), true, &state)
                }
            } else {
                serve(&mut { stream }, addr.ip(), false, &state)
            }
        });
    }
}
struct Limited(TcpStream, Instant);
impl Read for Limited {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.1.elapsed() > Duration::from_secs(6) {
            return Err(io::ErrorKind::TimedOut.into());
        }
        self.0.read(buf)
    }
}
impl Write for Limited {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if self.1.elapsed() > Duration::from_secs(9) {
            return Err(io::ErrorKind::TimedOut.into());
        }
        self.0.write(buf)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.0.flush()
    }
}
fn serve(
    stream: &mut (impl Read + Write),
    peer: IpAddr,
    tls: bool,
    state: &RwLock<Option<Published>>,
) {
    let mut buffer = Zeroizing::new(vec![0u8; 49152]);
    let result = mcp::receive(stream, &mut buffer);
    let Ok(guard) = state.read() else { return };
    let Some(data) = guard
        .as_ref()
        .filter(|x| x.updated.elapsed() < Duration::from_secs(3))
    else {
        return;
    };
    let (code, body) = match result.and_then(|(head, end)| {
        mcp::respond(
            &data.policy,
            peer,
            tls,
            &buffer[..end],
            head,
            &data.snapshot,
        )
    }) {
        Ok(Some(body)) => ("200 OK", body),
        Ok(None) => ("202 Accepted", String::new()),
        Err(code) => (
            match code {
                401 => "401 Unauthorized",
                403 => "403 Forbidden",
                404 => "404 Not Found",
                405 => "405 Method Not Allowed",
                413 => "413 Payload Too Large",
                415 => "415 Unsupported Media Type",
                _ => "400 Bad Request",
            },
            String::new(),
        ),
    };
    let headers = if code.starts_with("401") {
        "WWW-Authenticate: Bearer\r\n"
    } else if code.starts_with("405") {
        "Allow: POST\r\n"
    } else {
        ""
    };
    let _=write!(stream,"HTTP/1.1 {code}\r\n{headers}Connection: close\r\nCache-Control: no-store\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",body.len());
    let _ = stream.flush();
}
fn valid_id(id: &str) -> bool {
    let name = |n: &str| {
        !n.is_empty()
            && n.len() <= 48
            && n.bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"_-.".contains(&b))
    };
    let port = |n: &str| {
        n.replace('@', ":")
            .parse::<Entry>()
            .is_ok_and(|p| p.resource() == n)
    };
    match id.split(':').collect::<Vec<_>>().as_slice() {
        ["nic", g] => g.len() == 32 && g.bytes().all(|b| b.is_ascii_hexdigit()),
        ["tcp" | "group", p] => port(p),
        ["candidate", p, n] => port(p) && name(n),
        ["ssh", n] => name(n),
        _ => false,
    }
}
fn exists(frame: &Snapshot, id: &str) -> bool {
    let parts = id.split(':').collect::<Vec<_>>();
    match parts.as_slice() {
        ["nic", name] => frame
            .interfaces
            .lines()
            .skip(1)
            .any(|l| l.split_whitespace().next() == Some(*name)),
        ["ssh", name] => frame
            .ssh
            .lines()
            .skip(1)
            .any(|l| l.split_whitespace().next() == Some(*name)),
        [kind, port, rest @ ..] => frame.rules.lines().skip(1).any(|l| {
            let Ok(addr) = port.replace('@', ":").parse::<Entry>() else {
                return false;
            };
            if !l.starts_with(&format!("{} ", addr.address())) || !l.contains(" configured=") {
                return false;
            }
            let candidates = l
                .split_whitespace()
                .find_map(|v| v.strip_prefix("candidates="));
            match (*kind, candidates, rest) {
                ("tcp", None, []) | ("group", Some(_), []) => true,
                ("candidate", Some(list), [name]) => {
                    list.split('|').any(|c| c.split(';').next() == Some(*name))
                }
                _ => false,
            }
        }),
        _ => false,
    }
}
