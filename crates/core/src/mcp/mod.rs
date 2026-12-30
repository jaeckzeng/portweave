//! Stateless MCP over Streamable HTTP. A request cannot invoke the control pipe.
use crate::network::Prefix;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    io::Read,
    net::{IpAddr, SocketAddr},
};
use subtle::ConstantTimeEq;
pub mod rpc;
pub mod view;
#[derive(Clone, Debug, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct Endpoint {
    pub host: String,
    pub port: u16,
    pub protocol: String,
}
#[derive(Clone, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct Settings {
    pub listen: Option<SocketAddr>,
    pub host: String,
    pub certificate: Option<String>,
    pub sources: Vec<String>,
    pub digest: Option<[u8; 32]>,
    pub grants: BTreeSet<String>,
    pub endpoints: BTreeMap<String, Endpoint>,
}
pub fn valid_host(s: &str) -> bool {
    if let Ok(addr) = s.parse::<IpAddr>() {
        return !addr.is_unspecified() && !addr.is_multicast();
    }
    s.len() <= 253
        && !s.bytes().all(|b| b.is_ascii_digit() || b == b'.')
        && s.split('.').all(|part| {
            !part.is_empty()
                && part.len() <= 63
                && !part.starts_with('-')
                && !part.ends_with('-')
                && part.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}
impl Settings {
    pub fn validate(&self) -> Result<(), &'static str> {
        for e in self.endpoints.values() {
            if !valid_host(&e.host)
                || e.port == 0
                || e.protocol.is_empty()
                || e.protocol.len() > 32
                || !e
                    .protocol
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"+-._".contains(&b))
            {
                return Err("invalid debug endpoint");
            }
        }
        for entry in &self.sources {
            if entry.parse::<IpAddr>().is_err() && entry.parse::<Prefix>().is_err() {
                return Err("invalid network");
            }
        }
        if let Some(cert) = &self.certificate {
            if cert.len() != 64 || !cert.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err("invalid certificate SHA256");
            }
        }
        if let Some(addr) = self.listen {
            if !valid_host(&self.host) || addr.port() == 0 || addr.ip().is_multicast() {
                return Err("invalid listener");
            }
            if self.sources.is_empty() || self.digest.is_none() {
                return Err("allowlist and token required");
            }
            if !addr.ip().is_loopback() && self.certificate.is_none() {
                return Err("LAN requires TLS");
            }
            if addr.ip().is_loopback()
                && !self.host.eq_ignore_ascii_case("localhost")
                && self.host.parse::<IpAddr>().ok() != Some(addr.ip())
            {
                return Err("invalid loopback host");
            }
        }
        Ok(())
    }
    pub fn allows(&self, peer: IpAddr) -> bool {
        let ip = peer.to_canonical();
        self.sources.iter().any(|s| {
            if let Ok(exact) = s.parse::<IpAddr>() {
                return exact.to_canonical() == ip;
            }
            let Ok(net) = s.parse::<Prefix>() else {
                return false;
            };
            if let IpAddr::V6(addr) = net.address {
                if addr.to_ipv4_mapped().is_some() && net.length >= 96 {
                    return Prefix {
                        address: net.address.to_canonical(),
                        length: net.length - 96,
                    }
                    .contains(ip);
                }
            }
            net.contains(ip)
        })
    }
    pub fn authority(&self) -> String {
        let host = if self.host.contains(':') {
            format!("[{}]", self.host)
        } else {
            self.host.clone()
        };
        let port = self.listen.map_or(0, |a| a.port());
        if (self.certificate.is_some() && port == 443) || (self.certificate.is_none() && port == 80)
        {
            host
        } else {
            format!("{host}:{port}")
        }
    }
    pub fn authorize(
        &self,
        peer: IpAddr,
        tls: bool,
        headers: &[httparse::Header<'_>],
    ) -> Result<(), u16> {
        if self.listen.is_none()
            || self.validate().is_err()
            || tls != self.certificate.is_some()
            || !self.allows(peer)
        {
            return Err(403);
        }
        let expected = self.authority();
        let origin = format!("{}://{expected}", if tls { "https" } else { "http" });
        if !header(headers, "host")?.is_some_and(|h| h.eq_ignore_ascii_case(&expected))
            || header(headers, "origin")?.is_some_and(|h| !h.eq_ignore_ascii_case(&origin))
        {
            return Err(403);
        }
        let token = header(headers, "authorization")?
            .and_then(|h| h.strip_prefix("Bearer "))
            .ok_or(401u16)?;
        if token.len() != 64
            || !token.bytes().all(|b| b.is_ascii_hexdigit())
            || !bool::from(token_digest(token).ct_eq(&self.digest.ok_or(401u16)?))
        {
            return Err(401);
        }
        Ok(())
    }
}
pub fn token_digest(token: &str) -> [u8; 32] {
    Sha256::digest(token.as_bytes()).into()
}
fn header<'a>(headers: &[httparse::Header<'a>], name: &str) -> Result<Option<&'a str>, u16> {
    let mut values = headers.iter().filter(|h| h.name.eq_ignore_ascii_case(name));
    let value = values
        .next()
        .map(|h| std::str::from_utf8(h.value))
        .transpose()
        .map_err(|_| 400u16)?;
    if values.next().is_some() {
        return Err(400);
    }
    Ok(value)
}
/// One request per connection. Reject ambiguous framing, pipelining and oversized requests.
pub fn receive(stream: &mut impl Read, buf: &mut [u8]) -> Result<(usize, usize), u16> {
    let mut n = 0;
    loop {
        if n >= 16 * 1024 || n == buf.len() {
            return Err(413);
        }
        let got = stream.read(&mut buf[n..]).map_err(|_| 400u16)?;
        if got == 0 {
            return Err(400);
        }
        n += got;
        let mut fields = [httparse::EMPTY_HEADER; 48];
        let mut req = httparse::Request::new(&mut fields);
        if let httparse::Status::Complete(head) = req.parse(&buf[..n]).map_err(|_| 400u16)? {
            if head > 16 * 1024 {
                return Err(413);
            }
            if req.path != Some("/mcp") {
                return Err(404);
            }
            if req.method != Some("POST") {
                return Err(405);
            }
            if req.version != Some(1)
                || header(req.headers, "transfer-encoding")?.is_some()
                || header(req.headers, "content-encoding")?.is_some()
            {
                return Err(400);
            }
            if !header(req.headers, "content-type")?.is_some_and(|t| {
                t.split(';')
                    .next()
                    .is_some_and(|v| v.trim().eq_ignore_ascii_case("application/json"))
            }) {
                return Err(415);
            }
            if header(req.headers, "mcp-protocol-version")?
                .is_some_and(|v| !rpc::VERSIONS.contains(&v))
            {
                return Err(400);
            }
            let raw = header(req.headers, "content-length")?.ok_or(411u16)?;
            if !raw.bytes().all(|b| b.is_ascii_digit()) {
                return Err(400);
            }
            let len: usize = raw.parse().map_err(|_| 400u16)?;
            if len > 32768 || head + len > buf.len() {
                return Err(413);
            }
            if n > head + len {
                return Err(400);
            }
            stream
                .read_exact(&mut buf[n..head + len])
                .map_err(|_| 400u16)?;
            return Ok((head, head + len));
        }
    }
}
pub fn respond(
    settings: &Settings,
    peer: IpAddr,
    tls: bool,
    buf: &[u8],
    head: usize,
    snap: &view::Snapshot,
) -> Result<Option<String>, u16> {
    let mut headers = [httparse::EMPTY_HEADER; 48];
    let mut req = httparse::Request::new(&mut headers);
    if req.parse(buf).map_err(|_| 400u16)? != httparse::Status::Complete(head) {
        return Err(400);
    }
    settings.authorize(peer, tls, req.headers)?;
    rpc::dispatch(&buf[head..], settings, snap)
}

#[cfg(test)]
mod tests {
    use super::*;
    fn settings() -> Settings {
        Settings {
            listen: Some("127.0.0.1:9123".parse().unwrap()),
            host: "127.0.0.1".into(),
            sources: vec![
                "127.0.0.1".into(),
                "192.0.2.128/25".into(),
                "2001:db8::/64".into(),
            ],
            digest: Some(token_digest(&"e".repeat(64))),
            ..Default::default()
        }
    }
    #[test]
    fn sources_and_encryption() {
        let mut s = settings();
        for addr in [
            "::ffff:192.0.2.200",
            "192.0.2.128",
            "2001:db8::8",
            "127.0.0.1",
        ] {
            assert!(s.allows(addr.parse().unwrap()))
        }
        for addr in ["::1", "192.0.2.12", "2001:db8:1::"] {
            assert!(!s.allows(addr.parse().unwrap()))
        }
        s.listen = Some("0.0.0.0:9123".parse().unwrap());
        assert!(s.validate().is_err());
        s.certificate = Some("a".repeat(64));
        s.host = "management.example".into();
        s.validate().unwrap();
        s.sources.clear();
        assert!(s.validate().is_err());
        s.sources.push("0.0.0.0/33".into());
        assert!(s.validate().is_err());
    }
    fn request(
        s: &Settings,
        peer: &str,
        host: &str,
        auth: &str,
        extra: &str,
    ) -> Result<Option<String>, u16> {
        let body = r#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#;
        let msg=format!("POST /mcp HTTP/1.1\r\nHost: {host}\r\nAuthorization: Bearer {auth}\r\nContent-Type: application/json\r\n{extra}Content-Length: {}\r\n\r\n{body}",body.len());
        let mut buf = [0; 49152];
        let (head, end) = receive(&mut msg.as_bytes(), &mut buf)?;
        respond(
            s,
            peer.parse().unwrap(),
            false,
            &buf[..end],
            head,
            &view::Snapshot::default(),
        )
    }
    #[test]
    fn authenticate_every_request_and_reject_forwarding_headers() {
        let mut s = settings();
        let token = "e".repeat(64);
        let host = "127.0.0.1:9123";
        let result = request(&s, "127.0.0.1", host, &token, "").unwrap().unwrap();
        assert_eq!(result.matches("readOnlyHint").count(), 5);
        assert_eq!(
            request(
                &s,
                "203.0.113.1",
                host,
                &token,
                "X-Forwarded-For: 127.0.0.1\r\n"
            ),
            Err(403)
        );
        assert_eq!(
            request(&s, "127.0.0.1", "other.example", &token, ""),
            Err(403)
        );
        assert_eq!(
            request(&s, "127.0.0.1", host, &token, "Origin: null\r\n"),
            Err(403)
        );
        for extra in [
            "Host: 127.0.0.1:9123\r\n",
            "Authorization: Bearer x\r\n",
            "Transfer-Encoding: chunked\r\n",
            "Content-Length: 4\r\n",
        ] {
            assert_eq!(request(&s, "127.0.0.1", host, &token, extra), Err(400))
        }
        s.digest = Some(token_digest(&"c".repeat(64)));
        assert_eq!(request(&s, "127.0.0.1", host, &token, ""), Err(401))
    }
    #[test]
    fn no_implicit_grants_or_external_mapping_leaks() {
        let mut s = settings();
        let snap=view::Snapshot{sampled:10,rules:"rules\n127.0.0.1:8700 group=lock:hidden candidates=hidden;192.0.2.7:22;abcdef,wifi,-,same,-;off;1;ok;not_checked selected=hidden enabled=true configured=192.0.2.7:22 desired=192.0.2.7:22 observed=203.0.113.1:80 config_state=Different listener_ready=false sampled=10".into(),interfaces:"interfaces wifi=false sampled=10\nabcdef type=wifi name=616263 ssid=616263".into(),ssh:"ssh\nsecret on profile L 127.0.0.1:2222 192.0.2.5:22".into()};
        assert_eq!(
            snap.query("get_tunnel_status", Some("group:8700"), &s),
            None
        );
        s.grants.insert("group:8700".into());
        for name in ["list_tunnels", "get_tunnel_status", "get_debug_endpoints"] {
            let text = snap
                .query(name, Some("group:8700"), &s)
                .unwrap()
                .to_string();
            for value in [
                "hidden",
                "192.0.2.",
                "203.0.113.",
                "abcdef",
                "secret",
                "listener_verified",
            ] {
                assert!(!text.contains(value))
            }
            assert!(text.contains("different"))
        }
        s.grants.insert("candidate:8700:hidden".into());
        let text = snap.query("list_tunnels", None, &s).unwrap().to_string();
        assert!(text.contains("192.0.2.7:22"));
        assert!(!text.contains("abcdef"));
        assert!(!text.contains("203.0.113."));
        s.grants.clear();
        s.grants.insert("nic:abcdef".into());
        assert_eq!(
            snap.query("list_tunnels", None, &s).unwrap()["data"]
                .as_array()
                .unwrap()
                .len(),
            0
        );
        assert!(!snap
            .query("list_network_interfaces", None, &s)
            .unwrap()
            .to_string()
            .contains("ssid"));
    }
}
