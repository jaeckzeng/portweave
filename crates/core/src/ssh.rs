//! Construct argv without a shell. The service supplies a protected working
//! directory with a pinned hosts file and a per-connection SSH_AUTH_SOCK.
use std::net::{IpAddr, SocketAddr};
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Direction {
    Local,
    Remote,
}
#[derive(Debug, PartialEq, Eq)]
pub enum Invalid {
    Server,
    User,
    Forward,
}
#[derive(Debug)]
pub struct Tunnel<'a> {
    pub server: &'a str,
    pub port: u16,
    pub user: &'a str,
    pub direction: Direction,
    pub listener: SocketAddr,
    pub target: SocketAddr,
}
fn valid_host(host: &str) -> bool {
    host.parse::<IpAddr>().is_ok()
        || (host.len() <= 253
            && host.split('.').all(|part| {
                (1..=63).contains(&part.len())
                    && !part.starts_with('-')
                    && !part.ends_with('-')
                    && part.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
            }))
}
impl Tunnel<'_> {
    pub fn arguments(&self) -> Result<Vec<String>, Invalid> {
        self.build(true)
    }
    pub fn authentication_only(&self) -> Result<Vec<String>, Invalid> {
        self.build(false)
    }
    fn build(&self, forward: bool) -> Result<Vec<String>, Invalid> {
        if self.port == 0 || !valid_host(self.server) {
            return Err(Invalid::Server);
        }
        if self.user.is_empty()
            || self.user.len() > 128
            || self.user.starts_with('-')
            || !self
                .user
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"_-.@\\".contains(&b))
        {
            return Err(Invalid::User);
        }
        if self.listener.port() == 0
            || self.target.port() == 0
            || self.target.ip().is_unspecified()
            || self.target.ip().is_multicast()
            || self.listener.ip().is_multicast()
        {
            return Err(Invalid::Forward);
        }
        let mut argv = vec![
            "-F",
            "none",
            "-N",
            "-T",
            "-o",
            "BatchMode=yes",
            "-o",
            "IdentityFile=none",
            "-o",
            "ForwardAgent=no",
            "-o",
            "PreferredAuthentications=publickey",
            "-o",
            "ExitOnForwardFailure=yes",
            "-o",
            "StrictHostKeyChecking=yes",
            "-o",
            "UserKnownHostsFile=hosts",
            "-o",
            "GlobalKnownHostsFile=none",
            "-o",
            "UpdateHostKeys=no",
            "-o",
            "ServerAliveInterval=15",
            "-o",
            "ServerAliveCountMax=3",
            "-o",
            "ConnectTimeout=10",
        ]
        .into_iter()
        .map(String::from)
        .collect::<Vec<_>>();
        if forward {
            let flag = match self.direction {
                Direction::Local => "-L",
                Direction::Remote => "-R",
            };
            argv.extend([flag.into(), format!("{}:{}", self.listener, self.target)]);
        } else {
            argv.extend(["-v".into(), "-o".into(), "ClearAllForwardings=yes".into()]);
        }
        argv.extend([
            "-p".into(),
            self.port.to_string(),
            "-l".into(),
            self.user.into(),
            self.server.into(),
        ]);
        Ok(argv)
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    fn example() -> Tunnel<'static> {
        Tunnel {
            server: "host.example",
            port: 2222,
            user: "developer",
            direction: Direction::Local,
            listener: "127.0.0.1:8080".parse().unwrap(),
            target: "[::1]:80".parse().unwrap(),
        }
    }
    #[test]
    fn authentication_has_no_shell_or_forward() {
        let args = example().authentication_only().unwrap();
        for required in [
            "-N",
            "-T",
            "ClearAllForwardings=yes",
            "StrictHostKeyChecking=yes",
            "BatchMode=yes",
        ] {
            assert!(args.iter().any(|x| x == required))
        }
        assert!(!args
            .iter()
            .any(|x| matches!(x.as_str(), "-L" | "-R" | "-D")));
        assert_eq!(args.last().unwrap(), "host.example");
    }
    #[test]
    fn explicit_direction_and_three_ports() {
        let mut t = example();
        for (direction, flag) in [(Direction::Local, "-L"), (Direction::Remote, "-R")] {
            t.direction = direction;
            let args = t.arguments().unwrap();
            assert_eq!(
                &args[args.len() - 7..],
                [
                    flag,
                    "127.0.0.1:8080:[::1]:80",
                    "-p",
                    "2222",
                    "-l",
                    "developer",
                    "host.example"
                ]
            );
            for setting in [
                "BatchMode=yes",
                "ForwardAgent=no",
                "StrictHostKeyChecking=yes",
                "ExitOnForwardFailure=yes",
                "IdentityFile=none",
            ] {
                assert!(args.iter().any(|a| a == setting))
            }
        }
    }
    #[test]
    fn reject_argument_injection_and_unspecified_target() {
        for server in ["-V", "external host", "bad\nhost", "a..b", "a@host", ""] {
            assert_eq!(
                Tunnel {
                    server,
                    ..example()
                }
                .arguments(),
                Err(Invalid::Server)
            )
        }
        assert_eq!(
            Tunnel {
                user: "-X",
                ..example()
            }
            .arguments(),
            Err(Invalid::User)
        );
        assert_eq!(
            Tunnel {
                target: "0.0.0.0:80".parse().unwrap(),
                ..example()
            }
            .arguments(),
            Err(Invalid::Forward)
        );
    }
}
