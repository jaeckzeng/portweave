//! Portable, credential-free rule settings. Explicitly list exported fields.
use crate::portproxy::Entry;
use crate::{network::Binding, schedule::Group};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::{
    collections::{BTreeMap, BTreeSet},
    net::SocketAddr,
};
type Result<T> = std::result::Result<T, &'static str>;
#[derive(Deserialize, Serialize, Debug)]
#[serde(deny_unknown_fields)]
pub struct Backup {
    schema: u32,
    rules: Vec<Rule>,
    profiles: BTreeMap<String, Profile>,
}
#[derive(Deserialize, Serialize, PartialEq, Eq, Debug)]
#[serde(deny_unknown_fields)]
struct Profile {
    host: String,
    port: u16,
    user: String,
    pin: String,
}
#[derive(Deserialize, Serialize, Debug)]
#[serde(deny_unknown_fields, tag = "type", rename_all = "snake_case")]
enum Rule {
    Windows {
        port: Entry,
        target: SocketAddr,
        binding: Option<String>,
        #[serde(default)]
        probe: bool,
        enabled: bool,
    },
    Group {
        port: Entry,
        mode: String,
        candidates: Vec<String>,
        enabled: bool,
    },
    Ssh {
        id: String,
        profile: String,
        direction: String,
        listen: SocketAddr,
        target: SocketAddr,
        enabled: bool,
    },
}
impl Backup {
    pub fn capture(frame: &str) -> Result<Self> {
        let (windows, rest) = frame
            .strip_prefix("rules\n")
            .and_then(|s| s.split_once("ssh\n"))
            .ok_or("invalid snapshot")?;
        let (ssh, profiles) = if let Some(lines) = rest
            .strip_prefix("profiles")
            .filter(|s| s.is_empty() || s.starts_with('\n'))
        {
            ("", lines)
        } else {
            let mut lines = rest.lines();
            let mut bytes = 0;
            loop {
                let line = lines.next().ok_or("invalid profiles")?;
                if line == "profiles" {
                    break (&rest[..bytes], &rest[bytes + line.len()..]);
                }
                bytes += line.len() + 1;
            }
        };
        let mut data = Self {
            schema: 1,
            rules: vec![],
            profiles: BTreeMap::new(),
        };
        for row in profiles.lines().filter(|s| !s.is_empty()) {
            let cols = row.split_whitespace().collect::<Vec<_>>();
            let [name, host, port, user, pin] = cols.as_slice() else {
                return Err("invalid profile");
            };
            data.profiles.insert(
                name.to_string(),
                Profile {
                    host: host.to_string(),
                    port: port.parse().map_err(|_| "invalid port")?,
                    user: user.to_string(),
                    pin: pin.to_string(),
                },
            );
        }
        for row in windows.lines() {
            let mut cols = row.split_whitespace();
            let port = Entry::new(
                cols.next()
                    .and_then(|s| s.parse::<SocketAddr>().ok())
                    .ok_or("invalid listener")?,
            )
            .ok_or("invalid listener")?;
            let attrs = cols
                .filter_map(|s| s.split_once('='))
                .collect::<BTreeMap<_, _>>();
            let enabled = attrs.get("enabled").ok_or("wait for initialization")? == &"true";
            if let Some(mode) = attrs.get("group") {
                let candidates = attrs
                    .get("candidates")
                    .ok_or("missing candidates")?
                    .split('|')
                    .map(|c| c.split(';').take(4).collect::<Vec<_>>().join(";"))
                    .collect();
                data.rules.push(Rule::Group {
                    port,
                    mode: mode.to_string(),
                    candidates,
                    enabled,
                });
            } else {
                let target = attrs
                    .get("configured")
                    .and_then(|v| v.parse().ok())
                    .ok_or("missing target")?;
                let binding = attrs
                    .get("binding")
                    .filter(|v| **v != "-")
                    .map(|b| b.to_string());
                data.rules.push(Rule::Windows {
                    port,
                    target,
                    binding,
                    probe: attrs.get("probe") == Some(&"true"),
                    enabled,
                });
            }
        }
        for row in ssh.lines() {
            let fields = row.split_whitespace().collect::<Vec<_>>();
            let [id, on, profile, direction, listen, target, ..] = fields.as_slice() else {
                return Err("invalid SSH row");
            };
            data.rules.push(Rule::Ssh {
                id: id.to_string(),
                profile: profile.to_string(),
                direction: direction.to_string(),
                listen: listen.parse().map_err(|_| "invalid entry")?,
                target: target.parse().map_err(|_| "invalid target")?,
                enabled: *on == "on",
            });
        }
        Ok(data)
    }
    pub fn export(&self, network: bool) -> Result<String> {
        if network {
            return serde_json::to_string_pretty(self).map_err(|_| "export error");
        }
        let rules = self
            .rules
            .iter()
            .map(|r| match r {
                Rule::Windows {
                    binding, enabled, ..
                } => json!({"type":"windows","enabled":enabled,"bound":binding.is_some()}),
                Rule::Group {
                    enabled,
                    candidates,
                    ..
                } => json!({"type":"group","enabled":enabled,"candidate_count":candidates.len()}),
                Rule::Ssh {
                    enabled, direction, ..
                } => json!({"type":"ssh","enabled":enabled,"direction":direction}),
            })
            .collect::<Vec<_>>();
        Ok(json!({"schema":1,"redacted":true,"rules":rules}).to_string())
    }
    pub fn plan(&self, input: &str) -> Result<Vec<String>> {
        let incoming: Backup = serde_json::from_str(input)
            .map_err(|_| "expected private PortWeave configuration backup")?;
        if incoming.schema != 1 {
            return Err("unsupported configuration schema");
        }
        let mut used = BTreeSet::new();
        let mut commands = Vec::new();
        for rule in self.rules.iter().chain(&incoming.rules) {
            let key = match rule {
                Rule::Windows { port, .. } | Rule::Group { port, .. } => format!("tcp:{port}"),
                Rule::Ssh { id, .. } => format!("ssh:{id}"),
            };
            if !used.insert(key) {
                return Err("duplicate or existing rule");
            }
        }
        let safe = |s: &str| {
            !s.is_empty()
                && s.len() <= 48
                && s.bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"_-.".contains(&b))
        };
        for r in incoming.rules {
            let command = match r {
                Rule::Windows {
                    port,
                    target,
                    binding,
                    probe,
                    ..
                } => {
                    if !target.is_ipv4()
                        || Entry::new(port.address()) != Some(port)
                        || target.port() == 0
                    {
                        return Err("invalid port or address");
                    }
                    let value = if let Some(raw) = binding {
                        raw.parse::<Binding>()?.to_string()
                    } else {
                        "-".into()
                    };
                    format!(
                        "restore-rule {port} {target} {value}{}",
                        if probe { " probe=tcp" } else { "" }
                    )
                }
                Rule::Group {
                    port,
                    mode,
                    candidates,
                    ..
                } => {
                    if Entry::new(port.address()) != Some(port)
                        || mode.bytes().any(|c| !c.is_ascii_graphic())
                        || candidates
                            .iter()
                            .any(|c| c.bytes().any(|b| !b.is_ascii_graphic()))
                    {
                        return Err("invalid group");
                    }
                    let text = format!("{mode} {}", candidates.join(" "));
                    text.parse::<Group>()?;
                    format!("restore-group {port} {text}")
                }
                Rule::Ssh {
                    id,
                    profile,
                    direction,
                    listen,
                    target,
                    ..
                } => {
                    if !safe(&id) || !safe(&profile) || !matches!(direction.as_str(), "L" | "R") {
                        return Err("invalid SSH rule");
                    }
                    if !self.profiles.contains_key(&profile)
                        || self.profiles.get(&profile) != incoming.profiles.get(&profile)
                    {
                        return Err(
                            "recreate matching SSH profiles and verify host keys before restore",
                        );
                    }
                    format!("ssh add {id} {profile} {direction} {listen} {target}")
                }
            };
            if command.len() >= 4096 {
                return Err("rule too large");
            }
            commands.push(command)
        }
        Ok(commands)
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    const DATA:&str="rules\n127.0.0.1:8800 enabled=true configured=192.0.2.1:80 binding=- observed=192.0.2.4:22\nssh\ncam on test L 127.0.0.1:9090 127.0.0.1:80 signed=true\nprofiles\ntest host.example 22 operator fingerprint";
    #[test]
    fn probe_requires_explicit_restore_flag() {
        let data = Backup::capture(&DATA.replace("binding=-", "binding=- probe=true")).unwrap();
        let empty =
            Backup::capture("rules\nssh\nprofiles\ntest host.example 22 operator fingerprint")
                .unwrap();
        assert_eq!(
            empty.plan(&data.export(true).unwrap()).unwrap()[0],
            "restore-rule 8800 192.0.2.1:80 - probe=tcp"
        );
    }
    #[test]
    fn redacted_export_and_safe_restore() {
        let data = Backup::capture(DATA).unwrap();
        let public = data.export(false).unwrap();
        for forbidden in [
            "192.0.",
            "host.example",
            "operator",
            "fingerprint",
            "9090",
            "cam",
        ] {
            assert!(!public.contains(forbidden))
        }
        let private = data.export(true).unwrap();
        assert!(!private.contains("192.0.2.4"));
        assert!(data.plan(&private).is_err());
        let empty =
            Backup::capture("rules\nssh\nprofiles\ntest host.example 22 operator fingerprint")
                .unwrap();
        assert!(empty.plan(&public).is_err());
        assert_eq!(
            empty.plan(&private).unwrap(),
            [
                "restore-rule 8800 192.0.2.1:80 -",
                "ssh add cam test L 127.0.0.1:9090 127.0.0.1:80"
            ]
        );
        assert!(empty
            .plan(&private.replace("fingerprint", "changed"))
            .is_err());
        assert!(empty.plan(&private.replace("cam", "cam remove")).is_err());
    }
}
