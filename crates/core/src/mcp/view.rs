//! Positive projection of the cached service frame. Never export a raw line.
use super::Settings;
use serde_json::{json, Value};
use std::{collections::BTreeMap, net::SocketAddr};

#[derive(Default)]
pub struct Snapshot {
    pub sampled: u64,
    pub rules: String,
    pub ssh: String,
    pub interfaces: String,
}
fn attrs<'a>(words: impl Iterator<Item = &'a str>) -> BTreeMap<&'a str, &'a str> {
    words.filter_map(|w| w.split_once('=')).collect()
}
fn decoded(raw: &str) -> Option<String> {
    if !raw.len().is_multiple_of(2) || !raw.bytes().all(|v| v.is_ascii_hexdigit()) {
        return None;
    }
    let bytes = (0..raw.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&raw[i..i + 2], 16).unwrap())
        .collect::<Vec<_>>();
    String::from_utf8(bytes).ok()
}
fn socket(s: &str) -> Option<SocketAddr> {
    s.parse().ok()
}
fn boolean(s: &str) -> Option<bool> {
    s.parse().ok()
}
fn split(s: &str) -> Vec<&str> {
    s.split(',').filter(|v| !v.is_empty()).collect()
}
impl Snapshot {
    fn interfaces(&self, s: &Settings) -> Vec<Value> {
        let mut lines = self.interfaces.lines();
        let metadata = attrs(lines.next().unwrap_or("").split_whitespace());
        let wifi = metadata.get("wifi") == Some(&"true");
        let mut result = Vec::new();
        for grant in &s.grants {
            let Some(id) = grant.strip_prefix("nic:") else {
                continue;
            };
            if let Some(line) = lines
                .clone()
                .find(|line| line.split_whitespace().next() == Some(id))
            {
                let map = attrs(line.split_whitespace());
                let f = |k: &str| map.get(k).copied().unwrap_or("");
                let kind = f("type");
                if !wifi && kind == "wifi" {
                    result.push(json!({"id":grant,"status":"policy_disabled"}));
                    continue;
                }
                let mut v = json!({"id":grant,"type":kind,"name":decoded(f("name")),"alias":decoded(f("alias")),"purpose":decoded(f("purpose")),"description":decoded(f("description")),"present":true,
             "enabled":boolean(f("enabled")),"up":boolean(f("up")),"connected":boolean(f("connected")),"addresses":split(f("addresses")),
             "gateways":split(f("gateways")),"dns":split(f("dns")),"dhcp4":boolean(f("dhcp4")),"mac":f("mac"),
             "metric4":f("metric4").parse::<u32>().ok(),"metric6":f("metric6").parse::<u32>().ok(),"priority":f("priority").parse::<u32>().ok(),
             "tx_bps":f("tx").parse::<u64>().ok(),"rx_bps":f("rx").parse::<u64>().ok(),"sampled":metadata.get("sampled")});
                if wifi && kind == "wifi" && !f("ssid").is_empty() {
                    v["wifi"] = json!({"ssid":decoded(f("ssid")),"bssid":f("bssid"),"signal":f("signal").parse::<u32>().ok()})
                }
                result.push(v)
            } else {
                let known = metadata
                    .get("sampled")
                    .is_some_and(|t| t.parse::<u64>().is_ok());
                result.push(json!({"id":grant,"present":known.then_some(false),"addresses":null,"status":if known{"missing"}else{"unknown"}}))
            }
        }
        result
    }
    fn tunnels(&self, s: &Settings) -> Vec<Value> {
        let mut out = Vec::new();
        for line in self.rules.lines().skip(1) {
            let mut words = line.split_whitespace();
            let Some(addr) = words.next().and_then(socket) else {
                continue;
            };
            let fields = attrs(words);
            let f = |k: &str| fields.get(k).copied().unwrap_or("");
            let group = fields.contains_key("group");
            let Some(listener) = crate::portproxy::Entry::new(addr) else {
                continue;
            };
            let id = format!(
                "{}:{}",
                if group { "group" } else { "tcp" },
                listener.resource()
            );
            if !s.grants.contains(&id) {
                continue;
            }
            let sample = f("sampled").parse::<u64>().ok();
            let stale = sample.is_none_or(|t| self.sampled.saturating_sub(t) > 4);
            let state = if stale {
                "stale"
            } else {
                match f("config_state") {
                    "Match" => "matched",
                    "Missing" => "missing",
                    "Unexpected" => "unexpected",
                    "Different" => "different",
                    _ => "unknown",
                }
            };
            let mut candidates = Vec::new();
            let mut binding = f("binding");
            let mut show = !group;
            for spec in f("candidates").split('|') {
                let parts = spec.split(';').collect::<Vec<_>>();
                let [name, target, network, _, priority, reason, health] = parts.as_slice() else {
                    continue;
                };
                let grant = format!("candidate:{}:{name}", listener.resource());
                if !s.grants.contains(&grant) {
                    continue;
                }
                let mut candidate = json!({"id":grant,"target":socket(target),"eligibility":reason,"target_reachability":health});
                let nic = format!("nic:{}", network.split(',').next().unwrap_or(""));
                if s.grants.contains(&nic) {
                    candidate["interface"] = json!(nic);
                    candidate["priority"] = json!(priority)
                }
                if f("selected") == *name {
                    show = true;
                    binding = network
                }
                candidates.push(candidate)
            }
            let target = show.then(|| socket(f("configured"))).flatten();
            let desired = show.then(|| socket(f("desired"))).flatten();
            let observed = if f("external") != "true"
                && state == "matched"
                && desired.is_some()
                && socket(f("observed")) == desired
            {
                desired
            } else {
                None
            };
            let ready = if stale {
                None
            } else {
                boolean(f("listener_ready"))
            };
            let mut differences = vec![];
            if matches!(state, "different" | "missing" | "unexpected") {
                differences.push("target")
            }
            let bound = !binding.is_empty() && binding != "-";
            let matched =
                bound.then_some(!stale && f("enabled") == "true" && f("blocked") == "none");
            let granted = format!("nic:{}", binding.split(',').next().unwrap_or(""));
            let active = observed.is_some() && ready == Some(true) && f("error") == "None";
            let mut result = json!({"id":id,"tunnel_type":if group{"group"}else{"windows_portproxy"},"listen_address":addr.ip(),"listen_port":addr.port(),
        "configured":{"enabled":boolean(f("enabled")),"target":target},
        "desired":{"target":desired,"blocked":f("blocked")!="none"},"observed":{"target":observed,"source":"portproxy"},
        "config_state":state,"differences":differences,"listener_ready":ready,"target_reachability":if stale{"stale"}else if show{f("target_reachability")}else{"unknown"},
        "sampled":sample,"active_target":active.then_some(observed),"network_match":matched,"route_match":if matched==Some(true){Some(true)}else{None},
        "client_reachability":"unknown","deployment":if stale{"stale"}else if f("error")!="None"{"failed"}else if active{"active"}else{"not_confirmed"}});
            if bound && active && s.grants.contains(&granted) {
                result["active_interface"] = json!(granted)
            }
            if group {
                result["mode"] = json!(f("group").split(':').next());
                result["configured"]["candidates"] = json!(candidates)
            }
            out.push(result)
        }
        for line in self.ssh.lines().skip(1) {
            let fields = line.split_whitespace().collect::<Vec<_>>();
            let [name, flag, _, kind, listen, target, state @ ..] = fields.as_slice() else {
                continue;
            };
            let id = format!("ssh:{name}");
            if !s.grants.contains(&id) {
                continue;
            }
            let Some(addr) = socket(listen) else { continue };
            let target = socket(target);
            let meta = attrs(state.iter().copied());
            let ready = meta.get("listener_ready").and_then(|v| boolean(v));
            out.push(json!({"id":id,"tunnel_type":if *kind=="L"{"ssh_local"}else{"ssh_remote"},"listen_address":addr.ip(),"listen_port":addr.port(),
        "configured":{"enabled":*flag=="on","target":target},"desired":{"target":(*flag=="on").then_some(target)},"observed":{"source":"openssh","target":null},"listener_ready":ready,
        "config_state":"unknown","differences":[],"target_reachability":"not_checked","client_reachability":"unknown","sampled":self.sampled}))
        }
        out
    }
    pub fn query(&self, tool: &str, id: Option<&str>, s: &Settings) -> Option<Value> {
        let mut response = json!({"snapshot":self.sampled});
        let data = match tool {
            "get_service_status" => json!({"version":env!("CARGO_PKG_VERSION"),"health":"running"}),
            "list_network_interfaces" => json!(self.interfaces(s)),
            "list_tunnels" => json!(self.tunnels(s)),
            "get_tunnel_status" => self
                .tunnels(s)
                .into_iter()
                .find(|x| x["id"].as_str() == id)?,
            "get_debug_endpoints" => json!(self
                .tunnels(s)
                .into_iter()
                .map(|mut t| {
                    let endpoint = t["id"].as_str().and_then(|key| s.endpoints.get(key));
                    t["service_protocol"] = json!(endpoint.map(|e| &e.protocol));
                    t["access_host"] = json!(endpoint.map(|e| &e.host));
                    t["access_port"] = json!(endpoint.map(|e| e.port));
                    t["access_state"] = json!(if endpoint.is_none() {
                        "unconfigured"
                    } else if t["deployment"] == "active"
                        && t["config_state"] == "matched"
                        && t["listener_ready"] == true
                    {
                        "listener_verified"
                    } else {
                        "unconfirmed"
                    });
                    t
                })
                .collect::<Vec<_>>()),
            _ => return None,
        };
        response["data"] = data;
        Some(response)
    }
}
