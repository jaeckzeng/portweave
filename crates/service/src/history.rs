//! Bounded local transitions. Records contain rule keys but never raw frames,
//! credentials, SSIDs, SSH arguments, certificate data or external targets.
use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    time::{SystemTime, UNIX_EPOCH},
};
use winreg::{enums::HKEY_LOCAL_MACHINE, RegKey};

const MAX: usize = 120;
const PATH: &str = r"SOFTWARE\PortWeave";
#[derive(Default)]
pub struct History {
    events: VecDeque<String>,
    previous: BTreeMap<String, String>,
    dirty: bool,
}
impl History {
    pub fn restore() -> Self {
        let mut h = Self::default();
        if let Ok(data) = RegKey::predef(HKEY_LOCAL_MACHINE)
            .open_subkey(PATH)
            .and_then(|k| k.get_value::<String, _>("TransitionsV1"))
        {
            h.events = data
                .lines()
                .filter(|l| l.len() < 480 && !l.chars().any(char::is_control))
                .take(MAX)
                .map(String::from)
                .collect();
        }
        h
    }
    fn record(&mut self, id: &str, before: &str, after: &str) {
        let time = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        self.events
            .push_back(format!("{time} {id} {before} -> {after}"));
        if self.events.len() > MAX {
            self.events.pop_front();
        }
        self.dirty = true;
    }
    pub fn sample(&mut self, windows: &str, ssh: &str) {
        let mut current = BTreeMap::new();
        for (prefix, rows) in [("tcp", windows), ("ssh", ssh)] {
            for line in rows.lines().skip(1) {
                let mut words = line.split_ascii_whitespace();
                let Some(name) = words.next() else { continue };
                let id = format!("{prefix}/{name}");
                let mut state = String::new();
                if prefix == "ssh" {
                    state.push_str(words.next().unwrap_or("unknown"));
                }
                for word in words {
                    let Some((field, value)) = word.split_once('=') else {
                        continue;
                    };
                    if matches!(
                        field,
                        "enabled"
                            | "config_state"
                            | "listener_ready"
                            | "blocked"
                            | "error"
                            | "revision"
                            | "selected"
                            | "target_reachability"
                    ) && value.len() <= 48
                    {
                        if !state.is_empty() {
                            state.push(' ')
                        }
                        state.push_str(word)
                    }
                }
                if state.is_empty() {
                    state.push_str("initializing")
                }
                current.insert(id, state);
            }
        }
        let previous = std::mem::take(&mut self.previous);
        let keys = previous
            .keys()
            .chain(current.keys())
            .cloned()
            .collect::<BTreeSet<_>>();
        for key in keys {
            let old = previous.get(&key).map_or("absent", String::as_str);
            let new = current.get(&key).map_or("absent", String::as_str);
            if old != new {
                self.record(&key, old, new)
            }
        }
        self.previous = current;
        if self.dirty {
            let data = self.events.iter().cloned().collect::<Vec<_>>().join("\n");
            self.dirty = RegKey::predef(HKEY_LOCAL_MACHINE)
                .create_subkey(PATH)
                .and_then(|(k, _)| k.set_value("TransitionsV1", &data))
                .is_err()
        }
    }
    pub fn list(&self) -> String {
        let mut result = format!("events persistent={}", !self.dirty);
        for line in self.events.iter().rev() {
            if result.len() + line.len() + 1 > portweave::ipc::FRAME {
                break;
            }
            result.push('\n');
            result.push_str(line)
        }
        result
    }
}
