//! One startup reconciliation per serialized listener. Never infer ownership from desired state.
use std::net::SocketAddr;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Rule {
    pub listen: SocketAddr,
    pub target: SocketAddr,
}

pub fn overlaps(a: SocketAddr, b: SocketAddr) -> bool {
    a.port() == b.port() && (a.ip() == b.ip() || a.ip().is_unspecified() || b.ip().is_unspecified())
}

#[derive(Debug, Default)]
pub struct Snapshot {
    pub mappings: Vec<Rule>,
    pub listeners: Vec<SocketAddr>,
    /// Positive attribution from the adapter, independent of socket occupancy.
    pub verified: Vec<Rule>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Failure {
    Invalid,
    Uncertain,
    Conflict,
    Read,
    Journal,
    Delete,
    Add,
    Verification,
    NotListening,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Change {
    Remove(Rule),
    Install(Rule),
}

/// Implementations must persist intent before mutation, recheck preconditions,
/// and leave a pending operation on ambiguous failure. No global reset.
pub trait Backend {
    fn read(&mut self) -> Result<Snapshot, Failure>;
    fn apply(&mut self, change: Change) -> Result<(), Failure>;
    fn confirm(&mut self, change: Change) -> Result<(), Failure>;
}

#[derive(Debug, Clone, Copy)]
pub enum Ownership {
    Untracked,
    Confirmed(Rule),
    Pending,
}

impl Snapshot {
    fn matching(&self, entry: SocketAddr) -> Vec<Rule> {
        self.mappings
            .iter()
            .copied()
            .filter(|r| overlaps(entry, r.listen))
            .collect()
    }
    fn occupied(&self, entry: SocketAddr) -> bool {
        self.listeners.iter().any(|&s| overlaps(entry, s))
    }
}

/// Caller resolves network eligibility and group arbitration before calling this.
/// Address changes require separate retirement of the old listener.
pub fn rebuild(
    system: &mut impl Backend,
    entry: SocketAddr,
    previous: Ownership,
    desired: Option<Rule>,
) -> Result<(), Failure> {
    let owned = match previous {
        Ownership::Pending => return Err(Failure::Uncertain),
        Ownership::Confirmed(old) => Some(old),
        Ownership::Untracked => None,
    };
    if entry.port() == 0
        || owned
            .into_iter()
            .chain(desired)
            .any(|r| r.listen != entry || r.target.port() == 0 || r.target.ip().is_unspecified())
    {
        return Err(Failure::Invalid);
    }
    let mut current = system.read()?;
    match current.matching(entry).as_slice() {
        [] => (),
        [actual] if Some(*actual) == owned => {
            let change = Change::Remove(*actual);
            system.apply(change)?;
            current = system.read()?;
            if !current.matching(entry).is_empty() || current.occupied(entry) {
                return Err(Failure::Verification);
            }
            system.confirm(change)?;
        }
        _ => return Err(Failure::Conflict),
    }
    if let Some(next) = desired {
        let fresh = system.read()?;
        if fresh.occupied(entry) || !fresh.matching(entry).is_empty() {
            return Err(Failure::Conflict);
        }
        let install = Change::Install(next);
        system.apply(install)?;
        let after = system.read()?;
        if after.matching(entry) != [next] {
            return Err(Failure::Verification);
        }
        if !after.listeners.contains(&entry) || !after.verified.contains(&next) {
            return Err(Failure::NotListening);
        }
        system.confirm(install)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[derive(Default)]
    struct Mock {
        rules: Vec<Rule>,
        listeners: Vec<SocketAddr>,
        ops: Vec<Change>,
        confirmed: Vec<Change>,
        fail_read: bool,
        bind: bool,
        foreign: bool,
        keep: bool,
    }
    impl Backend for Mock {
        fn read(&mut self) -> Result<Snapshot, Failure> {
            if self.fail_read {
                return Err(Failure::Read);
            }
            Ok(Snapshot {
                mappings: self.rules.clone(),
                listeners: self.listeners.clone(),
                verified: if self.bind {
                    self.rules.clone()
                } else {
                    vec![]
                },
            })
        }
        fn apply(&mut self, c: Change) -> Result<(), Failure> {
            self.ops.push(c);
            match c {
                Change::Remove(r) if !self.keep => self.rules.retain(|&x| x != r),
                Change::Install(r) => {
                    self.rules.push(r);
                    if self.bind || self.foreign {
                        self.listeners.push(r.listen)
                    }
                }
                _ => (),
            }
            Ok(())
        }
        fn confirm(&mut self, c: Change) -> Result<(), Failure> {
            self.confirmed.push(c);
            Ok(())
        }
    }
    fn rule() -> Rule {
        Rule {
            listen: "127.0.0.1:8080".parse().unwrap(),
            target: "192.0.2.1:80".parse().unwrap(),
        }
    }
    #[test]
    fn stale_owned_entry_is_recreated() {
        let r = rule();
        let mut m = Mock {
            rules: vec![r],
            bind: true,
            ..Default::default()
        };
        rebuild(&mut m, r.listen, Ownership::Confirmed(r), Some(r)).unwrap();
        assert_eq!(m.ops, [Change::Remove(r), Change::Install(r)]);
        assert_eq!(m.ops, m.confirmed)
    }
    #[test]
    fn external_and_wildcard_are_protected() {
        let r = rule();
        let mut changed = r;
        changed.target.set_port(81);
        let mut any = r;
        any.listen = "0.0.0.0:8080".parse().unwrap();
        for (existing, owner) in [
            (r, Ownership::Untracked),
            (changed, Ownership::Confirmed(r)),
            (any, Ownership::Confirmed(r)),
        ] {
            let mut m = Mock {
                rules: vec![existing],
                ..Default::default()
            };
            assert_eq!(
                rebuild(&mut m, r.listen, owner, Some(r)),
                Err(Failure::Conflict)
            );
            assert!(m.ops.is_empty())
        }
    }
    #[test]
    fn ambiguous_state_never_writes() {
        let r = rule();
        let mut m = Mock {
            fail_read: true,
            ..Default::default()
        };
        assert_eq!(
            rebuild(&mut m, r.listen, Ownership::Untracked, Some(r)),
            Err(Failure::Read)
        );
        assert_eq!(
            rebuild(&mut m, r.listen, Ownership::Pending, None),
            Err(Failure::Uncertain)
        );
        assert!(m.ops.is_empty())
    }
    #[test]
    fn failed_delete_blocks_install() {
        let r = rule();
        let mut m = Mock {
            rules: vec![r],
            keep: true,
            ..Default::default()
        };
        assert_eq!(
            rebuild(&mut m, r.listen, Ownership::Confirmed(r), Some(r)),
            Err(Failure::Verification)
        );
        assert_eq!(m.ops, [Change::Remove(r)]);
        assert!(m.confirmed.is_empty())
    }
    #[test]
    fn no_listener_no_confirmation() {
        let r = rule();
        let mut m = Mock::default();
        assert_eq!(
            rebuild(&mut m, r.listen, Ownership::Untracked, Some(r)),
            Err(Failure::NotListening)
        );
        assert!(m.confirmed.is_empty())
    }
    #[test]
    fn disabled_removes_only_owned() {
        let r = rule();
        let mut other = r;
        other.listen.set_port(9999);
        let mut m = Mock {
            rules: vec![r, other],
            ..Default::default()
        };
        rebuild(&mut m, r.listen, Ownership::Confirmed(r), None).unwrap();
        assert_eq!(m.rules, [other]);
        assert_eq!(m.confirmed, [Change::Remove(r)])
    }

    #[test]
    fn unrelated_listener_cannot_confirm_install() {
        let r = rule();
        let mut m = Mock {
            foreign: true,
            ..Default::default()
        };
        assert_eq!(
            rebuild(&mut m, r.listen, Ownership::Untracked, Some(r)),
            Err(Failure::NotListening)
        );
        assert_eq!(m.listeners, [r.listen]);
        assert!(m.confirmed.is_empty());
    }
}

#[test]
fn wildcard_and_separate_addresses() {
    let a = "127.0.0.1:1234".parse().unwrap();
    assert!(overlaps(a, "0.0.0.0:1234".parse().unwrap()));
    assert!(overlaps("0.0.0.0:1234".parse().unwrap(), a));
    assert!(!overlaps(a, "127.0.0.2:1234".parse().unwrap()));
    assert!(!overlaps(a, "0.0.0.0:1235".parse().unwrap()));
}

/// Bare ports retain the original loopback storage key. All other listeners
/// carry their address in configuration, ownership records and access grants.
#[derive(
    Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, serde::Serialize, serde::Deserialize,
)]
#[serde(untagged)]
pub enum Entry {
    Local(u16),
    Explicit(std::net::SocketAddrV4),
}
impl Entry {
    pub fn new(addr: SocketAddr) -> Option<Self> {
        let SocketAddr::V4(a) = addr else { return None };
        if a.port() == 0 || a.ip().is_multicast() || a.ip().is_broadcast() {
            return None;
        }
        Some(if *a.ip() == std::net::Ipv4Addr::LOCALHOST {
            Self::Local(a.port())
        } else {
            Self::Explicit(a)
        })
    }
    pub fn address(self) -> SocketAddr {
        match self {
            Self::Local(port) => (std::net::Ipv4Addr::LOCALHOST, port).into(),
            Self::Explicit(addr) => addr.into(),
        }
    }
    pub fn resource(self) -> String {
        self.to_string().replace(':', "@")
    }
}
impl std::str::FromStr for Entry {
    type Err = Failure;
    fn from_str(word: &str) -> Result<Self, Failure> {
        let a = if let Ok(port) = word.parse::<u16>() {
            (std::net::Ipv4Addr::LOCALHOST, port).into()
        } else {
            word.parse().map_err(|_| Failure::Invalid)?
        };
        Self::new(a).ok_or(Failure::Invalid)
    }
}
impl std::fmt::Display for Entry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Local(p) => write!(f, "{p}"),
            Self::Explicit(addr) => write!(f, "{addr}"),
        }
    }
}
#[test]
fn entry_storage_keeps_addresses_distinct() {
    let wildcard = "0.0.0.0:8080".parse::<Entry>().unwrap();
    assert_eq!(wildcard.resource(), "0.0.0.0@8080");
    assert_eq!(
        "127.0.0.1:8080".parse::<Entry>().unwrap().to_string(),
        "8080"
    );
    assert_ne!(wildcard, Entry::Local(8080));
    for invalid in ["0", "224.0.0.1:90", "1.2.3.4:0", "[::1]:22"] {
        assert!(invalid.parse::<Entry>().is_err())
    }
}
