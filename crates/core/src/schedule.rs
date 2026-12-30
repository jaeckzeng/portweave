//! Deterministic arbitration. A selected index is a request for deployment,
//! never evidence of an installed rule. Candidate order is persisted.
use crate::network::Binding;
use std::{net::SocketAddrV4, str::FromStr, time::Duration};
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Candidate {
    pub id: String,
    pub target: SocketAddrV4,
    pub binding: Binding,
    pub probe: bool,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Mode {
    Auto,
    Hold,
    Locked(String),
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Group {
    pub mode: Mode,
    pub candidates: Vec<Candidate>,
}
impl FromStr for Group {
    type Err = &'static str;
    fn from_str(input: &str) -> Result<Self, Self::Err> {
        let mut parts = input.split_ascii_whitespace();
        let mode = match parts.next() {
            Some("auto") => Mode::Auto,
            Some("hold") => Mode::Hold,
            Some(word) if word.starts_with("lock:") => Mode::Locked(word[5..].to_string()),
            _ => return Err("invalid mode"),
        };
        let mut candidates = Vec::<Candidate>::new();
        for spec in parts {
            let values = spec.split(';').collect::<Vec<_>>();
            let [id, target, binding, probe] = values.as_slice() else {
                return Err("invalid candidate");
            };
            if id.is_empty()
                || id.len() > 48
                || !id
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"_-.".contains(&b))
                || candidates.iter().any(|c| c.id == *id)
            {
                return Err("duplicate or invalid ID");
            }
            let target = target
                .parse::<SocketAddrV4>()
                .map_err(|_| "invalid target")?;
            let ip = target.ip();
            if target.port() == 0 || ip.is_unspecified() || ip.is_multicast() || ip.is_broadcast() {
                return Err("invalid target");
            }
            let binding: Binding = binding.parse()?;
            if binding.expected.is_some_and(|p| !p.address.is_ipv4()) {
                return Err("wrong address family");
            }
            let probe = match *probe {
                "off" => false,
                "tcp" => true,
                _ => return Err("invalid probe policy"),
            };
            candidates.push(Candidate {
                id: id.to_string(),
                target,
                binding,
                probe,
            });
        }
        if candidates.is_empty() {
            return Err("empty group");
        }
        if matches!(&mode,Mode::Locked(name) if !candidates.iter().any(|c|&c.id==name)) {
            return Err("lock target not found");
        }
        Ok(Self { mode, candidates })
    }
}
#[derive(Debug, Default, Clone, Copy)]
struct State {
    since: Option<Duration>,
    retry_at: Duration,
    failures: u8,
}
#[derive(Debug, Default)]
pub struct Scheduler {
    states: Vec<State>,
    current: Option<usize>,
    last: Option<Duration>,
}
impl Scheduler {
    pub fn failed(&mut self, index: usize, now: Duration) {
        if let Some(s) = self.states.get_mut(index) {
            s.since = None;
            s.retry_at = now + Duration::from_secs((1u64 << s.failures.min(6)).min(60));
            s.failures = s.failures.saturating_add(1);
            if self.current == Some(index) {
                self.current = None
            }
        }
    }
    pub fn confirmed(&mut self, index: usize) {
        if let Some(s) = self.states.get_mut(index) {
            s.failures = 0
        }
    }
    pub fn backing_off(&self, index: usize, now: Duration) -> bool {
        self.states.get(index).is_some_and(|s| s.retry_at > now)
    }
    /// A None priority indicates a hard failure or a debounced probe failure.
    /// The group must be replaced with a fresh scheduler if its order changes.
    pub fn select(
        &mut self,
        group: &Group,
        now: Duration,
        priorities: &[Option<u32>],
    ) -> Option<usize> {
        if priorities.len() != group.candidates.len() {
            *self = Self::default();
            return None;
        }
        self.states.resize(priorities.len(), State::default());
        let gap = self
            .last
            .is_some_and(|last| now < last || now - last > Duration::from_secs(2));
        self.last = Some(now);
        for (s, p) in self.states.iter_mut().zip(priorities) {
            if gap || p.is_none() || s.retry_at > now {
                s.since = None
            }
            if p.is_some() && s.retry_at <= now {
                s.since.get_or_insert(now);
            }
        }
        let eligible = |i: usize| self.states.get(i).is_some_and(|s| s.since.is_some());
        let best = |stable: bool| {
            (0..priorities.len())
                .filter(|&i| {
                    eligible(i)
                        && (!stable
                            || now.saturating_sub(self.states[i].since.unwrap())
                                >= Duration::from_secs(3))
                })
                .min_by_key(|&i| priorities[i])
        };
        self.current = match &group.mode {
            Mode::Locked(name) => group
                .candidates
                .iter()
                .position(|c| &c.id == name)
                .filter(|&i| eligible(i)),
            mode => match self.current.filter(|&i| eligible(i)) {
                None => best(false),
                Some(i) if *mode == Mode::Auto => best(true)
                    .filter(|&j| priorities[j] < priorities[i])
                    .or(Some(i)),
                current => current,
            },
        };
        self.current
    }
}
#[derive(Debug, Default)]
pub struct Debounce(u8);
impl Debounce {
    pub fn record(&mut self, reachable: bool) {
        self.0 = if reachable {
            0
        } else {
            self.0.saturating_add(1)
        }
    }
    pub fn blocked(&self) -> bool {
        self.0 >= 3
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    fn group(mode: &str) -> Group {
        format!("{mode} a;192.0.2.1:22;{:032x},wired,-,same,-;off b;192.0.2.2:22;{:032x},wifi,-,same,61;tcp",1,2).parse().unwrap()
    }
    fn tick(
        s: &mut Scheduler,
        g: &Group,
        time: u64,
        a: Option<u32>,
        b: Option<u32>,
    ) -> Option<usize> {
        s.select(g, Duration::from_millis(time), &[a, b])
    }
    #[test]
    fn tie_preserves_current_and_recovery_needs_continuity() {
        let g = group("auto");
        let mut s = Scheduler::default();
        assert_eq!(tick(&mut s, &g, 0, Some(2), Some(2)), Some(0));
        assert_eq!(tick(&mut s, &g, 100, None, Some(2)), Some(1));
        for t in [200, 1200, 2200, 3199] {
            assert_eq!(tick(&mut s, &g, t, Some(1), Some(2)), Some(1))
        }
        assert_eq!(tick(&mut s, &g, 3200, Some(1), Some(2)), Some(0));
        assert_eq!(tick(&mut s, &g, 3300, None, None), None);
        assert_eq!(tick(&mut s, &g, 3400, None, Some(2)), Some(1));
        for t in [3500, 7500, 8500, 9500, 10500] {
            assert_eq!(tick(&mut s, &g, t, Some(2), Some(2)), Some(1))
        }
    }
    #[test]
    fn lock_never_fails_over_and_hold_only_switches_on_loss() {
        for mode in ["hold", "lock:b"] {
            let g = group(mode);
            let mut s = Scheduler::default();
            assert_eq!(tick(&mut s, &g, 0, None, Some(9)), Some(1));
            for i in 1..7 {
                assert_eq!(tick(&mut s, &g, i * 1000, Some(1), Some(9)), Some(1))
            }
            assert_eq!(
                tick(&mut s, &g, 7000, Some(1), None),
                if mode == "hold" { Some(0) } else { None }
            );
        }
    }
    #[test]
    fn failed_deployment_temporarily_excludes_candidate() {
        let g = group("auto");
        let mut s = Scheduler::default();
        assert_eq!(tick(&mut s, &g, 0, Some(1), Some(2)), Some(0));
        s.failed(0, Duration::ZERO);
        assert_eq!(tick(&mut s, &g, 0, Some(1), Some(2)), Some(1));
        for i in 1..4 {
            assert_eq!(tick(&mut s, &g, i * 1000, Some(1), Some(2)), Some(1))
        }
        assert_eq!(tick(&mut s, &g, 4000, Some(1), Some(2)), Some(0));
    }
    #[test]
    fn probe_requires_three_consecutive_failures() {
        let mut p = Debounce::default();
        for ok in [false, false, true, false, false] {
            p.record(ok);
            assert!(!p.blocked())
        }
        p.record(false);
        assert!(p.blocked());
        p.record(true);
        assert!(!p.blocked())
    }
    #[test]
    fn reject_bad_group() {
        for input in [
            "auto",
            "lock:missing a;192.0.2.1:22;00000000000000000000000000000001,wired,-,same,-;off",
            "auto invalid",
        ] {
            assert!(input.parse::<Group>().is_err())
        }
    }
}
