//! One owner thread per listener. Candidate checks never mutate Portproxy.
use super::*;
use portweave_core::schedule::{Debounce, Group, Mode, Scheduler};

#[derive(Default)]
pub(super) struct Probe {
    job: Option<thread::JoinHandle<&'static str>>,
    last: Option<(Instant, &'static str)>,
    misses: Debounce,
}
impl Probe {
    pub(super) fn sample(&mut self, target: SocketAddr, active: bool) -> (&'static str, bool) {
        if !active {
            self.last = None;
            self.misses = Debounce::default();
            if self.job.as_ref().is_some_and(|j| j.is_finished()) {
                self.job.take();
            }
            return ("not_checked", false);
        }
        if self.job.as_ref().is_some_and(|j| j.is_finished()) {
            let result = self.job.take().unwrap().join().unwrap_or("unknown");
            self.misses.record(result == "reachable");
            self.last = Some((Instant::now(), result));
        }
        if self.job.is_none()
            && self
                .last
                .is_none_or(|(at, _)| at.elapsed() >= Duration::from_secs(4))
        {
            self.job = thread::Builder::new()
                .spawn(move || {
                    match std::net::TcpStream::connect_timeout(&target, Duration::from_millis(600))
                    {
                        Ok(_) => "reachable",
                        Err(e) if e.kind() == io::ErrorKind::TimedOut => "timeout",
                        Err(_) => "unreachable",
                    }
                })
                .ok()
        }
        let state = match self.last {
            Some((at, _)) if at.elapsed() > Duration::from_secs(9) => "stale",
            Some((_, state)) => state,
            None => "not_checked",
        };
        (state, self.misses.blocked())
    }
}
pub(crate) fn priority(guid: u128) -> R<u32> {
    let key = root()?;
    let raw = value(&key, &format!("Priority-{guid:032x}"))?;
    raw.map_or(Ok(100), |v| v.parse().map_err(|_| Failure::Invalid))
}
fn run(
    port: Entry,
    configured: bool,
    mut group: Group,
    cache: Cache,
    rx: mpsc::Receiver<()>,
    state: Arc<Mutex<String>>,
) {
    let start = Instant::now();
    let mut scheduler = Scheduler::default();
    let mut probes = group
        .candidates
        .iter()
        .map(|_| Probe::default())
        .collect::<Vec<_>>();
    let mut last = None;
    let mut initial = true;
    let mut failures = vec![String::new(); group.candidates.len()];
    let mut retry = Instant::now();
    loop {
        let now = start.elapsed();
        let mode = open(port)
            .and_then(|key| value(&key, "GroupMode"))
            .ok()
            .flatten();
        if let Some(mode) = mode {
            group.mode = match mode.as_str() {
                "hold" => Mode::Hold,
                "auto" => Mode::Auto,
                _ => Mode::Locked(mode.strip_prefix("lock:").unwrap_or("").to_string()),
            }
        }
        let mut choices = Vec::new();
        let mut reports = Vec::new();
        for (i, c) in group.candidates.iter().enumerate() {
            let target = SocketAddr::from(c.target);
            let matched = if configured {
                cache
                    .check(&c.binding, target.ip())
                    .map_err(|e| format!("{e:?}"))
            } else {
                Err("Disabled".into())
            };
            let p = priority(c.binding.guid);
            let (reach, blocked) = probes[i].sample(target, matched.is_ok() && c.probe);
            let reason = if let Err(why) = matched {
                why
            } else if blocked {
                "ProbeFailed".into()
            } else if p.is_err() {
                "PriorityUnavailable".into()
            } else {
                "ok".into()
            };
            choices.push(if reason == "ok" {
                p.as_ref().ok().copied()
            } else {
                None
            });
            reports.push((p.unwrap_or_default(), reason, reach));
        }
        let choice = scheduler.select(&group, now, &choices);
        let selected = choice.map(|i| &group.candidates[i]);
        let r = Rule {
            listen: port.address(),
            target: selected.unwrap_or(&group.candidates[0]).target.into(),
        };
        let enabled = choice.is_some();
        let mut before = observe(r, enabled, true);
        let switched = choice != last;
        if switched {
            retry = Instant::now()
        }
        last = choice;
        let mut failure = None;
        if (initial || switched || matches!(before, Ok((_, true)))) && Instant::now() >= retry {
            let result = open(port).and_then(|key| {
                let raw = value(&key, "Config")?.ok_or(Failure::Invalid)?;
                let (flag, text) = raw.split_once(" group ").ok_or(Failure::Invalid)?;
                let current: Group = text.parse().map_err(|_| Failure::Invalid)?;
                if (flag == "on") != configured || current.candidates != group.candidates {
                    return Err(Failure::Conflict);
                }
                if journal(&key)?.1.is_some_and(|o| o.listen != r.listen) {
                    return Err(Failure::Uncertain);
                }
                deploy(key, enabled.then_some(r))
            });
            before = observe(r, enabled, false);
            initial = result.is_err();
            if let Err(e) = result {
                if let Some(i) = choice {
                    scheduler.failed(i, start.elapsed());
                    failures[i] = format!("{e:?}");
                }
                retry = Instant::now() + Duration::from_secs(1);
                failure = Some(e)
            } else if let Some(i) = choice {
                failures[i].clear();
                scheduler.confirmed(i)
            }
        }
        let observed = match before {
            Ok((text, _)) => {
                if text.contains("external=true") {
                    failure = Some(Failure::Conflict)
                }
                text
            }
            Err(e) => {
                failure = Some(e);
                "observed=unknown config_state=Unknown listener_ready=unknown".into()
            }
        };
        let summary = group
            .candidates
            .iter()
            .enumerate()
            .map(|(i, c)| {
                let (p, reason, reach) = &reports[i];
                let status = if !failures[i].is_empty() && scheduler.backing_off(i, start.elapsed())
                {
                    &failures[i]
                } else {
                    reason
                };
                format!(
                    "{};{};{};{};{p};{status};{reach}",
                    c.id,
                    c.target,
                    c.binding,
                    if c.probe { "tcp" } else { "off" }
                )
            })
            .collect::<Vec<_>>()
            .join("|");
        let mode = match &group.mode {
            Mode::Auto => "auto".to_string(),
            Mode::Hold => "hold".to_string(),
            Mode::Locked(id) => format!("lock:{id}"),
        };
        let chosen = selected.map_or("-", |c| c.id.as_str());
        let target = selected.map_or_else(|| "none".to_string(), |c| c.target.to_string());
        let reach = choice.map_or("not_checked", |i| reports[i].2);
        let blocked = if configured && !enabled {
            "NoCandidate"
        } else {
            "none"
        };
        let time = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        *state.lock().unwrap()=format!("configured={target} enabled={configured} group={mode} candidates={summary} selected={chosen} blocked={blocked} desired={target} {observed} error={failure:?} target_reachability={reach} sampled={time}");
        if !matches!(
            rx.recv_timeout(Duration::from_secs(1)),
            Err(mpsc::RecvTimeoutError::Timeout)
        ) {
            break;
        }
    }
}
impl Manager {
    pub(super) fn spawn_group(&mut self, port: Entry, enabled: bool, g: Group) -> R<()> {
        let wifi = g
            .candidates
            .iter()
            .filter(|c| enabled && c.binding.wifi)
            .map(|c| c.binding.guid)
            .collect();
        let cache = self.inventory.cache.clone();
        let (stop, rx) = mpsc::channel();
        let state = Arc::new(Mutex::new("observed=unknown initializing".into()));
        let output = state.clone();
        let thread = thread::Builder::new()
            .spawn(move || run(port, enabled, g, cache, rx, output))
            .map_err(|_| Failure::Read)?;
        self.workers.insert(
            port,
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
    pub(super) fn group_command(
        &mut self,
        port: Entry,
        op: &str,
        args: &[&str],
        stored: Option<&str>,
    ) -> R<String> {
        let existing = stored.and_then(|s| s.split_once(" group "));
        let (enabled, text) = match (op, args) {
            ("group", _) => {
                if stored.is_some() && !matches!(existing, Some(("off", _))) {
                    return Err(Failure::Conflict);
                }
                (false, args.join(" "))
            }
            ("mode", [mode]) => {
                let (_, text) = existing.ok_or(Failure::Invalid)?;
                let (_, tail) = text.split_once(' ').ok_or(Failure::Invalid)?;
                format!("{mode} {tail}")
                    .parse::<Group>()
                    .map_err(|_| Failure::Invalid)?;
                open(port)?
                    .set_value("GroupMode", mode)
                    .map_err(|_| Failure::Journal)?;
                return Ok("accepted".into());
            }
            ("enable" | "disable", []) => (
                op == "enable",
                existing.ok_or(Failure::Invalid)?.1.to_string(),
            ),
            ("remove", []) => {
                let ("off", text) = existing.ok_or(Failure::Invalid)? else {
                    return Err(Failure::Conflict);
                };
                let group = text.parse::<Group>().map_err(|_| Failure::Invalid)?;
                let r = Rule {
                    listen: port.address(),
                    target: group.candidates[0].target.into(),
                };
                if observe(r, false, false)?.1 {
                    return Err(Failure::Conflict);
                }
                if let Some(w) = self.workers.remove(&port) {
                    w.shutdown()
                }
                root()?
                    .delete_subkey(port.to_string())
                    .map_err(|_| Failure::Journal)?;
                return Ok("removed".into());
            }
            _ => return Err(Failure::Conflict),
        };
        let group = text.parse::<Group>().map_err(|_| Failure::Invalid)?;
        if group.candidates.iter().any(|c| {
            mapping(&format!("{port} {}", c.target)).is_err()
                || (op == "group" && !self.inventory.cache.validate(&c.binding))
        }) {
            return Err(Failure::Invalid);
        }
        if op != "disable" && crate::tunnels::reserves(port.address()).map_err(|_| Failure::Read)? {
            return Err(Failure::Conflict);
        }
        let (key, _) = root()?
            .create_subkey(port.to_string())
            .map_err(|_| Failure::Journal)?;
        if op != "disable" {
            let (_, old) = journal(&key)?;
            let mut sys = System {
                key: open(port)?,
                port,
                revision: 0,
            };
            let snapshot = sys.read()?;
            if snapshot.mappings.iter().any(|m| Some(*m) != old)
                || (snapshot.mappings.is_empty()
                    && snapshot
                        .listeners
                        .iter()
                        .any(|s| overlaps(*s, port.address())))
            {
                return Err(Failure::Conflict);
            }
        }
        if let Some(w) = self.workers.remove(&port) {
            w.shutdown()
        }
        if op == "group" {
            key.set_value("GroupMode", &args[0])
                .map_err(|_| Failure::Journal)?
        }
        key.set_value(
            "Config",
            &format!("{} group {text}", if enabled { "on" } else { "off" }),
        )
        .map_err(|_| Failure::Journal)?;
        self.spawn_group(port, enabled, group)?;
        Ok("accepted".into())
    }
}
