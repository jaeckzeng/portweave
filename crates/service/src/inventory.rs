//! The service owns sampling. Readers only consume a cached generation.
use portweave::network::{best_route, enumerate, Adapter};
use portweave_core::network::{hex, Binding, Ineligible};
use std::{
    collections::{BTreeMap, BTreeSet},
    net::IpAddr,
    sync::{mpsc, Arc, RwLock},
    thread,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

#[derive(Default)]
struct State {
    policy: bool,
    demand: BTreeSet<u128>,
    generation: u64,
    sample: Option<(Instant, u64, BTreeMap<u128, Adapter>)>,
}
#[derive(Clone)]
pub struct Cache(Arc<RwLock<State>>);
pub struct Inventory {
    pub cache: Cache,
    signal: mpsc::Sender<()>,
    thread: Option<thread::JoinHandle<()>>,
}
impl Drop for Inventory {
    fn drop(&mut self) {
        let (discard, _) = mpsc::channel();
        drop(std::mem::replace(&mut self.signal, discard));
        if let Some(h) = self.thread.take() {
            let _ = h.join();
        }
    }
}
impl Inventory {
    pub fn start(policy: bool) -> std::io::Result<Self> {
        let cache = Cache(Arc::new(RwLock::new(State {
            policy,
            ..Default::default()
        })));
        let sampler = cache.clone();
        let (signal, rx) = mpsc::channel();
        let thread = thread::Builder::new().spawn(move || loop {
            let since = Instant::now();
            let (policy, demand, generation) = {
                let s = sampler.0.read().unwrap();
                (s.policy, s.demand.clone(), s.generation)
            };
            let mut sample = enumerate().ok();
            if policy {
                if let Some(rows) = sample.as_mut() {
                    for guid in &demand {
                        if sampler.0.read().unwrap().generation != generation {
                            break;
                        }
                        if let Some(nic) = rows.get_mut(guid) {
                            nic.current_wifi(policy, true)
                        }
                    }
                }
            }
            {
                let mut s = sampler.0.write().unwrap();
                if s.generation == generation {
                    let time = SystemTime::now()
                        .duration_since(UNIX_EPOCH)
                        .unwrap_or_default()
                        .as_secs();
                    s.sample = sample.map(|rows| (since, time, rows));
                }
            }
            if let Err(mpsc::RecvTimeoutError::Disconnected) =
                rx.recv_timeout(Duration::from_secs(1).saturating_sub(since.elapsed()))
            {
                break;
            }
        })?;
        Ok(Self {
            cache,
            signal,
            thread: Some(thread),
        })
    }
    pub fn configure(&self, policy: bool, demand: BTreeSet<u128>) {
        let mut s = self.cache.0.write().unwrap();
        if s.policy == policy && s.demand == demand {
            return;
        }
        s.generation += 1;
        s.policy = policy;
        s.demand = demand;
        let wanted = s.demand.clone();
        if let Some((_, _, rows)) = &mut s.sample {
            for (id, nic) in rows {
                if nic.interface.wifi && (!policy || !wanted.contains(id)) {
                    nic.current_wifi(false, false)
                }
            }
        }
        let _ = self.signal.send(());
    }
}
fn join<T: ToString>(values: &[T]) -> String {
    values
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(",")
}
impl Cache {
    pub fn policy(&self) -> bool {
        self.0.read().is_ok_and(|s| s.policy)
    }
    pub fn validate(&self, b: &Binding) -> bool {
        self.0.read().is_ok_and(|s| {
            (!b.wifi || s.policy)
                && s.sample.as_ref().is_some_and(|(at, _, rows)| {
                    at.elapsed() < Duration::from_secs(3)
                        && rows
                            .get(&b.guid)
                            .is_some_and(|r| r.interface.wifi == b.wifi)
                })
        })
    }
    pub fn check(&self, b: &Binding, target: IpAddr) -> Result<(), Ineligible> {
        let route = best_route(target);
        let s = self
            .0
            .read()
            .map_err(|_| Ineligible::ObservationUnavailable)?;
        if b.wifi && !s.policy {
            return Err(Ineligible::PolicyDisabled);
        }
        let (_, _, rows) = s
            .sample
            .as_ref()
            .filter(|(at, _, _)| at.elapsed() < Duration::from_secs(3))
            .ok_or(Ineligible::ObservationUnavailable)?;
        b.check(
            s.policy,
            rows.get(&b.guid).map(|r| &r.interface),
            target,
            route,
        )
    }
    pub fn list(&self) -> String {
        let Ok(s) = self.0.read() else {
            return "error inventory unavailable".into();
        };
        let Some((_, time, rows)) = s
            .sample
            .as_ref()
            .filter(|(at, _, _)| at.elapsed() < Duration::from_secs(3))
        else {
            return format!("interfaces wifi={} sampled=unknown", s.policy);
        };
        let mut out = format!("interfaces wifi={} sampled={time}", s.policy);
        for (id, row) in rows {
            let n = &row.interface;
            let (alias, purpose) = crate::proxy::labels(*id);
            let priority = crate::proxy::priority(*id)
                .map(|p| p.to_string())
                .unwrap_or_default();
            let ssid = n.ssid.as_deref().map(hex).unwrap_or_default();
            let bssid = row.bssid.map(|v| hex(&v)).unwrap_or_default();
            let signal = row.signal.map(|x| x.to_string()).unwrap_or_default();
            out.push_str(&format!("\n{id:032x} type={} present=true enabled={} up={} connected={} name={} description={} mac={} addresses={} gateways={} dns={} dhcp4={} metric4={} metric6={} tx={} rx={} ssid={ssid} bssid={bssid} signal={signal} priority={priority} alias={alias} purpose={purpose}",row.kind,n.enabled,n.up,n.connected,hex(row.name.as_bytes()),hex(row.description.as_bytes()),hex(&row.mac),join(&n.addresses),join(&row.gateways),join(&row.dns),row.dhcp_v4,row.metric_v4,row.metric_v6,row.tx,row.rx));
        }
        out
    }
}
