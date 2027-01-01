//! Pure policy. The platform adapter must validate binaries and probe compatibility.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Client {
    #[default]
    Bundled,
    System,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ClientError {
    Missing,
    Untrusted,
    AgentIncompatible,
}

/// Only the selected client may be probed. Never fall back to another executable.
pub fn select<T>(
    client: Client,
    verify: impl FnOnce(Client) -> Result<T, ClientError>,
) -> Result<T, ClientError> {
    verify(client)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Observation<T> {
    Unknown,
    Stale,
    Read(Option<T>),
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mapping {
    Unknown,
    Stale,
    Missing,
    Unexpected,
    Different,
    Match,
}
/// Compare desired deployment to a fresh mapping. Listener readiness is independent.
pub fn compare<T: Eq>(desired: Option<T>, observed: Observation<T>) -> Mapping {
    match (desired, observed) {
        (_, Observation::Unknown) => Mapping::Unknown,
        (_, Observation::Stale) => Mapping::Stale,
        (Some(_), Observation::Read(None)) => Mapping::Missing,
        (None, Observation::Read(Some(_))) => Mapping::Unexpected,
        (Some(a), Observation::Read(Some(b))) if a != b => Mapping::Different,
        _ => Mapping::Match,
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn no_fallback() {
        assert_eq!(Client::default(), Client::Bundled);
        for client in [Client::Bundled, Client::System] {
            for error in [
                ClientError::Missing,
                ClientError::Untrusted,
                ClientError::AgentIncompatible,
            ] {
                assert_eq!(
                    select::<()>(client, |c| {
                        assert_eq!(c, client);
                        Err(error)
                    }),
                    Err(error)
                );
            }
        }
    }
    #[test]
    fn failed_reads_are_not_absence() {
        for desired in [None, Some(22)] {
            assert_eq!(compare(desired, Observation::Unknown), Mapping::Unknown);
            assert_eq!(compare(desired, Observation::Stale), Mapping::Stale);
        }
    }
    #[test]
    fn reconcile() {
        for (wanted, actual, state) in [
            (None, None, Mapping::Match),
            (None, Some(22), Mapping::Unexpected),
            (Some(22), None, Mapping::Missing),
            (Some(22), Some(23), Mapping::Different),
            (Some(22), Some(22), Mapping::Match),
        ] {
            assert_eq!(compare(wanted, Observation::Read(actual)), state);
        }
    }
}
pub mod agent;
pub mod backup;
pub mod mcp;
pub mod network;
pub mod portproxy;
pub mod schedule;
pub mod ssh;
