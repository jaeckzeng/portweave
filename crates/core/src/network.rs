//! Eligibility is a pure check of one current observation. No interface selection
//! here changes the route Windows will use for a forwarded connection.
use std::{net::IpAddr, str::FromStr};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Prefix {
    pub address: IpAddr,
    pub length: u8,
}
impl Prefix {
    pub fn new(address: IpAddr, length: u8) -> Option<Self> {
        (length <= if address.is_ipv4() { 32 } else { 128 }).then_some(Self { address, length })
    }
    pub fn contains(&self, value: IpAddr) -> bool {
        let bits = match (self.address, value) {
            (IpAddr::V4(a), IpAddr::V4(b)) => (u32::from(a) ^ u32::from(b)).leading_zeros(),
            (IpAddr::V6(a), IpAddr::V6(b)) => (u128::from(a) ^ u128::from(b)).leading_zeros(),
            _ => return false,
        };
        bits >= u32::from(self.length)
    }
}
impl FromStr for Prefix {
    type Err = &'static str;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let (ip, len) = s.split_once('/').ok_or("missing prefix")?;
        Self::new(
            ip.parse().map_err(|_| "invalid address")?,
            len.parse().map_err(|_| "invalid prefix")?,
        )
        .ok_or("invalid prefix length")
    }
}
impl std::fmt::Display for Prefix {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}/{}", self.address, self.length)
    }
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Binding {
    pub guid: u128,
    pub wifi: bool,
    pub ssid: Option<Vec<u8>>,
    pub expected: Option<Prefix>,
    pub same_subnet: bool,
}
#[derive(Clone, Debug)]
pub struct Interface {
    pub guid: u128,
    pub wifi: bool,
    pub enabled: bool,
    pub up: bool,
    pub connected: bool,
    pub addresses: Vec<Prefix>,
    pub ssid: Option<Vec<u8>>,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Ineligible {
    PolicyDisabled,
    Missing,
    KindChanged,
    Disabled,
    Disconnected,
    WifiDisconnected,
    SsidUnknown,
    SsidMismatch,
    AddressMissing,
    LocalNetworkMismatch,
    SubnetMismatch,
    RouteUnknown,
    WrongRoute,
    ObservationUnavailable,
}
pub fn needs_wlan(policy: bool, enabled: bool, binding: &Binding) -> bool {
    policy && enabled && binding.wifi
}

impl Binding {
    pub fn check(
        &self,
        policy: bool,
        interface: Option<&Interface>,
        target: IpAddr,
        route: Option<u128>,
    ) -> Result<(), Ineligible> {
        use Ineligible::*;
        if self.wifi && !policy {
            return Err(PolicyDisabled);
        }
        let nic = interface.filter(|i| i.guid == self.guid).ok_or(Missing)?;
        if nic.wifi != self.wifi {
            return Err(KindChanged);
        }
        if !nic.enabled {
            return Err(Disabled);
        }
        if !nic.up || !nic.connected {
            return Err(if nic.wifi {
                WifiDisconnected
            } else {
                Disconnected
            });
        }
        if let Some(required) = &self.ssid {
            let actual = nic.ssid.as_ref().ok_or(SsidUnknown)?;
            if actual != required {
                return Err(SsidMismatch);
            }
        }
        let mut failure = AddressMissing;
        for addr in &nic.addresses {
            if addr.address.is_ipv4() != target.is_ipv4()
                || addr.address.is_unspecified()
                || addr.address.is_multicast()
            {
                continue;
            }
            if self.expected.is_some_and(|net| !net.contains(addr.address)) {
                if failure == AddressMissing {
                    failure = LocalNetworkMismatch
                }
                continue;
            }
            if self.same_subnet && !addr.contains(target) {
                failure = SubnetMismatch;
                continue;
            }
            return match route {
                None => Err(RouteUnknown),
                Some(guid) if guid != self.guid => Err(WrongRoute),
                _ => Ok(()),
            };
        }
        Err(failure)
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use Ineligible::*;
    fn fixture() -> (Binding, Interface) {
        (
            Binding {
                guid: 7,
                wifi: true,
                ssid: Some(b"device".to_vec()),
                expected: None,
                same_subnet: true,
            },
            Interface {
                guid: 7,
                wifi: true,
                enabled: true,
                up: true,
                connected: true,
                addresses: vec![
                    "10.0.0.1/8".parse().unwrap(),
                    "192.0.2.129/25".parse().unwrap(),
                ],
                ssid: Some(b"device".to_vec()),
            },
        )
    }
    #[test]
    fn boundaries_and_families() {
        for (net, inside, outside) in [
            ("192.0.2.9/25", "192.0.2.127", "192.0.2.128"),
            ("192.0.2.9/23", "192.0.3.254", "192.0.4.1"),
            ("2001:db8::1/127", "2001:db8::", "2001:db8::2"),
            ("::/0", "fe80::1", "192.0.2.1"),
            ("192.0.2.1/32", "192.0.2.1", "192.0.2.2"),
        ] {
            let p: Prefix = net.parse().unwrap();
            assert!(p.contains(inside.parse().unwrap()));
            assert!(!p.contains(outside.parse().unwrap()))
        }
        for bad in ["::1/129", "0.0.0.0/33", "example/24", "10.0.0.1"] {
            assert!(bad.parse::<Prefix>().is_err())
        }
    }
    #[test]
    fn wifi_policy_and_identity() {
        let (b, mut nic) = fixture();
        let check = |n: &Interface| b.check(true, Some(n), "192.0.2.150".parse().unwrap(), Some(7));
        assert!(!needs_wlan(false, true, &b));
        assert!(!needs_wlan(true, false, &b));
        assert!(needs_wlan(true, true, &b));
        assert_eq!(
            b.check(false, None, "192.0.2.150".parse().unwrap(), None),
            Err(PolicyDisabled)
        );
        assert_eq!(check(&nic), Ok(()));
        nic.ssid = None;
        assert_eq!(check(&nic), Err(SsidUnknown));
        nic.ssid = Some(b"Device".to_vec());
        assert_eq!(check(&nic), Err(SsidMismatch));
        nic.connected = false;
        assert_eq!(check(&nic), Err(WifiDisconnected));
        nic.guid = 8;
        assert_eq!(check(&nic), Err(Missing));
    }
    #[test]
    fn matching_address_and_route_are_both_required() {
        let (mut b, nic) = fixture();
        let target = "192.0.2.50".parse().unwrap();
        assert_eq!(
            b.check(true, Some(&nic), target, Some(7)),
            Err(SubnetMismatch)
        );
        b.expected = Some("10.0.0.0/8".parse().unwrap());
        assert_eq!(
            b.check(true, Some(&nic), "192.0.2.150".parse().unwrap(), Some(7)),
            Err(SubnetMismatch)
        );
        b.same_subnet = false;
        assert_eq!(b.check(true, Some(&nic), target, None), Err(RouteUnknown));
        assert_eq!(b.check(true, Some(&nic), target, Some(8)), Err(WrongRoute));
        assert_eq!(b.check(true, Some(&nic), target, Some(7)), Ok(()));
        b.expected = Some("172.16.0.0/12".parse().unwrap());
        assert_eq!(
            b.check(true, Some(&nic), target, Some(7)),
            Err(LocalNetworkMismatch)
        );
    }
}

pub fn hex(data: &[u8]) -> String {
    use std::fmt::Write;
    let mut text = String::with_capacity(data.len() * 2);
    for byte in data {
        write!(text, "{byte:02x}").unwrap()
    }
    text
}
impl FromStr for Binding {
    type Err = &'static str;
    fn from_str(data: &str) -> Result<Self, Self::Err> {
        let fields = data.split(',').collect::<Vec<_>>();
        let [id, kind, expected, same, ssid] = fields.as_slice() else {
            return Err("invalid binding");
        };
        if id.len() != 32 || !id.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err("invalid GUID");
        }
        let guid = u128::from_str_radix(id, 16).map_err(|_| "invalid GUID")?;
        if guid == 0 {
            return Err("empty GUID");
        }
        let wifi = match *kind {
            "wifi" => true,
            "wired" => false,
            _ => return Err("unknown adapter type"),
        };
        let expected = if *expected == "-" {
            None
        } else {
            Some(expected.parse()?)
        };
        let same_subnet = match *same {
            "same" => true,
            "routed" => false,
            _ => return Err("invalid subnet policy"),
        };
        let ssid = if *ssid == "-" {
            None
        } else {
            if !wifi
                || ssid.is_empty()
                || ssid.len() > 64
                || !ssid.len().is_multiple_of(2)
                || !ssid.bytes().all(|b| b.is_ascii_hexdigit())
            {
                return Err("invalid SSID");
            }
            Some(
                (0..ssid.len())
                    .step_by(2)
                    .map(|i| u8::from_str_radix(&ssid[i..i + 2], 16).unwrap())
                    .collect(),
            )
        };
        Ok(Self {
            guid,
            wifi,
            expected,
            same_subnet,
            ssid,
        })
    }
}
impl std::fmt::Display for Binding {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{:032x},{},{},{},{}",
            self.guid,
            if self.wifi { "wifi" } else { "wired" },
            self.expected.map_or_else(|| "-".into(), |p| p.to_string()),
            if self.same_subnet { "same" } else { "routed" },
            self.ssid.as_deref().map_or_else(|| "-".into(), hex)
        )
    }
}
#[test]
fn binding_round_trip() {
    let base = "00000000000000000000000000000007";
    for valid in [
        "wired,-,same,-",
        "wifi,192.0.2.0/24,routed,610062ff",
        "wifi,-,same,-",
    ] {
        let text = format!("{base},{valid}");
        assert_eq!(text.parse::<Binding>().unwrap().to_string(), text)
    }
    for invalid in [
        "wired,-,same,01",
        "wifi,-,bad,-",
        "wifi,-,same,1",
        "wifi,-,same,表",
        "wifi,-,same,",
        "wifi,-,same,-,extra",
    ] {
        assert!(format!("{base},{invalid}").parse::<Binding>().is_err())
    }
}

/// Optional local interface metadata uses one UTF-8 hex word per field.
pub fn label(raw: &str) -> Option<String> {
    if raw == "-" {
        return Some(String::new());
    }
    if raw.is_empty()
        || raw.len() > 384
        || !raw.len().is_multiple_of(2)
        || !raw.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return None;
    }
    let bytes = (0..raw.len())
        .step_by(2)
        .map(|n| u8::from_str_radix(&raw[n..n + 2], 16))
        .collect::<Result<Vec<_>, _>>()
        .ok()?;
    String::from_utf8(bytes)
        .ok()
        .filter(|s| s.chars().count() <= 64 && !s.chars().any(char::is_control))
}
#[test]
fn labels_validate_text_and_framing() {
    assert_eq!(label(&hex("调试 A".as_bytes())).as_deref(), Some("调试 A"));
    for value in ["", "ff", "a", "000a", "zz", "é"] {
        assert!(label(value).is_none())
    }
    assert!(label(&"61".repeat(65)).is_none());
}
