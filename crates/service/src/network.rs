//! Read-only IP Helper and WLAN observations. No scan, profile or route mutation APIs.
use portweave_core::network::{Interface, Prefix};
use std::{
    collections::BTreeMap,
    io,
    mem::size_of,
    net::IpAddr,
    ptr::{null, null_mut},
};
use windows_sys::{
    core::GUID,
    Win32::{
        NetworkManagement::{IpHelper::*, Ndis::*, WiFi::*},
        Networking::WinSock::*,
    },
};

pub struct Adapter {
    pub interface: Interface,
    pub name: String,
    pub description: String,
    pub kind: &'static str,
    pub mac: Vec<u8>,
    pub gateways: Vec<IpAddr>,
    pub dns: Vec<IpAddr>,
    pub dhcp_v4: bool,
    pub metric_v4: u32,
    pub metric_v6: u32,
    pub tx: u64,
    pub rx: u64,
    pub bssid: Option<[u8; 6]>,
    pub signal: Option<u32>,
}
fn guid(id: &GUID) -> u128 {
    (u128::from(id.data1) << 96)
        | (u128::from(id.data2) << 80)
        | (u128::from(id.data3) << 64)
        | u128::from(u64::from_be_bytes(id.data4))
}
fn wide(s: &[u16]) -> String {
    String::from_utf16_lossy(&s[..s.iter().position(|c| *c == 0).unwrap_or(s.len())])
}
fn row(luid: NET_LUID_LH) -> io::Result<MIB_IF_ROW2> {
    let mut item = MIB_IF_ROW2 {
        InterfaceLuid: luid,
        ..Default::default()
    };
    // SAFETY: item is a full, writable MIB_IF_ROW2 initialized with an OS LUID.
    let status = unsafe { GetIfEntry2(&mut item) };
    if status != 0 {
        return Err(io::Error::from_raw_os_error(status as i32));
    }
    Ok(item)
}
pub fn best_route(target: IpAddr) -> Option<u128> {
    let destination = match target {
        IpAddr::V4(v) => SOCKADDR_INET {
            Ipv4: SOCKADDR_IN {
                sin_family: AF_INET,
                sin_addr: IN_ADDR {
                    S_un: IN_ADDR_0 {
                        S_addr: u32::from_ne_bytes(v.octets()),
                    },
                },
                ..Default::default()
            },
        },
        IpAddr::V6(v) => SOCKADDR_INET {
            Ipv6: SOCKADDR_IN6 {
                sin6_family: AF_INET6,
                sin6_addr: IN6_ADDR {
                    u: IN6_ADDR_0 { Byte: v.octets() },
                },
                ..Default::default()
            },
        },
    };
    let mut route = MIB_IPFORWARD_ROW2::default();
    let mut source = SOCKADDR_INET::default();
    // SAFETY: do not constrain interface or source. Both outputs remain valid.
    if unsafe { GetBestRoute2(null(), 0, null(), &destination, 0, &mut route, &mut source) } != 0 {
        return None;
    }
    Some(guid(&row(route.InterfaceLuid).ok()?.InterfaceGuid))
}
unsafe fn address(s: SOCKET_ADDRESS) -> Option<IpAddr> {
    if s.lpSockaddr.is_null() || s.iSockaddrLength < 2 {
        return None;
    }
    // SAFETY: caller holds the OS allocation and each family-specific size is checked.
    unsafe {
        match (*s.lpSockaddr).sa_family {
            AF_INET if s.iSockaddrLength as usize >= size_of::<SOCKADDR_IN>() => Some(
                (*s.lpSockaddr.cast::<SOCKADDR_IN>())
                    .sin_addr
                    .S_un
                    .S_addr
                    .to_ne_bytes()
                    .into(),
            ),
            AF_INET6 if s.iSockaddrLength as usize >= size_of::<SOCKADDR_IN6>() => Some(
                (*s.lpSockaddr.cast::<SOCKADDR_IN6>())
                    .sin6_addr
                    .u
                    .Byte
                    .into(),
            ),
            _ => None,
        }
    }
}

pub fn enumerate() -> io::Result<BTreeMap<u128, Adapter>> {
    let mut bytes = 16384u32;
    for _ in 0..4 {
        if bytes == 0 || bytes > 16 * 1024 * 1024 {
            return Err(io::ErrorKind::InvalidData.into());
        }
        let mut data = vec![0u64; (bytes as usize).div_ceil(8)];
        let mut current = data.as_mut_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>();
        // SAFETY: DWORD byte size, 8-byte aligned storage, kept alive through list traversal.
        let rc = unsafe {
            GetAdaptersAddresses(
                AF_UNSPEC.into(),
                GAA_FLAG_INCLUDE_ALL_INTERFACES
                    | GAA_FLAG_INCLUDE_GATEWAYS
                    | GAA_FLAG_SKIP_ANYCAST
                    | GAA_FLAG_SKIP_MULTICAST,
                null(),
                current,
                &mut bytes,
            )
        };
        if rc == 111 {
            continue;
        }
        if rc == 232 {
            return Ok(BTreeMap::new());
        }
        if rc != 0 {
            return Err(io::Error::from_raw_os_error(rc as i32));
        }
        let mut result = BTreeMap::new();
        // SAFETY: all Next and address pointers come from this successful IP Helper call.
        unsafe {
            while let Some(item) = current.as_ref() {
                current = item.Next;
                let Ok(info) = row(item.Luid) else { continue };
                let id = guid(&info.InterfaceGuid);
                if id == 0 {
                    continue;
                }
                let mut addresses = Vec::new();
                let mut unicast = item.FirstUnicastAddress;
                while let Some(a) = unicast.as_ref() {
                    if a.DadState == IpDadStatePreferred {
                        if let Some(prefix) =
                            address(a.Address).and_then(|ip| Prefix::new(ip, a.OnLinkPrefixLength))
                        {
                            addresses.push(prefix)
                        }
                    }
                    unicast = a.Next
                }
                let mut gateways = Vec::new();
                let mut gateway = item.FirstGatewayAddress;
                while let Some(a) = gateway.as_ref() {
                    gateways.extend(address(a.Address));
                    gateway = a.Next
                }
                let mut dns = Vec::new();
                let mut server = item.FirstDnsServerAddress;
                while let Some(a) = server.as_ref() {
                    dns.extend(address(a.Address));
                    server = a.Next
                }
                let wifi = info.Type == IF_TYPE_IEEE80211;
                let description = wide(&info.Description);
                let lower = description.to_ascii_lowercase();
                let kind = if wifi {
                    "wifi"
                } else if lower.contains("rndis") || lower.contains("remote ndis") {
                    "rndis"
                } else if info.Type == IF_TYPE_ETHERNET_CSMACD {
                    "ethernet"
                } else if info.Type == IF_TYPE_SOFTWARE_LOOPBACK {
                    "loopback"
                } else {
                    "other"
                };
                let interface = Interface {
                    guid: id,
                    wifi,
                    enabled: info.AdminStatus == NET_IF_ADMIN_STATUS_UP,
                    up: info.OperStatus == IfOperStatusUp,
                    connected: info.MediaConnectState == MediaConnectStateConnected,
                    addresses,
                    ssid: None,
                };
                result.insert(
                    id,
                    Adapter {
                        interface,
                        name: wide(&info.Alias),
                        description,
                        kind,
                        mac: info
                            .PhysicalAddress
                            .get(..info.PhysicalAddressLength as usize)
                            .unwrap_or_default()
                            .to_vec(),
                        gateways,
                        dns,
                        dhcp_v4: item.Anonymous2.Flags & IP_ADAPTER_DHCP_ENABLED != 0,
                        metric_v4: item.Ipv4Metric,
                        metric_v6: item.Ipv6Metric,
                        tx: info.TransmitLinkSpeed,
                        rx: info.ReceiveLinkSpeed,
                        bssid: None,
                        signal: None,
                    },
                );
            }
        }
        return Ok(result);
    }
    Err(io::ErrorKind::Interrupted.into())
}

impl Adapter {
    pub fn current_wifi(&mut self, policy: bool, enabled_binding: bool) {
        self.interface.ssid = None;
        self.bssid = None;
        self.signal = None;
        if !policy || !enabled_binding || !self.interface.wifi || !self.interface.connected {
            return;
        }
        let id = GUID::from_u128(self.interface.guid);
        let mut handle = null_mut();
        let mut version = 0;
        let mut bytes = 0;
        let mut data = null_mut();
        // SAFETY: WLAN owns the query buffer until WlanFreeMemory. Only query the
        // current connection, never enumerate available networks.
        unsafe {
            if WlanOpenHandle(2, null(), &mut version, &mut handle) != 0 {
                return;
            }
            let rc = WlanQueryInterface(
                handle,
                &id,
                wlan_intf_opcode_current_connection,
                null(),
                &mut bytes,
                &mut data,
                null_mut(),
            );
            if rc == 0 && !data.is_null() {
                if bytes as usize >= size_of::<WLAN_CONNECTION_ATTRIBUTES>() {
                    let connection = &*data.cast::<WLAN_CONNECTION_ATTRIBUTES>();
                    if connection.isState == wlan_interface_state_connected {
                        let a = &connection.wlanAssociationAttributes;
                        let ssid = &a.dot11Ssid;
                        self.interface.ssid = ssid
                            .ucSSID
                            .get(..ssid.uSSIDLength as usize)
                            .map(<[u8]>::to_vec);
                        self.bssid = Some(a.dot11Bssid);
                        self.signal = Some(a.wlanSignalQuality);
                    } else {
                        self.interface.connected = false
                    }
                }
                WlanFreeMemory(data);
            }
            WlanCloseHandle(handle, null());
        }
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn loopback_route_uses_an_enumerated_interface() {
        let rows = enumerate().unwrap();
        let id = best_route("127.0.0.1".parse().unwrap()).unwrap();
        assert_eq!(rows[&id].kind, "loopback");
        assert!(rows[&id]
            .interface
            .addresses
            .iter()
            .any(|ip| ip.address.is_loopback()));
        assert!(rows.values().all(|a| a.interface.ssid.is_none()));
    }
}
