//! Windows route ownership and interface-bound egress for rule routing and the desktop tunnel.
use anyhow::{ensure, Context, Result};
use std::{
    collections::HashMap,
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    os::windows::io::{AsRawSocket, RawSocket},
};
use tokio::net::{TcpSocket, TcpStream, UdpSocket};
use windows_sys::Win32::{NetworkManagement::IpHelper::*, Networking::WinSock::*};

mod unicast;
use unicast::{Destinations, UnicastDevice};

fn check(status: u32) -> io::Result<()> {
    if status == 0 {
        Ok(())
    } else {
        Err(io::Error::from_raw_os_error(status as i32))
    }
}

fn address(ip: IpAddr) -> SOCKADDR_INET {
    match ip {
        IpAddr::V4(ip) => SOCKADDR_INET {
            Ipv4: SOCKADDR_IN {
                sin_family: AF_INET,
                sin_addr: IN_ADDR {
                    S_un: IN_ADDR_0 {
                        S_addr: u32::from_ne_bytes(ip.octets()),
                    },
                },
                ..Default::default()
            },
        },
        IpAddr::V6(ip) => SOCKADDR_INET {
            Ipv6: SOCKADDR_IN6 {
                sin6_family: AF_INET6,
                sin6_addr: IN6_ADDR {
                    u: IN6_ADDR_0 { Byte: ip.octets() },
                },
                ..Default::default()
            },
        },
    }
}

// Every prefix below comes from an IP Helper route row, whose discriminant is si_family.
fn ip_value(addr: &SOCKADDR_INET) -> Option<IpAddr> {
    unsafe {
        match addr.si_family {
            AF_INET => Some(Ipv4Addr::from(addr.Ipv4.sin_addr.S_un.S_addr.to_ne_bytes()).into()),
            AF_INET6 => Some(Ipv6Addr::from(addr.Ipv6.sin6_addr.u.Byte).into()),
            _ => None,
        }
    }
}

#[derive(Clone)]
struct Route {
    network: IpAddr,
    prefix: u8,
    interface: u32,
    metric: u32,
}

impl Route {
    fn matches(&self, dest: IpAddr) -> bool {
        let bits = match (self.network, dest) {
            (IpAddr::V4(a), IpAddr::V4(b)) => (u32::from(a) ^ u32::from(b)).leading_zeros(),
            (IpAddr::V6(a), IpAddr::V6(b)) => (u128::from(a) ^ u128::from(b)).leading_zeros(),
            _ => return false,
        };
        bits >= u32::from(self.prefix)
    }
}

pub struct Egress {
    routes: Vec<Route>,
    dns: Vec<(Ipv6Addr, u32)>,
    destinations: Destinations,
    pub(crate) udp_senders: crate::rule_udp::Senders,
}

// A raw IPv6 packet carries no zone ID. Keep the original adapters' DNS
// assignments alongside the route snapshot, before installing capture routes.
fn link_local_dns() -> io::Result<Vec<(Ipv6Addr, u32)>> {
    use windows_sys::Win32::Foundation::ERROR_BUFFER_OVERFLOW;
    let mut size = 15 * 1024u32;
    let mut storage = Vec::<u64>::new();
    for _ in 0..3 {
        storage.resize((size as usize).div_ceil(8), 0);
        let mut adapter = storage.as_mut_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>();
        let flags = GAA_FLAG_SKIP_ANYCAST
            | GAA_FLAG_SKIP_MULTICAST
            | GAA_FLAG_SKIP_FRIENDLY_NAME
            | GAA_FLAG_SKIP_UNICAST;
        // The API populates linked lists within this aligned buffer. Keep it
        // alive and stationary while reading the returned addresses.
        let status = unsafe {
            GetAdaptersAddresses(AF_INET6.into(), flags, std::ptr::null(), adapter, &mut size)
        };
        if status == ERROR_BUFFER_OVERFLOW {
            continue;
        }
        check(status)?;
        let mut servers = Vec::new();
        while let Some(a) = unsafe { adapter.as_ref() } {
            let mut server = a.FirstDnsServerAddress;
            while let Some(s) = unsafe { server.as_ref() } {
                let addr = s.Address;
                if a.Ipv6IfIndex != 0
                    && !addr.lpSockaddr.is_null()
                    && addr.iSockaddrLength >= size_of::<SOCKADDR_IN6>() as i32
                {
                    let v6 = unsafe { &*addr.lpSockaddr.cast::<SOCKADDR_IN6>() };
                    if v6.sin6_family == AF_INET6 {
                        let ip = Ipv6Addr::from(unsafe { v6.sin6_addr.u.Byte });
                        if ip.is_unicast_link_local() {
                            servers.push((ip, a.Ipv6IfIndex));
                        }
                    }
                }
                server = s.Next;
            }
            adapter = a.Next;
        }
        return Ok(servers);
    }
    Err(io::Error::other("DNS adapter list changed during snapshot"))
}

impl Egress {
    pub fn snapshot() -> Result<Self> {
        let mut table = std::ptr::null_mut();
        unsafe { check(GetIpForwardTable2(AF_UNSPEC, &mut table))? };
        // The OS returns this variable-length table and requires FreeMibTable on its base.
        let rows = unsafe {
            std::slice::from_raw_parts((*table).Table.as_ptr(), (*table).NumEntries as usize)
        };
        let mut metrics = HashMap::new();
        let mut routes = Vec::new();
        let mut destinations = Destinations::default();
        for row in rows {
            let Some(network) = ip_value(&row.DestinationPrefix.Prefix) else {
                continue;
            };
            let family = if network.is_ipv4() { AF_INET } else { AF_INET6 };
            let interface = row.InterfaceIndex;
            let metric = metrics.entry((family, interface)).or_insert_with(|| {
                let mut ipif = MIB_IPINTERFACE_ROW {
                    Family: family,
                    InterfaceIndex: interface,
                    ..Default::default()
                };
                if unsafe { GetIpInterfaceEntry(&mut ipif) } == 0 && ipif.Connected {
                    Some(ipif.Metric)
                } else {
                    None
                }
            });
            if let Some(metric) = *metric {
                if row.Protocol == MIB_IPPROTO_LOCAL {
                    destinations.add_subnet(network, row.DestinationPrefix.PrefixLength);
                }
                routes.push(Route {
                    network,
                    interface,
                    prefix: row.DestinationPrefix.PrefixLength,
                    metric: row.Metric.saturating_add(metric),
                });
            }
        }
        unsafe { FreeMibTable(table.cast()) };
        routes.sort_by_key(|r| (std::cmp::Reverse(r.prefix), r.metric));
        ensure!(
            routes.iter().any(|r| r.prefix == 0),
            "No active network default route"
        );
        let dns = link_local_dns().unwrap_or_else(|err| {
            tracing::warn!(%err, "Cannot read IPv6 DNS interfaces");
            Vec::new()
        });
        Ok(Self {
            routes,
            dns,
            destinations,
            udp_senders: Default::default(),
        })
    }

    pub fn unicast_device<D>(&self, device: D) -> UnicastDevice<D> {
        UnicastDevice::new(device, self.destinations.clone())
    }

    pub fn default_family(&self, ipv6: bool) -> bool {
        self.routes
            .iter()
            .any(|r| r.network.is_ipv6() == ipv6 && r.prefix == 0)
    }

    fn capture_prefixes(&self) -> Vec<(IpAddr, u8)> {
        let mut prefixes = Vec::with_capacity(4);
        if self.default_family(false) {
            prefixes.push((Ipv4Addr::UNSPECIFIED.into(), 1));
            prefixes.push((Ipv4Addr::new(128, 0, 0, 0).into(), 1));
        }
        if self.default_family(true) {
            prefixes.push((Ipv6Addr::UNSPECIFIED.into(), 1));
            prefixes.push((Ipv6Addr::from(1_u128 << 127).into(), 1));
        }
        prefixes
    }

    pub fn bind_raw(&self, socket: RawSocket, dest: IpAddr) -> io::Result<()> {
        self.bind_addr(socket, SocketAddr::new(dest, 0))
    }

    pub fn captured_destination(&self, dest: SocketAddr, capture_index: u32) -> SocketAddr {
        self.resolve_scope(dest, Some(capture_index))
    }

    fn resolve_scope(&self, mut dest: SocketAddr, capture_index: Option<u32>) -> SocketAddr {
        let SocketAddr::V6(addr) = &mut dest else {
            return dest;
        };
        let ip = *addr.ip();
        if !ip.is_unicast_link_local() {
            return dest;
        }
        // Windows may assign the capture interface to a DNS connection.
        // Only replace that zone for a resolver on a known original adapter.
        let unscoped = addr.scope_id() == 0;
        if !unscoped && (addr.port() != 53 || Some(addr.scope_id()) != capture_index) {
            return dest;
        }
        let mut matching = self
            .routes
            .iter()
            .filter(|r| Some(r.interface) != capture_index && r.matches(IpAddr::V6(ip)));
        let dns_route = if addr.port() == 53 {
            matching
                .clone()
                .find(|r| self.dns.contains(&(ip, r.interface)))
        } else {
            None
        };
        if let Some(route) = dns_route.or_else(|| if unscoped { matching.next() } else { None }) {
            addr.set_scope_id(route.interface);
        }
        dest
    }

    fn bind_addr(&self, socket: RawSocket, addr: SocketAddr) -> io::Result<()> {
        let dest = addr.ip();
        // IP_UNICAST_IF cannot keep multicast traffic off the capture adapter.
        if !self.destinations.allows(dest) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Expected a unicast destination",
            ));
        }
        let scope = match addr {
            SocketAddr::V6(v6) if v6.ip().is_unicast_link_local() => v6.scope_id(),
            _ => 0,
        };
        let route = self
            .routes
            .iter()
            .find(|r| (scope == 0 || r.interface == scope) && r.matches(dest))
            .ok_or_else(|| io::Error::other("No original route to destination"))?;
        // Winsock expects network byte order for IPv4, host byte order for IPv6.
        let (level, opt, index) = if dest.is_ipv4() {
            (IPPROTO_IP, IP_UNICAST_IF, route.interface.to_be())
        } else {
            (IPPROTO_IPV6, IPV6_UNICAST_IF, route.interface)
        };
        let status = unsafe {
            setsockopt(
                socket as _,
                level,
                opt,
                (&index as *const u32).cast(),
                std::mem::size_of::<u32>() as i32,
            )
        };
        if status == SOCKET_ERROR {
            return Err(io::Error::from_raw_os_error(unsafe { WSAGetLastError() }));
        }
        Ok(())
    }

    pub async fn tcp(&self, addr: SocketAddr) -> Result<TcpStream> {
        let socket = if addr.is_ipv4() {
            TcpSocket::new_v4()?
        } else {
            TcpSocket::new_v6()?
        };
        let addr = self.resolve_scope(addr, None);
        self.bind_addr(socket.as_raw_socket(), addr)?;
        Ok(socket.connect(addr).await?)
    }

    pub async fn udp(&self, addr: SocketAddr) -> Result<UdpSocket> {
        let local = if addr.is_ipv4() {
            "0.0.0.0:0"
        } else {
            "[::]:0"
        };
        let socket = UdpSocket::bind(local).await?;
        let addr = self.resolve_scope(addr, None);
        self.bind_addr(socket.as_raw_socket(), addr)?;
        socket.connect(addr).await?;
        Ok(socket)
    }
}

// Only entries successfully created by our adapter instance enter this guard.
#[derive(Default)]
pub struct CaptureRoutes {
    rows: Vec<MIB_IPFORWARD_ROW2>,
    addr6: Option<MIB_UNICASTIPADDRESS_ROW>,
}

impl CaptureRoutes {
    pub fn install(index: u32, egress: &Egress) -> Result<Self> {
        let mut owned = Self::default();
        if egress.default_family(true) {
            let mut addr6 = MIB_UNICASTIPADDRESS_ROW::default();
            unsafe { InitializeUnicastIpAddressEntry(&mut addr6) };
            addr6.InterfaceIndex = index;
            addr6.Address = address("fd75:7265:6c61:7900::1".parse()?);
            addr6.OnLinkPrefixLength = 128;
            addr6.DadState = IpDadStatePreferred;
            unsafe { check(CreateUnicastIpAddressEntry(&addr6)) }
                .context("Configure IPv6 capture address")?;
            owned.addr6 = Some(addr6);
        }
        for (network, prefix) in egress.capture_prefixes() {
            owned.add(index, network, prefix)?;
        }
        Ok(owned)
    }

    pub fn add(&mut self, index: u32, network: IpAddr, prefix: u8) -> Result<()> {
        ensure!(prefix > 0, "Relay never owns a default route");
        let mut row = MIB_IPFORWARD_ROW2::default();
        unsafe { InitializeIpForwardEntry(&mut row) };
        row.InterfaceIndex = index;
        row.DestinationPrefix.Prefix = address(network);
        row.DestinationPrefix.PrefixLength = prefix;
        row.NextHop = address(if network.is_ipv4() {
            Ipv4Addr::UNSPECIFIED.into()
        } else {
            Ipv6Addr::UNSPECIFIED.into()
        });
        row.Protocol = MIB_IPPROTO_NETMGMT;
        row.Metric = 0;
        unsafe { check(CreateIpForwardEntry2(&row)) }
            .with_context(|| format!("Install capture route {network}/{prefix}"))?;
        self.rows.push(row);
        Ok(())
    }
}

impl Drop for CaptureRoutes {
    fn drop(&mut self) {
        for row in self.rows.iter().rev() {
            let code = unsafe { DeleteIpForwardEntry2(row) };
            if code != 0 && code != windows_sys::Win32::Foundation::ERROR_NOT_FOUND {
                tracing::warn!(code, "Could not remove Relay adapter route");
            }
        }
        if let Some(addr) = &self.addr6 {
            unsafe { DeleteUnicastIpAddressEntry(addr) };
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn udp_egress_rejects_multicast_even_without_capture() -> Result<()> {
        let egress = Egress {
            routes: vec![],
            dns: vec![],
            destinations: Default::default(),
            udp_senders: Default::default(),
        };
        for addr in ["[ff02::1:3]:5355", "224.0.0.251:5353", "255.255.255.255:67"] {
            let err = egress.udp(addr.parse()?).await.unwrap_err();
            assert_eq!(
                err.downcast_ref::<io::Error>().unwrap().kind(),
                io::ErrorKind::InvalidInput
            );
        }
        Ok(())
    }

    #[test]
    fn dns_prefers_configured_interface_and_keeps_explicit_scope() {
        let routes = [5, 15].map(|interface| Route {
            network: "fe80::".parse().unwrap(),
            prefix: 64,
            interface,
            metric: interface,
        });
        let egress = Egress {
            routes: routes.into(),
            dns: vec![("fe80::2".parse().unwrap(), 15)],
            destinations: Default::default(),
            udp_senders: Default::default(),
        };
        for (input, expected) in [
            ("[fe80::2]:53", "[fe80::2%15]:53"),
            ("[fe80::2%62]:53", "[fe80::2%15]:53"),
            ("[fe80::2%62]:443", "[fe80::2%62]:443"),
            ("[fe80::3%62]:53", "[fe80::3%62]:53"),
            ("[fe80::2%15]:53", "[fe80::2%15]:53"),
            ("[fe80::2%5]:53", "[fe80::2%5]:53"),
            ("[fe80::2]:443", "[fe80::2%5]:443"),
            ("[2001:db8::2]:53", "[2001:db8::2]:53"),
            ("192.0.2.1:53", "192.0.2.1:53"),
        ] {
            assert_eq!(
                egress.captured_destination(input.parse().unwrap(), 62),
                expected.parse::<SocketAddr>().unwrap()
            );
        }
        let observed =
            crate::observer::owner_endpoint("fe80::2".parse().unwrap(), 53u16.to_be().into(), 62);
        assert_eq!(observed.to_string(), "[fe80::2%62]:53");
        assert_eq!(
            egress.captured_destination(observed, 62).to_string(),
            "[fe80::2%15]:53"
        );
        assert_eq!(egress.captured_destination(observed, 7), observed);
    }
    #[test]
    fn capture_only_splits_families_with_an_existing_default() {
        let route = |ip: &str, prefix| Route {
            network: ip.parse().unwrap(),
            prefix,
            interface: 5,
            metric: 10,
        };
        let mut egress = Egress {
            routes: vec![route("0.0.0.0", 0), route("fe80::", 64)],
            dns: vec![],
            destinations: Default::default(),
            udp_senders: Default::default(),
        };
        let v4 = [
            ("0.0.0.0".parse().unwrap(), 1),
            ("128.0.0.0".parse().unwrap(), 1),
        ];
        let v6 = [("::".parse().unwrap(), 1), ("8000::".parse().unwrap(), 1)];
        assert_eq!(egress.capture_prefixes(), v4);
        egress.routes.push(route("::", 0));
        assert_eq!(egress.capture_prefixes(), [v4, v6].concat());
        egress.routes.remove(0);
        assert_eq!(egress.capture_prefixes(), v6);
    }
    #[test]
    fn route_prefix_is_family_specific() {
        let route = Route {
            network: "192.0.2.0".parse().unwrap(),
            prefix: 24,
            interface: 1,
            metric: 0,
        };
        assert!(route.matches("192.0.2.99".parse().unwrap()));
        assert!(!route.matches("192.0.3.99".parse().unwrap()));
        assert!(!route.matches("::1".parse().unwrap()));
    }
}
