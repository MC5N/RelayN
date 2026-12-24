//! Windows route ownership and interface-bound egress for transparent rule mode.
use anyhow::{ensure, Context, Result};
use std::{
    collections::HashMap,
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    os::windows::io::AsRawSocket,
};
use tokio::net::{TcpSocket, TcpStream, UdpSocket};
use windows_sys::Win32::{NetworkManagement::IpHelper::*, Networking::WinSock::*};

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

pub struct Egress(Vec<Route>);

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
        Ok(Self(routes))
    }

    pub fn default_family(&self, ipv6: bool) -> bool {
        self.0
            .iter()
            .any(|r| r.network.is_ipv6() == ipv6 && r.prefix == 0)
    }

    fn bind(&self, socket: &impl AsRawSocket, dest: IpAddr) -> Result<()> {
        let route = self
            .0
            .iter()
            .find(|r| r.matches(dest))
            .context("No original route to destination")?;
        // Winsock expects network byte order for IPv4, host byte order for IPv6.
        let (level, opt, index) = if dest.is_ipv4() {
            (IPPROTO_IP, IP_UNICAST_IF, route.interface.to_be())
        } else {
            (IPPROTO_IPV6, IPV6_UNICAST_IF, route.interface)
        };
        let status = unsafe {
            setsockopt(
                socket.as_raw_socket() as _,
                level,
                opt,
                (&index as *const u32).cast(),
                std::mem::size_of::<u32>() as i32,
            )
        };
        if status == SOCKET_ERROR {
            return Err(io::Error::from_raw_os_error(unsafe { WSAGetLastError() }).into());
        }
        Ok(())
    }

    pub async fn tcp(&self, addr: SocketAddr) -> Result<TcpStream> {
        let socket = if addr.is_ipv4() {
            TcpSocket::new_v4()?
        } else {
            TcpSocket::new_v6()?
        };
        self.bind(&socket, addr.ip())?;
        Ok(socket.connect(addr).await?)
    }

    pub async fn udp(&self, addr: SocketAddr) -> Result<UdpSocket> {
        let local = if addr.is_ipv4() {
            "0.0.0.0:0"
        } else {
            "[::]:0"
        };
        let socket = UdpSocket::bind(local).await?;
        self.bind(&socket, addr.ip())?;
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
        for (ipv6, prefixes) in [(false, ["0.0.0.0", "128.0.0.0"]), (true, ["::", "8000::"])] {
            if egress.default_family(ipv6) {
                for prefix in prefixes {
                    owned.add(index, prefix.parse()?, 1)?;
                }
            }
        }
        Ok(owned)
    }

    fn add(&mut self, index: u32, network: IpAddr, prefix: u8) -> Result<()> {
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
            if code != 0 {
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
