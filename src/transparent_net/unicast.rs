//! Filter Wintun packets before ipstack allocates a session or queues an accept.
use std::{
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    pin::Pin,
    task::{ready, Context, Poll},
};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

#[derive(Clone, Default)]
pub(super) struct Destinations {
    broadcasts: Vec<Ipv4Addr>,
}

impl Destinations {
    pub(super) fn add_subnet(&mut self, network: IpAddr, prefix: u8) {
        if let IpAddr::V4(ip) = network {
            if (1..=30).contains(&prefix) && !ip.is_loopback() && !ip.is_multicast() {
                self.broadcasts
                    .push((u32::from(ip) | (u32::MAX >> prefix)).into());
            }
        }
    }

    pub(super) fn allows(&self, ip: IpAddr) -> bool {
        match ip.to_canonical() {
            IpAddr::V4(ip) => {
                !ip.is_multicast() && !ip.is_broadcast() && !self.broadcasts.contains(&ip)
            }
            IpAddr::V6(ip) => !ip.is_multicast(),
        }
    }

    fn accepts_packet(&self, packet: &[u8]) -> bool {
        // Wintun supplies one raw IP packet per read, without a PI header.
        let dest = match packet.first().map(|byte| byte >> 4) {
            Some(4) if packet.len() >= 20 => IpAddr::V4(Ipv4Addr::from(
                <[u8; 4]>::try_from(&packet[16..20]).unwrap(),
            )),
            Some(6) if packet.len() >= 40 => IpAddr::V6(Ipv6Addr::from(
                <[u8; 16]>::try_from(&packet[24..40]).unwrap(),
            )),
            _ => return false,
        };
        self.allows(dest)
    }
}

pub(crate) struct UnicastDevice<D> {
    inner: D,
    destinations: Destinations,
}

impl<D> UnicastDevice<D> {
    pub(super) fn new(inner: D, destinations: Destinations) -> Self {
        Self {
            inner,
            destinations,
        }
    }
}

impl<D: AsyncRead + Unpin> AsyncRead for UnicastDevice<D> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let start = buf.filled().len();
        for _ in 0..32 {
            ready!(Pin::new(&mut this.inner).poll_read(cx, buf))?;
            let packet = &buf.filled()[start..];
            if packet.is_empty() || this.destinations.accepts_packet(packet) {
                return Poll::Ready(Ok(()));
            }
            buf.set_filled(start);
        }
        // Yield during a flood without signaling EOF to the IP stack.
        cx.waker().wake_by_ref();
        Poll::Pending
    }
}

impl<D: AsyncWrite + Unpin> AsyncWrite for UnicastDevice<D> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, data)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use etherparse::PacketBuilder;
    use ipstack::{IpStack, IpStackStream};
    use std::{net::SocketAddr, time::Duration};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    fn packet(dst: &str, src_port: u16) -> Vec<u8> {
        let dst: SocketAddr = dst.parse().unwrap();
        let mut bytes = Vec::new();
        let builder = match dst.ip() {
            IpAddr::V4(ip) => {
                PacketBuilder::ipv4([192, 0, 2, 10], ip.octets(), 64).udp(src_port, dst.port())
            }
            IpAddr::V6(ip) => PacketBuilder::ipv6(
                "fe80::11".parse::<Ipv6Addr>().unwrap().octets(),
                ip.octets(),
                1,
            )
            .udp(src_port, dst.port()),
        };
        builder.write(&mut bytes, &[1; 28]).unwrap();
        bytes
    }

    #[test]
    fn filters_by_destination_and_local_subnet_not_port_or_last_octet() {
        let mut filter = Destinations::default();
        for (network, prefix) in [
            ("0.0.0.0", 0),
            ("192.0.2.0", 25),
            ("198.51.100.0", 31),
            ("203.0.113.255", 32),
        ] {
            filter.add_subnet(network.parse().unwrap(), prefix);
        }
        for dst in [
            "224.0.0.252:5355",
            "224.0.0.251:5353",
            "239.255.255.250:1900",
            "[ff02::1:3]:5355",
            "[ff02::fb]:5353",
            "[::ffff:224.0.0.1]:53",
            "255.255.255.255:67",
            "192.0.2.127:137",
        ] {
            assert!(!filter.accepts_packet(&packet(dst, 54321)), "{dst}");
        }
        for dst in [
            "192.0.2.126:5355",
            "203.0.113.255:443",
            "198.51.100.1:53",
            "[fe80::2]:53",
            "[2001:db8::1]:443",
        ] {
            assert!(filter.accepts_packet(&packet(dst, 54321)), "{dst}");
        }
        assert!(!filter.accepts_packet(&[0x60; 39]));
        assert!(!filter.accepts_packet(&[0x45; 19]));
    }

    struct Packets<I>(I);

    impl<I: Iterator<Item = Vec<u8>> + Unpin> AsyncRead for Packets<I> {
        fn poll_read(
            mut self: Pin<&mut Self>,
            _: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            let Some(packet) = self.0.next() else {
                return Poll::Pending;
            };
            buf.put_slice(&packet);
            Poll::Ready(Ok(()))
        }
    }

    #[tokio::test]
    async fn multicast_burst_is_filtered_before_stack_accept() -> anyhow::Result<()> {
        let burst = (0..250_975).map(|n| packet("[ff02::1:3]:5355", 49152 + (n % 1077) as u16));
        let dns = "[fe80::2]:53";
        let packets = Packets(burst.chain([packet("255.255.255.255:67", 68), packet(dns, 50000)]));
        let (writer, mut replies) = tokio::io::duplex(1500);
        let device = UnicastDevice::new(tokio::io::join(packets, writer), Destinations::default());
        let mut stack = IpStack::new(Default::default(), device);
        let timeout = Duration::from_secs(5);
        let first = tokio::time::timeout(timeout, stack.accept()).await??;
        assert_eq!(first.peer_addr(), dns.parse()?);
        let IpStackStream::Udp(mut stream) = first else {
            panic!("Expected UDP");
        };
        let mut bytes = [0; 1500];
        let size = tokio::time::timeout(timeout, stream.read(&mut bytes)).await??;
        assert_eq!(&bytes[..size], &[1; 28]);
        stream.write_all(b"answer").await?;
        let size = tokio::time::timeout(timeout, replies.read(&mut bytes)).await??;
        assert!(bytes[..size].ends_with(b"answer"));
        Ok(())
    }
}
