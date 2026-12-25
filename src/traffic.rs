//! Payload bytes successfully written in each direction. Control frames and
//! proxy negotiation are outside the metered stream.
use std::{
    future::Future,
    io,
    pin::Pin,
    sync::{
        atomic::{AtomicU64, Ordering::Relaxed},
        Arc, Mutex, OnceLock,
    },
    task::{Context, Poll},
    time::Instant,
};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

#[derive(Debug, thiserror::Error)]
#[error("TCP session idle timeout")]
pub struct LocalIdle;

#[derive(Default, Debug)]
pub struct Counters {
    up: AtomicU64,
    down: AtomicU64,
}
impl Counters {
    pub fn read(&self) -> [u64; 2] {
        [self.up.load(Relaxed), self.down.load(Relaxed)]
    }
}

#[derive(Clone, Debug)]
pub struct DnsQuery {
    pub label: Arc<str>,
    pub sent: Option<Instant>,
    pub pending: usize,
}

#[derive(Clone, Copy, Debug)]
pub enum Operation {
    Connect,
    Read,
    Write,
    Flush,
    Shutdown,
}

#[derive(Clone, Copy, Debug)]
pub struct IoFailure {
    pub upstream: bool,
    pub operation: Operation,
    pub at: Instant,
}

#[derive(Default)]
struct Session {
    bytes: Counters,
    failure: OnceLock<IoFailure>,
    query: OnceLock<Mutex<DnsQuery>>,
}

#[derive(Default, Clone)]
pub struct Meter {
    local: Arc<Session>,
    total: Arc<Counters>,
}
impl Meter {
    pub fn new(total: Arc<Counters>) -> Self {
        Self {
            total,
            local: Default::default(),
        }
    }
    pub fn read(&self) -> [u64; 2] {
        self.local.bytes.read()
    }
    pub fn failure(&self) -> Option<IoFailure> {
        self.local.failure.get().copied()
    }
    pub fn record_failure(&self, upstream: bool, operation: Operation) {
        self.local.failure.get_or_init(|| IoFailure {
            upstream,
            operation,
            at: Instant::now(),
        });
    }
    pub fn dns_query(&self) -> Option<DnsQuery> {
        Some(self.local.query.get()?.lock().unwrap().clone())
    }
    pub fn sent(&self, n: usize) {
        self.local.bytes.up.fetch_add(n as u64, Relaxed);
        self.total.up.fetch_add(n as u64, Relaxed);
    }
    pub fn received(&self, n: usize) {
        self.local.bytes.down.fetch_add(n as u64, Relaxed);
        self.total.down.fetch_add(n as u64, Relaxed);
    }
    pub async fn relay<A, B>(
        &self,
        client: &mut A,
        upstream: &mut B,
        prefix: &[u8],
        tcp_dns: bool,
    ) -> anyhow::Result<()>
    where
        A: AsyncRead + AsyncWrite + Unpin,
        B: AsyncRead + AsyncWrite + Unpin,
    {
        use tokio::io::AsyncWriteExt;
        let mut remote = CountWrites {
            io: upstream,
            meter: self,
            outgoing: true,
            #[cfg(windows)]
            dns: tcp_dns.then(Box::<crate::tcp_dns::Trace>::default),
            write_pending: false,
            idle: false,
            half_closed: None,
        };
        let mut local = CountWrites {
            io: client,
            meter: self,
            outgoing: false,
            #[cfg(windows)]
            dns: None,
            write_pending: false,
            idle: false,
            half_closed: None,
        };
        remote.write_all(prefix).await?;
        if let Err(error) = tokio::io::copy_bidirectional(&mut local, &mut remote).await {
            if error.get_ref().is_some_and(|e| e.is::<LocalIdle>()) {
                return Err(LocalIdle.into());
            }
            // Only the local ipstack reader reports its own session timer this way.
            // A stalled write or a request that never got a reply remains a failure.
            let [sent, received] = self.read();
            if local.idle
                && !local.write_pending
                && !remote.write_pending
                && (sent == 0 || received != 0)
            {
                return Err(LocalIdle.into());
            }
            return Err(error.into());
        }
        Ok(())
    }
}

struct CountWrites<'a, S> {
    io: &'a mut S,
    meter: &'a Meter,
    outgoing: bool,
    #[cfg(windows)]
    dns: Option<Box<crate::tcp_dns::Trace>>,
    write_pending: bool,
    idle: bool,
    half_closed: Option<Pin<Box<tokio::time::Sleep>>>,
}
// After the client has sent FIN, allow a full minute between response chunks.
// This limit does not apply to ordinary idle connections or stalled client writes.
const HALF_CLOSE_IDLE: std::time::Duration = std::time::Duration::from_secs(60);
impl<S> CountWrites<'_, S> {
    fn failed(&self, operation: Operation) {
        self.meter.record_failure(self.outgoing, operation);
    }

    #[cfg(windows)]
    fn observe(&mut self, outgoing: bool, bytes: &[u8]) {
        if let Some(trace) = self.dns.as_mut() {
            if let Some(q) = trace.observe(outgoing, bytes, Instant::now()) {
                let current = &self.meter.local.query;
                if let Some(slot) = current.get() {
                    *slot.lock().unwrap() = q;
                } else {
                    // Only the upstream adapter publishes; UI snapshots only read.
                    let _ = current.set(Mutex::new(q));
                }
            }
        }
    }
}
impl<S: AsyncRead + Unpin> AsyncRead for CountWrites<'_, S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buf.filled().len();
        let result = Pin::new(&mut *self.io).poll_read(cx, buf);
        if let Some(timer) = self.half_closed.as_mut() {
            if buf.filled().len() > before {
                timer
                    .as_mut()
                    .reset(tokio::time::Instant::now() + HALF_CLOSE_IDLE);
            } else if result.is_pending() && timer.as_mut().poll(cx).is_ready() {
                let [sent, received] = self.meter.read();
                if sent > 0 && received == 0 {
                    self.failed(Operation::Read);
                    return Poll::Ready(Err(io::ErrorKind::TimedOut.into()));
                }
                return Poll::Ready(Err(io::Error::new(io::ErrorKind::TimedOut, LocalIdle)));
            }
        }
        if matches!(result, Poll::Ready(Err(_))) {
            self.failed(Operation::Read);
        }
        #[cfg(windows)]
        if self.outgoing && buf.filled().len() > before {
            self.observe(false, &buf.filled()[before..]);
        }
        if !self.outgoing {
            self.idle = matches!(&result, Poll::Ready(Err(e))
                if e.kind() == io::ErrorKind::TimedOut && e.raw_os_error().is_none());
        }
        result
    }
}
impl<S: AsyncWrite + Unpin> AsyncWrite for CountWrites<'_, S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let r = Pin::new(&mut *self.io).poll_write(cx, buf);
        self.write_pending = r.is_pending();
        if let Poll::Ready(Ok(n)) = r {
            if self.outgoing {
                self.meter.sent(n);
                #[cfg(windows)]
                self.observe(true, &buf[..n]);
            } else {
                self.meter.received(n)
            }
        } else if matches!(r, Poll::Ready(Err(_))) {
            self.failed(Operation::Write);
        }
        r
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let result = Pin::new(&mut *self.io).poll_flush(cx);
        if matches!(result, Poll::Ready(Err(_))) {
            self.failed(Operation::Flush);
        }
        result
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let result = Pin::new(&mut *self.io).poll_shutdown(cx);
        if matches!(result, Poll::Ready(Err(_))) {
            self.failed(Operation::Shutdown);
        } else if self.outgoing && result.is_ready() && self.half_closed.is_none() {
            let mut timer = Box::pin(tokio::time::sleep(HALF_CLOSE_IDLE));
            // The other copy direction may already have polled read this turn.
            let _ = timer.as_mut().poll(cx);
            self.half_closed = Some(timer);
        }
        result
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[tokio::test]
    async fn half_closed_upstream_retires_only_after_response_stalls() {
        let meter = Meter::default();
        let (mut client, mut peer) = tokio::io::duplex(64);
        let mut remote = CountWrites {
            io: &mut client,
            meter: &meter,
            outgoing: true,
            #[cfg(windows)]
            dns: None,
            write_pending: false,
            idle: false,
            half_closed: None,
        };
        assert!(remote.half_closed.is_none());
        remote.shutdown().await.unwrap();
        let expired = tokio::time::Instant::now();
        remote.half_closed.as_mut().unwrap().as_mut().reset(expired);
        peer.write_u8(42).await.unwrap();
        assert_eq!(remote.read_u8().await.unwrap(), 42);
        assert!(remote.half_closed.as_ref().unwrap().deadline() > expired);
        remote.half_closed.as_mut().unwrap().as_mut().reset(expired);
        let err = remote.read_u8().await.unwrap_err();
        assert!(err.get_ref().unwrap().is::<LocalIdle>());
        assert!(meter.failure().is_none());
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn tcp_dns_loopback_reset_reports_failing_socket_and_only_times_pending_questions() {
        use hickory_proto::rr::RecordType;
        use std::time::Duration;
        use tokio::net::{TcpListener, TcpStream};

        async fn pair() -> (TcpStream, TcpStream) {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let peer = TcpStream::connect(listener.local_addr().unwrap())
                .await
                .unwrap();
            (listener.accept().await.unwrap().0, peer)
        }

        for (upstream, answered) in [(true, false), (false, false), (true, true)] {
            let meter = Meter::default();
            let (mut local, browser) = pair().await;
            let (mut remote, server) = pair().await;
            let mut browser = Some(browser);
            let mut server = Some(server);
            let frame = crate::tcp_dns::request(17, "www.stackoverflow.com.", RecordType::HTTPS);
            assert_eq!(frame.len(), 41);
            let run = meter.relay(&mut local, &mut remote, &frame[..1], true);
            let exchange = async {
                browser
                    .as_mut()
                    .unwrap()
                    .write_all(&frame[1..])
                    .await
                    .unwrap();
                let mut data = vec![0; frame.len()];
                server
                    .as_mut()
                    .unwrap()
                    .read_exact(&mut data)
                    .await
                    .unwrap();
                assert_eq!(data, frame);
                if answered {
                    data[4] |= 0x80;
                    server.as_mut().unwrap().write_all(&data).await.unwrap();
                    browser
                        .as_mut()
                        .unwrap()
                        .read_exact(&mut data)
                        .await
                        .unwrap();
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
                let socket = if upstream {
                    server.take()
                } else {
                    browser.take()
                }
                .unwrap();
                socket.set_zero_linger().unwrap();
                drop(socket);
            };
            let (result, _) = tokio::time::timeout(Duration::from_secs(5), async {
                tokio::join!(run, exchange)
            })
            .await
            .unwrap();
            let err = result.unwrap_err();
            assert_eq!(
                err.downcast_ref::<io::Error>().unwrap().kind(),
                io::ErrorKind::ConnectionReset
            );
            let failure = meter.failure().unwrap();
            assert_eq!(failure.upstream, upstream);
            assert!(matches!(failure.operation, Operation::Read));
            let dns = meter.dns_query().unwrap();
            assert_eq!(&*dns.label, "HTTPS www.stackoverflow.com");
            assert_eq!(dns.sent.is_none(), answered);
            if let Some(sent) = dns.sent {
                assert!(failure.at.duration_since(sent) >= Duration::from_millis(10));
            }
            assert_eq!(meter.read(), [41, if answered { 41 } else { 0 }]);
        }
    }

    struct Timeout;
    impl AsyncRead for Timeout {
        fn poll_read(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            _: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Poll::Ready(Err(io::ErrorKind::TimedOut.into()))
        }
    }
    impl AsyncWrite for Timeout {
        fn poll_write(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            data: &[u8],
        ) -> Poll<io::Result<usize>> {
            Poll::Ready(Ok(data.len()))
        }
        fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
        fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    #[tokio::test]
    async fn only_local_idle_expires_normally() {
        for (up, down, idle) in [(0, 0, true), (4, 8, true), (4, 0, false)] {
            let meter = Meter::default();
            meter.sent(up);
            meter.received(down);
            let (mut stream, _peer) = tokio::io::duplex(16);
            let local = meter
                .relay(&mut Timeout, &mut stream, &[], false)
                .await
                .unwrap_err();
            assert_eq!(local.is::<LocalIdle>(), idle);
            let remote = meter
                .relay(&mut stream, &mut Timeout, &[], false)
                .await
                .unwrap_err();
            assert!(!remote.is::<LocalIdle>());
            assert_eq!(
                remote.downcast_ref::<io::Error>().unwrap().kind(),
                io::ErrorKind::TimedOut
            );
        }
    }
    #[tokio::test]
    async fn live_totals_include_prefix_and_two_directions_once() {
        let total = Arc::new(Counters::default());
        let meter = Meter::new(total.clone());
        let (mut browser, mut local) = tokio::io::duplex(32);
        let (mut remote, mut server) = tokio::io::duplex(32);
        let run = meter.relay(&mut local, &mut remote, b"GET ", false);
        let exercise = async {
            browser.write_all(b"/").await.unwrap();
            let mut buf = [0; 5];
            server.read_exact(&mut buf).await.unwrap();
            assert_eq!(&buf, b"GET /");
            server.write_all(b"OK").await.unwrap();
            browser.read_exact(&mut buf[..2]).await.unwrap();
            assert_eq!(meter.read(), [5, 2]);
            browser.shutdown().await.unwrap();
            server.shutdown().await.unwrap();
        };
        tokio::join!(run, exercise).0.unwrap();
        Meter::new(total.clone()).received(10);
        assert_eq!(total.read(), [5, 12]);
    }
}
