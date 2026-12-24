//! Payload bytes successfully written in each direction. Control frames and
//! proxy negotiation are outside the metered stream.
use std::{
    io,
    pin::Pin,
    sync::{
        atomic::{AtomicU64, Ordering::Relaxed},
        Arc,
    },
    task::{Context, Poll},
};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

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

#[derive(Default, Clone)]
pub struct Meter {
    local: Arc<Counters>,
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
        self.local.read()
    }
    pub fn sent(&self, n: usize) {
        self.local.up.fetch_add(n as u64, Relaxed);
        self.total.up.fetch_add(n as u64, Relaxed);
    }
    pub fn received(&self, n: usize) {
        self.local.down.fetch_add(n as u64, Relaxed);
        self.total.down.fetch_add(n as u64, Relaxed);
    }
    pub async fn relay<A, B>(
        &self,
        client: &mut A,
        upstream: &mut B,
        prefix: &[u8],
    ) -> io::Result<()>
    where
        A: AsyncRead + AsyncWrite + Unpin,
        B: AsyncRead + AsyncWrite + Unpin,
    {
        use tokio::io::AsyncWriteExt;
        let mut remote = CountWrites {
            io: upstream,
            meter: self,
            outgoing: true,
        };
        let mut local = CountWrites {
            io: client,
            meter: self,
            outgoing: false,
        };
        remote.write_all(prefix).await?;
        tokio::io::copy_bidirectional(&mut local, &mut remote).await?;
        Ok(())
    }
}

struct CountWrites<'a, S> {
    io: &'a mut S,
    meter: &'a Meter,
    outgoing: bool,
}
impl<S: AsyncRead + Unpin> AsyncRead for CountWrites<'_, S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut *self.io).poll_read(cx, buf)
    }
}
impl<S: AsyncWrite + Unpin> AsyncWrite for CountWrites<'_, S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let r = Pin::new(&mut *self.io).poll_write(cx, buf);
        if let Poll::Ready(Ok(n)) = r {
            if self.outgoing {
                self.meter.sent(n)
            } else {
                self.meter.received(n)
            }
        }
        r
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut *self.io).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut *self.io).poll_shutdown(cx)
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    #[tokio::test]
    async fn live_totals_include_prefix_and_two_directions_once() {
        let total = Arc::new(Counters::default());
        let meter = Meter::new(total.clone());
        let (mut browser, mut local) = tokio::io::duplex(32);
        let (mut remote, mut server) = tokio::io::duplex(32);
        let run = meter.relay(&mut local, &mut remote, b"GET ");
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
