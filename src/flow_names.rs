//! Reads the visible name at connection startup. The caller must replay the
//! returned prefix before forwarding the remainder of the stream.
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt};
use tokio::time::{timeout_at, Instant};

const PREFIX_LIMIT: usize = 24 * 1024;
const STARTUP_WAIT: Duration = Duration::from_millis(300);

pub async fn sniff<S: AsyncRead + Unpin>(
    stream: &mut S,
    for_rule: bool,
) -> (Option<String>, Vec<u8>) {
    let deadline = Instant::now()
        + if for_rule {
            Duration::from_secs(2)
        } else {
            STARTUP_WAIT
        };
    let mut prefix = Vec::new();
    let mut next_inspection = 1;
    let mut header_scan = 0;
    let mut chunk = [0; 2048];
    while prefix.len() < PREFIX_LIMIT {
        let capacity = chunk.len().min(PREFIX_LIMIT - prefix.len());
        let Ok(Ok(count)) = timeout_at(deadline, stream.read(&mut chunk[..capacity])).await else {
            break;
        };
        if count == 0 {
            break;
        }
        prefix.extend_from_slice(&chunk[..count]);
        // HTTP and TLS can use the same port. Decide from the request itself.
        if prefix[0].is_ascii_alphabetic() {
            if let Some(end) = prefix.iter().position(|&b| b == b'\n') {
                let line = &prefix[..end];
                if !line.ends_with(b" HTTP/1.0\r") && !line.ends_with(b" HTTP/1.1\r") {
                    break;
                }
            }
            if let Some(end) = prefix[header_scan..]
                .windows(4)
                .position(|p| p == b"\r\n\r\n")
            {
                let name = http_name(&prefix[..header_scan + end]);
                return (name, prefix);
            }
            header_scan = prefix.len().saturating_sub(3);
        } else if prefix.len() >= next_inspection {
            match client_hello(&prefix) {
                Inspection::More(size) if size <= PREFIX_LIMIT => next_inspection = size,
                Inspection::Done(name) => return (name, prefix),
                Inspection::More(_) => break,
            }
        }
    }
    (None, prefix)
}

pub(crate) fn dns_name(raw: &[u8]) -> Option<String> {
    let text = std::str::from_utf8(raw).ok()?;
    let text = text.strip_suffix('.').unwrap_or(text);
    if text.is_empty() || text.len() > 253 || text.parse::<std::net::IpAddr>().is_ok() {
        return None;
    }
    let valid = text.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
    });
    valid.then(|| text.to_ascii_lowercase())
}

fn http_name(head: &[u8]) -> Option<String> {
    // Parse only the ASCII fields used for routing; unrelated header values
    // may legally contain non-UTF-8 octets.
    let mut lines = head.split(|&b| b == b'\n');
    let request = lines.next()?.strip_suffix(b"\r")?;
    let version = request.rsplit(|&b| b == b' ').next()?;
    if !matches!(version, b"HTTP/1.0" | b"HTTP/1.1") {
        return None;
    }
    let mut name = None;
    for line in lines {
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        let colon = line.iter().position(|&b| b == b':')?;
        if !line[..colon].eq_ignore_ascii_case(b"host") {
            continue;
        }
        if name.is_some() {
            return None;
        }
        let authority = std::str::from_utf8(&line[colon + 1..])
            .ok()?
            .trim_matches([' ', '\t']);
        let host = match authority.rsplit_once(':') {
            Some((host, port)) => {
                port.parse::<u16>().ok()?;
                host
            }
            None => authority,
        };
        name = Some(dns_name(host.as_bytes())?);
    }
    name
}

enum Inspection {
    More(usize),
    Done(Option<String>),
}

fn client_hello(input: &[u8]) -> Inspection {
    let mut at = 0;
    let mut handshake = Vec::new();
    loop {
        if input.get(at).is_some_and(|&kind| kind != 22) {
            return Inspection::Done(None);
        }
        let Some(header) = input.get(at..at + 5) else {
            return Inspection::More(at + 5);
        };
        let size = usize::from(u16::from_be_bytes([header[3], header[4]]));
        if header[1] != 3 || size == 0 || size > 16_384 {
            return Inspection::Done(None);
        }
        let end = at + 5 + size;
        let Some(record) = input.get(at + 5..end) else {
            return Inspection::More(end);
        };
        handshake.extend_from_slice(record);
        if handshake[0] != 1 {
            return Inspection::Done(None);
        }
        if handshake.len() >= 4 {
            let len = u32::from_be_bytes([0, handshake[1], handshake[2], handshake[3]]) as usize;
            if len + 4 > PREFIX_LIMIT {
                return Inspection::Done(None);
            }
            if let Some(hello) = handshake.get(4..4 + len) {
                return Inspection::Done(hello_name(hello));
            }
        }
        at = end;
    }
}

fn take<'a>(input: &mut &'a [u8], count: usize) -> Option<&'a [u8]> {
    let (value, remaining) = input.split_at_checked(count)?;
    *input = remaining;
    Some(value)
}

fn counted16<'a>(input: &mut &'a [u8]) -> Option<&'a [u8]> {
    let count = u16::from_be_bytes(take(input, 2)?.try_into().ok()?);
    take(input, usize::from(count))
}

fn hello_name(mut hello: &[u8]) -> Option<String> {
    take(&mut hello, 34)?; // legacy version and random
    let session_len = take(&mut hello, 1)?[0];
    take(&mut hello, usize::from(session_len))?;
    counted16(&mut hello)?; // cipher suites
    let methods_len = take(&mut hello, 1)?[0];
    take(&mut hello, usize::from(methods_len))?;
    let mut extensions = counted16(&mut hello)?;
    if !hello.is_empty() {
        return None;
    }
    while !extensions.is_empty() {
        let kind = take(&mut extensions, 2)?;
        let mut data = counted16(&mut extensions)?;
        if kind != [0, 0] {
            continue;
        }
        let mut names = counted16(&mut data)?;
        if !data.is_empty() {
            return None;
        }
        let mut hostname = None;
        while !names.is_empty() {
            let kind = take(&mut names, 1)?[0];
            let value = counted16(&mut names)?;
            if kind == 0 {
                if hostname.is_some() {
                    return None;
                }
                hostname = Some(dns_name(value)?);
            }
        }
        return hostname;
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncWriteExt;

    fn vector(data: &[u8]) -> Vec<u8> {
        [(data.len() as u16).to_be_bytes().as_slice(), data].concat()
    }

    fn hello_records() -> Vec<u8> {
        let name = [vec![0], vector(b"API.Example.test")].concat();
        let extension = [vec![0, 0], vector(&vector(&name))].concat();
        let body = [vec![0; 35], vec![0, 2, 19, 1, 1, 0], vector(&extension)].concat();
        let message = [vec![1, 0, 0, body.len() as u8], body].concat();
        message
            .chunks(23)
            .flat_map(|part| [vec![22, 3, 3], vector(part)].concat())
            .collect()
    }

    #[tokio::test]
    async fn http_name_with_port_and_opaque_body_is_replayed() {
        let bytes = b"GET / HTTP/1.1\r\nX-Test: \xff\r\nhOsT: Example.TEST.:80\r\n\r\n\xffbody";
        let (name, replay) = sniff(&mut &bytes[..], false).await;
        assert_eq!(name.as_deref(), Some("example.test"));
        assert_eq!(replay, bytes);
        let duplicate = b"GET / HTTP/1.1\r\nHost: one.test\r\nHost: two.test\r\n\r\n";
        assert_eq!(sniff(&mut &duplicate[..], false).await.0, None);
    }

    #[tokio::test]
    async fn reads_visible_name_across_multiple_tls_records() {
        let bytes = hello_records();
        let (name, replay) = sniff(&mut bytes.as_slice(), false).await;
        assert_eq!(name.as_deref(), Some("api.example.test"));
        assert_eq!(replay, bytes);
    }

    #[tokio::test]
    async fn partial_hello_is_preserved_on_timeout() {
        let (mut client, mut relay) = tokio::io::duplex(256);
        let partial = [22, 3, 3, 0, 100, 1, 0];
        client.write_all(&partial).await.unwrap();
        assert_eq!(sniff(&mut relay, false).await, (None, partial.to_vec()));
    }
}
