//! Passive DNS-over-TCP diagnostics. Neither the question nor the response is
//! used to choose a destination. All framing state dies with the TCP stream.
use crate::traffic::DnsQuery;
use hickory_proto::{
    op::{Message, MessageType, OpCode},
    rr::{DNSClass, RecordType},
};
use std::{collections::VecDeque, sync::Arc, time::Instant};

#[derive(Default)]
struct Frames {
    partial: Vec<u8>,
}

impl Frames {
    fn feed(&mut self, mut bytes: &[u8], mut visit: impl FnMut(&[u8])) {
        // Only buffer bytes already received, at most one u16-sized frame.
        while !bytes.is_empty() {
            if self.partial.len() < 2 {
                let n = (2 - self.partial.len()).min(bytes.len());
                self.partial.extend_from_slice(&bytes[..n]);
                bytes = &bytes[n..];
                if self.partial.len() < 2 {
                    break;
                }
            }
            let len = u16::from_be_bytes([self.partial[0], self.partial[1]]) as usize;
            let n = (2 + len - self.partial.len()).min(bytes.len());
            self.partial.extend_from_slice(&bytes[..n]);
            bytes = &bytes[n..];
            if self.partial.len() == len + 2 {
                visit(&self.partial[2..]);
                self.partial.clear();
            }
        }
    }
}

struct Pending {
    id: u16,
    label: Arc<str>,
    sent: Instant,
}

#[derive(Default)]
pub(super) struct Trace {
    requests: Frames,
    replies: Frames,
    pending: VecDeque<Pending>,
    latest: Option<Arc<str>>,
}

impl Trace {
    // Publish only when a complete message changes the visible question.
    pub(super) fn observe(
        &mut self,
        outgoing: bool,
        bytes: &[u8],
        now: Instant,
    ) -> Option<DnsQuery> {
        let frames = if outgoing {
            &mut self.requests
        } else {
            &mut self.replies
        };
        let mut changed = false;
        frames.feed(bytes, |packet| {
            let Ok(msg) = Message::from_vec(packet) else {
                return;
            };
            let [q] = msg.queries.as_slice() else { return };
            if msg.metadata.op_code != OpCode::Query || q.query_class() != DNSClass::IN {
                return;
            }
            let kind = match q.query_type() {
                RecordType::Unknown(code) => format!("TYPE{code}"),
                ty => ty.to_string(),
            };
            let name = q.name().to_ascii().to_ascii_lowercase();
            let label = format!(
                "{kind} {}",
                name.strip_suffix('.')
                    .filter(|s| !s.is_empty())
                    .unwrap_or(&name)
            );
            let id = msg.metadata.id;
            match (outgoing, msg.metadata.message_type) {
                (true, MessageType::Query) => {
                    self.pending.retain(|p| p.id != id);
                    if self.pending.len() >= 64 {
                        self.pending.pop_front();
                    }
                    let label: Arc<str> = label.into();
                    self.latest = Some(label.clone());
                    self.pending.push_back(Pending {
                        id,
                        label,
                        sent: now,
                    });
                }
                (false, MessageType::Response) => {
                    let Some(i) = self
                        .pending
                        .iter()
                        .position(|p| p.id == id && *p.label == label)
                    else {
                        return;
                    };
                    self.pending.remove(i);
                }
                _ => return,
            }
            changed = true;
        });
        if !changed {
            return None;
        }
        let pending = self.pending.back();
        Some(DnsQuery {
            label: pending
                .map(|p| p.label.clone())
                .or_else(|| self.latest.clone())?,
            sent: pending.map(|p| p.sent),
            pending: self.pending.len(),
        })
    }
}

#[cfg(test)]
pub(super) fn request(id: u16, name: &str, kind: RecordType) -> Vec<u8> {
    use hickory_proto::{op::Query, rr::Name};
    let mut msg = Message::new(id, MessageType::Query, OpCode::Query);
    msg.add_query(Query::query(Name::from_ascii(name).unwrap(), kind));
    let body = msg.to_vec().unwrap();
    [(body.len() as u16).to_be_bytes().as_slice(), &body].concat()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    fn reply(mut frame: Vec<u8>) -> Vec<u8> {
        frame[4] |= 0x80;
        frame
    }

    #[test]
    fn fragmented_and_pipelined_questions_match_by_id_name_and_type() {
        let mut trace = Trace::default();
        let start = Instant::now();
        let first = request(1, "One.Example.", RecordType::A);
        for byte in &first[..first.len() - 1] {
            assert!(trace.observe(true, &[*byte], start).is_none());
        }
        let sent = start + Duration::from_millis(17);
        let q = trace
            .observe(true, first.last_chunk::<1>().unwrap(), sent)
            .unwrap();
        assert_eq!(&*q.label, "A one.example");
        assert_eq!(q.sent, Some(sent));
        let second = request(2, "two.example.", RecordType::AAAA);
        let third = request(3, "three.example.", RecordType::HTTPS);
        let q = trace
            .observe(true, &[&second[..], &third].concat(), sent)
            .unwrap();
        assert_eq!(&*q.label, "HTTPS three.example");
        assert_eq!(q.pending, 3);
        for bad in [
            request(3, "other.example.", RecordType::HTTPS),
            request(3, "three.example.", RecordType::A),
            request(4, "three.example.", RecordType::HTTPS),
        ] {
            assert!(trace.observe(false, &reply(bad), sent).is_none());
        }
        let answer = reply(third);
        assert!(trace.observe(false, &answer[..1], sent).is_none());
        let q = trace.observe(false, &answer[1..], sent).unwrap();
        assert_eq!(&*q.label, "AAAA two.example");
        let q = trace
            .observe(false, &[reply(first), reply(second)].concat(), sent)
            .unwrap();
        assert_eq!(q.pending, 0);
        assert_eq!(q.sent, None);
    }

    #[test]
    fn malformed_frames_are_skipped_and_state_is_bounded() {
        let mut trace = Trace::default();
        let now = Instant::now();
        assert!(trace.observe(true, &[0, 0, 0, 1, 42], now).is_none());
        for id in 0..100 {
            trace.observe(true, &request(id, "example.org.", RecordType::A), now);
        }
        assert_eq!(trace.pending.len(), 64);
        assert_eq!(trace.pending.back().unwrap().id, 99);
    }
}
