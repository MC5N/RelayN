//! Short-lived destination hints for flows without a visible HTTP Host or TLS SNI.
use hickory_proto::{
    op::{Message, MessageType, OpCode, Query, ResponseCode},
    rr::{DNSClass, RData, RecordType},
};
use std::{
    collections::HashMap,
    net::IpAddr,
    sync::Mutex,
    time::{Duration, Instant},
};

#[derive(Default)]
pub struct DnsHints(Mutex<HashMap<IpAddr, Hint>>);

struct Hint {
    name: Option<String>,
    expires: Instant,
}

// The query ID only has meaning within its originating UDP association.
#[derive(Default)]
pub struct Questions(HashMap<u16, (Query, Instant)>);

impl Questions {
    pub fn sent(&mut self, packet: &[u8]) {
        let Ok(msg) = Message::from_vec(packet) else {
            return;
        };
        let [q] = msg.queries.as_slice() else { return };
        if msg.metadata.message_type != MessageType::Query
            || msg.metadata.op_code != OpCode::Query
            || q.query_class() != DNSClass::IN
            || !matches!(q.query_type(), RecordType::A | RecordType::AAAA)
        {
            return;
        }
        let now = Instant::now();
        if self.0.len() >= 64 {
            self.0.retain(|_, (_, until)| *until > now);
        }
        if self.0.len() < 64 {
            self.0
                .insert(msg.metadata.id, (q.clone(), now + Duration::from_secs(10)));
        }
    }

    pub fn received(&mut self, packet: &[u8], cache: &DnsHints, now: Instant) {
        let Ok(msg) = Message::from_vec(packet) else {
            return;
        };
        let [q] = msg.queries.as_slice() else { return };
        let Some((pending, until)) = self.0.get(&msg.metadata.id) else {
            return;
        };
        if pending != q
            || *until <= now
            || msg.metadata.message_type != MessageType::Response
            || msg.metadata.op_code != OpCode::Query
            || msg.metadata.truncation
            || msg.metadata.response_code != ResponseCode::NoError
        {
            return;
        }
        self.0.remove(&msg.metadata.id);
        let Some(name) = crate::flow_names::dns_name(q.name().to_ascii().as_bytes()) else {
            return;
        };
        let mut owner = q.name();
        let mut ttl = 300;
        // Only follow records rooted at this question. Do not learn glue or
        // unrelated answers. The shortest TTL of the alias chain wins.
        for _ in 0..=12 {
            let mut next = None;
            for record in &msg.answers {
                if record.name != *owner || record.dns_class != DNSClass::IN {
                    continue;
                }
                let ip = match &record.data {
                    RData::CNAME(alias) => {
                        next = Some(&alias.0);
                        ttl = ttl.min(record.ttl);
                        continue;
                    }
                    RData::A(a) if q.query_type() == RecordType::A => IpAddr::V4(a.0),
                    RData::AAAA(a) if q.query_type() == RecordType::AAAA => IpAddr::V6(a.0),
                    _ => continue,
                };
                let seconds = ttl.min(record.ttl);
                if seconds > 0 {
                    cache.remember(ip, &name, now, now + Duration::from_secs(seconds.into()));
                }
            }
            let Some(alias) = next else { break };
            owner = alias;
        }
    }
}

impl DnsHints {
    fn remember(&self, ip: IpAddr, name: &str, now: Instant, expires: Instant) {
        let mut map = self.0.lock().unwrap();
        if let Some(hint) = map.get_mut(&ip) {
            if hint.expires > now && hint.name.as_deref() != Some(name) {
                hint.name = None;
                hint.expires = hint.expires.max(expires);
                return;
            }
        } else if map.len() >= 4096 {
            map.retain(|_, hint| hint.expires > now);
            if map.len() >= 4096 {
                return;
            }
        }
        map.insert(
            ip,
            Hint {
                name: Some(name.to_owned()),
                expires,
            },
        );
    }

    pub fn lookup(&self, ip: IpAddr, now: Instant) -> Option<String> {
        self.0
            .lock()
            .unwrap()
            .get(&ip)
            .filter(|hint| hint.expires > now)?
            .name
            .clone()
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::{
        flow_router::{FlowPolicy, SelectedRoute},
        model::{AppState, RouteAction, RouteRule},
    };
    use hickory_proto::{
        op::{Message, MessageType, OpCode, Query},
        rr::{
            rdata::{A, AAAA, CNAME},
            Name, RData, Record, RecordType,
        },
    };
    use std::time::Duration;

    pub(crate) fn exchange(name: &str, ip: IpAddr) -> (Vec<u8>, Vec<u8>) {
        let mut msg = Message::new(76, MessageType::Query, OpCode::Query);
        let qname = Name::from_ascii(name).unwrap();
        let alias = Name::from_ascii("edge.example.org.").unwrap();
        let (kind, answer) = match ip {
            IpAddr::V4(v) => (RecordType::A, RData::A(A(v))),
            IpAddr::V6(v) => (RecordType::AAAA, RData::AAAA(AAAA(v))),
        };
        msg.add_query(Query::query(qname.clone(), kind));
        let request = msg.to_vec().unwrap();
        msg.metadata.message_type = MessageType::Response;
        msg.add_answer(Record::from_rdata(
            qname,
            3,
            RData::CNAME(CNAME(alias.clone())),
        ));
        msg.add_answer(Record::from_rdata(alias, 60, answer));
        msg.add_answer(Record::from_rdata(
            Name::from_ascii("unrelated.test.").unwrap(),
            30,
            RData::A(A("192.0.2.99".parse().unwrap())),
        ));
        (request, msg.to_vec().unwrap())
    }

    #[test]
    fn matched_answers_can_route_udp_and_expire_with_the_cname() {
        let mut profile = AppState::default();
        profile.rules.push(RouteRule {
            host_pattern: Some("*.example.test".into()),
            action: RouteAction::Block,
            ..crate::model::localhost_rule()
        });
        let policy = FlowPolicy::new(&profile);
        let cache = DnsHints::default();
        let now = Instant::now();
        for ip in ["192.0.2.42", "2001:db8::42"] {
            let addr = ip.parse().unwrap();
            let (q, a) = exchange("Video.example.test.", addr);
            let mut questions = Questions::default();
            questions.received(&a, &cache, now);
            assert!(cache.lookup(addr, now).is_none());
            questions.sent(&q);
            questions.received(&a, &cache, now);
            let hint = cache.lookup(addr, now);
            assert_eq!(
                policy
                    .select_observed(
                        "client",
                        None,
                        None,
                        hint.as_deref(),
                        std::net::SocketAddr::new(addr, 443),
                        true
                    )
                    .1,
                SelectedRoute::Block
            );
            assert!(cache.lookup("192.0.2.99".parse().unwrap(), now).is_none());
            assert!(cache.lookup(addr, now + Duration::from_secs(3)).is_none());
        }
    }

    #[test]
    fn ambiguous_addresses_and_mismatched_queries_are_ignored() {
        let cache = DnsHints::default();
        let now = Instant::now();
        let ip = "192.0.2.1".parse().unwrap();
        let (q, a) = exchange("one.test.", ip);
        let (other, reply) = exchange("two.test.", ip);
        let mut questions = Questions::default();
        questions.sent(&q);
        questions.received(&reply, &cache, now);
        assert!(cache.lookup(ip, now).is_none());
        questions.received(&a, &cache, now);
        assert_eq!(cache.lookup(ip, now).as_deref(), Some("one.test"));
        questions.sent(&other);
        questions.received(&reply, &cache, now);
        assert!(cache.lookup(ip, now).is_none());
    }
}
