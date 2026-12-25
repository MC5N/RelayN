use crate::model::{RouteAction, RouteRule};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConnectionMeta<'a> {
    pub process_name: &'a str,
    pub host: &'a str,
    pub port: u16,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Decision {
    Direct,
    Block,
    Proxy(String),
}

pub fn matched_rule<'a>(rules: &'a [RouteRule], meta: ConnectionMeta<'_>) -> Option<&'a RouteRule> {
    matched_process_rule(rules, meta, None)
}

pub fn matched_process_rule<'a>(
    rules: &'a [RouteRule],
    meta: ConnectionMeta<'_>,
    pid: Option<u32>,
) -> Option<&'a RouteRule> {
    rules
        .iter()
        .filter(|rule| {
            rule.enabled
                && matches_process(rule.process_pattern.as_deref(), meta.process_name, pid)
                && matches_host(rule.host_pattern.as_deref(), meta.host)
                && matches_port(&rule.ports, meta.port)
        })
        .min_by_key(|rule| rule.order)
}

pub fn decide(rules: &[RouteRule], meta: ConnectionMeta<'_>) -> Decision {
    if let Some(rule) = matched_rule(rules, meta) {
        return match (&rule.action, &rule.proxy_id) {
            (RouteAction::Direct, _) => Decision::Direct,
            (RouteAction::Block, _) => Decision::Block,
            (RouteAction::Proxy, Some(id)) => Decision::Proxy(id.clone()),
            (RouteAction::Proxy, None) => Decision::Block,
        };
    }

    Decision::Direct
}

pub(crate) fn patterns(value: &str) -> impl Iterator<Item = &str> {
    value
        .split([';', '；'])
        .map(|s| s.trim().trim_matches('"'))
        .filter(|s| !s.is_empty())
}

pub(crate) fn matches_process(pattern: Option<&str>, process: &str, pid: Option<u32>) -> bool {
    pattern.is_none_or(|list| {
        patterns(list).any(|part| {
            if let Some((key, id)) = part.split_once('=') {
                if key.eq_ignore_ascii_case("pid") {
                    return pid.is_some_and(|n| Ok(n) == id.trim().parse::<u32>());
                }
            }
            let base = process.rsplit(['/', '\\']).next().unwrap_or(process);
            part == "*"
                || (!process.is_empty() && (wildcard(part, process) || wildcard(part, base)))
        })
    })
}

pub(crate) fn matches_host(pattern: Option<&str>, host: &str) -> bool {
    use std::net::IpAddr;
    pattern.is_none_or(|list| {
        patterns(list).any(|part| {
            if part.eq_ignore_ascii_case("%ComputerName%") {
                return std::env::var("COMPUTERNAME")
                    .is_ok_and(|name| name.eq_ignore_ascii_case(host));
            }
            if part.eq_ignore_ascii_case("%SimpleHostnames%") {
                return !host.contains(['.', ':']) && !host.is_empty();
            }
            if let Some((left, right)) = part.split_once('-') {
                if let (Ok(lo), Ok(hi), Ok(addr)) = (
                    left.trim().parse::<IpAddr>(),
                    right.trim().parse::<IpAddr>(),
                    host.parse::<IpAddr>(),
                ) {
                    return lo.is_ipv4() == hi.is_ipv4() && (lo..=hi).contains(&addr);
                }
            }
            if let Some((network, bits)) = part.split_once('/') {
                let Ok(bits) = bits.parse::<u32>() else {
                    return false;
                };
                return match (network.parse::<IpAddr>(), host.parse::<IpAddr>()) {
                    (Ok(IpAddr::V4(a)), Ok(IpAddr::V4(b))) => {
                        (u32::from(a) ^ u32::from(b)).leading_zeros() >= bits
                    }
                    (Ok(IpAddr::V6(a)), Ok(IpAddr::V6(b))) => {
                        (u128::from(a) ^ u128::from(b)).leading_zeros() >= bits
                    }
                    _ => false,
                };
            }
            if let Ok(ip) = part.parse::<IpAddr>() {
                return host.parse::<IpAddr>() == Ok(ip);
            }
            wildcard(part, host)
        })
    })
}

pub(crate) fn matches_port(ranges: &[crate::model::PortRange], port: u16) -> bool {
    ranges.is_empty()
        || ranges
            .iter()
            .any(|range| port >= range.start && port <= range.end)
}

fn wildcard(pattern: &str, value: &str) -> bool {
    if !pattern.contains(['*', '?']) {
        return pattern.eq_ignore_ascii_case(value);
    }
    let pattern: Vec<char> = pattern.chars().collect();
    let value: Vec<char> = value.chars().collect();
    let (mut p, mut v, mut star, mut mark) = (0, 0, None, 0usize);
    while v < value.len() {
        if p < pattern.len()
            && pattern[p] != '*'
            && (pattern[p] == '?' || pattern[p].eq_ignore_ascii_case(&value[v]))
        {
            p += 1;
            v += 1;
        } else if p < pattern.len() && pattern[p] == '*' {
            star = Some(p);
            p += 1;
            mark = v;
        } else if let Some(star_pos) = star {
            p = star_pos + 1;
            mark += 1;
            v = mark;
        } else {
            return false;
        }
    }
    while p < pattern.len() && pattern[p] == '*' {
        p += 1;
    }
    p == pattern.len()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{PortRange, RouteAction, RouteRule};

    fn rule(order: u32, host: Option<&str>, action: RouteAction, proxy: Option<&str>) -> RouteRule {
        RouteRule {
            name: String::new(),
            id: order.to_string(),
            order,
            enabled: true,
            process_pattern: None,
            host_pattern: host.map(str::to_owned),
            ports: vec![PortRange {
                start: 443,
                end: 443,
            }],
            action,
            proxy_id: proxy.map(str::to_owned),
        }
    }

    #[test]
    fn wildcard_matches_one_unicode_scalar_per_question_mark() {
        let pattern = Some("客户端?.exe");
        for name in ["客户端A.exe", "客户端甲.EXE", "客户端😀.exe"] {
            assert!(matches_process(pattern, name, None));
        }
        assert!(!matches_process(pattern, "客户端甲乙.exe", None));
        assert!(matches_process(Some("*客?端*.exe"), "旧客户端甲.exe", None));
        assert!(!matches_process(Some("??.exe"), "甲.exe", None));
    }

    #[test]
    fn lists_ranges_paths_and_pids() {
        let apps = Some(r#"a.exe; "C:\Program Files\X.exe"; pid=417"#);
        assert!(matches_process(apps, r"c:\program files\x.exe", None));
        assert!(!matches_process(apps, r"d:\program files\x.exe", None));
        assert!(matches_process(apps, "", Some(417)));
        assert!(!matches_process(apps, "", None));
        let hosts = Some("*.org; 10.0.2.1-10.0.2.15; 192.168.0.0/21; 2001:db8::/32");
        for h in ["x.org", "10.0.2.15", "192.168.7.99", "2001:db8:9::1"] {
            assert!(matches_host(hosts, h));
        }
        for h in ["x.net", "10.0.2.16", "192.168.8.0", "2001:db9::1"] {
            assert!(!matches_host(hosts, h));
        }
    }

    #[test]
    fn first_matching_rule_wins() {
        let rules = vec![
            rule(20, Some("*.example.com"), RouteAction::Block, None),
            rule(10, Some("api.*"), RouteAction::Proxy, Some("tokyo")),
        ];
        assert_eq!(
            decide(
                &rules,
                ConnectionMeta {
                    process_name: "curl.exe",
                    host: "api.example.com",
                    port: 443
                }
            ),
            Decision::Proxy("tokyo".into())
        );
    }
}
