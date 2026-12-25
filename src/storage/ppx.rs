//! Restricted Proxifier XML interchange. Keep Relay-specific settings in JSON.
use crate::model::*;
use anyhow::{bail, ensure, Context, Result};
use roxmltree::Node;
use std::collections::{HashMap, HashSet};
use std::fmt::Write;

fn child<'a, 'b>(n: Node<'a, 'b>, tag: &str) -> Option<Node<'a, 'b>> {
    n.children().find(|n| n.has_tag_name(tag))
}
fn value(n: Node<'_, '_>, tag: &str) -> Option<String> {
    child(n, tag)?
        .text()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
}
fn flag(s: Option<&str>, default: bool) -> Result<bool> {
    Ok(match s {
        None => default,
        Some("true" | "1") => true,
        Some("false" | "0") => false,
        _ => bail!("Invalid XML Boolean"),
    })
}
fn xml(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

pub fn validate(s: &AppState) -> Result<()> {
    match &s.settings.dns_mode {
        DnsMode::System | DnsMode::Remote => {}
        DnsMode::Custom { servers } => {
            ensure!(
                !servers.is_empty(),
                "Custom DNS requires at least one resolver"
            );
            ensure!(
                servers
                    .iter()
                    .all(|server| server.trim().parse::<std::net::IpAddr>().is_ok()),
                "Custom DNS contains an invalid resolver IP"
            );
        }
    }
    ensure!(
        s.settings
            .saved_dns_servers
            .iter()
            .all(|server| server.trim().parse::<std::net::IpAddr>().is_ok()),
        "Saved DNS resolvers contain an invalid IP"
    );
    let mut ids = HashSet::new();
    for p in &s.proxies {
        ensure!(
            !p.id.is_empty() && ids.insert(&p.id),
            "Duplicate or empty proxy ID"
        );
        ensure!(
            p.port != 0
                && !p.host.is_empty()
                && !p.host.contains(char::is_whitespace)
                && !p.host.contains("://"),
            "Invalid proxy address or port"
        );
    }
    for c in &s.chains {
        ensure!(
            !c.id.is_empty()
                && ids.insert(&c.id)
                && !c.members.is_empty()
                && c.members
                    .iter()
                    .all(|id| s.proxies.iter().any(|p| &p.id == id)),
            "Invalid proxy chain"
        );
    }
    let mut rules = HashSet::new();
    if let Some(index) = s.rules.iter().position(|r| r.id == DEFAULT_RULE) {
        ensure!(index + 1 == s.rules.len(), "Default rule must be last");
    }
    for r in &s.rules {
        ensure!(
            !r.id.is_empty() && rules.insert(&r.id),
            "Duplicate or empty rule ID"
        );
        ensure!(
            r.ports.iter().all(|p| p.start > 0 && p.end >= p.start),
            "Invalid port range"
        );
        if r.action == RouteAction::Proxy {
            ensure!(
                r.proxy_id.as_ref().is_some_and(|id| ids.contains(id)),
                "Rule refers to an unknown proxy or chain"
            );
        }
        if r.id == DEFAULT_RULE {
            ensure!(
                r.enabled
                    && r.host_pattern.is_none()
                    && r.process_pattern.is_none()
                    && r.ports.is_empty(),
                "Invalid Default rule"
            );
        }
    }
    Ok(())
}

pub fn read(bytes: &[u8]) -> Result<AppState> {
    let doc =
        roxmltree::Document::parse(std::str::from_utf8(bytes)?.trim_start_matches('\u{feff}'))?;
    let root = doc.root_element();
    ensure!(
        root.has_tag_name("ProxifierProfile"),
        "Expected ProxifierProfile"
    );
    ensure!(
        !child(root, "ChainList").is_some_and(|n| n.children().any(|n| n.is_element())),
        "PPX chains are not supported. Use JSON for RelayN chains."
    );
    let mut state = AppState::default();
    if let Some(resolve) = child(root, "Options").and_then(|n| child(n, "Resolve")) {
        state.settings.resolve_hostnames_remotely = flag(
            child(resolve, "ViaProxy").and_then(|n| n.attribute("enabled")),
            true,
        )?;
        state.settings.dns_names = value(resolve, "ExclusionList").unwrap_or_default();
        state.settings.dns_only = flag(
            child(resolve, "ExclusionList").and_then(|n| n.attribute("OnlyFromListMode")),
            false,
        )?;
    }
    let mut ids = HashMap::new();
    let group = crate::next_id("ppx");
    if let Some(list) = child(root, "ProxyList") {
        for p in list.children().filter(Node::is_element) {
            ensure!(p.has_tag_name("Proxy"), "Unknown proxy entry");
            let id = format!("{group}-{}", ids.len());
            let source = p.attribute("id").context("Missing proxy ID")?;
            ensure!(
                !source.is_empty() && ids.insert(source, id.clone()).is_none(),
                "Invalid or duplicate ID"
            );
            let protocol = match p.attribute("type") {
                Some("SOCKS5") => ProxyProtocol::Socks5,
                Some("SOCKS4") => ProxyProtocol::Socks4,
                // Proxifier calls the plain HTTP CONNECT protocol HTTPS.
                Some("HTTPS") => ProxyProtocol::Http,
                _ => bail!("Unsupported PPX proxy type"),
            };
            let host = value(p, "Address").context("Missing address")?;
            let port = value(p, "Port").context("Missing port")?.parse()?;
            let mut username = None;
            if let Some(auth) = child(p, "Authentication") {
                if flag(auth.attribute("enabled"), true)? {
                    username = value(auth, "Username");
                }
            }
            state.proxies.push(ProxyEndpoint {
                id,
                protocol,
                name: format!("{host}:{port}"),
                host,
                port,
                username,
                password_ref: None,
                enabled: flag(p.attribute("enabled"), true)?,
                health: Health::Unknown,
                latency_ms: None,
            });
        }
    }
    let list = child(root, "RuleList").context("Missing RuleList")?;
    let last_rule = list.children().rfind(Node::is_element);
    for r in list.children().filter(Node::is_element) {
        ensure!(
            r.has_tag_name("Rule")
                && r.children().filter(Node::is_element).all(|n| matches!(
                    n.tag_name().name(),
                    "Name" | "Applications" | "Targets" | "Ports" | "Action"
                )),
            "Unsupported PPX rule condition"
        );
        for tag in ["Name", "Applications", "Targets", "Ports", "Action"] {
            ensure!(
                r.children().filter(|n| n.has_tag_name(tag)).count() <= 1,
                "Duplicate rule field"
            );
        }
        let act = child(r, "Action").context("Missing action")?;
        let (action, proxy_id) = match act.attribute("type") {
            Some("Direct") => (RouteAction::Direct, None),
            Some("Block") => (RouteAction::Block, None),
            Some("Proxy") => (
                RouteAction::Proxy,
                Some(
                    ids.get(act.text().unwrap_or_default().trim())
                        .context("Unknown proxy ID")?
                        .clone(),
                ),
            ),
            _ => bail!("Unsupported PPX action"),
        };
        let name = value(r, "Name").unwrap_or_default();
        let process_pattern = value(r, "Applications");
        let host_pattern = value(r, "Targets");
        let ports = crate::parse_ports(&value(r, "Ports").unwrap_or_default())
            .map_err(anyhow::Error::msg)?;
        let order = state.rules.len() as u32 + 1;
        let id = if Some(r) == last_rule
            && name.eq_ignore_ascii_case("default")
            && process_pattern.is_none()
            && host_pattern.is_none()
            && ports.is_empty()
        {
            DEFAULT_RULE.to_owned()
        } else {
            format!("rule-{group}-{order}")
        };
        state.rules.push(RouteRule {
            id,
            order,
            name,
            enabled: flag(r.attribute("enabled"), true)?,
            action,
            proxy_id,
            ports,
            process_pattern,
            host_pattern,
        });
    }
    validate(&state)?;
    Ok(state)
}
pub fn export(s: &AppState) -> Result<Vec<u8>> {
    validate(s)?;
    ensure!(
        !s.settings.strict_domains,
        "PPX cannot represent the unknown-domain guard. Use JSON to preserve it."
    );
    ensure!(
        s.chains.is_empty() && s.settings.udp_policy == UdpPolicy::Rules,
        "For proxy chains or custom UDP settings use JSON"
    );
    ensure!(
        matches!(&s.settings.dns_mode, DnsMode::System) && s.settings.saved_dns_servers.is_empty(),
        "Relay global-tunnel DNS settings are not represented in PPX. Use JSON to preserve them."
    );
    let mut out=String::from("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<ProxifierProfile version=\"101\" platform=\"Windows\" product_id=\"0\" product_minver=\"400\">\n");
    writeln!(
        out,
        r#" <Options><Resolve><AutoModeDetection enabled="false"/><ViaProxy enabled="{}"/><ExclusionList OnlyFromListMode="{}">{}</ExclusionList></Resolve></Options>"#,
        s.settings.resolve_hostnames_remotely,
        s.settings.dns_only,
        xml(&s.settings.dns_names)
    )?;
    out.push_str(" <ProxyList>\n");
    let mut ids = HashMap::new();
    for (i, p) in s.proxies.iter().enumerate() {
        let kind = match p.protocol {
            ProxyProtocol::Socks5 => "SOCKS5",
            ProxyProtocol::Socks4 => "SOCKS4",
            ProxyProtocol::Http => "HTTPS",
            ProxyProtocol::Https => bail!("TLS connections to proxies require RelayN JSON"),
        };
        ids.insert(&p.id, i + 100);
        write!(
            out,
            r#"  <Proxy id="{}" type="{kind}" enabled="{}"><Address>{}</Address><Port>{}</Port><Options>48</Options>"#,
            i + 100,
            p.enabled,
            xml(&p.host),
            p.port
        )?;
        if let Some(user) = &p.username {
            write!(
                out,
                r#"<Authentication enabled="true"><Username>{}</Username></Authentication>"#,
                xml(user)
            )?;
        }
        out.push_str("</Proxy>\n");
    }
    out.push_str(" </ProxyList>\n <ChainList/>\n <RuleList>\n");
    let default = default_rule();
    for r in s
        .rules
        .iter()
        .chain((!s.rules.iter().any(|r| r.id == DEFAULT_RULE)).then_some(&default))
    {
        let (act, dst) = match r.action {
            RouteAction::Direct => ("Direct", String::new()),
            RouteAction::Block => ("Block", String::new()),
            RouteAction::Proxy => (
                "Proxy",
                ids.get(r.proxy_id.as_ref().context("No proxy ID")?)
                    .context("Unknown proxy ID")?
                    .to_string(),
            ),
        };
        write!(
            out,
            r#"  <Rule enabled="{}"><Action type="{act}">{dst}</Action><Name>{}</Name>"#,
            r.enabled,
            xml(&r.label())
        )?;
        if let Some(v) = &r.process_pattern {
            write!(
                out,
                "<Applications>{}</Applications>",
                xml(&v.replace('；', ";"))
            )?;
        }
        if let Some(v) = &r.host_pattern {
            write!(out, "<Targets>{}</Targets>", xml(&v.replace('；', ";")))?;
        }
        if !r.ports.is_empty() {
            write!(
                out,
                "<Ports>{}</Ports>",
                crate::forms::port_list(&r.ports).replace(',', ";")
            )?;
        }
        out.push_str("</Rule>\n");
    }
    out.push_str(" </RuleList>\n</ProxifierProfile>\n");
    Ok(out.into_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;
    const PROFILE: &str = r#"<ProxifierProfile version="101">
        <Options><Resolve><ViaProxy enabled="true"/><ExclusionList OnlyFromListMode="true">*.test; a&amp;b</ExclusionList></Resolve></Options>
        <ProxyList><Proxy id="109" type="HTTPS"><Address>127.0.0.1</Address><Port>8080</Port>
        <Authentication enabled="true"><Username>用户</Username><Password>sample-placeholder</Password></Authentication></Proxy></ProxyList>
        <RuleList><Rule enabled="true"><Action type="Proxy">109</Action><Name>一 &amp; 二</Name>
        <Applications>alpha.exe; beta.exe</Applications><Targets>*.test</Targets><Ports>80;443;8000-8080</Ports></Rule>
        <Rule enabled="true"><Action type="Block"/><Name>Default</Name></Rule></RuleList></ProxifierProfile>"#;
    #[test]
    fn ppx_round_trip_relinks_ids_and_omits_passwords() {
        let mut s = read(PROFILE.as_bytes()).unwrap();
        assert_eq!(s.proxies[0].protocol, ProxyProtocol::Http);
        assert_eq!(s.proxies[0].password_ref, None);
        s.proxies[0].password_ref = Some("local-key".into());
        let out = export(&s).unwrap();
        let xml = std::str::from_utf8(&out).unwrap();
        for value in ["Password", "local-key", "sample-placeholder"] {
            assert!(!xml.contains(value));
        }
        let back = read(&out).unwrap();
        assert_eq!(back.rules[0].proxy_id.as_ref(), Some(&back.proxies[0].id));
        assert_eq!(back.proxies[0].username.as_deref(), Some("用户"));
        assert_eq!(back.rules[0].ports, s.rules[0].ports);
        assert_eq!(back.rules[0].name, "一 & 二");
        assert_eq!(back.rules[1].id, DEFAULT_RULE);
        assert_eq!(back.rules[1].action, RouteAction::Block);
        assert!(back.settings.dns_only);
        assert_eq!(back.settings.dns_names, "*.test; a&b");
    }
    #[test]
    fn unsupported_or_broken_profiles_are_rejected() {
        for (from, to) in [
            ("109</Action>", "42</Action>"),
            ("Block", "Other"),
            ("HTTPS", "UNKNOWN"),
            ("8000-8080", "65536"),
            ("Targets", "UnknownCondition"),
        ] {
            assert!(read(PROFILE.replace(from, to).as_bytes()).is_err());
        }
        let mut state = read(PROFILE.as_bytes()).unwrap();
        state.proxies[0].protocol = ProxyProtocol::Https;
        assert!(export(&state).is_err());
        state.proxies[0].protocol = ProxyProtocol::Http;
        state.proxies[0].enabled = false;
        let roundtrip = read(&export(&state).unwrap()).unwrap();
        assert!(!roundtrip.proxies[0].enabled);
    }
    #[test]
    fn dns_settings_are_validated_and_ppx_export_does_not_drop_them() {
        let mut state = AppState::default();
        state.settings.dns_mode = DnsMode::Custom {
            servers: vec!["9.9.9.9".into(), "2001:4860:4860::8888".into()],
        };
        assert!(validate(&state).is_ok());
        assert!(export(&state).is_err());

        state.settings.dns_mode = DnsMode::Custom {
            servers: vec!["dns.example".into()],
        };
        assert!(validate(&state).is_err());

        state.settings.dns_mode = DnsMode::System;
        state.settings.saved_dns_servers = vec!["not-an-ip".into()];
        assert!(validate(&state).is_err());
    }
    #[test]
    fn custom_default_name_round_trips_before_the_builtin_rule() {
        let mut state = AppState::default();
        state.rules.push(RouteRule {
            id: "custom".into(),
            name: "dEfAuLt".into(),
            action: RouteAction::Block,
            ..default_rule()
        });
        let back = read(&export(&state).unwrap()).unwrap();
        assert_eq!(back.rules.len(), 2);
        assert_ne!(back.rules[0].id, DEFAULT_RULE);
        assert_eq!(back.rules[0].name, "dEfAuLt");
        assert_eq!(back.rules[0].action, RouteAction::Block);
        assert_eq!(back.rules[1].id, DEFAULT_RULE);
    }
    #[test]
    fn default_rule_must_remain_last() {
        let mut state = read(PROFILE.as_bytes()).unwrap();
        let default = state.rules.pop().unwrap();
        state.rules.insert(0, default);
        assert!(validate(&state).is_err());
        assert!(export(&state).is_err());
    }
    #[test]
    fn legacy_json_defaults_and_pinned_default() {
        let mut state = AppState::default();
        state.rules = vec![default_rule(), localhost_rule()];
        crate::normalize_rule_order(&mut state.rules);
        assert_eq!(state.rules[1].id, DEFAULT_RULE);
        let mut legacy = serde_json::to_value(state).unwrap();
        legacy.as_object_mut().unwrap().remove("chains");
        for field in [
            "layout",
            "udp_policy",
            "dns_only",
            "dns_names",
            "strict_domains",
        ] {
            legacy["settings"].as_object_mut().unwrap().remove(field);
        }
        legacy["rules"][0].as_object_mut().unwrap().remove("name");
        let loaded: AppState = serde_json::from_value(legacy).unwrap();
        assert_eq!(loaded.rules[0].label(), "#1");
        assert!(loaded.settings.layout.output && loaded.chains.is_empty());
        assert_eq!(loaded.settings.udp_policy, UdpPolicy::Rules);
        assert!(!loaded.settings.strict_domains);
        let mut guarded = AppState::default();
        guarded.settings.strict_domains = true;
        assert!(export(&guarded)
            .unwrap_err()
            .to_string()
            .contains("unknown-domain"));
    }
}
