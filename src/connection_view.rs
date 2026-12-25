//! Display-only policy. Keep the underlying snapshot intact for statistics and diagnostics.
use super::*;
use crate::{
    core::policy,
    model::{ConnectionMode as Mode, ConnectionPrefs},
    monitor::{Monitor, Row},
};
use std::collections::{HashMap, HashSet};

pub use crate::model::{ConnectionKind as Kind, ConnectionStatus as Status};
impl Status {
    pub fn effective(self, mode: Mode) -> Self {
        match self {
            Self::Auto if mode == Mode::All => Self::History,
            Self::Auto => Self::Recent,
            _ => self,
        }
    }
}

#[derive(Default)]
pub struct Filters {
    pub process: Option<(String, Option<u32>)>,
    pub host: Option<String>,
    pub collapsed: HashSet<String>,
}

pub enum Item {
    Group {
        first: usize,
        count: usize,
        collapsed: bool,
    },
    Connection(usize),
}
#[derive(Default)]
pub struct View {
    pub items: Vec<Item>,
    pub count: usize,
    pub repeats: HashMap<usize, usize>,
}
impl View {
    pub fn indices(&self) -> impl Iterator<Item = usize> + '_ {
        self.items.iter().filter_map(|item| match item {
            Item::Connection(i) => Some(*i),
            _ => None,
        })
    }
}
impl Row {
    pub fn display_columns(
        &self,
        verbose: bool,
        now: SystemTime,
        p: &ConnectionPrefs,
    ) -> [String; 6] {
        let mut columns = self.columns(verbose, now);
        if self.last_event.is_some() && self.protocol == "UDP" {
            columns[2] = if self.is_closed(now, p) { "—" } else { "ETW" }.to_owned();
        }
        columns
    }
    pub fn host(&self) -> &str {
        self.target
            .rsplit_once(':')
            .map_or(self.target.as_str(), |(name, _)| name)
            .trim_matches(['[', ']'])
    }
    pub fn failed(&self) -> bool {
        matches!(self.kind, Kind::Blocked | Kind::Failed)
    }
    fn age(&self, now: SystemTime, since: SystemTime) -> u64 {
        now.duration_since(since).unwrap_or_default().as_secs()
    }
    pub fn is_closed(&self, now: SystemTime, p: &ConnectionPrefs) -> bool {
        if self.protocol == "UDP" {
            if let Some(last) = self.last_event {
                return self.age(now, last) >= p.udp_secs as u64;
            }
        }
        self.closed_at.is_some()
    }
    fn recent(&self, now: SystemTime, p: &ConnectionPrefs) -> bool {
        if self.protocol == "UDP" && self.last_event.is_some() {
            return !self.is_closed(now, p);
        }
        let Some(end) = self.closed_at else {
            return true;
        };
        let seconds = match self.kind {
            Kind::Blocked => p.blocked_secs,
            Kind::Failed | Kind::Interrupted => p.failed_secs,
            _ => p.closed_secs,
        };
        self.age(now, end) < seconds as u64
    }
    pub fn priority(&self, now: SystemTime, p: &ConnectionPrefs) -> u8 {
        if self.failed() && self.recent(now, p) {
            0
        } else if self.kind == Kind::Interrupted && self.recent(now, p) {
            4
        } else if self.is_closed(now, p) {
            5
        } else {
            match self.kind {
                Kind::Proxy => 1,
                Kind::Direct => 2,
                _ => 3,
            }
        }
    }
    fn quiet_observation(&self, p: &ConnectionPrefs) -> bool {
        let ip = self.destination.ip().to_canonical();
        if self.destination.port() == 0
            || ip.is_unspecified()
            || ip.is_loopback()
            || ip.is_multicast()
            || match ip {
                std::net::IpAddr::V4(v) => {
                    v.is_link_local() || v.is_broadcast() || v == rule_engine::RULES_ADDRESS
                }
                std::net::IpAddr::V6(v) => v.is_unicast_link_local(),
            }
        {
            return true;
        }
        if self.protocol == "UDP"
            && (!p.show_udp
                || self.bytes.is_none_or(|b| b[0] == 0)
                || matches!(self.destination.port(), 1900 | 5353 | 5355)
                || matches!(self.source.port(), 1900 | 5353 | 5355))
        {
            return true;
        }
        (!p.exclude_processes.is_empty()
            && policy::matches_process(Some(&p.exclude_processes), &self.process, self.pid))
            || (!p.exclude_hosts.is_empty()
                && policy::matches_host(Some(&p.exclude_hosts), self.host()))
    }
}
impl Row {
    pub fn in_mode(&self, mode: Mode, p: &ConnectionPrefs, routed: bool) -> bool {
        self.kind != Kind::Observed
            || match mode {
                Mode::Routed => false,
                Mode::Smart => !routed && !self.quiet_observation(p),
                Mode::All => true,
            }
    }
}
impl Filters {
    fn show(&self, r: &Row, p: &ConnectionPrefs, routed: bool, now: SystemTime) -> bool {
        r.in_mode(p.mode, p, routed)
            && self.matches_scope(r, p)
            && match p.status.effective(p.mode) {
                Status::Active => {
                    !r.is_closed(now, p) && !(r.protocol == "UDP" && r.bytes.is_none())
                }
                Status::Closed => r.is_closed(now, p),
                Status::History => true,
                Status::Auto | Status::Recent => r.recent(now, p),
            }
    }
    fn matches_scope(&self, r: &Row, p: &ConnectionPrefs) -> bool {
        if p.protocol.name().is_some_and(|v| r.protocol != v)
            || p.kind.is_some_and(|v| r.kind != v)
            || self
                .process
                .as_ref()
                .is_some_and(|(name, pid)| r.pid != *pid || !r.process.eq_ignore_ascii_case(name))
            || self
                .host
                .as_ref()
                .is_some_and(|host| !r.host().eq_ignore_ascii_case(host))
        {
            return false;
        }
        true
    }

    // A log entry describes a transition. Expiry and group folding are table-only.
    pub fn matches_event(&self, r: &Row, p: &ConnectionPrefs) -> bool {
        self.matches_scope(r, p)
            && match p.status {
                Status::Active => {
                    r.closed_at.is_none() && !(r.protocol == "UDP" && r.bytes.is_none())
                }
                Status::Closed => r.closed_at.is_some(),
                Status::History | Status::Auto | Status::Recent => true,
            }
    }
}
impl Monitor {
    pub fn view(&self, p: &ConnectionPrefs, filter: &str) -> View {
        let filter = filter.trim().to_lowercase();
        let now = self.now.unwrap_or_else(SystemTime::now);
        let mut out = View::default();
        let mut groups = Vec::<Vec<usize>>::new();
        let mut by_name = HashMap::new();
        let mut failures = HashMap::new();
        let compact = p.status.effective(p.mode) == Status::Recent;
        for (i, r) in self.rows.iter().enumerate() {
            if !self.filters.show(r, p, self.routed, now) || !r.matches_filter(&filter) {
                continue;
            }
            out.count += 1;
            // Fold only the recent view. History, logs and statistics retain
            // every attempt, and the visible row keeps its own byte counters.
            if compact
                && matches!(r.kind, Kind::Failed | Kind::Interrupted)
                && r.closed_at.is_some()
            {
                let key = (
                    r.kind,
                    &r.process,
                    &r.executable,
                    &r.target,
                    r.protocol,
                    &r.decision,
                    &r.state,
                    &r.detail,
                );
                let first = *failures.entry(key).or_insert(i);
                if first != i {
                    *out.repeats.entry(first).or_insert(1) += 1;
                    continue;
                }
            }
            if p.grouped {
                let group = *by_name.entry(r.process.to_lowercase()).or_insert_with(|| {
                    groups.push(Vec::new());
                    groups.len() - 1
                });
                groups[group].push(i);
            } else {
                out.items.push(Item::Connection(i));
            }
        }
        for group in groups {
            let first = group[0];
            let collapsed = self
                .filters
                .collapsed
                .contains(&self.rows[first].process.to_lowercase());
            out.items.push(Item::Group {
                first,
                count: group
                    .iter()
                    .map(|i| out.repeats.get(i).copied().unwrap_or(1))
                    .sum(),
                collapsed,
            });
            if !collapsed {
                out.items.extend(group.into_iter().map(Item::Connection));
            }
        }
        out
    }
}
impl RelayApp {
    pub fn connection_view(&self) -> View {
        self.monitor.view(
            &self.state.settings.layout.connection_view,
            &self.connection_filter,
        )
    }
    pub fn visible_selection(&self) -> Option<&Row> {
        let id = self.monitor.selected?;
        let m = &self.monitor;
        let p = &self.state.settings.layout.connection_view;
        let row = m.rows.iter().find(|r| r.id == id)?;
        if matches!(row.kind, Kind::Failed | Kind::Interrupted) {
            return self
                .connection_view()
                .indices()
                .any(|i| m.rows[i].id == id)
                .then_some(row);
        }
        if p.grouped && m.filters.collapsed.contains(&row.process.to_lowercase()) {
            return None;
        }
        (m.filters
            .show(row, p, m.routed, m.now.unwrap_or_else(SystemTime::now))
            && row.matches_filter(&self.connection_filter.trim().to_lowercase()))
        .then_some(row)
    }
    pub fn check_selection(&mut self) {
        if self.visible_selection().is_none() {
            self.monitor.selected = None;
        }
    }
    pub fn move_selection(&mut self, down: bool) {
        let view = self.connection_view();
        let ids: Vec<_> = view.indices().map(|i| self.monitor.rows[i].id).collect();
        let last = ids.len().saturating_sub(1);
        let next = match (
            ids.iter().position(|&id| Some(id) == self.monitor.selected),
            down,
        ) {
            (Some(i), true) => (i + 1).min(last),
            (Some(i), false) => i.saturating_sub(1),
            (None, true) => 0,
            (None, false) => last,
        };
        self.monitor.selected = ids.get(next).copied();
        if let Some(id) = self.monitor.selected {
            if let Some(i) = view.items.iter().position(
                |item| matches!(item,Item::Connection(index) if self.monitor.rows[*index].id==id),
            ) {
                self.monitor
                    .connections_scroll
                    .scroll_to_item(i, gpui::ScrollStrategy::Nearest);
            }
        }
    }
}

#[cfg(test)]
#[path = "connection_view_tests.rs"]
mod tests;
