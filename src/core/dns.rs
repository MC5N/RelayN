use crate::model::DnsMode;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ResolverPlan {
    System,
    Remote,
    Custom(Vec<String>),
}

pub fn plan(mode: &DnsMode) -> ResolverPlan {
    match mode {
        DnsMode::System => ResolverPlan::System,
        DnsMode::Remote => ResolverPlan::Remote,
        DnsMode::Custom { servers } => ResolverPlan::Custom(servers.clone()),
    }
}
