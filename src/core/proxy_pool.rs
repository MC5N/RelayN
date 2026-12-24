use crate::model::{Health, ProxyEndpoint};

pub fn next_healthy<'a>(endpoints: &'a [ProxyEndpoint]) -> Option<&'a ProxyEndpoint> {
    endpoints.iter().find(|endpoint| {
        endpoint.enabled && matches!(endpoint.health, Health::Online | Health::Unknown)
    })
}
