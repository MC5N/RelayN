use anyhow::Result;
use std::sync::Arc;

use crate::model::{ProxyEndpoint, RouteRule};

#[derive(Debug, thiserror::Error)]
pub enum PlatformError {
    #[error("platform integration is unavailable: {0}")]
    Unavailable(String),
    #[error("platform integration failed: {0}")]
    Failed(String),
}

pub trait TrafficRouter: Send + Sync {
    fn install(&self) -> Result<(), PlatformError>;
    fn uninstall(&self) -> Result<(), PlatformError>;
    fn set_running(&self, running: bool) -> Result<(), PlatformError>;
    fn apply_rules(&self, rules: &[RouteRule]) -> Result<(), PlatformError>;

    fn shutdown_service(&self) -> Result<(), PlatformError> {
        Ok(())
    }

    /// Configure the OS-level proxy endpoint when the platform supports it.
    /// The default keeps non-Windows builds and test doubles side-effect free.
    fn configure_proxy(&self, _endpoint: Option<&ProxyEndpoint>) -> Result<(), PlatformError> {
        Ok(())
    }
}

pub fn create_router() -> Arc<dyn TrafficRouter> {
    #[cfg(windows)]
    {
        return Arc::new(windows::WindowsTrafficRouter::new());
    }
    #[cfg(not(windows))]
    {
        Arc::new(UnsupportedTrafficRouter)
    }
}

struct UnsupportedTrafficRouter;

impl TrafficRouter for UnsupportedTrafficRouter {
    fn install(&self) -> Result<(), PlatformError> {
        Err(PlatformError::Unavailable(
            "no platform adapter for this OS".into(),
        ))
    }

    fn uninstall(&self) -> Result<(), PlatformError> {
        Ok(())
    }

    fn set_running(&self, _running: bool) -> Result<(), PlatformError> {
        Err(PlatformError::Unavailable(
            "no platform adapter for this OS".into(),
        ))
    }

    fn apply_rules(&self, _rules: &[RouteRule]) -> Result<(), PlatformError> {
        Err(PlatformError::Unavailable(
            "no platform adapter for this OS".into(),
        ))
    }
}

#[cfg(windows)]
pub mod credentials;
#[cfg(windows)]
pub mod windows;
#[cfg(windows)]
pub mod windows_ipc;
#[cfg(windows)]
pub mod windows_startup;
