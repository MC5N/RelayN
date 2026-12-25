use anyhow::{Context, Result};
use std::{
    fs,
    path::{Path, PathBuf},
};

use crate::model::AppState;

pub struct ProfileStore {
    path: PathBuf,
    load_failed: bool,
}

impl ProfileStore {
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self {
            path: path.into(),
            load_failed: false,
        }
    }

    pub fn open(path: PathBuf) -> (Self, AppState, Option<String>) {
        let mut store = Self::new(path);
        match store.load() {
            Ok(state) => (store, state, None),
            Err(error) => {
                store.load_failed = true;
                let message = format!(
                    "原配置已保护，本次仅在内存中编辑。修复或移走文件后重启。 / Profile is read-only until repaired or moved and RelayN restarted. {} · {error:#}",
                    store.path.display()
                );
                (store, AppState::default(), Some(message))
            }
        }
    }

    pub fn default_path() -> PathBuf {
        let root = std::env::var_os("APPDATA")
            .map(PathBuf::from)
            .unwrap_or_else(|| std::env::current_dir().unwrap_or_else(|_| PathBuf::from(".")));
        root.join("Relay").join("profiles").join("default.json")
    }

    pub fn load(&self) -> Result<AppState> {
        let bytes = match fs::read(&self.path) {
            Ok(bytes) => bytes,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                let mut state = AppState::default();
                state.rules.push(crate::model::localhost_rule());
                return Ok(state);
            }
            Err(e) => {
                return Err(e).with_context(|| format!("read profile {}", self.path.display()))
            }
        };
        let mut state: AppState = serde_json::from_slice(&bytes).context("decode profile JSON")?;
        super::ppx::validate(&state).context("validate profile")?;
        for proxy in &mut state.proxies {
            proxy.health = crate::model::Health::Unknown;
            proxy.latency_ms = None;
        }
        Ok(state)
    }

    pub fn save(&self, state: &AppState) -> Result<()> {
        anyhow::ensure!(
            !self.load_failed,
            "原配置读取失败，已阻止覆盖 / Original profile could not be loaded; save blocked"
        );
        if let Some(parent) = self.path.parent() {
            fs::create_dir_all(parent).with_context(|| format!("create {}", parent.display()))?;
        }
        let temp = self.path.with_extension("json.tmp");
        let data = serde_json::to_vec_pretty(state).context("encode profile JSON")?;
        fs::write(&temp, data).with_context(|| format!("write {}", temp.display()))?;
        fs::rename(&temp, &self.path)
            .with_context(|| format!("replace {}", self.path.display()))?;
        Ok(())
    }

    pub fn path(&self) -> &Path {
        &self.path
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    #[test]
    fn invalid_rule_references_cannot_start_routing_or_overwrite_the_profile() {
        let path =
            std::env::temp_dir().join(format!("relay-invalid-ref-{}.json", rand::random::<u64>()));
        let mut invalid = AppState::default();
        invalid.settings.rule_routing_on_open = true;
        invalid.rules.push(crate::model::RouteRule {
            action: crate::model::RouteAction::Proxy,
            proxy_id: Some("missing".into()),
            ..crate::model::default_rule()
        });
        let data = serde_json::to_vec(&invalid).unwrap();
        fs::write(&path, &data).unwrap();
        let (store, state, warning) = ProfileStore::open(path.clone());
        let saved = store.save(&state);
        let preserved = fs::read(&path).unwrap();
        fs::remove_file(path).unwrap();
        assert!(warning.is_some());
        assert!(!state.settings.rule_routing_on_open);
        assert!(saved.is_err());
        assert_eq!(preserved, data);
    }

    #[test]
    fn unreadable_profile_is_preserved_across_saves() {
        let path =
            std::env::temp_dir().join(format!("relay-invalid-{}.json", rand::random::<u64>()));
        fs::write(&path, b"{broken").unwrap();
        let (store, state, warning) = ProfileStore::open(path.clone());
        assert!(warning.is_some());
        assert!(store.save(&state).is_err());
        assert_eq!(fs::read(&path).unwrap(), b"{broken");
        fs::remove_file(&path).unwrap();
        let (store, state, warning) = ProfileStore::open(path.clone());
        assert!(warning.is_none());
        assert_eq!(state.rules.len(), 1);
        store.save(&state).unwrap();
        fs::remove_file(path).unwrap();
    }

    #[test]
    fn save_then_load_round_trips_state() {
        let suffix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path = std::env::temp_dir().join(format!("relay-profile-{suffix}.json"));
        let store = ProfileStore::new(&path);
        let mut state = AppState::default();
        state.running = true;
        state.stats.active_rules = 4;
        store.save(&state).unwrap();
        let loaded = store.load().unwrap();
        assert!(loaded.running);
        assert_eq!(loaded.stats.active_rules, 4);
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn load_resets_stale_proxy_health_status() {
        use crate::model::{Health, ProxyEndpoint, ProxyProtocol};

        let path =
            std::env::temp_dir().join(format!("relay-health-{}.json", rand::random::<u64>()));
        let store = ProfileStore::new(&path);
        let mut state = AppState::default();
        state.proxies.push(ProxyEndpoint {
            id: "proxy".into(),
            name: "Proxy".into(),
            protocol: ProxyProtocol::Http,
            host: "127.0.0.1".into(),
            port: 8080,
            username: None,
            password_ref: None,
            enabled: true,
            health: Health::Online,
            latency_ms: Some(12),
        });
        store.save(&state).unwrap();

        let loaded = store.load().unwrap();

        assert_eq!(loaded.proxies.len(), 1);
        assert_eq!(loaded.proxies[0].health, Health::Unknown);
        assert_eq!(loaded.proxies[0].latency_ms, None);
        let _ = std::fs::remove_file(path);
    }
}
