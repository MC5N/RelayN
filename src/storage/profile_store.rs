use anyhow::{Context, Result};
use std::{
    fs,
    path::{Path, PathBuf},
};

use crate::model::AppState;

pub struct ProfileStore {
    path: PathBuf,
}

impl ProfileStore {
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self { path: path.into() }
    }

    pub fn default_path() -> PathBuf {
        let root = std::env::var_os("APPDATA")
            .map(PathBuf::from)
            .unwrap_or_else(|| std::env::current_dir().unwrap_or_else(|_| PathBuf::from(".")));
        root.join("Relay").join("profiles").join("default.json")
    }

    pub fn load(&self) -> Result<AppState> {
        if !self.path.exists() {
            return Ok(AppState::default());
        }
        let bytes = fs::read(&self.path)
            .with_context(|| format!("read profile {}", self.path.display()))?;
        serde_json::from_slice(&bytes).context("decode profile JSON")
    }

    pub fn save(&self, state: &AppState) -> Result<()> {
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
}
