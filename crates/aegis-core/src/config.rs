use serde::{Deserialize, Serialize};
use std::fs;
use std::io;
use std::path::Path;

pub const DEFAULT_GEMINI_MODEL: &str = "gemini-2.5-flash";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct AegisConfig {
    pub realtime_guard: bool,
    pub persistence_guard: bool,
    pub edr_guard: bool,
    pub ransomware_shield: bool,
    pub netguard_active: bool,
    pub webcam_alert: bool,
    pub start_on_boot: bool,
    pub start_minimized: bool,
    pub gaming_silent_mode: bool,
    pub alert_sensitivity: String, // "paranoid" | "balanced" | "silent"
    pub trusted_apps: Vec<String>,
    pub blocked_apps: Vec<String>,
    pub exclusions: Vec<String>,
    pub update_interval_hours: u32,
    pub gemini_api_key: String,
    pub gemini_model: String,
}

impl Default for AegisConfig {
    fn default() -> Self {
        Self {
            realtime_guard: true,
            persistence_guard: true,
            edr_guard: true,
            ransomware_shield: true,
            netguard_active: true,
            webcam_alert: false,
            start_on_boot: false,
            start_minimized: false,
            gaming_silent_mode: false,
            alert_sensitivity: "balanced".to_string(),
            trusted_apps: Vec::new(),
            blocked_apps: Vec::new(),
            exclusions: Vec::new(),
            update_interval_hours: 6,
            gemini_api_key: String::new(),
            gemini_model: DEFAULT_GEMINI_MODEL.to_string(),
        }
    }
}

impl AegisConfig {
    pub fn load_or_default(path: &Path) -> Self {
        let Ok(raw) = fs::read_to_string(path) else {
            return Self::default();
        };
        serde_json::from_str(&raw).unwrap_or_default()
    }

    pub fn save(&self, path: &Path) -> io::Result<()> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        let tmp = path.with_extension("json.tmp");
        let data = serde_json::to_string_pretty(self)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        fs::write(&tmp, data)?;
        fs::rename(tmp, path)?;
        Ok(())
    }

    /// Resolve effective Gemini API key (saved config first, then `GEMINI_API_KEY` env var).
    pub fn effective_gemini_key(&self) -> Option<String> {
        let trimmed = self.gemini_api_key.trim();
        if !trimmed.is_empty() {
            return Some(trimmed.to_string());
        }
        std::env::var("GEMINI_API_KEY")
            .ok()
            .map(|v| v.trim().to_string())
            .filter(|v| !v.is_empty())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn config_roundtrip_persists_toggles() {
        let dir = tempfile::tempdir().unwrap();
        let cfg_path = dir.path().join("config.json");

        let mut custom = AegisConfig::default();
        custom.realtime_guard = false;
        custom.netguard_active = false;
        custom.gaming_silent_mode = true;
        custom.alert_sensitivity = "paranoid".to_string();
        custom.trusted_apps.push("code.exe".to_string());
        custom.gemini_api_key = "test-key".to_string();

        custom.save(&cfg_path).unwrap();
        let loaded = AegisConfig::load_or_default(&cfg_path);
        assert_eq!(loaded, custom);
    }

    #[test]
    fn legacy_partial_config_loads_with_defaults() {
        let dir = tempfile::tempdir().unwrap();
        let cfg_path = dir.path().join("config.json");
        fs::write(&cfg_path, r#"{"realtime_guard": false}"#).unwrap();
        let loaded = AegisConfig::load_or_default(&cfg_path);
        assert!(!loaded.realtime_guard);
        assert!(loaded.persistence_guard);
        assert_eq!(loaded.alert_sensitivity, "balanced");
    }

    #[test]
    fn missing_config_returns_defaults() {
        let dir = tempfile::tempdir().unwrap();
        let loaded = AegisConfig::load_or_default(&dir.path().join("nonexistent.json"));
        assert_eq!(loaded, AegisConfig::default());
    }
}
