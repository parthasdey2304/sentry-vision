use serde::{Deserialize, Serialize};
use std::fs;
use std::io;
use std::path::Path;

pub const DEFAULT_GEMINI_MODEL: &str = "gemini-2.5-flash";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct AegisConfig {
    pub realtime_guard: bool,
    pub ransomware_shield: bool,
    pub netguard_active: bool,
    pub webcam_alert: bool,
    pub gemini_api_key: String,
    pub gemini_model: String,
}

impl Default for AegisConfig {
    fn default() -> Self {
        Self {
            realtime_guard: true,
            ransomware_shield: true,
            netguard_active: true,
            webcam_alert: true,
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

        let custom = AegisConfig {
            realtime_guard: false,
            ransomware_shield: true,
            netguard_active: false,
            webcam_alert: true,
            gemini_api_key: "test-key".to_string(),
            gemini_model: "gemini-2.5-flash".to_string(),
        };
        custom.save(&cfg_path).unwrap();
        let loaded = AegisConfig::load_or_default(&cfg_path);
        assert_eq!(loaded, custom);
    }

    #[test]
    fn missing_config_returns_defaults() {
        let dir = tempfile::tempdir().unwrap();
        let loaded = AegisConfig::load_or_default(&dir.path().join("nonexistent.json"));
        assert_eq!(loaded, AegisConfig::default());
    }
}
