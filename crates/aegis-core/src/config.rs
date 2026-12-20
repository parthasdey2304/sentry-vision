use serde::{Deserialize, Serialize};
use std::fs;
use std::io;
use std::path::Path;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct AegisConfig {
    pub realtime_guard: bool,
    pub ransomware_shield: bool,
    pub netguard_active: bool,
    pub webcam_alert: bool,
}

impl Default for AegisConfig {
    fn default() -> Self {
        Self {
            realtime_guard: true,
            ransomware_shield: true,
            netguard_active: true,
            webcam_alert: true,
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
