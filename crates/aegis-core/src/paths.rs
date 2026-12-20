use std::path::PathBuf;

#[derive(Debug, Clone)]
pub struct AegisPaths {
    pub data_dir: PathBuf,
    pub quarantine_dir: PathBuf,
    pub signatures_dir: PathBuf,
    pub hash_db_path: PathBuf,
    pub rules_dir: PathBuf,
    pub downloads_dir: Option<PathBuf>,
}

impl AegisPaths {
    pub fn discover() -> Self {
        let base = dirs::data_local_dir()
            .unwrap_or_else(|| PathBuf::from("."))
            .join("AegisRust");
        Self::from_base(base)
    }

    pub fn from_base(data_dir: PathBuf) -> Self {
        let quarantine_dir = data_dir.join("quarantine");
        let signatures_dir = data_dir.join("signatures");
        let hash_db_path = signatures_dir.join("hashes.aegisdb");
        let rules_dir = signatures_dir.join("rules");
        let downloads_dir = dirs::download_dir();
        Self {
            data_dir,
            quarantine_dir,
            signatures_dir,
            hash_db_path,
            rules_dir,
            downloads_dir,
        }
    }

    pub fn ensure_dirs(&self) -> std::io::Result<()> {
        std::fs::create_dir_all(&self.data_dir)?;
        std::fs::create_dir_all(&self.quarantine_dir)?;
        std::fs::create_dir_all(&self.signatures_dir)?;
        std::fs::create_dir_all(&self.rules_dir)?;
        Ok(())
    }
}
