use aegis_core::{QuarantineRecord, ThreatCategory};
use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce};
use anyhow::{bail, Context, Result};
use chrono::Utc;
use rand::RngCore;
use sha2::{Digest, Sha256};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use uuid::Uuid;

const KEY_FILE: &str = "vault.key";
const MANIFEST_FILE: &str = "manifest.json";
const NONCE_LEN: usize = 12;

/// AES-256-GCM encrypted quarantine vault.
/// Quarantined files are encrypted, stripped of original extensions, and indexed in `manifest.json`.
pub struct QuarantineVault {
    vault_dir: PathBuf,
    key: [u8; 32],
}

impl QuarantineVault {
    pub fn open(vault_dir: PathBuf) -> Result<Self> {
        fs::create_dir_all(&vault_dir)?;
        let key_path = vault_dir.join(KEY_FILE);
        let key = if key_path.exists() {
            let bytes = fs::read(&key_path)?;
            if bytes.len() != 32 {
                bail!("invalid quarantine key length");
            }
            let mut arr = [0u8; 32];
            arr.copy_from_slice(&bytes);
            arr
        } else {
            let mut arr = [0u8; 32];
            rand::thread_rng().fill_bytes(&mut arr);
            fs::write(&key_path, arr)?;
            restrict_permissions(&key_path);
            arr
        };
        Ok(Self { vault_dir, key })
    }

    fn manifest_path(&self) -> PathBuf {
        self.vault_dir.join(MANIFEST_FILE)
    }

    pub fn list(&self) -> Result<Vec<QuarantineRecord>> {
        let path = self.manifest_path();
        if !path.exists() {
            return Ok(Vec::new());
        }
        let data = fs::read_to_string(path)?;
        Ok(serde_json::from_str(&data).unwrap_or_default())
    }

    fn save_manifest(&self, records: &[QuarantineRecord]) -> Result<()> {
        let json = serde_json::to_string_pretty(records)?;
        let tmp = self.vault_dir.join("manifest.json.tmp");
        fs::write(&tmp, json)?;
        fs::rename(tmp, self.manifest_path())?;
        Ok(())
    }

    /// Encrypt `source` with AES-256-GCM, persist in the vault, and remove the original.
    pub fn quarantine_file(
        &self,
        source: &Path,
        reason: impl Into<String>,
        category: ThreatCategory,
    ) -> Result<QuarantineRecord> {
        let plaintext = fs::read(source)
            .with_context(|| format!("failed to read file for quarantine: {}", source.display()))?;
        let sha256 = hex::encode(Sha256::digest(&plaintext));
        let size_bytes = plaintext.len() as u64;

        let cipher = Aes256Gcm::new_from_slice(&self.key)
            .map_err(|e| anyhow::anyhow!("cipher init failed: {e}"))?;
        let mut nonce_bytes = [0u8; NONCE_LEN];
        rand::thread_rng().fill_bytes(&mut nonce_bytes);
        let ciphertext = cipher
            .encrypt(Nonce::from_slice(&nonce_bytes), plaintext.as_ref())
            .map_err(|e| anyhow::anyhow!("encryption failed: {e}"))?;

        let id = Uuid::new_v4().to_string();
        let vault_file = format!("{id}.aegisq");
        let dest = self.vault_dir.join(&vault_file);
        let mut payload = Vec::with_capacity(NONCE_LEN + ciphertext.len());
        payload.extend_from_slice(&nonce_bytes);
        payload.extend_from_slice(&ciphertext);
        fs::write(&dest, payload)?;
        restrict_permissions(&dest);

        // Overwrite and remove original only after encrypted copy is on disk.
        shred_file(source)?;

        let record = QuarantineRecord {
            id,
            original_path: source.to_path_buf(),
            vault_file,
            sha256,
            size_bytes,
            reason: reason.into(),
            category,
            quarantined_at: Utc::now(),
        };

        let mut records = self.list()?;
        records.push(record.clone());
        self.save_manifest(&records)?;
        Ok(record)
    }

    pub fn restore(&self, id: &str, override_dest: Option<&Path>) -> Result<PathBuf> {
        let mut records = self.list()?;
        let Some(pos) = records.iter().position(|r| r.id == id) else {
            bail!("quarantine record not found: {id}");
        };
        let record = records.remove(pos);
        let vault_path = self.vault_dir.join(&record.vault_file);
        let payload = fs::read(&vault_path)?;
        if payload.len() < NONCE_LEN {
            bail!("corrupted quarantine payload");
        }
        let (nonce_bytes, ciphertext) = payload.split_at(NONCE_LEN);
        let cipher = Aes256Gcm::new_from_slice(&self.key)
            .map_err(|e| anyhow::anyhow!("cipher init failed: {e}"))?;
        let plaintext = cipher
            .decrypt(Nonce::from_slice(nonce_bytes), ciphertext)
            .map_err(|e| anyhow::anyhow!("decryption failed: {e}"))?;

        let dest = override_dest
            .map(PathBuf::from)
            .unwrap_or_else(|| record.original_path.clone());
        if let Some(parent) = dest.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::write(&dest, plaintext)?;
        let _ = fs::remove_file(vault_path);
        self.save_manifest(&records)?;
        Ok(dest)
    }

    pub fn shred(&self, id: &str) -> Result<()> {
        let mut records = self.list()?;
        let Some(pos) = records.iter().position(|r| r.id == id) else {
            bail!("quarantine record not found: {id}");
        };
        let record = records.remove(pos);
        let vault_path = self.vault_dir.join(&record.vault_file);
        if vault_path.exists() {
            shred_file(&vault_path)?;
        }
        self.save_manifest(&records)?;
        Ok(())
    }
}

fn shred_file(path: &Path) -> Result<()> {
    if let Ok(meta) = fs::metadata(path) {
        let len = meta.len() as usize;
        if let Ok(mut file) = OpenOptions::new().write(true).open(path) {
            let chunk = vec![0u8; len.min(64 * 1024)];
            let mut remaining = len;
            while remaining > 0 {
                let to_write = remaining.min(chunk.len());
                if file.write_all(&chunk[..to_write]).is_err() {
                    break;
                }
                remaining -= to_write;
            }
            let _ = file.flush();
        }
    }
    fs::remove_file(path).with_context(|| format!("failed to remove file: {}", path.display()))
}

#[cfg(unix)]
fn restrict_permissions(path: &Path) {
    use std::os::unix::fs::PermissionsExt;
    let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
}

#[cfg(not(unix))]
fn restrict_permissions(_path: &Path) {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quarantine_restore_roundtrip() {
        let dir = tempfile::tempdir().unwrap();
        let vault = QuarantineVault::open(dir.path().join("vault")).unwrap();
        let sample = dir.path().join("suspicious.txt");
        let content = b"safe mock payload for aes-gcm roundtrip";
        fs::write(&sample, content).unwrap();

        let rec = vault
            .quarantine_file(&sample, "unit test", ThreatCategory::EicarTest)
            .unwrap();
        assert!(!sample.exists());
        assert_eq!(vault.list().unwrap().len(), 1);

        let restored = vault.restore(&rec.id, None).unwrap();
        assert_eq!(fs::read(restored).unwrap(), content);
        assert!(vault.list().unwrap().is_empty());
    }
}
