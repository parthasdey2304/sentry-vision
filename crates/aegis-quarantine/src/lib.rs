use aegis_core::{QuarantineRecord, ThreatCategory};
use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce};
use anyhow::{bail, Context, Result};
use chrono::Utc;
use rand::RngCore;
use sha2::{Digest, Sha256};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use uuid::Uuid;

const KEY_FILE: &str = "vault.key";
const MANIFEST_FILE: &str = "manifest.json";
const NONCE_LEN: usize = 12;
/// Fixed 64 KiB plaintext chunk size for bounded-RAM streaming AES-256-GCM.
const STREAM_CHUNK_SIZE: usize = 64 * 1024;
/// Magic header identifying streaming v2 quarantine payloads.
const V2_MAGIC: &[u8; 8] = b"AEGISQ02";

/// AES-256-GCM encrypted quarantine vault.
/// Uses chunked streaming encryption (`AEGISQ02`) so quarantining large files keeps RAM flat.
pub struct QuarantineVault {
    vault_dir: PathBuf,
    key: [u8; 32],
}

fn chunk_nonce(base: &[u8; NONCE_LEN], index: u64) -> [u8; NONCE_LEN] {
    let mut nonce = *base;
    let idx_bytes = index.to_be_bytes();
    for i in 0..8 {
        nonce[4 + i] ^= idx_bytes[i];
    }
    nonce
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

    /// Stream-encrypt `source` with chunked AES-256-GCM (`AEGISQ02`), then shred the original.
    pub fn quarantine_file(
        &self,
        source: &Path,
        reason: impl Into<String>,
        category: ThreatCategory,
    ) -> Result<QuarantineRecord> {
        let mut reader = File::open(source)
            .with_context(|| format!("failed to open file for quarantine: {}", source.display()))?;

        let cipher = Aes256Gcm::new_from_slice(&self.key)
            .map_err(|e| anyhow::anyhow!("cipher init failed: {e}"))?;
        let mut base_nonce = [0u8; NONCE_LEN];
        rand::thread_rng().fill_bytes(&mut base_nonce);

        let id = Uuid::new_v4().to_string();
        let vault_file = format!("{id}.aegisq");
        let dest = self.vault_dir.join(&vault_file);
        let mut writer = File::create(&dest)?;
        writer.write_all(V2_MAGIC)?;
        writer.write_all(&base_nonce)?;

        let mut hasher = Sha256::new();
        let mut buf = vec![0u8; STREAM_CHUNK_SIZE];
        let mut total_bytes = 0u64;
        let mut chunk_idx = 0u64;

        loop {
            let read = reader.read(&mut buf)?;
            if read == 0 {
                break;
            }
            let chunk = &buf[..read];
            hasher.update(chunk);
            total_bytes += read as u64;

            let n = chunk_nonce(&base_nonce, chunk_idx);
            let ct = cipher
                .encrypt(Nonce::from_slice(&n), chunk)
                .map_err(|e| anyhow::anyhow!("chunk encryption failed: {e}"))?;
            writer.write_all(&(ct.len() as u32).to_le_bytes())?;
            writer.write_all(&ct)?;
            chunk_idx += 1;
        }
        writer.flush()?;
        drop(writer);
        drop(reader);
        restrict_permissions(&dest);

        // Overwrite and remove original only after encrypted copy is flushed to disk.
        shred_file(source)?;

        let record = QuarantineRecord {
            id,
            original_path: source.to_path_buf(),
            vault_file,
            sha256: hex::encode(hasher.finalize()),
            size_bytes: total_bytes,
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
        let mut reader = File::open(&vault_path)?;

        let dest = override_dest
            .map(PathBuf::from)
            .unwrap_or_else(|| record.original_path.clone());
        if let Some(parent) = dest.parent() {
            fs::create_dir_all(parent)?;
        }

        let cipher = Aes256Gcm::new_from_slice(&self.key)
            .map_err(|e| anyhow::anyhow!("cipher init failed: {e}"))?;

        let mut header = [0u8; 8];
        let header_read = reader.read(&mut header)?;
        if header_read == 8 && &header == V2_MAGIC {
            let mut base_nonce = [0u8; NONCE_LEN];
            reader.read_exact(&mut base_nonce)?;
            let mut writer = File::create(&dest)?;
            let mut len_buf = [0u8; 4];
            let mut chunk_idx = 0u64;
            loop {
                match reader.read_exact(&mut len_buf) {
                    Ok(()) => {}
                    Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => break,
                    Err(e) => return Err(e.into()),
                }
                let ct_len = u32::from_le_bytes(len_buf) as usize;
                let mut ct = vec![0u8; ct_len];
                reader.read_exact(&mut ct)?;
                let n = chunk_nonce(&base_nonce, chunk_idx);
                let pt = cipher
                    .decrypt(Nonce::from_slice(&n), ct.as_ref())
                    .map_err(|e| anyhow::anyhow!("chunk decryption failed: {e}"))?;
                writer.write_all(&pt)?;
                chunk_idx += 1;
            }
            writer.flush()?;
        } else {
            // Backward compatibility for legacy v1 single-shot vault payloads.
            let mut payload = header[..header_read].to_vec();
            reader.read_to_end(&mut payload)?;
            if payload.len() < NONCE_LEN {
                bail!("corrupted quarantine payload");
            }
            let (nonce_bytes, ciphertext) = payload.split_at(NONCE_LEN);
            let plaintext = cipher
                .decrypt(Nonce::from_slice(nonce_bytes), ciphertext)
                .map_err(|e| anyhow::anyhow!("decryption failed: {e}"))?;
            fs::write(&dest, plaintext)?;
        }

        drop(reader);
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

    #[test]
    fn streaming_multichunk_roundtrip() {
        let dir = tempfile::tempdir().unwrap();
        let vault = QuarantineVault::open(dir.path().join("vault")).unwrap();
        let sample = dir.path().join("large_mock.bin");
        // 3.5 chunks (> 200 KiB) exercises per-chunk nonce derivation + framing.
        let content: Vec<u8> = (0..(STREAM_CHUNK_SIZE * 3 + 1234))
            .map(|i| (i % 251) as u8)
            .collect();
        fs::write(&sample, &content).unwrap();
        let expected_hash = hex::encode(Sha256::digest(&content));

        let rec = vault
            .quarantine_file(&sample, "multichunk test", ThreatCategory::PackedHighEntropy)
            .unwrap();
        assert_eq!(rec.sha256, expected_hash);
        assert_eq!(rec.size_bytes, content.len() as u64);

        let restored = vault.restore(&rec.id, None).unwrap();
        assert_eq!(fs::read(restored).unwrap(), content);
    }
}
