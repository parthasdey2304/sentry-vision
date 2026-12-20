use crate::hash_db::MmapHashDb;
use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use std::collections::HashSet;
use std::fs;
use std::io;
use std::path::Path;

/// Benign SHA-256 allowlist preventing false positives on known-good OS/developer binaries.
#[derive(Debug, Default, Clone)]
pub struct HashAllowlist {
    allowed: HashSet<[u8; 32]>,
}

impl HashAllowlist {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn insert_hex(&mut self, hex_digest: &str) -> bool {
        let Some(bytes) = parse_sha256_hex(hex_digest) else {
            return false;
        };
        self.allowed.insert(bytes);
        true
    }

    pub fn insert_bytes(&mut self, digest: [u8; 32]) {
        self.allowed.insert(digest);
    }

    pub fn load_file(path: &Path) -> io::Result<Self> {
        let text = fs::read_to_string(path)?;
        let mut list = Self::new();
        for line in text.lines() {
            let trimmed = line.split('#').next().unwrap_or("").trim();
            if !trimmed.is_empty() {
                list.insert_hex(trimmed);
            }
        }
        Ok(list)
    }

    pub fn contains(&self, digest: &[u8; 32]) -> bool {
        self.allowed.contains(digest)
    }

    pub fn len(&self) -> usize {
        self.allowed.len()
    }

    pub fn is_empty(&self) -> bool {
        self.allowed.is_empty()
    }
}

/// Parse a 64-character hex SHA-256 digest string safely.
pub fn parse_sha256_hex(raw: &str) -> Option<[u8; 32]> {
    let trimmed = raw.trim().trim_matches('"');
    if trimmed.len() != 64 {
        return None;
    }
    let decoded = hex::decode(trimmed).ok()?;
    let arr: [u8; 32] = decoded.try_into().ok()?;
    Some(arr)
}

/// Import MalwareBazaar / abuse.ch style SHA-256 feed text (one hash per line or CSV first column),
/// ignoring comments/blank lines, deduplicating, and atomically rebuilding `hashes.aegisdb`.
pub fn import_sha256_feed(feed_text: &str, db_path: &Path) -> io::Result<usize> {
    let mut digests = Vec::new();
    for line in feed_text.lines() {
        let no_comment = line.split('#').next().unwrap_or("").trim();
        if no_comment.is_empty() {
            continue;
        }
        let candidate = no_comment.split(',').next().unwrap_or("").trim();
        if let Some(d) = parse_sha256_hex(candidate) {
            digests.push(d);
        }
    }
    MmapHashDb::build_from_digests(db_path, digests)
}

/// Verify an Ed25519 signature over a threat-intel bundle so attackers cannot poison or blank out signatures.
pub fn verify_bundle_ed25519(
    bundle_bytes: &[u8],
    signature_bytes: &[u8; 64],
    pubkey_bytes: &[u8; 32],
) -> bool {
    let Ok(key) = VerifyingKey::from_bytes(pubkey_bytes) else {
        return false;
    };
    let sig = Signature::from_bytes(signature_bytes);
    key.verify(bundle_bytes, &sig).is_ok()
}
