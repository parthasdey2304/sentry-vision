pub mod archive;
pub mod hash_db;
pub mod rules;
pub mod updater;

use aegis_core::{
    is_high_entropy, stream_file_metrics, AlertSeverity, BinaryFormat, ScanFinding, ScanReport,
    ScanVerdict, ThreatCategory,
};
pub use archive::{is_zip_container, scan_zip_file, scan_zip_reader};
use chrono::Utc;
pub use hash_db::{HashDatabase, MmapHashDb};
use rayon::prelude::*;
pub use rules::{builtin_rules, is_eicar_payload, scan_preview_rules, HeuristicRule};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
pub use updater::{import_sha256_feed, parse_sha256_hex, verify_bundle_ed25519, HashAllowlist};
use walkdir::WalkDir;

pub struct ScanEngine {
    hashes: Arc<HashDatabase>,
    allowlist: Arc<HashAllowlist>,
    rules: Arc<Vec<HeuristicRule>>,
    #[cfg(feature = "yara")]
    yara: Option<Arc<rules::yara_backend::YaraEngine>>,
}

impl Default for ScanEngine {
    fn default() -> Self {
        Self::new(HashDatabase::new_default())
    }
}

impl ScanEngine {
    pub fn new(hashes: HashDatabase) -> Self {
        Self {
            hashes: Arc::new(hashes),
            allowlist: Arc::new(HashAllowlist::new()),
            rules: Arc::new(builtin_rules()),
            #[cfg(feature = "yara")]
            yara: None,
        }
    }

    pub fn with_allowlist(mut self, allowlist: HashAllowlist) -> Self {
        self.allowlist = Arc::new(allowlist);
        self
    }

    pub fn from_hash_db_path(path: &Path) -> std::io::Result<Self> {
        let hashes = HashDatabase::new_default().open_mmap(path)?;
        Ok(Self::new(hashes))
    }

    #[cfg(feature = "yara")]
    pub fn with_yara_source(mut self, source: &str) -> anyhow::Result<Self> {
        self.yara = Some(Arc::new(rules::yara_backend::YaraEngine::compile_source(
            source,
        )?));
        Ok(self)
    }

    pub fn signature_count(&self) -> usize {
        self.hashes.count() + self.rules.len()
    }

    /// Scan a single file using fixed 64 KiB streaming I/O + allowlist + hash + rules + archive inspection.
    pub fn scan_file(&self, path: &Path) -> std::io::Result<ScanFinding> {
        let metrics = stream_file_metrics(path)?;
        let mut matched_rules = Vec::new();
        let mut reasons = Vec::new();
        let mut verdict = ScanVerdict::Clean;
        let mut severity = AlertSeverity::Info;
        let mut category = ThreatCategory::Clean;

        // Short-circuit allowlisted known-good files to avoid false positives.
        if self.allowlist.contains(&metrics.sha256_bytes) {
            return Ok(ScanFinding {
                path: path.to_path_buf(),
                sha256: metrics.sha256,
                size_bytes: metrics.size_bytes,
                entropy: (metrics.entropy * 100.0).round() / 100.0,
                binary_format: metrics.binary_format.as_str().to_string(),
                verdict: ScanVerdict::Clean,
                severity: AlertSeverity::Info,
                category: ThreatCategory::Clean,
                matched_rules: vec!["ALLOWLISTED".to_string()],
                reasons: vec!["Matched benign SHA-256 allowlist".to_string()],
                scanned_at: Utc::now(),
            });
        }

        if self.hashes.contains(&metrics.sha256_bytes) {
            verdict = ScanVerdict::Malicious;
            severity = AlertSeverity::Critical;
            category = ThreatCategory::KnownMalwareHash;
            matched_rules.push("HASH_DB_MATCH".to_string());
            reasons.push("SHA-256 matches known malware/EICAR database entry".to_string());
        }

        let rule_hits = scan_preview_rules(&metrics.preview, &self.rules);
        for hit in rule_hits {
            matched_rules.push(hit.rule_name);
            reasons.push(hit.description);
            if hit.severity > severity {
                severity = hit.severity;
                category = hit.category;
            }
            if matches!(hit.severity, AlertSeverity::Critical | AlertSeverity::High) {
                verdict = ScanVerdict::Malicious;
            } else if matches!(verdict, ScanVerdict::Clean) {
                verdict = ScanVerdict::Suspicious;
            }
        }

        // Safe bounded inspection of ZIP / Office / JAR / APK containers (with zip-bomb limits).
        if is_zip_container(path, &metrics.preview) {
            let archive_out = scan_zip_file(path, &self.rules);
            for hit in archive_out.matches {
                matched_rules.push(hit.rule_name);
                reasons.push(hit.description);
                if hit.severity > severity {
                    severity = hit.severity;
                    category = hit.category;
                }
                if matches!(hit.severity, AlertSeverity::Critical | AlertSeverity::High) {
                    verdict = ScanVerdict::Malicious;
                } else if matches!(verdict, ScanVerdict::Clean) {
                    verdict = ScanVerdict::Suspicious;
                }
            }
        }

        #[cfg(feature = "yara")]
        if let Some(yara) = &self.yara {
            if let Ok(hits) = yara.scan_file(path) {
                for rule_id in hits {
                    matched_rules.push(format!("YARA:{rule_id}"));
                    reasons.push(format!("Matched YARA-X rule `{rule_id}`"));
                    verdict = ScanVerdict::Malicious;
                    severity = AlertSeverity::Critical;
                    category = ThreatCategory::YaraRuleMatch;
                }
            }
        }

        // Packed/encrypted executable heuristic (entropy >= 7.2 bits/byte).
        if is_high_entropy(metrics.entropy)
            && matches!(
                metrics.binary_format,
                BinaryFormat::Pe | BinaryFormat::Elf | BinaryFormat::MachO
            )
            && metrics.size_bytes >= 1024
        {
            reasons.push(format!(
                "High Shannon entropy ({:.2}/8.00) on {} executable — possible packer/crypter",
                metrics.entropy,
                metrics.binary_format.as_str()
            ));
            matched_rules.push("HEUR_HIGH_ENTROPY_EXEC".to_string());
            if matches!(verdict, ScanVerdict::Clean) {
                verdict = ScanVerdict::Suspicious;
                severity = AlertSeverity::Medium;
                category = ThreatCategory::PackedHighEntropy;
            }
        }

        Ok(ScanFinding {
            path: path.to_path_buf(),
            sha256: metrics.sha256,
            size_bytes: metrics.size_bytes,
            entropy: (metrics.entropy * 100.0).round() / 100.0,
            binary_format: metrics.binary_format.as_str().to_string(),
            verdict,
            severity,
            category,
            matched_rules,
            reasons,
            scanned_at: Utc::now(),
        })
    }

    /// Recursively scan a directory with a low-footprint Rayon worker pool.
    pub fn scan_path(&self, root: &Path, max_file_bytes: u64) -> ScanReport {
        let started_at = Utc::now();
        if root.is_file() {
            let mut threats = Vec::new();
            let mut errors = Vec::new();
            let mut total_bytes = 0u64;
            let mut scanned_files = 0u64;
            match self.scan_file(root) {
                Ok(finding) => {
                    scanned_files = 1;
                    total_bytes = finding.size_bytes;
                    if finding.is_threat() {
                        threats.push(finding);
                    }
                }
                Err(e) => errors.push(format!("{}: {e}", root.display())),
            }
            return ScanReport {
                started_at,
                finished_at: Utc::now(),
                scanned_files,
                skipped_files: 0,
                total_bytes,
                threats,
                errors,
            };
        }

        let mut files = Vec::new();
        let mut skipped = 0u64;
        for entry in WalkDir::new(root)
            .follow_links(false)
            .into_iter()
            .filter_map(|e| e.ok())
        {
            if !entry.file_type().is_file() {
                continue;
            }
            match entry.metadata() {
                Ok(meta) if meta.len() <= max_file_bytes => files.push(entry.into_path()),
                _ => skipped += 1,
            }
        }

        let scanned_files = AtomicU64::new(0);
        let total_bytes = AtomicU64::new(0);
        let results: Vec<(Option<ScanFinding>, Option<String>)> = files
            .par_iter()
            .map(|p| match self.scan_file(p) {
                Ok(f) => {
                    scanned_files.fetch_add(1, Ordering::Relaxed);
                    total_bytes.fetch_add(f.size_bytes, Ordering::Relaxed);
                    if f.is_threat() {
                        (Some(f), None)
                    } else {
                        (None, None)
                    }
                }
                Err(e) => (None, Some(format!("{}: {e}", p.display()))),
            })
            .collect();

        let mut threats = Vec::new();
        let mut errors = Vec::new();
        for (t, e) in results {
            if let Some(finding) = t {
                threats.push(finding);
            }
            if let Some(err) = e {
                errors.push(err);
            }
        }

        ScanReport {
            started_at,
            finished_at: Utc::now(),
            scanned_files: scanned_files.load(Ordering::Relaxed),
            skipped_files: skipped,
            total_bytes: total_bytes.load(Ordering::Relaxed),
            threats,
            errors,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use tempfile::NamedTempFile;

    #[test]
    fn detects_eicar_in_memory_without_triggering_host_av() {
        let part1 = "X5O!P%@AP[4\\PZX54(P^)7CC)7}$";
        let part2 = "EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*";
        let payload = format!("{part1}{part2}");

        let hits = scan_preview_rules(payload.as_bytes(), &builtin_rules());
        assert!(hits
            .iter()
            .any(|h| h.rule_name == "EICAR_Standard_Test_File"
                && h.category == ThreatCategory::EicarTest
                && h.severity == AlertSeverity::Critical));
    }

    #[test]
    fn detects_runtime_hash_match_on_disk() {
        let mut tmp = NamedTempFile::new().unwrap();
        let benign = b"aegis-benign-mock-fixture-for-hash-db-test";
        tmp.write_all(benign).unwrap();
        let metrics = stream_file_metrics(tmp.path()).unwrap();

        let mut db = HashDatabase::new_default();
        db.insert_runtime_hash(metrics.sha256_bytes);
        let engine = ScanEngine::new(db);
        let finding = engine.scan_file(tmp.path()).unwrap();
        assert_eq!(finding.verdict, ScanVerdict::Malicious);
        assert_eq!(finding.category, ThreatCategory::KnownMalwareHash);
    }

    #[test]
    fn detects_high_entropy_pe_file() {
        let mut tmp = tempfile::Builder::new().suffix(".exe").tempfile().unwrap();
        let mut data = Vec::with_capacity(4098);
        data.extend_from_slice(b"MZ");
        for i in 0..4096 {
            data.push((i % 256) as u8);
        }
        tmp.write_all(&data).unwrap();

        let engine = ScanEngine::default();
        let finding = engine.scan_file(tmp.path()).unwrap();
        assert_eq!(finding.verdict, ScanVerdict::Suspicious);
        assert_eq!(finding.category, ThreatCategory::PackedHighEntropy);
    }

    #[test]
    fn mmap_hash_db_roundtrip() {
        let tmp = tempfile::tempdir().unwrap();
        let db_path = tmp.path().join("hashes.aegisdb");
        let target = [0xAAu8; 32];
        let other = [0x11u8; 32];
        let count = MmapHashDb::build_from_digests(&db_path, vec![target, other, target]).unwrap();
        assert_eq!(count, 2);

        let db = MmapHashDb::open(&db_path).unwrap();
        assert!(db.contains(&target));
        assert!(db.contains(&other));
        assert!(!db.contains(&[0x55u8; 32]));
    }
}
