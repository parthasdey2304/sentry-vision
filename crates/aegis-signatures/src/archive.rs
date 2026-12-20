use crate::rules::{scan_preview_rules, HeuristicRule, RuleMatch};
use aegis_core::{AlertSeverity, ThreatCategory};
use std::fs::File;
use std::io::{Cursor, Read, Seek};
use std::path::Path;
use zip::ZipArchive;

/// Strict zip-bomb protection limits.
pub const MAX_ARCHIVE_DEPTH: usize = 3;
pub const MAX_ENTRIES_PER_ARCHIVE: usize = 128;
pub const MAX_ENTRY_UNCOMPRESSED_BYTES: u64 = 8 * 1024 * 1024; // 8 MiB
pub const MAX_COMPRESSION_RATIO: u64 = 100;

pub fn is_zip_container(path: &Path, header: &[u8]) -> bool {
    if header.len() >= 4 && header[..4] == [0x50, 0x4B, 0x03, 0x04] {
        return true;
    }
    matches!(
        path.extension()
            .and_then(|e| e.to_str())
            .map(|s| s.to_ascii_lowercase())
            .as_deref(),
        Some("zip" | "docx" | "xlsm" | "docm" | "pptm" | "jar" | "apk")
    )
}

pub struct ArchiveScanOutput {
    pub matches: Vec<RuleMatch>,
    pub skipped_entries: usize,
    pub macro_indicator: bool,
}

/// Safely inspect entries inside a ZIP/Office container with strict zip-bomb limits.
pub fn scan_zip_file(path: &Path, rules: &[HeuristicRule]) -> ArchiveScanOutput {
    let Ok(file) = File::open(path) else {
        return ArchiveScanOutput {
            matches: Vec::new(),
            skipped_entries: 0,
            macro_indicator: false,
        };
    };
    scan_zip_reader(file, rules, 0)
}

pub fn scan_zip_reader<R: Read + Seek>(
    reader: R,
    rules: &[HeuristicRule],
    depth: usize,
) -> ArchiveScanOutput {
    let mut output = ArchiveScanOutput {
        matches: Vec::new(),
        skipped_entries: 0,
        macro_indicator: false,
    };
    if depth >= MAX_ARCHIVE_DEPTH {
        return output;
    }
    let Ok(mut archive) = ZipArchive::new(reader) else {
        return output;
    };

    let count = archive.len().min(MAX_ENTRIES_PER_ARCHIVE);
    if archive.len() > MAX_ENTRIES_PER_ARCHIVE {
        output.skipped_entries += archive.len() - MAX_ENTRIES_PER_ARCHIVE;
    }

    for i in 0..count {
        let Ok(entry) = archive.by_index(i) else {
            output.skipped_entries += 1;
            continue;
        };
        if entry.is_dir() {
            continue;
        }
        let name = entry.name().to_string();
        let lower = name.to_ascii_lowercase();

        // Flag embedded Office VBA macros (`vbaProject.bin`).
        if lower.ends_with("vbaproject.bin") {
            output.macro_indicator = true;
            output.matches.push(RuleMatch {
                rule_name: "OFFICE_VBA_MACRO".to_string(),
                description: format!("Embedded VBA macro container detected: {name}"),
                category: ThreatCategory::SuspiciousScript,
                severity: AlertSeverity::Medium,
            });
        }

        let size = entry.size();
        let compressed = entry.compressed_size().max(1);
        if size > MAX_ENTRY_UNCOMPRESSED_BYTES || (size / compressed) > MAX_COMPRESSION_RATIO {
            output.skipped_entries += 1;
            continue;
        }

        let mut buf = Vec::with_capacity((size as usize).min(512 * 1024));
        if entry
            .take(MAX_ENTRY_UNCOMPRESSED_BYTES)
            .read_to_end(&mut buf)
            .is_err()
        {
            output.skipped_entries += 1;
            continue;
        }

        // Check nested ZIP archives up to MAX_ARCHIVE_DEPTH.
        if buf.len() >= 4 && buf[..4] == [0x50, 0x4B, 0x03, 0x04] && depth + 1 < MAX_ARCHIVE_DEPTH {
            let nested = scan_zip_reader(Cursor::new(&buf), rules, depth + 1);
            output.skipped_entries += nested.skipped_entries;
            output.macro_indicator |= nested.macro_indicator;
            output.matches.extend(nested.matches);
            continue;
        }

        let mut entry_hits = scan_preview_rules(&buf, rules);
        for hit in &mut entry_hits {
            hit.description = format!("[in {name}] {}", hit.description);
        }
        output.matches.extend(entry_hits);
    }

    output
}
