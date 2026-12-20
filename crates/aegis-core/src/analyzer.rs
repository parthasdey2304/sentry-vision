use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs::File;
use std::io::{self, Read};
use std::path::Path;

/// Fixed 64 KiB streaming buffer so scanning multi-GB files keeps RAM flat.
pub const STREAM_CHUNK_SIZE: usize = 64 * 1024;
/// Shannon entropy threshold (out of 8.0 bits/byte) indicative of packed/encrypted data.
pub const HIGH_ENTROPY_THRESHOLD: f64 = 7.2;
/// Max bytes retained as a bounded preview buffer for pattern scanning.
pub const MAX_PREVIEW_BYTES: usize = 512 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BinaryFormat {
    Pe,
    Elf,
    MachO,
    Pdf,
    OfficeZip,
    Script,
    Unknown,
}

impl BinaryFormat {
    pub fn as_str(&self) -> &'static str {
        match self {
            BinaryFormat::Pe => "pe",
            BinaryFormat::Elf => "elf",
            BinaryFormat::MachO => "mach-o",
            BinaryFormat::Pdf => "pdf",
            BinaryFormat::OfficeZip => "office/zip",
            BinaryFormat::Script => "script",
            BinaryFormat::Unknown => "unknown",
        }
    }

    pub fn is_executable(&self) -> bool {
        matches!(
            self,
            BinaryFormat::Pe | BinaryFormat::Elf | BinaryFormat::MachO
        )
    }
}

#[derive(Debug, Clone)]
pub struct FileMetrics {
    pub sha256: String,
    pub sha256_bytes: [u8; 32],
    pub size_bytes: u64,
    pub entropy: f64,
    pub binary_format: BinaryFormat,
    /// Bounded preview (up to `MAX_PREVIEW_BYTES`) for rule/string inspection.
    pub preview: Vec<u8>,
}

/// Detect file format from leading magic bytes and optional script extension.
pub fn detect_binary_format(header: &[u8], path: Option<&Path>) -> BinaryFormat {
    if header.len() >= 2 && header[0] == b'M' && header[1] == b'Z' {
        return BinaryFormat::Pe;
    }
    if header.len() >= 4 && header[..4] == [0x7F, b'E', b'L', b'F'] {
        return BinaryFormat::Elf;
    }
    if header.len() >= 4 {
        let magic = &header[..4];
        if magic == [0xFE, 0xED, 0xFA, 0xCE]
            || magic == [0xFE, 0xED, 0xFA, 0xCF]
            || magic == [0xCE, 0xFA, 0xED, 0xFE]
            || magic == [0xCF, 0xFA, 0xED, 0xFE]
            || magic == [0xCA, 0xFE, 0xBA, 0xBE]
        {
            return BinaryFormat::MachO;
        }
        if magic == b"%PDF" {
            return BinaryFormat::Pdf;
        }
        if magic == [0x50, 0x4B, 0x03, 0x04] {
            return BinaryFormat::OfficeZip;
        }
    }
    if header.starts_with(b"#!") {
        return BinaryFormat::Script;
    }
    if let Some(ext) = path.and_then(|p| p.extension()).and_then(|e| e.to_str()) {
        match ext.to_ascii_lowercase().as_str() {
            "ps1" | "bat" | "cmd" | "vbs" | "js" | "sh" | "py" | "hta" => {
                return BinaryFormat::Script;
            }
            "exe" | "dll" | "sys" | "scr" => return BinaryFormat::Pe,
            "elf" | "so" => return BinaryFormat::Elf,
            "dylib" => return BinaryFormat::MachO,
            _ => {}
        }
    }
    BinaryFormat::Unknown
}

/// Compute Shannon entropy (0.0..=8.0 bits/byte) from a 256-bucket histogram.
pub fn entropy_from_histogram(counts: &[u64; 256], total: u64) -> f64 {
    if total == 0 {
        return 0.0;
    }
    let total_f = total as f64;
    let mut entropy = 0.0_f64;
    for &count in counts {
        if count > 0 {
            let p = count as f64 / total_f;
            entropy -= p * p.log2();
        }
    }
    entropy
}

pub fn calculate_shannon_entropy(bytes: &[u8]) -> f64 {
    let mut counts = [0u64; 256];
    for &b in bytes {
        counts[b as usize] += 1;
    }
    entropy_from_histogram(&counts, bytes.len() as u64)
}

pub fn is_high_entropy(entropy: f64) -> bool {
    entropy >= HIGH_ENTROPY_THRESHOLD
}

/// Stream a file in fixed 64 KiB chunks to compute SHA-256, exact size,
/// whole-file Shannon entropy, format magic, and a bounded preview slice.
pub fn stream_file_metrics(path: &Path) -> io::Result<FileMetrics> {
    let mut file = File::open(path)?;
    let mut hasher = Sha256::new();
    let mut counts = [0u64; 256];
    let mut total_bytes = 0u64;
    let mut buf = [0u8; STREAM_CHUNK_SIZE];
    let mut preview = Vec::with_capacity(STREAM_CHUNK_SIZE.min(MAX_PREVIEW_BYTES));

    loop {
        let read = file.read(&mut buf)?;
        if read == 0 {
            break;
        }
        let chunk = &buf[..read];
        hasher.update(chunk);
        for &b in chunk {
            counts[b as usize] += 1;
        }
        if preview.len() < MAX_PREVIEW_BYTES {
            let take = (MAX_PREVIEW_BYTES - preview.len()).min(read);
            preview.extend_from_slice(&chunk[..take]);
        }
        total_bytes += read as u64;
    }

    let digest = hasher.finalize();
    let mut sha256_bytes = [0u8; 32];
    sha256_bytes.copy_from_slice(&digest);
    let binary_format = detect_binary_format(&preview, Some(path));
    let entropy = entropy_from_histogram(&counts, total_bytes);

    Ok(FileMetrics {
        sha256: hex::encode(sha256_bytes),
        sha256_bytes,
        size_bytes: total_bytes,
        entropy,
        binary_format,
        preview,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use tempfile::NamedTempFile;

    #[test]
    fn entropy_uniform_vs_constant() {
        let zeros = vec![0u8; 4096];
        assert!(calculate_shannon_entropy(&zeros) < 0.01);

        let all_bytes: Vec<u8> = (0..=255u8).cycle().take(4096).collect();
        let e = calculate_shannon_entropy(&all_bytes);
        assert!((e - 8.0).abs() < 0.01);
        assert!(is_high_entropy(e));
    }

    #[test]
    fn detect_magic_formats() {
        assert_eq!(detect_binary_format(b"MZ\x90\x00", None), BinaryFormat::Pe);
        assert_eq!(
            detect_binary_format(b"\x7fELF\x02\x01", None),
            BinaryFormat::Elf
        );
        assert_eq!(
            detect_binary_format(&[0xCF, 0xFA, 0xED, 0xFE], None),
            BinaryFormat::MachO
        );
        assert_eq!(detect_binary_format(b"%PDF-1.7", None), BinaryFormat::Pdf);
        assert_eq!(
            detect_binary_format(b"#!/bin/sh", None),
            BinaryFormat::Script
        );
    }

    #[test]
    fn stream_metrics_matches_known_sha256() {
        let mut tmp = NamedTempFile::new().unwrap();
        tmp.write_all(b"hello world").unwrap();
        let metrics = stream_file_metrics(tmp.path()).unwrap();
        assert_eq!(metrics.size_bytes, 11);
        assert_eq!(
            metrics.sha256,
            "b94d27b9934d3e08a52e52d7da7dabfac484efe37a5380ee9088f7ace2efcde9"
        );
    }
}
