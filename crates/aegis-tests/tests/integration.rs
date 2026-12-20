//! Dedicated cross-crate integration, false-positive, and adversarial-defense test suite.

use aegis_core::{
    load_or_create_ipc_token, stream_file_metrics, verify_ipc_token, AlertSeverity, ScanVerdict,
    ThreatCategory,
};
use aegis_edr::{
    check_canaries, deploy_canaries, match_suspicious_spawn, RansomwareBurstDetector,
};
use aegis_quarantine::QuarantineVault;
use aegis_signatures::{
    builtin_rules, import_sha256_feed, scan_zip_reader, verify_bundle_ed25519, HashAllowlist,
    HashDatabase, ScanEngine,
};
use ed25519_dalek::{Signer, SigningKey};
use sha2::{Digest, Sha256};
use std::fs;
use std::io::{Cursor, Write};
use std::time::{Duration, Instant};
use zip::write::SimpleFileOptions;
use zip::ZipWriter;

fn build_zip_bytes(entries: &[(&str, &[u8])]) -> Vec<u8> {
    let mut cursor = Cursor::new(Vec::new());
    {
        let mut writer = ZipWriter::new(&mut cursor);
        for (name, content) in entries {
            writer
                .start_file(*name, SimpleFileOptions::default())
                .unwrap();
            writer.write_all(content).unwrap();
        }
        writer.finish().unwrap();
    }
    cursor.into_inner()
}

#[test]
fn detects_eicar_hidden_inside_zip_archive() {
    let part1 = "X5O!P%@AP[4\\PZX54(P^)7CC)7}$";
    let part2 = "EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*";
    let payload = format!("{part1}{part2}");

    let zip_bytes = build_zip_bytes(&[("nested/readme.txt", b"benign"), ("drop.com", payload.as_bytes())]);
    let out = scan_zip_reader(Cursor::new(zip_bytes), &builtin_rules(), 0);
    assert!(out
        .matches
        .iter()
        .any(|m| m.rule_name == "EICAR_Standard_Test_File" && m.severity == AlertSeverity::Critical));
}

#[test]
fn detects_embedded_office_vba_macro_container() {
    let zip_bytes = build_zip_bytes(&[
        ("word/document.xml", b"<w:document/>"),
        ("word/vbaProject.bin", b"mock macro blob"),
    ]);
    let out = scan_zip_reader(Cursor::new(zip_bytes), &builtin_rules(), 0);
    assert!(out.macro_indicator);
    assert!(out.matches.iter().any(|m| m.rule_name == "OFFICE_VBA_MACRO"));
}

#[test]
fn zip_bomb_ratio_guard_skips_highly_compressed_entry() {
    // 500 KB of repeated zeroes compresses far above 100:1 ratio.
    let zeros = vec![0u8; 512 * 1024];
    let zip_bytes = build_zip_bytes(&[("bomb.bin", &zeros)]);
    let out = scan_zip_reader(Cursor::new(zip_bytes), &builtin_rules(), 0);
    assert_eq!(out.skipped_entries, 1);
    assert!(out.matches.is_empty());
}

#[test]
fn feed_import_and_mmap_lookup_detects_imported_hash() {
    let dir = tempfile::tempdir().unwrap();
    let sample = dir.path().join("mock_malware.bin");
    let content = b"aegis-mock-threat-intel-fixture";
    fs::write(&sample, content).unwrap();
    let hash_hex = hex::encode(Sha256::digest(content));

    let feed = format!(
        "# MalwareBazaar mock delta feed\n\n{hash_hex},mock_family\ninvalid_line\n{hash_hex}\n"
    );
    let db_path = dir.path().join("hashes.aegisdb");
    let count = import_sha256_feed(&feed, &db_path).unwrap();
    assert_eq!(count, 1);

    let engine = ScanEngine::from_hash_db_path(&db_path).unwrap();
    let finding = engine.scan_file(&sample).unwrap();
    assert_eq!(finding.verdict, ScanVerdict::Malicious);
    assert_eq!(finding.category, ThreatCategory::KnownMalwareHash);
}

#[test]
fn allowlist_prevents_false_positive_even_if_hash_in_db() {
    let dir = tempfile::tempdir().unwrap();
    let sample = dir.path().join("signed_tool.bin");
    let content = b"aegis-known-good-developer-tool";
    fs::write(&sample, content).unwrap();
    let metrics = stream_file_metrics(&sample).unwrap();

    let mut db = HashDatabase::new_default();
    db.insert_runtime_hash(metrics.sha256_bytes);
    let mut allowlist = HashAllowlist::new();
    allowlist.insert_bytes(metrics.sha256_bytes);

    let engine = ScanEngine::new(db).with_allowlist(allowlist);
    let finding = engine.scan_file(&sample).unwrap();
    assert_eq!(finding.verdict, ScanVerdict::Clean);
    assert!(finding.matched_rules.contains(&"ALLOWLISTED".to_string()));
}

#[test]
fn benign_high_entropy_non_executable_does_not_false_positive() {
    let dir = tempfile::tempdir().unwrap();
    let sample = dir.path().join("compressed_media.dat");
    let bytes: Vec<u8> = (0..=255u8).cycle().take(8192).collect();
    fs::write(&sample, bytes).unwrap();

    let engine = ScanEngine::default();
    let finding = engine.scan_file(&sample).unwrap();
    assert_eq!(finding.verdict, ScanVerdict::Clean);
}

#[test]
fn ed25519_bundle_signature_verification() {
    let mut csprng = rand::rngs::OsRng;
    let signing_key = SigningKey::generate(&mut csprng);
    let bundle = b"sha256_feed_payload_v2";
    let sig = signing_key.sign(bundle);

    assert!(verify_bundle_ed25519(
        bundle,
        &sig.to_bytes(),
        &signing_key.verifying_key().to_bytes()
    ));
    assert!(!verify_bundle_ed25519(
        b"tampered_payload",
        &sig.to_bytes(),
        &signing_key.verifying_key().to_bytes()
    ));
}

#[test]
fn ipc_token_generation_and_constant_time_verify() {
    let dir = tempfile::tempdir().unwrap();
    let token_path = dir.path().join("ipc.token");
    let token = load_or_create_ipc_token(&token_path).unwrap();
    assert_eq!(token.len(), 64);
    assert_eq!(load_or_create_ipc_token(&token_path).unwrap(), token);
    assert!(verify_ipc_token(&token, &token));
    assert!(!verify_ipc_token(&token, "0000"));
    assert!(!verify_ipc_token(&token, ""));
}

#[test]
fn edr_ransomware_burst_canary_and_quarantine_end_to_end() {
    let dir = tempfile::tempdir().unwrap();
    let canaries = deploy_canaries(&[dir.path().to_path_buf()]);
    assert!(check_canaries(&canaries).is_empty());
    fs::write(&canaries[0].path, b"corrupted").unwrap();
    assert_eq!(check_canaries(&canaries).len(), 1);

    assert!(match_suspicious_spawn("WINWORD.EXE", "powershell.exe").is_some());
    assert!(match_suspicious_spawn("chrome.exe", "chrome.exe").is_none());

    let mut detector = RansomwareBurstDetector::new(Duration::from_secs(5), 3, 2.0);
    let t0 = Instant::now();
    assert!(detector.record_write("123", 3.5, 7.8, t0).is_none());
    assert!(detector.record_write("123", 3.5, 7.9, t0).is_none());
    assert!(detector.record_write("123", 3.5, 7.8, t0).is_some());

    let vault = QuarantineVault::open(dir.path().join("vault")).unwrap();
    let sample = dir.path().join("suspect.bin");
    fs::write(&sample, b"quarantine integration payload").unwrap();
    let rec = vault
        .quarantine_file(&sample, "integration", ThreatCategory::RansomwareBehavior)
        .unwrap();
    assert!(!sample.exists());
    let restored = vault.restore(&rec.id, None).unwrap();
    assert_eq!(fs::read(restored).unwrap(), b"quarantine integration payload");
}

#[test]
fn startup_files_and_ipc_alert_decision_roundtrip() {
    use aegis_core::{
        linux_autostart_desktop_content, macos_launch_agent_plist, AlertAction, IpcRequest,
        IpcRequestEnvelope, SecurityAlertEvent,
    };
    use chrono::Utc;
    use std::path::Path;

    let desktop = linux_autostart_desktop_content(Path::new("/usr/bin/aegisrust"));
    assert!(desktop.contains("--minimized"));
    let plist = macos_launch_agent_plist(Path::new("/Applications/AegisRust.app/Contents/MacOS/aegisrust"));
    assert!(plist.contains("RunAtLoad"));

    let alert = SecurityAlertEvent {
        id: "alert-1".to_string(),
        severity: AlertSeverity::Critical,
        category: ThreatCategory::RansomwareBehavior,
        source: "Ransomware Canary".to_string(),
        app_name: Some("suspect.exe".to_string()),
        pid: Some(4242),
        file_path: None,
        remote_endpoint: None,
        action_attempted: "Modified decoy canary".to_string(),
        summary: "Canary mismatch".to_string(),
        timestamp: Utc::now(),
    };
    let alert_json = serde_json::to_string(&alert).unwrap();
    assert!(alert_json.contains("suspect.exe"));

    let env = IpcRequestEnvelope {
        token: "a".repeat(64),
        request: IpcRequest::SubmitDecision {
            alert_id: "alert-1".to_string(),
            action: AlertAction::BlockAndKill,
        },
    };
    let env_json = serde_json::to_string(&env).unwrap();
    let decoded: IpcRequestEnvelope = serde_json::from_str(&env_json).unwrap();
    assert_eq!(decoded.token.len(), 64);
}

#[test]
fn persistence_watcher_detects_settings_change() {
    use aegis_edr::PersistenceWatcher;
    let dir = tempfile::tempdir().unwrap();
    let hosts = dir.path().join("hosts");
    let startup = dir.path().join("startup");
    fs::create_dir_all(&startup).unwrap();
    fs::write(&hosts, b"127.0.0.1 localhost\n").unwrap();

    let mut watcher = PersistenceWatcher::with_paths(vec![hosts.clone()], vec![startup.clone()]);
    assert!(watcher.check_diff().is_empty());
    fs::write(&hosts, b"127.0.0.1 localhost\n10.0.0.9 rogue.local\n").unwrap();
    let alerts = watcher.check_diff();
    assert_eq!(alerts.len(), 1);
    assert_eq!(alerts[0].category, ThreatCategory::PersistenceChange);
}
