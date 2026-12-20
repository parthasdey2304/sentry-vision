# AegisRust

Ultra-low-RAM, cross-platform Rust antivirus, behavioral EDR, port guard, encrypted quarantine vault, and system cleaner (**zero ElectronJS, zero WebView** — pure native Rust `eframe`/`egui` desktop app).

## Workspace Architecture

| Crate | Purpose |
| --- | --- |
| `crates/aegis-core` | Shared data types, persistent `AegisConfig`, token-authenticated IPC envelope (`IpcRequestEnvelope`), 64 KiB streaming SHA-256 & Shannon entropy analyzer, PE/ELF/Mach-O/PDF/ZIP/script magic detection |
| `crates/aegis-signatures` | Zero-heap `memmap2` sorted SHA-256 database, benign SHA-256 allowlist, feed importer & Ed25519 signature verifier, built-in EICAR/LOLBin/macro rules, bounded ZIP/Office archive scanner (zip-bomb protected), optional `lmdb` (`heed`) & `yara` (`yara-x`) |
| `crates/aegis-edr` | Behavioral & ransomware detection: canary file integrity, sliding-window mass-encryption burst detector, parent-child suspicious process-tree correlation, safe Unix `SIGSTOP` suspension |
| `crates/aegis-quarantine` | Chunked 64 KiB streaming AES-256-GCM vault (`AEGISQ02`, v1-compatible), manifest, restore, and zero-overwrite shred |
| `crates/aegis-realtime` | `notify` watcher on `~/Downloads` with bounded Tokio channel and OS toast notifications |
| `crates/aegis-netguard` | `netstat2` + `sysinfo` TCP/UDP port & PID monitor, port-scan ring buffer, reverse-shell/LOLBin/sniffer checks, Windows Registry Run-key + cross-platform persistence snapshot |
| `crates/aegis-cleaner` | Safe dry-run & delete cleaner for OS temp files, crash dumps, browser caches (Chrome/Edge/Brave/Firefox), Windows Update cache, and Linux Trash |
| `crates/aegis-daemon` | Headless background IPC daemon (token-authenticated Windows Named Pipe / Unix Domain Socket; ~28.4 MB RSS idle in debug build) |
| `crates/aegis-cli` | CLI binary (`aegis`) with `--json` output |
| `crates/aegis-desktop` | Standalone pure-Rust native GUI (`aegisrust.exe` / `aegisrust`) |
| `crates/aegis-tests` | Automated integration & false-positive test suite (EICAR, ZIP-nested payloads, Office macros, feed import, allowlist, zip-bomb limits, ransomware bursts, canary tampering, IPC auth) |

## Build & Test

```powershell
# Run all unit & integration tests (use +stable-x86_64-pc-windows-gnu if MSVC link.exe is absent)
cargo test --workspace --exclude aegis-desktop

# Build native desktop GUI + CLI + daemon
cargo build --release -p aegis-desktop -p aegis-cli -p aegis-daemon
```

## Documentation
- [CRITICAL_GAP_ANALYSIS.md](CRITICAL_GAP_ANALYSIS.md) — honest assessment of user-mode capabilities vs. kernel/OS-level requirements
- [AGENTS.md](AGENTS.md) — mandatory Issue → PR → Squash & Merge → Delete Branch workflow
