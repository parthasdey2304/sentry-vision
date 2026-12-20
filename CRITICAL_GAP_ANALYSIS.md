# AegisRust — Honest Critical Gap Analysis (`v0.2.0`)

> **Status date:** 2026-12-20 (`v0.2.0`)
>
> AegisRust is currently a **cross-platform user-mode antivirus, behavioral EDR helper, port monitor, quarantine vault, and system cleaner**. This document separates what is **implemented & test-verified today** from what **still requires kernel/OS-level APIs, live cloud feeds, signing certs, or unblocked CI runners**.

---

## 1. Executive Scorecard (`v0.2.0`)

| Antivirus Pillar | Current Status | Reality Check |
| --- | --- | --- |
| **Repo & UI Architecture** | **Fixed (`v0.2.0`)** | Removed competing `apps/aegis-gui/` Tauri/React scaffold and legacy `src/com/example/antivirus/` Java prototype. Single unified pure-Rust native GUI (`crates/aegis-desktop/`, zero Electron, zero WebView). |
| **Integration & False-Positive Suite** | **Fixed (`v0.2.0`)** | Added `crates/aegis-tests` covering EICAR-in-ZIP, Office `vbaProject.bin` macros, zip-bomb ratio limits, MalwareBazaar-style feed import, allowlist false-positive prevention, benign high-entropy non-exec files, Ed25519 signature verification, IPC token auth, ransomware bursts, canary tampering, and streaming quarantine roundtrip. |
| **Deep Archive / Container Scanning** | **Implemented (ZIP/Office)** | Pure-Rust bounded ZIP scanner (`zip` crate) inspects `.zip`/`.docx`/`.xlsm`/`.pptm`/`.jar`/`.apk` up to depth 3, max 128 entries, 8 MiB/entry, 100:1 zip-bomb ratio cap, and flags `vbaProject.bin` macros. **Still missing:** `.7z`, `.rar`, `.iso`/`.vhd`, `.msi`, PDF stream decoding, and binary unpackers (UPX). |
| **Signatures, Updater & Allowlist** | **Implemented (Offline Pipeline)** | Zero-heap `memmap2` sorted SHA-256 DB, `import_sha256_feed()` atomic delta importer, `HashAllowlist`, and `verify_bundle_ed25519()` cryptographic bundle verification. Optional `lmdb` (`heed`) & `yara` (`yara-x`) feature flags. **Still missing:** live scheduled HTTP downloader for `abuse.ch`/URLhaus/Feodo, bundled signed rule corpus, Authenticode/code-signature allowlisting, and cloud hash reputation lookup. |
| **Behavioral / Ransomware EDR (`aegis-edr`)** | **Implemented (User-Mode)** | Added dedicated `crates/aegis-edr` crate: canary file deployment/integrity checking, sliding-window `RansomwareBurstDetector` (write velocity + entropy delta), parent-child spawn chain correlation (`WINWORD -> powershell`, `EXCEL -> cmd`, etc. wired live into `aegis-desktop`), and Unix `SIGSTOP` process suspension. **Still missing:** Windows `NtSuspendProcess` (needs elevation), VSS shadow-copy protection, and automatic rollback. |
| **Authenticated IPC & Quarantine** | **Hardened (v0.2.0)** | Added 64-hex token authentication (`IpcRequestEnvelope` + constant-time `verify_ipc_token` + `ipc.token` file) in `aegis-daemon`, plus **64 KiB streaming AES-256-GCM** quarantine (`AEGISQ02`, backward-compatible with v1). **Still missing:** Windows PPL / OS Service isolation, Windows DPAPI / Keychain key protection for `vault.key` & `ipc.token` (Unix uses `0o600`), and wiring `aegis-desktop` to talk to `aegis-daemon` over IPC instead of running in-process. |
| **Persistence Monitor** | **Expanded (`v0.2.0`)** | Now reads **Windows Registry Run keys** (`HKCU`/`HKLM\Software\Microsoft\Windows\CurrentVersion\Run`) alongside Startup folders, Linux XDG Autostart / systemd user / `/etc/cron.d`, and macOS `~/Library/LaunchAgents`. **Still missing:** Scheduled Tasks, Services, and live change-diff alerting. |
| **System Cleaner** | **Expanded (`v0.2.0`)** | Added **Firefox cache**, **Windows Update Download cache** (`safe_default: false`), and **Linux Trash** alongside User/Windows Temp, Crash Dumps, and Chrome/Edge/Brave caches. **Still missing:** Recycle Bin API, Prefetch, browser-running lock warnings, and BleachBit XML rule parser. |
| **Pre-Execution Blocking** | **Missing (Kernel Gap)** | `aegis-realtime` uses asynchronous user-mode `notify` (`ReadDirectoryChangesW` / `inotify` / `FSEvents`). True synchronous blocking requires a **Windows File System Minifilter / ESP**, **Linux `fanotify` (`FAN_OPEN_EXEC_PERM`) / eBPF LSM**, or **macOS Endpoint Security System Extension**. |
| **Fileless & Memory Defense** | **Missing (OS API Gap)** | No **AMSI** script scanning, **ETW** subscription, or live process RWX/hollowed-memory scanner. |
| **Network Firewall / Web Shield** | **Passive Only** | `aegis-netguard` enumerates TCP/UDP sockets, detects sniffers (Linux `IFF_PROMISC` + process names), LOLBin cmdlines, and includes ring-buffer `PortScanDetector` (not yet fed live SYN events). No **WFP / `nftables` / macOS NetworkExtension** packet blocking or DNS/phishing URL filtering. |
| **Privacy / Webcam Guard & AI Assistant** | **Partial / Rule-Based** | `webcam_alert` toggle is persisted but has no OS handle hook yet. AI Assistant is local rule-based (reads live sockets/IDS/findings/startup/cleaner totals), not an LLM. |

---

## 2. 6-Target Release Matrix (`v0.2.0`)

| OS & Architecture | Asset / Extension | Status | Notes / Blocker |
| --- | --- | --- | --- |
| **Windows `x86_64`** | `AegisRust-v0.2.0-windows-x86_64.exe` (`.exe`) | **Built & Verified Live** | Unsigned binary (SmartScreen prompt); built with `stable-x86_64-pc-windows-gnu`. |
| **Windows `ARM64`** | `AegisRust-v0.2.0-windows-arm64.exe` (`.exe`) | **Pending** | No local ARM64 MSVC linker; GitHub Actions billing-locked. CI job ready in `.github/workflows/build.yml`. |
| **Linux `x86_64`** | `AegisRust-v0.2.0-linux-x86_64.deb` (`.deb`) | **Built & Tested (WSL Ubuntu-24.04)** | Includes `aegisrust`, `aegis`, `aegis-daemon`, `.desktop` entry, and icon. |
| **Linux `ARM64`** | `AegisRust-v0.2.0-linux-arm64.deb` (`.deb`) | **Pending** | `aarch64-linux-gnu-gcc` not installed in WSL (`sudo` needs password); GitHub Actions billing-locked. CI job ready on `ubuntu-24.04-arm`. |
| **macOS `ARM64` (Apple Silicon)** | `AegisRust-v0.2.0-macos-arm64.dmg` (`.dmg`) | **Pending** | Requires macOS SDKs + `hdiutil`; GitHub Actions billing-locked. No fake `.dmg` uploaded. |
| **macOS `x86_64` (Intel)** | `AegisRust-v0.2.0-macos-x86_64.dmg` (`.dmg`) | **Pending** | Requires macOS SDKs + `hdiutil`; GitHub Actions billing-locked. No fake `.dmg` uploaded. |

---

## 3. Remaining Roadmap to Production-Grade Antivirus

1. **Unblock CI / All 6 Targets:** Clear GitHub Actions billing lock so `.github/workflows/build.yml` publishes Windows `x86_64`/`ARM64` `.exe`, Linux `x86_64`/`ARM64` `.deb`, and macOS `ARM64`/`x86_64` `.dmg`.
2. **Daemon ↔ GUI Split + Tray Icon:** Move `aegisrust.exe` to talk to `aegis-daemon` over token-authenticated IPC and minimize to system tray (dropping idle RAM from ~150 MB OpenGL GUI to ~28 MB daemon).
3. **Live Threat-Intel Sync:** Wire scheduled HTTPS delta updates from `abuse.ch` (MalwareBazaar, URLhaus, Feodo) verified with `verify_bundle_ed25519()`, and enable `yara-x` + `heed` LMDB in release builds.
4. **OS Keyring & Tamper Self-Defense:** Protect `vault.key` and `ipc.token` with Windows DPAPI / DACLs, Linux Secret Service, macOS Keychain; install `aegis-daemon` as a protected OS service (`systemd` / `launchd` / Windows Service).
5. **Pre-Exec, Memory & Network Enforcement:** Windows Minifilter/ESP + AMSI + ETW + WFP; Linux `fanotify` / eBPF LSM + `nftables`; macOS Endpoint Security + NetworkExtension.
6. **Code Signing, Notarization & Installers:** Authenticode (Windows), Apple Developer ID + notarization (macOS), `.msi`/NSIS + signed auto-updater.
