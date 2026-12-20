# AegisRust — Honest Critical Gap Analysis

> **Status date:** 2026-12-20 (`v0.1.0`)
>
> This document is a blunt, evidence-based assessment of what **actually works today** in AegisRust versus what is **partial, stubbed, unverified, or completely missing** compared to Windows Defender / Quick Heal Total Security and the original hacker-first blueprint.

---

## 1. Executive Scorecard

| Layer | Current Status | Reality Check |
| --- | --- | --- |
| **Streaming File Hash + Entropy Engine** (`aegis-core`) | **Working** | 64 KiB chunked SHA-256, whole-file Shannon entropy, magic-byte format detection (`PE`/`ELF`/`Mach-O`/`PDF`/`ZIP`/`Script`). Tested on Windows. |
| **Signature Database** (`aegis-signatures`) | **Partial** | Pure-Rust `memmap2` sorted SHA-256 index works, **but ships with only 1 built-in hash (EICAR) + 5 heuristic text rules**. Optional `lmdb` (`heed`) and `yara` (`yara-x`) backends are feature-gated and **not compiled/enabled by default**. No threat feed sync (`abuse.ch`, MalwareBazaar, URLhaus, Feodo). |
| **AES-256-GCM Quarantine Vault** (`aegis-quarantine`) | **Working (Streaming v2)** | Real chunked **64 KiB streaming AES-256-GCM** encryption (`AEGISQ02` format with backward compatibility for v1), JSON manifest, restore, and zero-overwrite shred. **Missing:** OS keyring/DPAPI key protection (`vault.key` sits as raw 32 bytes on disk; ACLs restricted only on Unix via `0o600`, not Windows DACLs). |
| **Real-Time Download Guard** (`aegis-realtime`) | **Partial** | Uses `notify` + bounded Tokio channel (256) + `notify-rust` toasts. **Missing:** auto-quarantine option, pre-execution blocking (users can still open a malicious file before or during scan), debouncing duplicate `Modify` events while large downloads finish, and watching Desktop/Documents/Temp by default. |
| **Port & Intrusion Guard** (`aegis-netguard`) | **Partial** | Real TCP/UDP socket enumeration (`netstat2` + `sysinfo`), PID mapping, kill PID, suspicious outbound port list, LOLBin cmdline substring matching, sniffer process-name matching, Linux `IFF_PROMISC` check, and ring-buffer `PortScanDetector`. **Missing:** `PortScanDetector` is **not wired to real packet/event capture** (only unit-tested!), no real IP/firewall blocking button, no Windows NDIS/Npcap promiscuous-mode check, no macOS `IFF_PROMISC` check, no process-tree parent/child analysis (e.g., `winword.exe -> powershell.exe`), and no actual RWX memory-region inspection. |
| **Ransomware Shield** | **Not Implemented (Behavior)** | UI toggle exists and static high-entropy executable check exists (`>= 7.2`), **but there is zero runtime mass-encryption velocity tracking, zero folder canary/honeypot files, zero PID suspension (`NtSuspendProcess` / `SIGSTOP`), and zero rollback/shadow-copy protection.** |
| **Credential Dumping (Mimikatz) Defense** | **Static String Only** | Checks file preview text for `sekurlsa::` / `lsadump::` / `mimikatz`. **Zero runtime detection** of `OpenProcess(PROCESS_VM_READ)` against `lsass.exe` or unauthorized reads of browser SQLite login/cookie stores. |
| **Persistence Monitor** | **Read-Only Partial** | Lists user Startup folder (Windows), XDG Autostart / systemd user / `/etc/cron.d` (Linux), `~/Library/LaunchAgents` (macOS). **Missing:** Windows Registry Run keys (`HKCU`/`HKLM\...\Run`), Scheduled Tasks, Windows Services, active diffing/alerting on *changes*, and one-click disable/remove. |
| **System Cleaner** (`aegis-cleaner`) | **Working (MVP)** | Real dry-run & delete across User Temp, Windows Temp, Crash Dumps, and Chromium/Chrome/Edge/Brave caches (verified finding 1.30 GB reclaimable locally). **Missing:** Firefox cache, Recycle Bin, Windows Update cache (`SoftwareDistribution\Download`), Prefetch, old log rotation, browser-running lock warnings, and BleachBit XML rule importer. |
| **Privacy & Hardware Guard (Webcam / Mic / Web)** | **Not Implemented** | Overview toggle exists (`webcam_alert`) **as UI state only**. No OS webcam/microphone access monitoring, no malicious URL/DNS/hosts blocker, and no tracker blocking. |
| **AI Security Assistant** | **Rule-Based Only** | Reads real live sockets, IDS events, findings, startup entries, and cleaner totals to build helpful templated responses. **Not connected to an LLM** (local Ollama/llama.cpp or optional API) — cannot analyze arbitrary unfamiliar alerts dynamically. |
| **Native Desktop GUI** (`aegis-desktop`) | **Working (Windows)** | Standalone pure-Rust `eframe`/`egui` binary (`aegisrust.exe`, **4.06 MB**), zero ElectronJS, zero WebView, live in-process modules. **Missing:** system-tray icon & minimize-to-tray, real IPC connection to `aegis-daemon`, proper app icon embedded in `.exe` resources (`.ico` via `winres`), drag-and-drop file scanning, confirmation dialogs before `KILL PID`/`SHRED`/`CLEAN`, and toggle persistence across restarts. |
| **Headless Daemon** (`aegis-daemon`) | **Working (MVP)** | Real JSON-lines IPC over Windows Named Pipe / Unix Domain Socket; measured **28.37 MB RSS idle** (debug build). **Missing:** OS service registration (Windows Service / `systemd` unit / macOS `launchd` plist), authenticated IPC (local pipe ACLs/peer creds), and wiring `aegis-desktop` / `aegis-cli` to talk to it so the GUI doesn't duplicate engine state. |
| **Automated Cross-Platform CI & Releases** | **Blocked (Billing)** | `.github/workflows/build.yml` exists for Windows/Linux/macOS, **but GitHub Actions is currently locked on this account due to a billing issue** (`The job was not started because your account is locked due to a billing issue.`). |

---

## 2. Platform-by-Platform Reality Check

| OS & Architecture | Package Extension | Current Build Status | Exact Blocker / Caveat |
| --- | --- | --- | --- |
| **Windows `x86_64`** | `.exe` (`AegisRust-v0.1.0-windows-x86_64.exe`) | **Built & Verified Live** (4.06 MB) | Unsigned (SmartScreen prompt). Built with `stable-x86_64-pc-windows-gnu`. |
| **Windows `ARM64`** | `.exe` (`AegisRust-v0.1.0-windows-arm64.exe`) | **Pending — Not Built** | No `aarch64-pc-windows-msvc` toolchain / VS ARM64 Build Tools locally; GitHub Actions billing-locked. Wired in `.github/workflows/build.yml`. |
| **Linux `x86_64`** | `.deb` (`AegisRust-v0.1.0-linux-x86_64.deb`) | **Built & Tested (WSL Ubuntu-24.04)** (3.92 MB; **12/12 tests passed**) | GUI launch not visually tested on a physical Linux desktop yet. |
| **Linux `ARM64`** | `.deb` (`AegisRust-v0.1.0-linux-arm64.deb`) | **Pending — Not Built** | `aarch64-linux-gnu-gcc` cross-linker not installed in WSL (`sudo` requires password); GitHub Actions billing-locked. Wired on `ubuntu-24.04-arm` in `.github/workflows/build.yml`. |
| **macOS `ARM64` (Apple Silicon)** | `.dmg` (`AegisRust-v0.1.0-macos-arm64.dmg`) | **Pending — Not Built** | Requires macOS SDKs + `hdiutil`; GitHub Actions billing-locked. No fake `.dmg` uploaded. Wired in `.github/workflows/build.yml`. |
| **macOS `x86_64` (Intel)** | `.dmg` (`AegisRust-v0.1.0-macos-x86_64.dmg`) | **Pending — Not Built** | Requires macOS SDKs + `hdiutil`; GitHub Actions billing-locked. No fake `.dmg` uploaded. Wired in `.github/workflows/build.yml`. |

> **Honest Note on "Protecting All Three OSes":** User-space Rust code compiles across all three OSes, **but full OS-level protection requires platform-specific privileged APIs** (Windows ETW/AMSI/Minifilter driver, Linux eBPF/fanotify, macOS EndpointSecurity framework). Those kernel-level components are **not** built yet.

---

## 3. Honest Performance & RAM Analysis

- **`aegis-daemon` (headless background service):** **28.37 MB WorkingSet (RSS)** even in an unoptimized *debug* build — **meets** the 18–35 MB target on 4 GB RAM laptops.
- **`aegisrust.exe` (native GUI window open):** **150.46 MB WorkingSet (RSS)** while open because the OS OpenGL (`glow`) GPU driver context allocates driver/framebuffer memory inside the process.
  - **Gap:** On a 4 GB RAM laptop, closing the GUI should drop back to the **~20–28 MB daemon** via a system-tray icon — right now closing `aegisrust.exe` terminates the watcher, and the GUI doesn't delegate to `aegis-daemon`.
- **Quarantine RAM spike:** `aegis-quarantine` uses `fs::read(source)` which loads an entire file into RAM before encrypting. A 1 GB quarantined file would spike RAM by >1 GB on a 4 GB laptop. Must switch to chunked streaming AEAD.

---

## 4. Security & Robustness Gaps in Current Code

1. **No Signature Feed Updates:** Without syncing real malware hashes (`abuse.ch` MalwareBazaar / Feodo / URLhaus) and YARA rulesets (`Neo23x0/signature-base`), real-world malware detection rate is extremely low beyond EICAR, packed-binary entropy, and 5 basic keyword rules.
2. **No Default `yara-x` / `heed` Compilation:** Both are wired behind optional Cargo features (`--features lmdb,yara`), not enabled or verified in CI yet.
3. **Quarantine Key Storage (`vault.key`):** Stored as raw plaintext bytes next to encrypted `.aegisq` files. On Windows, `restrict_permissions()` is currently a no-op (`#[cfg(not(unix))] fn restrict_permissions(_path: &Path) {}`), meaning other local users/processes might read it unless protected by Windows DPAPI / DACL.
4. **No Pre-Execution Blocking or Kernel Hooks:** Real-time detection is reactive (post-write `notify` event). Determined malware can execute before scanning finishes.
5. **No Live Packet Capture for `PortScanDetector`:** Nmap/Masscan detection exists only as a ring-buffer algorithm (`PortScanDetector`) with unit tests; it is not hooked to live sockets/SYN events (`aya` eBPF / `libpnet` / Windows Filtering Platform).
6. **Hardcoded UI Shield Toggles:** Toggling switches in `aegis-desktop` (`Overview & IDS`) updates local booleans in memory — **it does not yet pause/resume `RealtimeGuard` or persist settings to disk** (and `ransomware_shield` / `webcam_alert` have no backing monitor yet).
7. **No Destructive-Action Confirmation Modals:** Clicking `KILL PID`, `SHRED`, or `CLEAN` executes immediately with no "Are you sure?" dialog.
8. **IPC Security:** Named pipe / Unix socket accepts any local connection with no peer-PID/ACL verification, and `aegis-desktop` doesn't use it yet.
9. **Code Hygiene:**
   - 17 `f32` literal fallback warnings in `crates/aegis-desktop/src/theme.rs` and `main.rs` (`Stroke::new(2.0, ...)` → `2.0_f32`).
   - Unused `apps/aegis-gui/` Tauri 2 + React scaffold remains in the repo alongside the new native `crates/aegis-desktop/`.
   - Legacy Java prototype files remain in `src/com/example/antivirus/`.
   - `aegis-core` unit tests exist, **but there are zero end-to-end integration tests** (e.g., daemon IPC roundtrip test, real `notify` watcher test, CLI `--json` contract tests).

---

## 5. Prioritized Roadmap (What to Build Next)

### Phase 1 — Release & Hygiene (Immediate)
- [ ] Unblock GitHub Actions billing (or build on a Mac + Linux box) to publish real verified **`.exe`**, **`.deb`**, and **`.dmg`** assets in every GitHub Release.
- [x] Fix the 17 `2.0_f32` warnings in `crates/aegis-desktop`.
- [x] Add confirmation dialogs for `KILL PID`, `SHRED`, and `CLEAN`.
- [x] Wire `Overview & IDS` shield toggles (`realtime_guard`, `netguard_active`) to control live event loops and persist all toggles to `config.json`.
- [ ] Decide whether to remove the unused `apps/aegis-gui/` Tauri/React folder and legacy `src/com/example/antivirus/` Java files.

### Phase 2 — Real Protection & Low-RAM Architecture (High Priority)
- [ ] **Split daemon + tray GUI cleanly:** Run `aegis-daemon` as a background OS service (~20–28 MB RSS) and connect `aegisrust.exe` to it over IPC so closing the window frees the ~150 MB OpenGL GUI memory.
- [x] **Streaming AES-256-GCM quarantine** (`AEGISQ02` 64 KiB chunks); still needs Windows DPAPI / Linux Secret Service / macOS Keychain key protection.
- [ ] **Live Threat Feed Updater:** Incremental delta sync of MalwareBazaar SHA-256 hashes + URLhaus domains + Feodo C2 IPs into `hashes.aegisdb` / LMDB.
- [ ] **Enable & CI-test `yara-x` + `heed` (LMDB)** with curated `Neo23x0/signature-base` / community YARA rules.
- [ ] **Real Process-Tree & Persistence Monitoring:** Windows Registry Run keys, Scheduled Tasks, Linux `systemd`/cron diff alerts, parent-child suspicious spawn chains (`Office -> PowerShell`).

### Phase 3 — Adversarial Defense Parity (Medium Priority)
- [ ] **Runtime Ransomware Defense:** Honeypot canary files in Documents/Desktop + per-PID write-rate & entropy-delta tracker + safe PID suspension (`NtSuspendProcess` / `SIGSTOP`).
- [ ] **Live Port-Scan & Firewall Blocking:** Feed real connection/SYN events into `PortScanDetector` (`aya` eBPF on Linux, WFP/firewall rules on Windows, `pf` on macOS) with real one-click IP blocking.
- [ ] **Browser & Privacy Guard:** Monitor Chrome/Edge/Firefox Login Data file access by non-browser PIDs, OS webcam/mic active-handle indicator, and optional hosts/DNS tracker blocklist.
- [ ] **Richer System Cleaner:** Firefox cache, Recycle Bin, Windows Update cache, Prefetch, and BleachBit XML definition parser.

### Phase 4 — Distribution & Polish (Production Readiness)
- [ ] Code signing (Windows Authenticode + macOS Developer ID & notarization) to eliminate SmartScreen/Gatekeeper warnings.
- [ ] Native installers (Windows `.msi`/NSIS, Linux `.deb`/`.AppImage`/`.rpm`, macOS `.dmg` with `AegisRust.app` bundle) + signed auto-updater.
- [ ] Embedded `.ico` / `.icns` application icons and native system-tray menu.
- [ ] Optional local LLM integration (e.g., Ollama HTTP endpoint) for the AI Security Assistant, with zero telemetry by default.
