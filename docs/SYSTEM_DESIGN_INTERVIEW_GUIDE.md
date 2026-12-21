# AegisRust PC Manager (`v0.4.2`) — 30-Minute System Design & Architecture Interview Guide

> **Purpose:** Fast, battle-tested technical reference covering **how everything is built**, **why each decision was made**, **all open-source tools/libraries with exact names & versions**, **hard trade-offs**, **real debugging war stories**, and **honest limitations**. Every claim maps directly to `parthasdey2304/sentry-vision`.

---

## 1. 30-Second Elevator Pitch

> *"AegisRust PC Manager is a 12-crate pure-Rust desktop antivirus, behavioral EDR, outbound firewall guard, encrypted quarantine vault, system cleaner, and AI security assistant — built with `eframe`/`egui` with **zero Electron, zero WebView, and zero Node.js**. It targets low-RAM laptops using 64 KiB streaming I/O, `memmap2` zero-heap hash lookups, bounded ZIP/Office macro inspection, streaming AES-256-GCM quarantine (`AEGISQ02`), active process freezing (`NtSuspendProcess` / `SIGSTOP`), a standalone 12.47 MB Windows installer (`AegisRust-Setup.exe`), and a conversational Gemini AI assistant with explicit offline detection."*

### 30-Minute Interview Pacing
| Minutes | Topic | What to Lead With |
| :---: | --- | --- |
| **0–4** | Problem & Overview | 4 GB RAM target, hash-only AV blind spots, why pure Rust + `egui` |
| **4–10** | High-Level Architecture | 12-crate Cargo workspace, 3 tiers, IPC boundary, open-source stack |
| **10–18** | Core Detection & Crypto | Streaming SHA-256, `memmap2`, Zip-bomb limits, Ed25519, `AEGISQ02` AES-256-GCM |
| **18–24** | EDR, NetGuard & War Stories | `NtSuspendProcess`, MOTW, `netsh`, UI freeze fix, **`v0.4.1` hidden-window wake deadlock** |
| **24–30** | Trade-offs & Production Scale | User-mode vs. kernel (`WESP`/`Minifilter`/`fanotify`/`AMSI`/`WFP`), code signing, Q&A |

---

## 2. Complete Open-Source Stack & Tools (Exact Names & Versions from `Cargo.toml`)

| Layer | Crate / Tool | Version | License | Role in AegisRust | Why Chosen Over Alternatives |
| --- | --- | :---: | --- | --- | --- |
| **Language & Runtime** | **Rust** (`stable-x86_64-pc-windows-gnu`) | Edition 2021 | MIT/Apache-2.0 | Entire backend, CLI, daemon, GUI, installer | Memory safety (zero buffer overflows/UAF in parsers of untrusted malware!), no GC pauses, small static binaries |
| **Desktop GUI** | **`eframe` / `egui`** | `0.31` | MIT/Apache-2.0 | Pure-Rust immediate-mode native GUI | **Zero Electron (~400 MB) / zero WebView2 dependency**; consistent cross-platform rendering; fast builds |
| **System Tray** | **`tray-icon`** | `0.19` | MIT/Apache-2.0 | Cross-platform taskbar/menubar shield icon & menu | Lightweight native tray; gated behind `--features tray` on Linux/macOS to keep headless builds free of GTK dev headers |
| **File Dialogs** | **`rfd`** | `0.15` | MIT | Native OS folder picker (Scanner & Installer) | Zero custom dialog bloat; uses native Win32/GTK/Cocoa dialogs |
| **Async & Concurrency** | **`tokio`**, **`rayon`** | `1.44`, `1.10` | MIT | Tokio (1-worker) for async FS events; Rayon for parallel scans | Bounded worker count keeps RAM & CPU spikes low on dual-core 4 GB laptops |
| **File System Watching** | **`notify`** | `8.0` | CC0-1.0 | Watches `Downloads`, `Desktop`, `Startup` | Wraps native OS APIs: `ReadDirectoryChangesW` (Win), `inotify` (Linux), `FSEvents` (macOS) — no busy polling |
| **OS Toast Alerts** | **`notify-rust`** | `4.11` | MIT/Apache-2.0 | Native desktop toast notifications | Works across WinRT Toast, Linux D-Bus, macOS Notification Center |
| **Hashing & Crypto** | **`sha2`**, **`aes-gcm`**, **`ed25519-dalek`**, **`rand`** | `0.10`, `0.10`, `2.1`, `0.8` | MIT/Apache-2.0/BSD | Streaming SHA-256, chunked AES-256-GCM vault, signed feed verification, random nonces/keys | Audited pure-Rust RustCrypto / dalek crates; zero OpenSSL DLLs |
| **Zero-Heap DB** | **`memmap2`**, **`heed` (LMDB)** | `0.9`, `0.23` | MIT/Apache-2.0 | Memory-mapped sorted SHA-256 hash DB (`O(log n)` binary search); optional LMDB | OS page cache pages in only touched blocks — **never loads full DB into heap RAM** |
| **Pattern Matching** | **`yara-x`** (optional feature) | `1.25` | BSD-3-Clause | Memory-safe VirusTotal rewrite of YARA | Replaces legacy C YARA (eliminates C memory bugs while staying rule-compatible) |
| **Archive Parsing** | **`zip`** (`deflate`) | `2.2` | MIT | Scans `.zip`, `.docx`, `.xlsm`, `.pptm`, `.jar`, `.apk` | Pure-Rust bounded stream reading; no external `unzip` / 7z process |
| **Network & Telemetry** | **`netstat2`**, **`sysinfo`** | `0.11`, `0.33` | MIT | TCP/UDP sockets mapped to PIDs; RAM, CPU, disk & cmdline inspection | Replaces heavy packet-capture engines (Suricata eats 200 MB+ RAM) |
| **HTTPS / AI Client** | **`ureq`** (`tls`, `json`) | `2.12` | MIT/Apache-2.0 | Calls Google Gemini (`gemini-2.5-flash`) REST API | Synchronous pure-Rust HTTP + **`rustls`** TLS — far lighter than `reqwest` + OpenSSL |
| **CLI & Serialization** | **`clap`**, **`serde`**, **`serde_json`**, **`walkdir`**, **`chrono`**, **`uuid`**, **`dirs`** | `4.5`, `1.0`, `2.5`, `0.4`, `1.11`, `6.0` | MIT/Apache-2.0 | `--json` CLI, atomic config, safe traversal, timestamps, UUID vault IDs, OS paths | Standard idiomatic Rust ecosystem |
| **Packaging & Icons** | **`windres` (MinGW-w64)**, **Pillow (`PIL`)** | system / `13.0` | GPL / HPND | Embeds multi-size `assets/icon.ico` (16–256) into PE `.exe` binaries | Replaces NSIS/WiX/Electron Builder with a pure-Rust `aegis-installer` (`--features bundle`) |
| **Testing & Dev Tools** | **`tempfile`**, **`gh` CLI**, **GitHub Actions**, **`python-pptx`** | `3.15` | MIT | Safe isolated test dirs, automated Issue→PR→Merge workflow, presentation generation | Repeatable CI + clean verification without touching host OS files |
| **Reference Open-Source Blueprints** | **`openprx/prx-sd`**, **`VirusTotal/yara-x`**, **`bleachbit/bleachbit`**, **`abuse.ch`**, **`Neo23x0/signature-base`** | — | MIT/BSD/GPL | Architecture model, rule corpus, cleaner path definitions, threat feeds | Porting rules/patterns to Rust avoids Python/C runtime overhead |

### Release Optimization Flags (`[profile.release]`)
```toml
opt-level = "z"      # Optimize for minimum binary size
lto = "thin"         # Cross-crate Link-Time Optimization (fast + small)
codegen-units = 1    # Maximum whole-program optimization
strip = true         # Strip debug symbols from shipped .exe
panic = "abort"      # Remove unwinding tables (smaller binary, immediate fail-safe)
```

---

## 3. System Architecture (12-Crate Workspace)

```mermaid
flowchart TB
    subgraph UI["Tier 1: Presentation & Distribution"]
        SETUP["AegisRust-Setup.exe (aegis-installer)<br/>12.47 MB self-contained wizard"]
        TRAY["System Tray Pump (80ms thread)<br/>tray.rs • Left/Double-click + Menu"]
        GUI["aegisrust.exe (aegis-desktop)<br/>eframe/egui • PC Manager Fluent UI • 20+ vector icons"]
        CLI["aegis-cli.exe (--json)"]
        AI["gemini.rs (ureq + rustls -> Gemini 2.5 Flash)"]
    end

    subgraph ENG["Tier 2: Domain Security & Optimization Crates"]
        SIG["aegis-signatures<br/>MmapHashDb • ZIP/Office • Ed25519 • Allowlist"]
        RT["aegis-realtime<br/>notify Hot-Folders • MOTW • fanotify check"]
        EDR["aegis-edr + blocker.rs<br/>Canaries • Persistence Diff • NtSuspend/SIGSTOP"]
        NET["aegis-netguard<br/>netstat2 • Sniffers • netsh Firewall"]
        QRT["aegis-quarantine<br/>AEGISQ02 64 KiB Streaming AES-256-GCM"]
        CLN["aegis-cleaner<br/>Dry-Run Junk & Multi-Browser Cache"]
    end

    subgraph CORE["Tier 3: Foundation, Service & QA"]
        DMN["aegis-daemon.exe<br/>Token-Auth IPC (~11.6 MB RSS)"]
        CR["aegis-core<br/>AegisConfig • startup.rs • IPC Types • SHA-256"]
        TST["aegis-tests<br/>11 Integration + False-Positive Tests"]
    end

    SETUP --> GUI
    TRAY --> GUI
    GUI --> AI
    GUI --> SIG & RT & EDR & NET & QRT & CLN
    CLI --> SIG & NET & CLN
    DMN --> CR
    SIG & RT & EDR & NET & QRT & CLN --> CR
    TST --> SIG & EDR & QRT & CR
```

**Design principle:** Strict **DAG (Directed Acyclic Graph)** — `aegis-core` has zero dependency on any engine crate, engines depend only on `aegis-core` (and `aegis-realtime` → `aegis-signatures`), and UI/CLI/Daemon sit at the top. Zero circular dependencies.

---

## 4. 18 Critical System Design Questions (With Interview-Ready Answers)

### Q1. Why Rust + `eframe`/`egui` instead of Electron, Tauri, Python, or C++?
- **Electron** ships an entire Chromium + Node.js runtime (`~150–400 MB` idle RAM, `100 MB+` installer). Unacceptable for an always-on AV on a 4 GB laptop.
- **Tauri** still requires WebView2 (`~40–70 MB` WebView process on top of daemon) and splits the stack across JS/TS + Rust.
- **Python** adds interpreter overhead + GIL + fragile packaging.
- **C++** matches Rust's speed, but memory bugs (buffer overflow, UAF) inside an AV parsing untrusted malware *turn the antivirus itself into an attack vector* (historically how real CVEs hit Defender/Kaspersky/Avast).
- **Pure Rust (`eframe`/`egui`)** gives: single `5.54 MB` GUI binary, `1.60 MB` daemon (`~11.6 MB` RSS live!), zero GC pauses, compile-time memory/thread safety, and unified Cargo tooling.

### Q2. How do you scan huge files (e.g., 2 GB ISOs) without exhausting RAM?
- **Streaming 64 KiB buffer (`aegis-core`):** Files are *never* read completely into a `Vec<u8>`. A fixed `64 KiB` stack/heap buffer streams bytes through `sha2::Sha256` and accumulates a 256-bucket byte frequency histogram for Shannon entropy in one single pass (`O(1)` memory, `O(n)` time).
- **Zero-heap hash lookup (`aegis-signatures`):** Sorted SHA-256 digests sit in a binary file mapped with `memmap2`. Lookups use binary search (`O(log n)`) — the OS kernel pages in only the 4 KB memory pages actually touched.
- **Bounded file cap:** Default on-demand scan caps at `MAX_SCAN_FILE_BYTES = 256 MiB` (configurable) to prevent stalling on giant disk images.
- **Optional LMDB (`heed`):** For multi-million hash corpora, B-tree memory-mapped lookups give `O(1)`-like amortized latency with zero heap bloat.

### Q3. How do you prevent supply-chain poisoning of signature updates and reduce false positives?
- **Ed25519 Signature Verification (`verify_bundle_ed25519` using `ed25519-dalek`):** Before loading any downloaded hash/rule bundle, verify its detached Ed25519 signature against a pinned public key. Prevents MITM or compromised CDN feeds from poisoning or blanking the database.
- **Feed Importer (`import_sha256_feed()`):** Parses open SHA-256 feeds (e.g., MalwareBazaar format), strips comments, validates 64-hex length, deduplicates, and sorts.
- **Allowlist (`HashAllowlist`):** Known-good hashes (OS/driver/developer tools) short-circuit alerting to avoid destructive false positives.
- **Format-aware checks:** Inspects magic headers (`MZ` PE, `\x7FELF`, Mach-O) rather than trusting file extensions — catches disguised `.exe` renamed to `.pdf`.

### Q4. How do you safely scan `.zip` and Office files (`.docx`, `.xlsm`, `.pptm`) without crashing on a Zip Bomb (e.g., `42.zip`)?
`crates/aegis-signatures/src/archive.rs` enforces **4 hard safety limits**:
1. **Max nesting depth:** `3` levels (blocks recursively zipped archives).
2. **Max entries per archive:** `128` entries.
3. **Max uncompressed size per entry:** `8 MiB` (read via `std::io::Read::take()`, never trusting zip headers alone — attackers can lie in `uncompressed_size`!).
4. **Max compression ratio:** `100:1` (aborts immediately if expansion ratio exceeds limit).
- **Macro detection:** Explicitly flags Office OpenXML macro blobs (`vbaProject.bin`) inside `.docm`/`.xlsm`/`.pptm` and inspects inner contents against EICAR / LOLBin / entropy rules.

### Q5. What is Shannon Entropy and why flag executables with entropy `> 7.2` bits/byte?
$$H(X) = -\sum_{i=0}^{255} p(x_i) \log_2 p(x_i)$$
- Output ranges from `0.0` (all identical bytes) to `8.0` (uniformly random).
- Normal compiled binaries/text sit around `4.5–6.6`.
- **Packed, obfuscated, or encrypted malware payloads** (UPX, custom crypters, ransomware output) spike to **`7.2–7.99`**.
- **False-positive nuance:** Legitimate compressed assets (`.png`, `.zip`, `.mp4`) also have high entropy — so entropy is **combined with binary format magic bytes** (e.g., high entropy *inside a PE/ELF/Mach-O executable*), never used blindly on images or archives.

### Q6. Walk through the AES-256-GCM Quarantine Vault (`AEGISQ02`). Why chunked streaming instead of encrypting the whole file in memory?
- **Format:** Custom binary envelope starting with magic header `AEGISQ02` (v1-compatible reader retained so older vaulted items still restore).
- **Streaming:** Reads and encrypts in fixed **64 KiB chunks** with `aes-gcm::Aes256Gcm`. RAM stays flat whether quarantining a `5 KB` script or a `2 GB` installer.
- **Nonce safety (critical crypto detail):** Generates a fresh random `base_nonce` per file (`rand::thread_rng()`) and derives a **unique nonce per chunk** (counter mixed in) — because **reusing a `(key, nonce)` pair in AES-GCM catastrophically breaks confidentiality and authenticity**.
- **AEAD Integrity:** GCM authentication tag guarantees nobody modified a vaulted file on disk before restore.
- **Shred:** Overwrites ciphertext before unlinking and requires a confirmation modal.

### Q7. How does Real-Time Downloads Guard work cross-platform, and what is Mark-of-the-Web (MOTW)?
- Uses **`notify 8.0`**: binds OS-native file watchers (`ReadDirectoryChangesW` on Windows, `inotify` on Linux, `FSEvents` on macOS) across `Downloads`, `Desktop`, and `Startup`.
- **Debouncing:** Skips in-progress browser temp extensions (`.crdownload`, `.part`, `.tmp`) until rename/close completes.
- **Mark-of-the-Web (`has_mark_of_the_web`):** On Windows NTFS, browsers attach an Alternate Data Stream (`<file>:Zone.Identifier`). Checking `std::fs::metadata(format!("{path}:Zone.Identifier")).is_ok()` instantly identifies files downloaded from the internet vs. locally created files — raising alert context/priority.
- **Linux `fanotify`:** Checks capability (`CAP_SYS_ADMIN`) for synchronous `FAN_OPEN_EXEC_PERM`, degrading gracefully to async `notify` when unprivileged.

### Q8. Interviewer Trap: *"Does your app truly block malware BEFORE it executes like Windows Defender?"*
> **Always answer honestly — interviewers LOVE engineers who know the exact boundary:**
- **No — right now it is user-mode reactive + rapid-pause defense, not kernel synchronous pre-execution blocking.**
- A user-mode file watcher (`notify`) sees a file *after* write finishes, creating a millisecond TOCTOU race condition if malware executes immediately.
- **How production AVs close this gap (and our exact roadmap):**
  - **Windows:** Kernel File System **Minifilter Driver** or Microsoft's **Windows Endpoint Security Platform (WESP)** user-mode filtering APIs.
  - **Linux:** **`fanotify`** with `FAN_OPEN_PERM` / `FAN_OPEN_EXEC_PERM` (or **eBPF LSM** hooks) — pauses `execve()` in the kernel until user-space returns `FAN_ALLOW` / `FAN_DENY`.
  - **macOS:** Apple **Endpoint Security Framework** inside a notarized System Extension.

### Q9. How does McAfee / Quick Heal-style active blocking work in `blocker.rs`?
- **`ActiveProcessGuard`** keeps a **single persistent `sysinfo::System` instance** (avoids reallocating OS handles every cycle) and refreshes process command lines every **`3 seconds`** using `UpdateKind::OnlyIfNotSet` (cheap!).
- **High-signal behavioral rules (`match_suspicious_cmdline`):**
  - Ransomware recovery destruction: `vssadmin delete shadows`, `wbadmin delete catalog`, `bcdedit ... recoveryenabled no` → **CRITICAL**
  - Obfuscated/download PowerShell: `-enc`, `-encodedcommand`, `frombase64string`, `downloadstring`, `invoke-expression` → **HIGH**
  - LOLBin droppers: `certutil -urlcache`/`-split`, `bitsadmin /transfer`, `mshta http/javascript:` → **HIGH**
  - Direct persistence tampering: `reg add ... currentversion\run` → **HIGH**
- **Freeze-before-prompt:** Immediately calls **`NtSuspendProcess`** (via `ntdll.dll` `OpenProcess(PROCESS_SUSPEND_RESUME)`) on Windows or **`kill -STOP`** (`SIGSTOP`) on Unix — stopping encryption/exfiltration *while* the `AlwaysOnTop` modal asks the user: **Block & Kill**, **Quarantine**, **Allow Once & Resume (`NtResumeProcess`/`SIGCONT`)**, or **Trust App**.
- **Safe default:** 30-second countdown automatically chooses **Block & Kill** if unanswered. System PIDs (`<= 4`), Aegis itself, and critical OS processes (`explorer.exe`, `lsass.exe`, `csrss.exe`, `services.exe`) are explicitly protected from self-freeze.

### Q10. How do `PersistenceWatcher` and Ransomware Canaries work?
- **`PersistenceWatcher` (`aegis-edr/src/persistence.rs`):** Snapshots baseline state (SHA-256 of `/etc/hosts` or `System32\drivers\etc\hosts`, Startup folders, XDG autostart, `systemd` units, Windows Registry `Run`/`RunOnce` keys) and diffs every `15s` — alerting on any unauthorized addition or hash change.
- **Ransomware Canaries:** Deploys lightweight hidden decoy files in `Documents`/`Desktop` and monitors their integrity. Legitimate apps never touch them; ransomware mass-encrypting user folders trips them immediately → **CRITICAL** alert popup.

### Q11. How does Network Guard work — and how do you block apps without flashing a `cmd.exe` popup?
- Enumerates live TCP/UDP sockets with **`netstat2 0.11`** and maps each owning PID to process name + **`exe_path`** using **`sysinfo 0.33`**.
- **Ring-buffer `PortScanDetector`:** Tracks unique closed-port attempts per source IP in a bounded window (e.g., >15 closed ports in 3s flags Nmap/Masscan-style scans) with `O(1)` memory.
- **Sniffer detection:** Checks promiscuous interface flags (`IFF_PROMISC` on Unix / capture tools).
- **Real OS Firewall Enforcement (`block_app_outbound`):** On Windows, invokes `netsh advfirewall firewall add rule name=... dir=out action=block program=<exe_path> enable=yes` with **`.creation_flags(0x0800_0000)` (`CREATE_NO_WINDOW`)** so zero black console windows flash. Requires Administrator (explicit error message returned on Linux/macOS noting `CAP_NET_ADMIN` / `nftables` / `pf`).

### Q12. How is IPC between `aegis-daemon` and `aegis-gui`/`aegis-cli` protected?
- Uses structured JSON commands (`PollAlerts`, `SubmitDecision`, `BlockApp`, `UnblockApp`, etc.) wrapped in **`IpcRequestEnvelope`** carrying a locally generated secret token (`ipc.token`).
- Verified with **constant-time byte comparison** to prevent timing side-channels.
- **Honest next step for production:** Enforce OS-level peer credentials (`SO_PEERCRED` on Unix domain sockets, restricted ACLs on Windows Named Pipes) and Protected Process Light (PPL) so malware under the same user account cannot kill the daemon or read `ipc.token`.

### Q13. War Story #1 — Why did `Vault & Startup` show `"Not Responding"` and how did you fix it?
- **Bug:** Calling `QuarantineVault::list()` and `list_persistence_entries()` (which ran `reg query` synchronously) directly inside `eframe::App::update()` blocked the main Win32 UI thread for seconds → Windows DWM flagged the window `(Not Responding)`.
- **Fix:** Moved both calls onto a background `std::thread::spawn`, returning `BgMessage::VaultPersistenceDone(q, p)` over an `std::sync::mpsc` channel, plus added `CREATE_NO_WINDOW` (`0x0800_0000`) to `reg query` and `netsh`. UI stays at 60 FPS with a loading spinner.

### Q14. War Story #2 — Explain the `v0.4.1` Hidden-Window Wake Deadlock! *(Strongest Senior-Level Answer!)*
- **Symptom:** Launching AegisRust from Windows login autostart (`--minimized`) or closing `X` to tray caused every future Desktop shortcut click to silently do nothing — app looked dead (`Responding=True` in Task Manager, `HWND` existed with `visible=False`, port `47321` listening).
- **Exact Root Cause (proved via live `EnumWindows` diagnostic):**
  1. In `eframe 0.31` / `winit 0.30` on Windows, setting `Visible(false)` / `SW_HIDE` causes Windows to stop sending `WM_PAINT`.
  2. So `eframe::App::update()` **never executes again** while hidden.
  3. Both the single-instance TCP wake handler (`127.0.0.1:47321`) and `tray.poll_action()` only drained inside `update()`. Relaunching the shortcut connected, wrote `"WAKE"`, exited immediately, and the message sat unread forever!
  4. Left-click / double-click `TrayIconEvent` wasn't wired at all (only `MenuEvent`).
- **Fix (`v0.4.1`, PR #32):**
  1. Added `poll_global_action()` handling both `MenuEvent` and `TrayIconEvent` (left-click & double-click).
  2. Moved tray polling onto a **dedicated 80 ms background thread** independent of `update()`.
  3. Added `force_show_app_window(ctx)` calling **Win32 `EnumWindows`** (matching own PID + title `"AegisRust PC Manager"`) → `ShowWindow(SW_SHOW)` + `ShowWindow(SW_RESTORE)` + `BringWindowToTop` + `SetForegroundWindow` + `ViewportCommand::Visible(true)/Minimized(false)/Focus` + `ctx.request_repaint()`.
  4. Invoked it directly from the TCP listener thread, tray thread, and `ActiveProcessGuard` — works **100% instantaneously even while hidden!**
  5. Added `TcpStream::connect_timeout` (`400ms`) + write timeout so a hung socket can never freeze a new launch.

### Q15. How did you build a single self-contained `.exe` installer without NSIS or WiX?
- Dedicated crate `crates/aegis-installer` (`AegisRust-Setup.exe`, `12.47 MB`) built with **`--features bundle`**.
- Uses Rust's `include_bytes!()` macro to embed `aegisrust.exe` (`5.54 MB`), `aegis-daemon.exe` (`1.60 MB`), `aegis-cli.exe` (`1.69 MB`), and `icon.ico` (`74 KB`) directly inside the installer binary.
- Writes files to user-chosen folder (`rfd::FileDialog`), stops any running old processes first (`taskkill`), copies itself as `Uninstall-AegisRust.exe`, writes **`HKLM`** (Admin) or **`HKCU`** (standard user) `Uninstall\AegisRust` registry keys (shows up in **Windows Installed Apps**!), creates Desktop & Start Menu `.lnk` shortcuts, and registers `--minimized` autostart.

### Q16. Why custom `egui::Painter` vector icons instead of PNGs or icon fonts?
- Earlier Unicode glyph `→` rendered as a missing tofu box `□` in `egui`'s default font.
- Hand-crafted `icons.rs` draws 20+ Fluent-style icons (Home, Shield, Storage pie, Apps grid, Toolbox, Wrench, Robot, Gear, Broom, Rocket, Gauge, ECG Health, Power, Sparkle AI) using vector primitives (`line_segment`, `circle_stroke`, `convex_polygon`).
- Zero external font files, zero missing glyphs, razor-sharp at any DPI, identical on Windows/Linux/macOS, tiny size.

### Q17. How is the Gemini AI Assistant built for low footprint, privacy, and offline resilience?
- Uses **`ureq 2.12` + `rustls`** (pure-Rust TLS, zero OpenSSL DLLs).
- User supplies their own Gemini API key (`config.json` or `GEMINI_API_KEY` env var).
- Injects compact live telemetry snapshot (OS, RAM %, disk usage, active/suspicious sockets, findings, startup count) + last 12 conversation turns.
- Distinguishes `NoApiKey`, `NoInternet` (DNS/connect failures — immediately surfaces a red banner), `ApiError`, and falls back to offline rule-based local telemetry checks when disconnected.

### Q18. How do you safely test an antivirus without host AV (Windows Defender) deleting your tests?
- Real bug hit during development: writing the EICAR test string directly to disk triggered Windows Defender (`Os { code: 225 }`)!
- **Fix:** Test EICAR signatures **in-memory** (`scan_preview_rules` + `std::io::Cursor` ZIP archive), while on-disk scan tests use a benign runtime-generated SHA-256 fixture.
- Plus synthetic unit tests for: zip-bomb caps, macro flagging (`vbaProject.bin`), Ed25519 signature pass/fail, `HashAllowlist`, IPC token auth, `PersistenceWatcher` diff, canary trip, and `AEGISQ02` chunked encrypt→restore→shred round-trip. (**32/32 tests passing** on Windows; **27/27** verified on Linux `v0.2.1`.)

---

## 5. "What Would You Change to Scale to 100,000 Users?" (Senior Production Answer)
1. **Kernel Enforcement:** Adopt **Microsoft WESP** (Windows 11) / signed Minifilter + **AMSI** + **ETW-TI** + **WFP**; **Linux `fanotify` + eBPF LSM + `nftables`**; **macOS Endpoint Security System Extension**.
2. **Code Signing & Trust:** EV Code Signing certificate (eliminates Windows SmartScreen) + Apple notarization + reproducible signed builds.
3. **Hardened Tamper Protection:** Windows Service (`SYSTEM`) + **Protected Process Light (PPL)** + Named Pipe ACLs + `SO_PEERCRED` + DPAPI/OS Keyring for Gemini API keys and vault master keys.
4. **Threat Intel Scale:** CDN-hosted, **Ed25519-signed incremental delta feeds** (Bloom filter prefix + LMDB lookup) + optional privacy-preserving k-anonymity cloud hash lookup.
5. **Cross-Platform CI:** Restore billing/self-hosted runners for all 6 matrix targets (`windows/linux/macos` × `x86_64/arm64`).
6. **Observability & Safety:** Signed telemetry opt-in, automated false-positive corpus CI (scanning top 10,000 benign signed Windows/dev binaries before every rule release!).

---

## 6. Rapid-Fire Numbers Sheet (Memorize Before the Interview!)
- **Workspace:** `12` Rust crates (`aegis-core`, `signatures`, `edr`, `quarantine`, `realtime`, `netguard`, `cleaner`, `daemon`, `cli`, `desktop`, `installer`, `tests`)
- **Latest Release:** **`v0.4.2`** (`main` @ `5e95d55`, `34` Issues/PRs cycle, sole branch `main`)
- **Binary Sizes:** `aegis-daemon.exe` = **`1.60 MB`** • `aegis-cli.exe` = **`1.69 MB`** • `aegisrust.exe` = **`5.54 MB`** • `AegisRust-Setup.exe` = **`12.47 MB`**
- **RAM Footprint:** Daemon idle **`~11.6 MB` RSS** (release) / `~28.4 MB` (debug) • GUI **`~76–120 MB` RSS** (zero Electron!)
- **Streaming Chunk Size:** **`64 KiB`** (both SHA-256 scanning & `AEGISQ02` AES-256-GCM quarantine)
- **Zip-Bomb Caps:** depth **`3`**, max entries **`128`**, max entry **`8 MiB`**, max ratio **`100:1`**
- **Entropy Threshold:** **`> 7.2` bits/byte** (combined with executable magic header)
- **Polling Intervals:** `ActiveProcessGuard` = **`3s`** • Tray pump = **`80ms`** • Persistence/Canary = **`15s`** • Alert auto-block = **`30s`**
- **Single-Instance Port:** `127.0.0.1:47321` (`400ms` connect timeout)
- **Tests:** **`32/32` passed** on Windows (`21` unit + `11` integration); **`27/27`** verified on Linux (`v0.2.1`)
