<div align="center">

<img src="assets/banner.jpg" alt="AegisRust PC Manager — Pure-Rust Antivirus, PC Boost & Active Blocker" width="100%" />

<br />
<br />

<img src="assets/icon.png" alt="AegisRust Shield Icon" width="84" />

# AegisRust PC Manager

**Pure-Rust desktop antivirus, Microsoft PC Manager-style boost dashboard, McAfee/Quick Heal-inspired active process blocker, behavioral EDR, outbound firewall guard, encrypted quarantine vault, deep cleaner, and Gemini AI security assistant.**

*Built with native `eframe`/`egui` — **zero ElectronJS, zero WebView, zero Node.js runtime.***

<br />

[![Release](https://img.shields.io/github/v/release/parthasdey2304/sentry-vision?color=6BD5FF&label=Release&logo=github&style=for-the-badge)](https://github.com/parthasdey2304/sentry-vision/releases/latest)
[![Rust](https://img.shields.io/badge/Rust-1.80%2B-000000?logo=rust&logoColor=white&style=for-the-badge)](https://www.rust-lang.org/)
[![Zero Electron](https://img.shields.io/badge/Electron-NONE-3DD68C?style=for-the-badge)](#architecture)
[![Crates](https://img.shields.io/badge/Workspace-12%20Crates-6BD5FF?style=for-the-badge)](#workspace-crates)
[![License](https://img.shields.io/badge/License-MIT%20%2F%20Apache--2.0-282E39?style=for-the-badge)](LICENSE)

<br />

<!-- Primary Download Buttons -->
<a href="https://github.com/parthasdey2304/sentry-vision/releases/download/v0.4.0/AegisRust-Setup-v0.4.0-windows-x86_64.exe">
  <img src="https://img.shields.io/badge/Install-Windows%20Setup%20(.exe)%20v0.4.0-6BD5FF?style=for-the-badge&logo=windows&logoColor=black" alt="Download Windows Installer" />
</a>
&nbsp;
<a href="https://github.com/parthasdey2304/sentry-vision/releases/download/v0.4.0/AegisRust-v0.4.0-windows-x86_64.exe">
  <img src="https://img.shields.io/badge/Portable-Windows%20(.exe)%20v0.4.0-3DD68C?style=for-the-badge&logo=windows&logoColor=black" alt="Download Portable Windows (.exe)" />
</a>
&nbsp;
<a href="https://github.com/parthasdey2304/sentry-vision/releases/download/v0.2.1/AegisRust-v0.2.1-linux-x86_64.deb">
  <img src="https://img.shields.io/badge/Linux-(.deb)%20v0.2.1-282E39?style=for-the-badge&logo=ubuntu&logoColor=white" alt="Download Linux (.deb)" />
</a>
&nbsp;
<a href="https://github.com/parthasdey2304/sentry-vision/releases/latest">
  <img src="https://img.shields.io/badge/macOS-(.dmg)%20Pending-282E39?style=for-the-badge&logo=apple&logoColor=white" alt="macOS Pending" />
</a>

<br />

<a href="#live-screenshots">
  <img src="https://img.shields.io/badge/Screenshots-Gallery-1B2028?style=flat-square&logo=image" alt="Screenshots" />
</a>
&nbsp;
<a href="#downloads-v040">
  <img src="https://img.shields.io/badge/SHA--256-Checksums-1B2028?style=flat-square&logo=checkmarx" alt="Checksums" />
</a>
&nbsp;
<a href="docs/AegisRust_Presentation.pptx">
  <img src="https://img.shields.io/badge/ESD%20Deck-PPTX%20(16%20Slides)-6BD5FF?style=flat-square" alt="PPTX Presentation" />
</a>
&nbsp;
<a href="docs/AegisRust_Presentation.html">
  <img src="https://img.shields.io/badge/ESD%20Deck-HTML%20Interactive-3DD68C?style=flat-square" alt="HTML Presentation" />
</a>
&nbsp;
<a href="CRITICAL_GAP_ANALYSIS.md">
  <img src="https://img.shields.io/badge/Honest%20Audit-Critical%20Gap%20Analysis-FF5A5F?style=flat-square" alt="Gap Analysis" />
</a>
&nbsp;
<a href="AGENTS.md">
  <img src="https://img.shields.io/badge/Workflow-AGENTS.md-282E39?style=flat-square&logo=git" alt="Workflow" />
</a>

</div>

---

## Highlights — What's New in `v0.4.0`

- **Microsoft PC Manager-Style Fluent Dark UI (`crates/aegis-desktop`):** Redesigned sleek dark-slate desktop layout (`#161B22` rail, `#1D222B` rounded sheet, `#6BD5FF` sky-blue accent) with **20+ custom resolution-independent vector icons** (`icons.rs` — zero font dependencies, zero missing glyphs).
- **Home Dashboard & One-Click PC Boost:** Live status ring card, **PC boost** with vertical pill progress bars (`Memory usage %` + `Temporary files`), centered sky-blue **`Boost`** button (cleans safe temp files & refreshes telemetry), 2×2 action tiles (**Health check**, **Process**, **Deep cleanup** via `sysinfo::Disks`, **Startup**), and featured **Gemini AI Assistant** card — all fitting above the fold at `520×760`.
- **Brand-New Custom AegisRust Shield Icon (`assets/icon.{png,ico}`):** 4×-supersampled faceted cyan→emerald shield with a white `A` crest — embedded directly into **`AegisRust-Setup.exe`**, **`aegisrust.exe`**, **`aegis-daemon.exe`** via `build.rs` + `windres`, plus the window title bar, taskbar, and dynamic system tray emblem (replacing the default `e` icon).
- **Standalone Windows `.exe` Installer (`AegisRust-Setup.exe`):** Self-contained **12.46 MB** GUI setup wizard (`crates/aegis-installer`) with **custom install folder picker (`Browse...`)**, **Admin elevation prompt**, **Windows Installed Apps registration** (`HKLM`/`HKCU`), Desktop & Start Menu shortcuts, boot/login autostart (`--minimized`), and working **`Uninstall-AegisRust.exe --uninstall`**.
- **McAfee / Quick Heal-Style Active Blocking (`blocker.rs`):**
  - **Native OS Toast Notifications (`notify-rust`):** Fires real desktop notifications for threats, blocks, quarantines, PC Boost, and Health Check completions (respects Gaming/Silent Mode).
  - **Immediate Process Freeze (`NtSuspendProcess` / `NtResumeProcess` on Windows, `SIGSTOP` / `SIGCONT` on Unix):** Offending non-system PIDs are paused instantly while an **`AlwaysOnTop`** warning modal lets you **Block & Kill**, **Quarantine**, **Allow Once & Resume**, or **Trust App** (auto-blocks after 30s).
  - **Active LOLBin & Ransomware Guard (`ActiveProcessGuard`):** Persistent cached `sysinfo::System` polling every `3s` detecting shadow-copy deletion (`vssadmin`, `wbadmin`, `bcdedit`), obfuscated/download PowerShell, `certutil`/`bitsadmin`/`mshta` droppers, and `reg add ...\Run` tampering.

---

## Live Screenshots

<table>
  <tr>
    <td width="33%" align="center">
      <img src="assets/screenshots/home.png" alt="AegisRust PC Manager Home Dashboard" width="100%" />
      <br /><sub><b>Home (`Ctrl+1`)</b><br/>PC Boost, live RAM/Temp bars, 2×2 tiles &amp; AI card</sub>
    </td>
    <td width="33%" align="center">
      <img src="assets/screenshots/protection.png" alt="Protection & Real-Time Shields" width="100%" />
      <br /><sub><b>Protection (`Ctrl+2`)</b><br/>Segmented Shields (Fluent toggles) &amp; Health Scan</sub>
    </td>
    <td width="33%" align="center">
      <img src="assets/screenshots/storage.png" alt="Storage & Deep Cleanup" width="100%" />
      <br /><sub><b>Storage (`Ctrl+3`)</b><br/>Live disk bar, Dry Run &amp; safe temp/cache cleanup</sub>
    </td>
  </tr>
  <tr>
    <td width="33%" align="center">
      <img src="assets/screenshots/apps.png" alt="Apps & Network Guard" width="100%" />
      <br /><sub><b>Apps (`Ctrl+4`)</b><br/>Active sockets/PIDs, Kill &amp; firewall Block</sub>
    </td>
    <td width="33%" align="center">
      <img src="assets/screenshots/ai.png" alt="AI Tools & Gemini Assistant" width="100%" />
      <br /><sub><b>AI Tools (`Ctrl+5`)</b><br/>Conversational Gemini AI w/ offline detection</sub>
    </td>
    <td width="33%" align="center">
      <img src="assets/screenshots/installer.png" alt="AegisRust Windows Setup Installer" width="100%" />
      <br /><sub><b>Setup Installer</b><br/>Custom folder picker &amp; system app registration</sub>
    </td>
  </tr>
  <tr>
    <td width="33%" align="center">
      <img src="assets/screenshots/restore.png" alt="Restore & Startup Manager" width="100%" />
      <br /><sub><b>Restore (`Ctrl+6`)</b><br/>AES-256-GCM vault &amp; startup snapshot</sub>
    </td>
    <td width="33%" align="center">
      <img src="assets/screenshots/agents.png" alt="Agents & Live Activity" width="100%" />
      <br /><sub><b>Agents (`Ctrl+7`)</b><br/>Filterable EDR / IDS / Blocker timeline</sub>
    </td>
    <td width="33%" align="center">
      <img src="assets/screenshots/settings.png" alt="Settings & Configuration" width="100%" />
      <br /><sub><b>Settings (`Ctrl+8`)</b><br/>Autostart, Silent Mode, sensitivity &amp; API key</sub>
    </td>
  </tr>
</table>

---

## Downloads (`v0.4.0`)

| Package | Target | Size | SHA-256 Checksum | Notes |
| --- | --- | :---: | --- | --- |
| [**`AegisRust-Setup-v0.4.0-windows-x86_64.exe`**](https://github.com/parthasdey2304/sentry-vision/releases/download/v0.4.0/AegisRust-Setup-v0.4.0-windows-x86_64.exe) | Windows `x86_64` (Installer) | `12.46 MB` | `06d8882f1290f4e93ad79f5c66c57c24a77af58f6c3e16182ccbe39f5d64c999` | **Recommended** — custom folder, Installed Apps, shortcuts & uninstaller |
| [**`AegisRust-v0.4.0-windows-x86_64.exe`**](https://github.com/parthasdey2304/sentry-vision/releases/download/v0.4.0/AegisRust-v0.4.0-windows-x86_64.exe) | Windows `x86_64` (Portable) | `5.54 MB` | `cdd9ded65a4ef83eb4d0c20e60df3f9998db4237467f99355de6aaf257571110` | Standalone desktop PC Manager (no install needed) |
| [**`AegisRust-daemon-v0.4.0-windows-x86_64.exe`**](https://github.com/parthasdey2304/sentry-vision/releases/download/v0.4.0/AegisRust-daemon-v0.4.0-windows-x86_64.exe) | Windows `x86_64` (Daemon) | `1.60 MB` | `6c351ba3ffdcf5afbfca18c87546b1ec2f36b361cb31f9100ede65b17511709f` | Headless IPC protection daemon |
| [**`AegisRust-cli-v0.4.0-windows-x86_64.exe`**](https://github.com/parthasdey2304/sentry-vision/releases/download/v0.4.0/AegisRust-cli-v0.4.0-windows-x86_64.exe) | Windows `x86_64` (CLI) | `1.69 MB` | `4e5e5d344bf6ab533c8be55cae894636393c094e5086e004b6bf815c5365345b` | Scriptable CLI (`--json` supported) |
| [**`AegisRust-v0.2.1-linux-x86_64.deb`**](https://github.com/parthasdey2304/sentry-vision/releases/download/v0.2.1/AegisRust-v0.2.1-linux-x86_64.deb) | Linux `x86_64` (Debian/Ubuntu) | `4.72 MB` | `4ce30364eaeea352f4e2dff967396afe3712973faf4215fc18cdf08fea05bf36` | Earlier `v0.2.1` build (`v0.4.0` `.deb` pending disk space / CI unlock) |
| `Windows ARM64` / `Linux ARM64` / `macOS .dmg` | Pending | — | — | CI configured in [`.github/workflows/build.yml`](.github/workflows/build.yml); blocked by GitHub Actions billing lock (no fake binaries) |

> **SmartScreen Notice:** Windows binaries are currently unsigned. On first launch, click *More info → Run anyway* if Microsoft Defender SmartScreen prompts.

---

## Navigation, Tray States & Shortcuts

| Shortcut | Tab | Purpose |
| :---: | --- | --- |
| `Ctrl+1` | **Home** | Status ring, PC boost, vertical RAM/Temp bars, 2×2 quick tiles & AI banner |
| `Ctrl+2` | **Protection** | Segmented **Real-Time Shields** (Fluent pill toggles) + **Health Scan** |
| `Ctrl+3` | **Storage** | Live disk usage bar, safe **Dry Run**, **Analyze**, & **Deep Cleanup** |
| `Ctrl+4` | **Apps** | Live TCP/UDP sockets, PIDs, suspicious filter, **Kill** & firewall **Block** |
| `Ctrl+5` | **AI Tools** | Conversational **Google Gemini AI** assistant (`gemini-2.5-flash`) + offline checks |
| `Ctrl+6` | **Restore** | Streaming **AES-256-GCM** quarantine vault (Restore/Shred) & startup monitor |
| `Ctrl+7` | **Agents** | Severity-filtered EDR, IDS, canary & Active Blocker event timeline |
| `Ctrl+8` | **Settings** | Autostart on boot, Silent Mode, sensitivity, trusted/blocked apps & Gemini key |
| `Ctrl+9` | **Feedback** | Live app RSS, system RAM, sockets, signatures & copyable diagnostics snapshot |
| `Esc` | — | Dismiss non-critical confirmation dialogs |

**CLI Flags:** `--minimized` (launch silently to system tray) • `--start-tab <home|shields|scanner|storage|apps|ai|restore|agents|settings|feedback>`

**System Tray Emblem:** Displays the new custom shield icon with a dynamic corner dot:
- Clean shield → **Protected** • 🔵 Cyan dot → **Scanning / Boosting** • 🟡 Amber dot → **Paused / Warning** • 🔴 Red dot → **Threat Active / Blocked**

---

## Architecture

```mermaid
flowchart LR
    INST["AegisRust-Setup.exe<br/>(Custom Dir, Shortcuts, Uninstall)"] --> GUI["aegisrust.exe<br/>(PC Manager Fluent UI + Icons)"]
    TRAY["System Tray<br/>(4 Dynamic Status Dots)"] --> GUI
    GUI --> BLK["blocker.rs<br/>(ActiveProcessGuard, Suspend/Resume, OS Toasts)"]
    GUI --> GEM["gemini.rs<br/>(Google Gemini HTTPS + Offline Notice)"]
    GUI --> SIG["aegis-signatures<br/>(MmapHashDb, ZIP/Office, Updater)"]
    GUI --> EDR["aegis-edr<br/>(Canaries, Persistence Diff, Trees)"]
    GUI --> QRT["aegis-quarantine<br/>(Streaming AES-256-GCM AEGISQ02)"]
    GUI --> RT["aegis-realtime<br/>(Downloads/Desktop/Startup + MOTW)"]
    GUI --> NET["aegis-netguard<br/>(Ports, Firewall, Sniffers)"]
    GUI --> CLN["aegis-cleaner<br/>(Safe Temp & Browser Caches)"]
    DMN["aegis-daemon.exe<br/>(Token-Auth IPC)"] --> CORE["aegis-core<br/>(Config, Startup, IPC, SHA-256)"]
    CLI["aegis-cli.exe<br/>(--json)"] --> SIG
    SIG --> CORE
    EDR --> CORE
    QRT --> CORE
    RT --> SIG
    NET --> CORE
    CLN --> CORE
```

---

## Workspace Crates

| Crate | Role |
| --- | --- |
| [`crates/aegis-core`](crates/aegis-core) | Shared types, persistent `AegisConfig`, autostart/systemd helpers (`startup.rs`), token-auth IPC + `SecurityAlertEvent`, 64 KiB streaming SHA-256 & entropy |
| [`crates/aegis-signatures`](crates/aegis-signatures) | Zero-heap `memmap2` sorted SHA-256 DB, bounded ZIP/Office archive scanner (`vbaProject.bin` + zip-bomb limits), `import_sha256_feed()`, `HashAllowlist`, Ed25519 verifier |
| [`crates/aegis-edr`](crates/aegis-edr) | `PersistenceWatcher`, decoy ransomware canaries, `RansomwareBurstDetector`, parent-child suspicious spawn detection, Unix `SIGSTOP` suspend |
| [`crates/aegis-quarantine`](crates/aegis-quarantine) | Chunked 64 KiB streaming AES-256-GCM vault (`AEGISQ02`, v1-compatible), restore, and zero-overwrite shred |
| [`crates/aegis-realtime`](crates/aegis-realtime) | `notify` watcher on `Downloads`/`Desktop`/`Startup`, Windows Mark-of-the-Web check, Linux `fanotify` capability check |
| [`crates/aegis-netguard`](crates/aegis-netguard) | `netstat2` + `sysinfo` TCP/UDP sockets with `exe_path`, OS firewall `block_app_outbound`/`unblock_app_outbound`, sniffer / `IFF_PROMISC`, Registry Run keys |
| [`crates/aegis-cleaner`](crates/aegis-cleaner) | Dry-run & delete cleaner for user/system temp, crash dumps, Chrome/Edge/Brave/Firefox caches, Windows Update cache, Linux Trash |
| [`crates/aegis-daemon`](crates/aegis-daemon) | Headless background IPC daemon with embedded Windows icon (`build.rs`) |
| [`crates/aegis-cli`](crates/aegis-cli) | CLI tool (`scan`, `watch`, `ports`, `sniffers`, `kill`, `persistence`, `clean`, `quarantine`, `status`) with `--json` |
| [`crates/aegis-desktop`](crates/aegis-desktop) | Microsoft PC Manager-style native GUI, Fluent vector icons (`icons.rs`), active blocker + OS toasts (`blocker.rs`), dynamic tray (`tray.rs`), Gemini AI (`gemini.rs`), embedded PE/viewport icon |
| [`crates/aegis-installer`](crates/aegis-installer) | Self-contained Windows GUI setup wizard (`AegisRust-Setup.exe` with `--features bundle`) + `--uninstall` mode |
| [`crates/aegis-tests`](crates/aegis-tests) | Automated integration & false-positive test suite (EICAR-in-ZIP, macros, zip-bomb guard, feed import, allowlist, Ed25519, IPC auth, startup, persistence diff, EDR/quarantine) |

---

## Build From Source

```powershell
# 1. Clone the repository
git clone https://github.com/parthasdey2304/sentry-vision.git
cd sentry-vision

# 2. Build daemon, CLI, and PC Manager desktop app
# (On Windows without MSVC link.exe, add +stable-x86_64-pc-windows-gnu)
cargo build --release -p aegis-daemon -p aegis-cli -p aegis-desktop

# 3. Build the self-contained Windows Setup installer (embeds the 3 binaries above)
cargo build --release -p aegis-installer --features bundle

# 4. Run the installer or launch portable directly
.\target\release\AegisRust-Setup.exe
.\target\release\aegisrust.exe              # or --minimized for silent tray launch
```

---

## Permissions & Honest Limitations

| Feature | Standard User | Admin / `root` |
| --- | :---: | :---: |
| File scanning, ZIP/macro inspection, Quarantine, Deep Cleanup (user temp/caches), Persistence snapshot, AI Assistant | ✅ | — |
| `Program Files` install & `HKLM` Installed Apps registration | — | **Administrator** |
| Suspending/killing elevated processes, `netsh advfirewall` outbound `BLOCK`, Windows Update cache cleanup | — | **Administrator** |
| Linux `fanotify` pre-exec blocking / `nftables` & macOS `pf` / Endpoint Security | — | **`root` / OS Entitlements** |

AegisRust is a **user-mode security suite**, not yet a signed kernel-driver replacement for Windows Defender. See [**`CRITICAL_GAP_ANALYSIS.md`**](CRITICAL_GAP_ANALYSIS.md) for the full audit of remaining gaps (Windows Minifilter / ESP / AMSI / ETW / WFP, Linux eBPF LSM, macOS Endpoint Security, code signing, scheduled live threat-feed sync, and pending ARM64/macOS CI targets).

---

## ESD Project Presentation

- PowerPoint Deck (16 Slides): [`docs/AegisRust_Presentation.pptx`](docs/AegisRust_Presentation.pptx) — includes **Problem Definition**, **System Description**, **System Design**, **Feasibility Study**, **SWOT Analysis**, feature deep-dives & live demo plan.
- Interactive HTML Deck (16 Slides): [`docs/AegisRust_Presentation.html`](docs/AegisRust_Presentation.html)

---

<div align="center">

<img src="assets/icon.png" alt="AegisRust Shield" width="52" />

<br />

<sub>Built with Rust &amp; <code>eframe</code>/<code>egui</code> • MIT OR Apache-2.0 • Follow <a href="AGENTS.md">AGENTS.md</a> when contributing</sub>

</div>
