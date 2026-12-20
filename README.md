<div align="center">

<img src="assets/banner.jpg" alt="AegisRust — Ultra-Low-RAM Rust Security Suite" width="100%" />

<br />

[![Release](https://img.shields.io/github/v/release/parthasdey2304/sentry-vision?color=FFD60A&label=Release&logo=github&style=for-the-badge)](https://github.com/parthasdey2304/sentry-vision/releases/latest)
[![Rust](https://img.shields.io/badge/Rust-1.80%2B-000000?logo=rust&logoColor=white&style=for-the-badge)](https://www.rust-lang.org/)
[![Zero Electron](https://img.shields.io/badge/Electron-NONE-00E676?style=for-the-badge)](#architecture)
[![Tests](https://img.shields.io/badge/Tests-32%2F32_Passed-00E676?logo=checkmarx&logoColor=black&style=for-the-badge)](#verification)
[![License](https://img.shields.io/badge/License-MIT%20%2F%20Apache--2.0-2E3440?style=for-the-badge)](LICENSE)

<br />

**Always-on, ultra-low-RAM cross-platform Rust antivirus, behavioral EDR, outbound firewall guard, encrypted quarantine vault, system cleaner, and Gemini AI security assistant.**  
Pure native desktop app (`eframe`/`egui`) — **zero ElectronJS, zero WebView, zero Node.js runtime.**

<br />

<!-- Primary Action Buttons -->
<a href="https://github.com/parthasdey2304/sentry-vision/releases/download/v0.3.0/AegisRust-v0.3.0-windows-x86_64.exe">
  <img src="https://img.shields.io/badge/Download-Windows%20(.exe)%20v0.3.0-FFD60A?style=for-the-badge&logo=windows&logoColor=black" alt="Download Windows (.exe)" />
</a>
&nbsp;
<a href="https://github.com/parthasdey2304/sentry-vision/releases/download/v0.2.1/AegisRust-v0.2.1-linux-x86_64.deb">
  <img src="https://img.shields.io/badge/Download-Linux%20(.deb)%20v0.2.1-00E676?style=for-the-badge&logo=ubuntu&logoColor=black" alt="Download Linux (.deb)" />
</a>
&nbsp;
<a href="https://github.com/parthasdey2304/sentry-vision/releases/latest">
  <img src="https://img.shields.io/badge/macOS-(.dmg)%20Pending-2E3440?style=for-the-badge&logo=apple&logoColor=white" alt="macOS (.dmg) Pending" />
</a>

<br />

<a href="#live-screenshots">
  <img src="https://img.shields.io/badge/Screenshots-Gallery-1B2028?style=flat-square&logo=image" alt="Screenshots" />
</a>
&nbsp;
<a href="https://github.com/parthasdey2304/sentry-vision/releases">
  <img src="https://img.shields.io/badge/All%20Releases-View%20Notes-1B2028?style=flat-square&logo=github" alt="All Releases" />
</a>
&nbsp;
<a href="CRITICAL_GAP_ANALYSIS.md">
  <img src="https://img.shields.io/badge/Honest%20Audit-Critical%20Gap%20Analysis-FF3B30?style=flat-square&logo=readme&logoColor=white" alt="Gap Analysis" />
</a>
&nbsp;
<a href="https://github.com/parthasdey2304/sentry-vision/issues/new">
  <img src="https://img.shields.io/badge/Found%20a%20Bug%3F-Open%20Issue-FFD60A?style=flat-square&logo=github&logoColor=black" alt="Open Issue" />
</a>
&nbsp;
<a href="AGENTS.md">
  <img src="https://img.shields.io/badge/Workflow-AGENTS.md-2E3440?style=flat-square&logo=git" alt="Workflow" />
</a>

</div>

---

## Live Screenshots (`v0.3.0`)

<p align="center">
  <img src="assets/screenshots/overview.png" alt="AegisRust Overview & Active Shield" width="100%" />
  <br /><sub><b>Overview (`Ctrl+1`)</b> — Real-time shield status, RAM footprint, live socket count, quick actions & recent IDS activity</sub>
</p>

<table>
  <tr>
    <td width="50%" align="center">
      <img src="assets/screenshots/shields.png" alt="Real-Time Protection Shields" width="100%" />
      <br /><sub><b>Real-Time Shields (`Ctrl+3`)</b> — Downloads, Persistence, EDR, Canary, Network & Privacy</sub>
    </td>
    <td width="50%" align="center">
      <img src="assets/screenshots/ports.png" alt="Network Guard & Outbound Firewall" width="100%" />
      <br /><sub><b>Network Guard (`Ctrl+4`)</b> — Live TCP/UDP sockets, PIDs, <code>KILL</code> & OS firewall <code>BLOCK</code></sub>
    </td>
  </tr>
  <tr>
    <td width="50%" align="center">
      <img src="assets/screenshots/activity.png" alt="Live Activity & Security Alerts" width="100%" />
      <br /><sub><b>Activity &amp; Alerts (`Ctrl+5`)</b> — Severity-filtered timeline (All / Critical / High / Medium / Info)</sub>
    </td>
    <td width="50%" align="center">
      <img src="assets/screenshots/settings.png" alt="Settings & Gemini AI Assistant" width="100%" />
      <br /><sub><b>Settings &amp; AI (`Ctrl+8`)</b> — Autostart, Silent Mode, Sensitivity, Trusted Apps &amp; Gemini AI</sub>
    </td>
  </tr>
</table>

---

## Downloads (`v0.3.0`)

| Operating System & CPU | Package | Extension | Size | Status | Install / Run |
| --- | --- | :---: | :---: | :---: | --- |
| **Windows `x86_64` (Intel/AMD)** | [`AegisRust-v0.3.0-windows-x86_64.exe`](https://github.com/parthasdey2304/sentry-vision/releases/download/v0.3.0/AegisRust-v0.3.0-windows-x86_64.exe) | `.exe` | `5.38 MB` | ![Verified](https://img.shields.io/badge/Live-00E676?style=flat-square) | Double-click to run (unsigned — click *More info → Run anyway* if SmartScreen prompts) |
| **Windows `ARM64`** | `AegisRust-v0.3.0-windows-arm64.exe` | `.exe` | — | ![Pending](https://img.shields.io/badge/Pending-FFD60A?style=flat-square) | CI configured in [`.github/workflows/build.yml`](.github/workflows/build.yml) (blocked by GitHub Actions billing lock) |
| **Linux `x86_64` (Debian/Ubuntu)** | [`AegisRust-v0.2.1-linux-x86_64.deb`](https://github.com/parthasdey2304/sentry-vision/releases/download/v0.2.1/AegisRust-v0.2.1-linux-x86_64.deb) | `.deb` | `4.72 MB` | ![v0.2.1 Live](https://img.shields.io/badge/v0.2.1%20Live-00E676?style=flat-square) | `sudo dpkg -i AegisRust-v0.2.1-linux-x86_64.deb` (`v0.3.0` `.deb` pending disk space on build host / CI) |
| **Linux `ARM64` (Debian/Ubuntu)** | `AegisRust-v0.3.0-linux-arm64.deb` | `.deb` | — | ![Pending](https://img.shields.io/badge/Pending-FFD60A?style=flat-square) | CI configured on `ubuntu-24.04-arm` (blocked by GitHub Actions billing lock) |
| **macOS `ARM64` (Apple Silicon)** | `AegisRust-v0.3.0-macos-arm64.dmg` | `.dmg` | — | ![Pending](https://img.shields.io/badge/Pending-FFD60A?style=flat-square) | Requires macOS SDKs + `hdiutil`; CI configured (no fake `.dmg` attached) |
| **macOS `x86_64` (Intel)** | `AegisRust-v0.3.0-macos-x86_64.dmg` | `.dmg` | — | ![Pending](https://img.shields.io/badge/Pending-FFD60A?style=flat-square) | Requires macOS SDKs + `hdiutil`; CI configured (no fake `.dmg` attached) |

> **SHA-256 Checksums:**
> - Windows `v0.3.0` `.exe`: `3786a40224ac376f8915f9c8a284cc03a641396a3776df5c9c2ecbae0bb3a502`
> - Linux `v0.2.1` `.deb`: `4ce30364eaeea352f4e2dff967396afe3712973faf4215fc18cdf08fea05bf36`

---

## What's New in `v0.3.0`

- **Dynamic System Tray Icon (`tray.rs`):** 4 live status colors + full context menu (*Open Dashboard*, *Scan Downloads*, *Pause Shield 15m*, *Gaming/Silent Mode*, *Quit AegisRust*)
- **Close-to-Tray & Single-Instance Guard:** Clicking `X` hides to the tray while keeping protection active; launching `aegisrust.exe` again wakes & focuses the existing window
- **Auto-Start on Boot (`startup.rs`):** Cross-platform login autostart (Windows `HKCU\...\Run`, Linux `~/.config/autostart/aegisrust.desktop`, macOS `LaunchAgents` plist) + `--minimized` silent tray launch + `systemd` user unit generator + `ensure_daemon_running()`
- **Interactive Security Alert Pop-Up Modals:** Always-on-top warning dialog for HIGH/CRITICAL alerts with a **30-second countdown timer** (auto-blocks on expiry) and 4 actions: **[Block & Kill]**, **[Quarantine]**, **[Allow Once]**, **[Trust App]**
- **Persistence & Canary Watchers (`aegis-edr`):** Diff-monitors `hosts` file SHA-256, startup directories, and shell profiles + deploys decoy ransomware canary files in `Documents`/`Desktop`
- **Real Outbound Firewall Blocking (`aegis-netguard`):** Resolves `exe_path` on active sockets and enforces OS firewall rules (`netsh advfirewall` on Windows; root/`CAP_NET_ADMIN` notice on Linux/macOS)
- **Hot-Folder Mark-of-the-Web & `fanotify` Check (`aegis-realtime`):** Watches `Downloads`, `Desktop`, and `Startup`; detects Windows `:Zone.Identifier` ADS and checks Linux `CAP_SYS_ADMIN` `fanotify` capability
- **Bidirectional Alert/Decision IPC (`aegis-daemon`):** Adds `PollAlerts`, `SubmitDecision`, `BlockApp`, and `UnblockApp` commands protected by constant-time token auth

---

## System Tray States & Keyboard Shortcuts

| Tray Badge | Meaning |
| :---: | --- |
| 🟢 **Green** | Protected — real-time shields active |
| 🔵 **Blue** | Scanning — on-demand scan in progress |
| 🟡 **Amber** | Warning — shield paused (15m) or disabled |
| 🔴 **Red** | Threat Active — active alert or flagged finding |

| Shortcut | Action |
| :---: | --- |
| `Ctrl+1` – `Ctrl+8` | Switch across `Overview`, `Scanner`, `Real-Time Shields`, `Network Guard`, `Activity & Alerts`, `Quarantine`, `System Cleaner`, `Settings & AI` |
| `Esc` | Dismiss non-critical confirmation dialogs |
| `--minimized` | Launch silently in the system tray |
| `--start-tab <name>` | Open directly to a tab (`overview`, `scanner`, `shields`, `ports`, `activity`, `vault`, `cleaner`, `settings`) |

---

## Core Features

<table>
  <tr>
    <td width="50%" valign="top">
      <h3>🛡️ Real-Time Endpoint Shields</h3>
      <ul>
        <li>Watches <code>Downloads</code>, <code>Desktop</code> &amp; <code>Startup</code> (<code>ReadDirectoryChangesW</code> / <code>inotify</code> / <code>FSEvents</code>)</li>
        <li>Windows Mark-of-the-Web (<code>:Zone.Identifier</code>) + Linux <code>fanotify</code> capability check</li>
        <li><code>PersistenceWatcher</code> diffing <code>hosts</code>, startup folders, Run keys &amp; shell profiles</li>
        <li>Decoy ransomware canaries + parent-child process tree alerts (<code>aegis-edr</code>)</li>
      </ul>
    </td>
    <td width="50%" valign="top">
      <h3>🔎 Streaming & Archive Scanner</h3>
      <ul>
        <li>Fixed 64 KiB streaming SHA-256 + Shannon entropy + magic header detection</li>
        <li>Bounded ZIP/Office scanner (<code>.zip</code>, <code>.docx</code>, <code>.xlsm</code>, <code>.pptm</code>, <code>.jar</code>, <code>.apk</code>)</li>
        <li>Zip-bomb protection (depth 3, 128 entries, 8 MiB/entry, 100:1 ratio cap)</li>
        <li><code>vbaProject.bin</code> macro flagging + feed importer + Ed25519 verifier + allowlist</li>
      </ul>
    </td>
  </tr>
  <tr>
    <td width="50%" valign="top">
      <h3>🌐 Network Guard &amp; Firewall</h3>
      <ul>
        <li>Live TCP/UDP sockets mapped to PIDs, process names &amp; executable paths</li>
        <li>Reverse-shell port &amp; LOLBin command-line indicator checks</li>
        <li>Confirmation-gated <strong>KILL</strong> + OS firewall outbound <strong>BLOCK</strong></li>
        <li>Ring-buffer port-scan velocity detector (<code>PortScanDetector</code>)</li>
      </ul>
    </td>
    <td width="50%" valign="top">
      <h3>🔒 Vault, Cleaner &amp; Gemini AI</h3>
      <ul>
        <li>Chunked 64 KiB streaming <strong>AES-256-GCM</strong> quarantine (<code>AEGISQ02</code>)</li>
        <li>Safe dry-run cleaner (Temp, Crash Dumps, Chrome/Edge/Brave/Firefox caches, Windows Update cache, Linux Trash)</li>
        <li>Conversational <strong>Google Gemini AI</strong> (<code>gemini-2.5-flash</code>, pure-Rust <code>ureq</code>+<code>rustls</code>)</li>
        <li>Explicit offline/no-internet detection + local rule-based quick checks</li>
      </ul>
    </td>
  </tr>
</table>

---

## Architecture

```mermaid
flowchart LR
    TRAY["System Tray<br/>(4 Dynamic States)"] --> GUI["aegis-desktop<br/>(Pure Rust eframe/egui)"]
    GUI --> GEM["gemini.rs<br/>(Google Gemini HTTPS)"]
    GUI --> POP["Alert Pop-Up Modal<br/>(30s Auto-Block)"]
    GUI --> SIG["aegis-signatures<br/>(MmapHashDb, ZIP, Updater)"]
    GUI --> EDR["aegis-edr<br/>(Canaries, Persistence, Trees)"]
    GUI --> QRT["aegis-quarantine<br/>(Streaming AES-256-GCM)"]
    GUI --> RT["aegis-realtime<br/>(Hot-Folders + MOTW)"]
    GUI --> NET["aegis-netguard<br/>(Ports, Firewall, Sniffers)"]
    GUI --> CLN["aegis-cleaner<br/>(Safe Temp & Caches)"]
    DMN["aegis-daemon<br/>(Token-Auth IPC)"] --> CORE["aegis-core<br/>(Config, Startup, IPC, SHA-256)"]
    CLI["aegis-cli<br/>(aegis --json)"] --> SIG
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
| [`crates/aegis-signatures`](crates/aegis-signatures) | Zero-heap `memmap2` sorted SHA-256 DB, bounded ZIP/Office archive scanner, `import_sha256_feed()`, `HashAllowlist`, Ed25519 verifier, optional `lmdb` (`heed`) & `yara` (`yara-x`) |
| [`crates/aegis-edr`](crates/aegis-edr) | `PersistenceWatcher`, canary file integrity, `RansomwareBurstDetector`, parent-child suspicious spawn correlation, Unix `SIGSTOP` suspend |
| [`crates/aegis-quarantine`](crates/aegis-quarantine) | Chunked 64 KiB streaming AES-256-GCM vault (`AEGISQ02`, v1-compatible), restore, and zero-overwrite shred |
| [`crates/aegis-realtime`](crates/aegis-realtime) | `notify` watcher on `Downloads`/`Desktop`/`Startup`, Mark-of-the-Web check, Linux `fanotify` capability check, OS toast notifications |
| [`crates/aegis-netguard`](crates/aegis-netguard) | `netstat2` + `sysinfo` TCP/UDP sockets with `exe_path`, OS firewall `block_app_outbound`/`unblock_app_outbound`, sniffer / `IFF_PROMISC`, Registry Run keys |
| [`crates/aegis-cleaner`](crates/aegis-cleaner) | Dry-run & delete cleaner for temp files, crash dumps, Chrome/Edge/Brave/Firefox caches, Windows Update cache, Linux Trash |
| [`crates/aegis-daemon`](crates/aegis-daemon) | Headless background IPC daemon (`PollAlerts`, `SubmitDecision`, `BlockApp`, `UnblockApp`, token-authenticated; ~28.4 MB RSS idle in debug) |
| [`crates/aegis-cli`](crates/aegis-cli) | CLI tool (`scan`, `watch`, `ports`, `sniffers`, `kill`, `persistence`, `clean`, `quarantine`, `status`) with `--json` |
| [`crates/aegis-desktop`](crates/aegis-desktop) | Standalone pure-Rust 8-tab native GUI with dynamic tray, close-to-tray, single-instance guard, pop-up modals & Gemini AI |
| [`crates/aegis-tests`](crates/aegis-tests) | 11 automated integration & false-positive tests (EICAR-in-ZIP, macros, zip-bomb guard, feed import, allowlist, Ed25519, IPC auth, startup files, persistence diff, EDR/quarantine) |

---

## Permissions & Quick Start

| Feature | Unprivileged User | Admin / `root` Required |
| --- | :---: | :---: |
| File scanning, ZIP/macro inspection, Quarantine, Cleaner (user temp/caches), Persistence snapshot, AI Assistant | ✅ | — |
| Windows Firewall outbound `BLOCK` (`netsh advfirewall`) & Windows Update cache cleanup | — | **Administrator** |
| Linux `fanotify` pre-execution blocking & `nftables`/`iptables` blocking | — | **`root` / `CAP_SYS_ADMIN` / `CAP_NET_ADMIN`** |
| macOS `pf` firewall rules & Endpoint Security System Extensions | — | **`root` / Apple Entitlements** |

```powershell
# 1. Clone the repository
git clone https://github.com/parthasdey2304/sentry-vision.git
cd sentry-vision

# 2. Run all unit & integration tests (32/32)
# (On Windows without MSVC link.exe, pass +stable-x86_64-pc-windows-gnu)
cargo test --workspace --exclude aegis-desktop

# 3. Build standalone release binaries (GUI + CLI + Daemon)
cargo build --release -p aegis-desktop -p aegis-cli -p aegis-daemon

# 4. Run the CLI or launch the native desktop app
.\target\release\aegis-cli.exe status
.\target\release\aegisrust.exe              # or --minimized for silent tray launch
```

---

## Verification

| Platform | Test Suite | Release Binaries | Notes |
| --- | --- | --- | --- |
| **Windows `x86_64`** (`stable-x86_64-pc-windows-gnu`) | **32/32 passed** (21 unit + 11 integration) | `aegisrust.exe` (`5.38 MB`), `aegis-cli.exe`, `aegis-daemon.exe` | **0 errors, 0 warnings**; 5 live `v0.3.0` tab screenshots verified (`~130.9 MB` RAM RSS; daemon ~28.4 MB debug) |
| **Linux `x86_64`** (WSL `Ubuntu-24.04`) | **27/27 passed** (`v0.2.1` verified) | `AegisRust-v0.2.1-linux-x86_64.deb` (`4.72 MB`) | `v0.3.0` `.deb` pending build-host disk space on `C:` (or CI billing unlock) |

---

## Honest Limitations

AegisRust is actively evolving as a **user-mode security suite**, not yet a kernel-driver replacement for Windows Defender. See [**`CRITICAL_GAP_ANALYSIS.md`**](CRITICAL_GAP_ANALYSIS.md) for remaining OS/kernel gaps (Windows Minifilter / ESP / AMSI / ETW / WFP, Linux `fanotify` / eBPF LSM / `nftables`, macOS Endpoint Security, OS keyring/DPAPI key protection, scheduled live threat-feed updates, code signing, and the pending ARM64/macOS CI targets).

---

<div align="center">

<img src="assets/icon.png" alt="AegisRust Shield" width="56" />

<br />

<sub>Built with Rust &amp; <code>eframe</code>/<code>egui</code> • Licensed under MIT OR Apache-2.0 • Follow <a href="AGENTS.md">AGENTS.md</a> when contributing</sub>

</div>
