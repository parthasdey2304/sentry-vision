<div align="center">

<img src="assets/banner.jpg" alt="AegisRust — Ultra-Low-RAM Rust Security Suite" width="100%" />

<br />

[![Release](https://img.shields.io/github/v/release/parthasdey2304/sentry-vision?color=FFD60A&label=Release&logo=github&style=for-the-badge)](https://github.com/parthasdey2304/sentry-vision/releases/latest)
[![Rust](https://img.shields.io/badge/Rust-1.80%2B-000000?logo=rust&logoColor=white&style=for-the-badge)](https://www.rust-lang.org/)
[![Zero Electron](https://img.shields.io/badge/Electron-NONE-00E676?style=for-the-badge)](#architecture)
[![Tests](https://img.shields.io/badge/Tests-32%2F32_Passed-00E676?logo=checkmarx&logoColor=black&style=for-the-badge)](#verification)
[![License](https://img.shields.io/badge/License-MIT%20%2F%20Apache--2.0-2E3440?style=for-the-badge)](LICENSE)

<br />

**Ultra-low-RAM, cross-platform Rust antivirus, behavioral EDR, port guard, encrypted quarantine vault, and system cleaner.**  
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

## Downloads (`v0.3.0`)

| Operating System & CPU | Package | Extension | Size | Status | Install / Run |
| --- | --- | :---: | :---: | :---: | --- |
| **Windows `x86_64` (Intel/AMD)** | [`AegisRust-v0.3.0-windows-x86_64.exe`](https://github.com/parthasdey2304/sentry-vision/releases/download/v0.3.0/AegisRust-v0.3.0-windows-x86_64.exe) | `.exe` | `5.38 MB` | ![Verified](https://img.shields.io/badge/Live-00E676?style=flat-square) | Double-click to run (unsigned — click *More info → Run anyway* if SmartScreen prompts) |
| **Windows `ARM64`** | `AegisRust-v0.3.0-windows-arm64.exe` | `.exe` | — | ![Pending](https://img.shields.io/badge/Pending-FFD60A?style=flat-square) | CI configured in [`.github/workflows/build.yml`](.github/workflows/build.yml) (blocked by GitHub Actions billing lock) |
| **Linux `x86_64` (Debian/Ubuntu)** | [`AegisRust-v0.2.1-linux-x86_64.deb`](https://github.com/parthasdey2304/sentry-vision/releases/download/v0.2.1/AegisRust-v0.2.1-linux-x86_64.deb) | `.deb` | `4.72 MB` | ![v0.2.1 Live](https://img.shields.io/badge/v0.2.1%20Live-00E676?style=flat-square) | `sudo dpkg -i AegisRust-v0.2.1-linux-x86_64.deb` (`v0.3.0` `.deb` pending disk space on build machine / CI) |
| **Linux `ARM64` (Debian/Ubuntu)** | `AegisRust-v0.3.0-linux-arm64.deb` | `.deb` | — | ![Pending](https://img.shields.io/badge/Pending-FFD60A?style=flat-square) | CI configured on `ubuntu-24.04-arm` (blocked by GitHub Actions billing lock) |
| **macOS `ARM64` (Apple Silicon)** | `AegisRust-v0.3.0-macos-arm64.dmg` | `.dmg` | — | ![Pending](https://img.shields.io/badge/Pending-FFD60A?style=flat-square) | Requires macOS SDKs + `hdiutil`; CI configured (no fake `.dmg` attached) |
| **macOS `x86_64` (Intel)** | `AegisRust-v0.3.0-macos-x86_64.dmg` | `.dmg` | — | ![Pending](https://img.shields.io/badge/Pending-FFD60A?style=flat-square) | Requires macOS SDKs + `hdiutil`; CI configured (no fake `.dmg` attached) |

> **SHA-256 Checksums:**
> - Windows `v0.3.0` `.exe`: `3786a40224ac376f8915f9c8a284cc03a641396a3776df5c9c2ecbae0bb3a502`
> - Linux `v0.2.1` `.deb`: `4ce30364eaeea352f4e2dff967396afe3712973faf4215fc18cdf08fea05bf36`

---

## Core Features

<table>
  <tr>
    <td width="50%" valign="top">
      <h3>🛡️ Overview & Realtime IDS</h3>
      <ul>
        <li>OS-native watcher on <code>~/Downloads</code> (<code>ReadDirectoryChangesW</code> / <code>inotify</code> / <code>FSEvents</code>)</li>
        <li>Live packet-sniffer check &amp; suspicious parent-child process tree alerts (<code>aegis-edr</code>)</li>
        <li>Persistent shield toggles saved atomically to <code>config.json</code></li>
        <li>Live RAM RSS telemetry (~28.4 MB idle headless daemon)</li>
      </ul>
    </td>
    <td width="50%" valign="top">
      <h3>🔎 Live & Archive Scanner</h3>
      <ul>
        <li>Fixed 64 KiB streaming SHA-256 + Shannon entropy + magic header detection</li>
        <li>Bounded ZIP/Office container scanning (<code>.zip</code>, <code>.docx</code>, <code>.xlsm</code>, <code>.pptm</code>, <code>.jar</code>, <code>.apk</code>)</li>
        <li>Zip-bomb protection (depth 3, 128 entries, 8 MiB/entry, 100:1 ratio cap)</li>
        <li>Embedded <code>vbaProject.bin</code> macro flagging &amp; one-click Quarantine</li>
      </ul>
    </td>
  </tr>
  <tr>
    <td width="50%" valign="top">
      <h3>🌐 Port & Intrusion Guard</h3>
      <ul>
        <li>Live TCP/UDP sockets mapped to owning PIDs &amp; process names</li>
        <li>Reverse-shell port &amp; LOLBin command-line indicator checks</li>
        <li>Ring-buffer port-scan velocity detector (<code>PortScanDetector</code>)</li>
        <li>Filterable table with confirmation-gated <strong>KILL PID</strong></li>
      </ul>
    </td>
    <td width="50%" valign="top">
      <h3>🧹 System & Cache Cleaner</h3>
      <ul>
        <li>Safe dry-run preview before deleting anything</li>
        <li>User Temp, Windows Temp, Crash Dumps, Chrome/Edge/Brave/Firefox caches</li>
        <li>Windows Update download cache &amp; Linux Trash (opt-in)</li>
        <li>Never touches saved browser passwords or logins</li>
      </ul>
    </td>
  </tr>
  <tr>
    <td width="50%" valign="top">
      <h3>🔒 Streaming Vault & Startup Monitor</h3>
      <ul>
        <li>Chunked 64 KiB streaming <strong>AES-256-GCM</strong> quarantine (<code>AEGISQ02</code>)</li>
        <li>Backward-compatible restore &amp; confirmation-gated permanent shred</li>
        <li>Reads Windows Startup folder + <strong>Registry Run keys</strong> (<code>HKCU</code>/<code>HKLM</code>)</li>
        <li>Linux XDG Autostart / systemd / cron &amp; macOS <code>LaunchAgents</code></li>
      </ul>
    </td>
    <td width="50%" valign="top">
      <h3>🤖 Local Security Assistant</h3>
      <ul>
        <li>100% on-device — zero telemetry, zero cloud uploads</li>
        <li>Reads your live sockets, IDS feed, findings, startup items &amp; cleaner totals</li>
        <li>Plain-English explanations for port 4444, high entropy, LOLBins &amp; EICAR</li>
        <li>Built-in feed importer + Ed25519 signature verifier + benign allowlist</li>
      </ul>
    </td>
  </tr>
</table>

---

## Architecture

```mermaid
flowchart LR
    GUI["aegis-desktop<br/>(Pure Rust eframe/egui)"]
    CLI["aegis-cli<br/>(aegis --json)"]
    DMN["aegis-daemon<br/>(Token-Auth IPC)"]

    CORE["aegis-core<br/>(Types, Config, IPC, Streaming SHA-256)"]
    SIG["aegis-signatures<br/>(MmapHashDb, ZIP Scanner, Updater, Allowlist)"]
    EDR["aegis-edr<br/>(Canaries, Burst Detector, Process Trees)"]
    QRT["aegis-quarantine<br/>(Streaming AES-256-GCM Vault)"]
    RT["aegis-realtime<br/>(notify Watcher + Toasts)"]
    NET["aegis-netguard<br/>(Ports, PIDs, Sniffers, Persistence)"]
    CLN["aegis-cleaner<br/>(Safe Temp & Browser Caches)"]

    GUI --> SIG
    GUI --> EDR
    GUI --> QRT
    GUI --> RT
    GUI --> NET
    GUI --> CLN
    CLI --> SIG
    DMN --> CORE
    DMN --> SIG
    DMN --> QRT
    DMN --> RT
    DMN --> NET
    DMN --> CLN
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
| [`crates/aegis-core`](crates/aegis-core) | Shared types, atomic `AegisConfig`, token-authenticated IPC envelope (`IpcRequestEnvelope`), 64 KiB streaming SHA-256 & Shannon entropy, magic detection |
| [`crates/aegis-signatures`](crates/aegis-signatures) | Zero-heap `memmap2` sorted SHA-256 DB, bounded ZIP/Office archive scanner, `import_sha256_feed()`, `HashAllowlist`, Ed25519 bundle verifier, optional `lmdb` (`heed`) & `yara` (`yara-x`) |
| [`crates/aegis-edr`](crates/aegis-edr) | Canary file integrity, sliding-window `RansomwareBurstDetector`, parent-child suspicious spawn correlation, Unix `SIGSTOP` process suspend |
| [`crates/aegis-quarantine`](crates/aegis-quarantine) | Chunked 64 KiB streaming AES-256-GCM vault (`AEGISQ02`, v1-compatible), restore, and zero-overwrite shred |
| [`crates/aegis-realtime`](crates/aegis-realtime) | `notify` watcher on `~/Downloads` with bounded Tokio channel (256) and native OS toast notifications |
| [`crates/aegis-netguard`](crates/aegis-netguard) | `netstat2` + `sysinfo` TCP/UDP sockets, PID mapping, LOLBin checks, sniffer / `IFF_PROMISC` detection, Registry Run-key + persistence snapshot |
| [`crates/aegis-cleaner`](crates/aegis-cleaner) | Dry-run & delete cleaner for temp files, crash dumps, Chrome/Edge/Brave/Firefox caches, Windows Update cache, and Linux Trash |
| [`crates/aegis-daemon`](crates/aegis-daemon) | Headless background daemon over constant-time token-authenticated Named Pipe / Unix Domain Socket |
| [`crates/aegis-cli`](crates/aegis-cli) | CLI tool (`scan`, `watch`, `ports`, `sniffers`, `kill`, `persistence`, `clean`, `quarantine`, `status`) with `--json` |
| [`crates/aegis-desktop`](crates/aegis-desktop) | Standalone pure-Rust native GUI (`aegisrust.exe` / `aegisrust`) |
| [`crates/aegis-tests`](crates/aegis-tests) | Automated integration & false-positive test suite (EICAR-in-ZIP, Office macros, zip-bomb guard, feed import, allowlist, Ed25519, IPC auth, EDR/quarantine) |

---

## Quick Start & Build From Source

```powershell
# 1. Clone the repository
git clone https://github.com/parthasdey2304/sentry-vision.git
cd sentry-vision

# 2. Run all unit & integration tests (27/27)
# (On Windows without MSVC link.exe, add +stable-x86_64-pc-windows-gnu)
cargo test --workspace --exclude aegis-desktop

# 3. Build standalone release binaries (GUI + CLI + Daemon)
cargo build --release -p aegis-desktop -p aegis-cli -p aegis-daemon

# 4. Run the CLI status check or launch the native desktop app
.\target\release\aegis-cli.exe status
.\target\release\aegisrust.exe
```

Optional heavy backends in `aegis-signatures`:
```powershell
cargo check -p aegis-signatures --features lmdb,yara
```

---

## Verification

| Platform | Test Suite | Release Binaries | Notes |
| --- | --- | --- | --- |
| **Windows `x86_64`** (`stable-x86_64-pc-windows-gnu`) | **32/32 passed** (21 unit + 11 integration) | `aegisrust.exe` (`5.38 MB`), `aegis-cli.exe`, `aegis-daemon.exe` | **0 errors, 0 warnings**; all 5 `v0.3.0` tab screenshots verified (`~130.9 MB` RAM RSS) |
| **Linux `x86_64`** (WSL `Ubuntu-24.04`) | **27/27 passed** (`v0.2.1` verified) | `AegisRust-v0.2.1-linux-x86_64.deb` (`4.72 MB`) | `v0.3.0` `.deb` pending build-host disk space on `C:` (or CI billing unlock) |

---

## Honest Limitations

AegisRust is actively evolving as a **user-mode security suite**, not yet a kernel-driver replacement for Windows Defender. Please read [**`CRITICAL_GAP_ANALYSIS.md`**](CRITICAL_GAP_ANALYSIS.md) for the blunt breakdown of remaining work—including synchronous pre-execution interception (Minifilter / ESP / `fanotify` / Endpoint Security), AMSI/ETW memory scanning, active firewall blocking (WFP / `nftables`), OS keyring/DPAPI key protection, scheduled live threat-feed updates, code signing, and the 4 pending ARM64/macOS CI targets.

---

<div align="center">

<img src="assets/icon.png" alt="AegisRust Shield" width="56" />

<br />

<sub>Built with Rust &amp; <code>eframe</code>/<code>egui</code> • Licensed under MIT OR Apache-2.0 • Follow <a href="AGENTS.md">AGENTS.md</a> when contributing</sub>

</div>
