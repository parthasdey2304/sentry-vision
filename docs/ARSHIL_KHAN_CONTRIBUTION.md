# Arshil Khan — Project Contribution Summary

- **Name:** Arshil Khan
- **Student ID:** `231001102585`
- **Role:** UI/UX, System Cleaner & AI Integration Lead
- **Project:** **AegisRust PC Manager (`v0.4.2`)** — Pure-Rust Antivirus & PC Optimization Suite

## What I Built
- **Microsoft PC Manager-Style Desktop UI (`crates/aegis-desktop/src/main.rs`, `theme.rs`):**
  - Designed the dark-slate Fluent interface (`#161B22` rail, `#1D222B` rounded sheet, `#6BD5FF` sky-blue accent) with zero Electron or WebView overhead.
  - Built the **9-section vertical-icon navigation rail** (`Home`, `Protection`, `Storage`, `Apps`, `AI Tools`, `Restore`, `Agents`, `Settings`, `Feedback`) with keyboard shortcuts (`Ctrl+1..9`).
  - Built the **Home Dashboard & PC Boost** view with live `Memory usage %` and `Temporary files` vertical pill bars, 2×2 quick action tiles, and a non-blocking background `Boost` button (`trigger_boost()`).
- **Custom Vector Icons & System Tray (`icons.rs`, `tray.rs`):**
  - Created **20+ resolution-independent vector icons** drawn with `egui::Painter` (zero missing-glyph boxes, sharp at any DPI across Windows/Linux/macOS).
  - Updated the dynamic 4-state system tray icon (Protected / Scanning / Warning / Threat).
- **Safe System & Cache Cleaner (`crates/aegis-cleaner`):**
  - Ported BleachBit-style safe rules into pure Rust covering User Temp, Windows Temp, Crash Dumps, Update Cache, and browser caches (Chrome, Edge, Brave, Firefox).
  - Added live `C:` disk bar warning (>90% turns red), **Dry Run** preview, confirmation modal, and graceful skipping of locked in-use files (never touches passwords/cookies).
- **Conversational Gemini AI Security Assistant (`crates/aegis-desktop/src/gemini.rs`):**
  - Integrated Google Gemini (`gemini-2.5-flash`) over pure-Rust HTTPS (`ureq` + `rustls`, zero OpenSSL).
  - Injects live system telemetry context (RAM %, disk, sockets, findings, startup items) with last 12 chat turns and **explicit offline/no-internet detection** + local fallback checks.

## Presentation Slides Owned
- **Slides:** `2, 5, 9, 12, 14, 16, 21` (~4 min 10 sec)

## Key Tech Stack
`Rust` • `eframe / egui 0.31` • `tray-icon 0.19` • `sysinfo 0.33` • `ureq 2.12 + rustls` • `notify-rust 4.11`
