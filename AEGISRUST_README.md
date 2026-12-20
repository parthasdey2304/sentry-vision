# AegisRust — Ultra-Low-RAM Cross-Platform Security Suite

AegisRust is a lightweight Rust workspace and Tauri 2 + Bun desktop dashboard designed for low-RAM laptops (4 GB RAM target).

> Note: The original JavaFX prototype under `src/com/example/antivirus/` has been preserved intact.

## Workspace Layout

- `crates/aegis-core` — shared data models, IPC protocol, streaming 64 KiB SHA-256 & Shannon entropy analyzer, PE/ELF/Mach-O/PDF/script magic detection
- `crates/aegis-signatures` — zero-heap `memmap2` sorted SHA-256 database, built-in EICAR & LOLBin/reverse-shell/credential-dump rules, optional `--features lmdb` (`heed`) and `--features yara` (`yara-x`) backends
- `crates/aegis-quarantine` — AES-256-GCM encrypted quarantine vault with restore & zero-overwrite shred
- `crates/aegis-realtime` — `notify` filesystem watcher (`~/Downloads`) with bounded Tokio channels and OS toast notifications (`notify-rust`)
- `crates/aegis-netguard` — `netstat2` + `sysinfo` TCP/UDP port & PID monitor, Nmap-style scan-velocity ring buffer, reverse-shell & LOLBin checks, sniffer detection, persistence snapshot
- `crates/aegis-cleaner` — safe dry-run & delete cleaner for OS temp files, crash dumps, and browser caches
- `crates/aegis-daemon` — headless daemon serving JSON-lines over Windows Named Pipe (`\\.\pipe\aegisrust-daemon`) or Unix Domain Socket (`/tmp/aegisrust-daemon.sock`)
- `crates/aegis-cli` — CLI (`aegis`) with `--json` output
- `apps/aegis-gui` — Tauri 2 + React + TypeScript + Tailwind v4 Neo-Brutalist UI (managed with **Bun**)
- `.github/workflows/build.yml` — cross-platform CI for Windows (`.msi`, `.exe`/NSIS), Linux (`.deb`, `.AppImage`), and macOS (`.dmg`)

## Quick Start

```powershell
# Rust workspace (use +stable-x86_64-pc-windows-gnu if MSVC link.exe is absent)
cargo check --workspace
cargo test --workspace

# Optional heavy backends (LMDB via heed, YARA-X rule compiler)
cargo check -p aegis-signatures --features lmdb,yara

# Desktop GUI (Bun only)
cd apps/aegis-gui
bun install
bun run build
bun run tauri dev
```
