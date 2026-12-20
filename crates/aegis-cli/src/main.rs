use aegis_cleaner::{analyze_categories, clean_selected_categories, default_categories};
use aegis_core::AegisPaths;
use aegis_netguard::{detect_sniffers, kill_process, list_persistence_entries, list_ports_and_alerts};
use aegis_quarantine::QuarantineVault;
use aegis_realtime::{RealtimeConfig, RealtimeGuard};
use aegis_signatures::ScanEngine;
use anyhow::Result;
use clap::{Parser, Subcommand};
use std::path::PathBuf;
use std::sync::Arc;

#[derive(Parser)]
#[command(name = "aegis", about = "AegisRust ultra-low-RAM security suite CLI")]
struct Cli {
    #[arg(long, global = true, help = "Emit machine-readable JSON output")]
    json: bool,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Scan a file or directory using streaming SHA-256 + heuristics
    Scan {
        path: PathBuf,
        #[arg(long, default_value_t = 256)]
        max_mb: u64,
    },
    /// Watch ~/Downloads (or custom path) in real time
    Watch {
        #[arg(long)]
        path: Option<PathBuf>,
    },
    /// Inspect open TCP/UDP sockets, PIDs, and reverse-shell / LOLBin alerts
    Ports,
    /// Check for active packet capture tools / promiscuous interfaces
    Sniffers,
    /// Terminate a process by PID
    Kill { pid: u32 },
    /// List startup / persistence entries (read-only snapshot)
    Persistence,
    /// Analyze or clean safe system temp/cache categories
    Clean {
        #[arg(long, help = "Actually delete files instead of dry-run")]
        apply: bool,
        #[arg(long, help = "Category IDs to clean (defaults to all safe defaults)")]
        category: Vec<String>,
    },
    /// Inspect or manage the AES-256-GCM quarantine vault
    Quarantine {
        #[command(subcommand)]
        action: QuarantineCmd,
    },
    /// Print lightweight engine status
    Status,
}

#[derive(Subcommand)]
enum QuarantineCmd {
    List,
    Restore { id: String },
    Shred { id: String },
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "warn".into()),
        )
        .init();

    let cli = Cli::parse();
    let paths = AegisPaths::discover();
    paths.ensure_dirs()?;

    match cli.command {
        Commands::Scan { path, max_mb } => {
            let engine = ScanEngine::from_hash_db_path(&paths.hash_db_path)
                .unwrap_or_else(|_| ScanEngine::default());
            let report = engine.scan_path(&path, max_mb * 1024 * 1024);
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                println!(
                    "Scanned {} files ({:.2} MB) | Skipped: {} | Threats: {}",
                    report.scanned_files,
                    report.total_bytes as f64 / (1024.0 * 1024.0),
                    report.skipped_files,
                    report.threats.len()
                );
                for t in &report.threats {
                    println!(
                        "  [{:?}] {} | entropy={:.2} | sha256={} | rules={:?}",
                        t.severity,
                        t.path.display(),
                        t.entropy,
                        t.short_hash(),
                        t.matched_rules
                    );
                }
                for e in &report.errors {
                    eprintln!("  [ERR] {e}");
                }
            }
        }
        Commands::Watch { path } => {
            let engine = Arc::new(
                ScanEngine::from_hash_db_path(&paths.hash_db_path)
                    .unwrap_or_else(|_| ScanEngine::default()),
            );
            let mut cfg = RealtimeConfig::default();
            if let Some(p) = path {
                cfg.watch_paths = vec![p];
            }
            println!("Watching: {:?}", cfg.watch_paths);
            let mut guard = RealtimeGuard::start(cfg, engine)?;
            tokio::select! {
                _ = async {
                    while let Some(finding) = guard.findings_rx.recv().await {
                        println!(
                            "[ALERT {:?}] {} -> {:?}",
                            finding.severity,
                            finding.path.display(),
                            finding.reasons
                        );
                    }
                } => {}
                _ = tokio::signal::ctrl_c() => {
                    println!("Stopping realtime watch.");
                }
            }
        }
        Commands::Ports => {
            let entries = list_ports_and_alerts();
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&entries)?);
            } else {
                for p in &entries {
                    let proc_str = p.process_name.as_deref().unwrap_or("-");
                    let pid_str = p.pid.map(|x| x.to_string()).unwrap_or_else(|| "-".into());
                    let flag = if p.suspicious_reasons.is_empty() {
                        ""
                    } else {
                        " [!]"
                    };
                    println!(
                        "{:<4} {:>22}:{:<5}  PID={:<6} {:<20} {}{}",
                        p.protocol, p.local_addr, p.local_port, pid_str, proc_str, p.state, flag
                    );
                    for r in &p.suspicious_reasons {
                        println!("       -> {r}");
                    }
                }
            }
        }
        Commands::Sniffers => {
            let alerts = detect_sniffers();
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&alerts)?);
            } else if alerts.is_empty() {
                println!("No packet capture tools or promiscuous interfaces detected.");
            } else {
                for a in alerts {
                    println!("[ALERT] {a}");
                }
            }
        }
        Commands::Kill { pid } => {
            kill_process(pid).map_err(|e| anyhow::anyhow!(e))?;
            println!("Terminated PID {pid}.");
        }
        Commands::Persistence => {
            let items = list_persistence_entries();
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&items)?);
            } else if items.is_empty() {
                println!("No user persistence entries discovered.");
            } else {
                for item in items {
                    let mark = if item.suspicious { "[!]" } else { "[ok]" };
                    println!("{mark} [{}] {} -> {}", item.source, item.name, item.target);
                }
            }
        }
        Commands::Clean { apply, category } => {
            let cats = default_categories();
            if !apply && category.is_empty() {
                let summary = analyze_categories(&cats);
                if cli.json {
                    println!("{}", serde_json::to_string_pretty(&summary)?);
                } else {
                    let mut total = 0u64;
                    for c in &summary {
                        total += c.reclaimable_bytes;
                        println!(
                            "{:<16} {:>6} files  {:>8.2} MB  ({})",
                            c.id,
                            c.file_count,
                            c.reclaimable_bytes as f64 / (1024.0 * 1024.0),
                            c.label
                        );
                    }
                    println!(
                        "Total reclaimable (dry-run): {:.2} MB. Re-run with --apply to clean.",
                        total as f64 / (1024.0 * 1024.0)
                    );
                }
            } else {
                let ids: Vec<String> = if category.is_empty() {
                    cats.iter()
                        .filter(|c| c.safe_default)
                        .map(|c| c.id.to_string())
                        .collect()
                } else {
                    category
                };
                let res = clean_selected_categories(&ids, !apply);
                if cli.json {
                    println!("{}", serde_json::to_string_pretty(&res)?);
                } else {
                    println!(
                        "{}: {} files, {:.2} MB (skipped in-use: {})",
                        if res.dry_run { "Dry-run" } else { "Cleaned" },
                        res.removed_files,
                        res.reclaimed_bytes as f64 / (1024.0 * 1024.0),
                        res.skipped_in_use
                    );
                }
            }
        }
        Commands::Quarantine { action } => {
            let vault = QuarantineVault::open(paths.quarantine_dir)?;
            match action {
                QuarantineCmd::List => {
                    let recs = vault.list()?;
                    if cli.json {
                        println!("{}", serde_json::to_string_pretty(&recs)?);
                    } else if recs.is_empty() {
                        println!("Quarantine vault is empty.");
                    } else {
                        for r in recs {
                            println!(
                                "{} | {} | {:?} | {}",
                                r.id,
                                r.original_path.display(),
                                r.category,
                                r.reason
                            );
                        }
                    }
                }
                QuarantineCmd::Restore { id } => {
                    let dest = vault.restore(&id, None)?;
                    println!("Restored to {}", dest.display());
                }
                QuarantineCmd::Shred { id } => {
                    vault.shred(&id)?;
                    println!("Shredded record {id}.");
                }
            }
        }
        Commands::Status => {
            let engine = ScanEngine::from_hash_db_path(&paths.hash_db_path)
                .unwrap_or_else(|_| ScanEngine::default());
            let vault = QuarantineVault::open(paths.quarantine_dir)?;
            let status = serde_json::json!({
                "version": env!("CARGO_PKG_VERSION"),
                "os": std::env::consts::OS,
                "arch": std::env::consts::ARCH,
                "signatures": engine.signature_count(),
                "quarantined": vault.list()?.len(),
                "data_dir": paths.data_dir,
            });
            println!("{}", serde_json::to_string_pretty(&status)?);
        }
    }
    Ok(())
}
