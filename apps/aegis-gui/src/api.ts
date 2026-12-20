import { invoke } from "@tauri-apps/api/core";
import type {
  CleanResult,
  CleanerCategorySummary,
  PersistenceEntry,
  PortEntry,
  QuarantineRecord,
  ScanFinding,
  ShieldStatus,
} from "./types";

const isTauri = () =>
  typeof window !== "undefined" && "__TAURI_INTERNALS__" in window;

export async function getStatus(): Promise<ShieldStatus> {
  if (!isTauri()) {
    return {
      version: "0.1.0",
      daemon_running: false,
      rss_mb: 24.2,
      uptime_secs: 0,
      realtime_guard: true,
      ransomware_shield: true,
      netguard_active: true,
      webcam_alert: true,
      total_scans: 0,
      threats_blocked: 0,
      quarantined_count: 0,
      signature_count: 6,
      os: "preview",
      arch: "web",
    };
  }
  return invoke<ShieldStatus>("get_status");
}

export async function scanPath(path: string): Promise<ScanFinding[]> {
  if (!isTauri()) return [];
  return invoke<ScanFinding[]>("scan_path", { path });
}

export async function listPorts(): Promise<PortEntry[]> {
  if (!isTauri()) return [];
  return invoke<PortEntry[]>("list_ports");
}

export async function killPid(pid: number): Promise<void> {
  if (!isTauri()) return;
  return invoke("kill_pid", { pid });
}

export async function analyzeCleaner(): Promise<CleanerCategorySummary[]> {
  if (!isTauri()) return [];
  return invoke<CleanerCategorySummary[]>("analyze_cleaner");
}

export async function runCleaner(
  selectedIds: string[],
  dryRun: boolean
): Promise<CleanResult> {
  if (!isTauri()) {
    return { removed_files: 0, reclaimed_bytes: 0, skipped_in_use: 0, dry_run: dryRun };
  }
  return invoke<CleanResult>("run_cleaner", { selectedIds, dryRun });
}

export async function listQuarantine(): Promise<QuarantineRecord[]> {
  if (!isTauri()) return [];
  return invoke<QuarantineRecord[]>("list_quarantine");
}

export async function restoreQuarantine(id: string): Promise<string> {
  if (!isTauri()) return "";
  return invoke<string>("restore_quarantine", { id });
}

export async function shredQuarantine(id: string): Promise<void> {
  if (!isTauri()) return;
  return invoke("shred_quarantine", { id });
}

export async function listPersistence(): Promise<PersistenceEntry[]> {
  if (!isTauri()) return [];
  return invoke<PersistenceEntry[]>("list_persistence");
}
