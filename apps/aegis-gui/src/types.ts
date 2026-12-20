export type AlertSeverity = "info" | "low" | "medium" | "high" | "critical";
export type ScanVerdict = "clean" | "suspicious" | "malicious";

export interface ShieldStatus {
  version: string;
  daemon_running: boolean;
  rss_mb: number;
  uptime_secs: number;
  realtime_guard: boolean;
  ransomware_shield: boolean;
  netguard_active: boolean;
  webcam_alert: boolean;
  total_scans: number;
  threats_blocked: number;
  quarantined_count: number;
  signature_count: number;
  os: string;
  arch: string;
}

export interface ScanFinding {
  path: string;
  sha256: string;
  size_bytes: number;
  entropy: number;
  binary_format: string;
  verdict: ScanVerdict;
  severity: AlertSeverity;
  category: string;
  matched_rules: string[];
  reasons: string[];
  scanned_at: string;
}

export interface PortEntry {
  protocol: string;
  local_addr: string;
  local_port: number;
  remote_addr?: string | null;
  remote_port?: number | null;
  state: string;
  pid?: number | null;
  process_name?: string | null;
  suspicious_reasons: string[];
  severity: AlertSeverity;
}

export interface CleanerCategorySummary {
  id: string;
  label: string;
  description: string;
  file_count: number;
  reclaimable_bytes: number;
  safe_default: boolean;
}

export interface CleanResult {
  removed_files: number;
  reclaimed_bytes: number;
  skipped_in_use: number;
  dry_run: boolean;
}

export interface QuarantineRecord {
  id: string;
  original_path: string;
  vault_file: string;
  sha256: string;
  size_bytes: number;
  reason: string;
  category: string;
  quarantined_at: string;
}

export interface PersistenceEntry {
  source: string;
  name: string;
  target: string;
  severity: AlertSeverity;
  suspicious: boolean;
  reason?: string | null;
}

export type TabId =
  | "overview"
  | "scanner"
  | "netguard"
  | "cleaner"
  | "quarantine"
  | "assistant";

export function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  const kb = bytes / 1024;
  if (kb < 1024) return `${kb.toFixed(1)} KB`;
  const mb = kb / 1024;
  if (mb < 1024) return `${mb.toFixed(2)} MB`;
  return `${(mb / 1024).toFixed(2)} GB`;
}
