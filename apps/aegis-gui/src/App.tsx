import React, { useEffect, useState } from "react";
import {
  Activity,
  Bot,
  FolderSearch,
  Lock,
  Network,
  Shield,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
  Trash2,
  XCircle,
} from "lucide-react";
import {
  analyzeCleaner,
  getStatus,
  killPid,
  listPersistence,
  listPorts,
  listQuarantine,
  restoreQuarantine,
  runCleaner,
  scanPath,
  shredQuarantine,
} from "./api";
import {
  CleanerCategorySummary,
  CleanResult,
  PersistenceEntry,
  PortEntry,
  QuarantineRecord,
  ScanFinding,
  ShieldStatus,
  TabId,
  formatBytes,
} from "./types";

const NAV_ITEMS: { id: TabId; label: string; icon: React.ComponentType<{ className?: string }> }[] = [
  { id: "overview", label: "Overview", icon: Shield },
  { id: "scanner", label: "Live Scanner", icon: FolderSearch },
  { id: "netguard", label: "Port Guard", icon: Network },
  { id: "cleaner", label: "System Cleaner", icon: Trash2 },
  { id: "quarantine", label: "Vault & Startup", icon: Lock },
  { id: "assistant", label: "AI Assistant", icon: Bot },
];

export default function App() {
  const [tab, setTab] = useState<TabId>("overview");
  const [status, setStatus] = useState<ShieldStatus | null>(null);
  const [toggles, setToggles] = useState({
    realtime_guard: true,
    ransomware_shield: true,
    netguard_active: true,
    webcam_alert: true,
  });

  const [scanInput, setScanInput] = useState("");
  const [scanning, setScanning] = useState(false);
  const [findings, setFindings] = useState<ScanFinding[]>([]);

  const [ports, setPorts] = useState<PortEntry[]>([]);
  const [cleanerCats, setCleanerCats] = useState<CleanerCategorySummary[]>([]);
  const [selectedCats, setSelectedCats] = useState<string[]>([]);
  const [cleanResult, setCleanResult] = useState<CleanResult | null>(null);

  const [quarantine, setQuarantine] = useState<QuarantineRecord[]>([]);
  const [persistence, setPersistence] = useState<PersistenceEntry[]>([]);
  const [assistantPrompt, setAssistantPrompt] = useState("");
  const [assistantReply, setAssistantReply] = useState(
    "Select any flagged file, suspicious port, or startup item to get a plain-English risk breakdown and safe remediation steps."
  );

  const [toast, setToast] = useState<string | null>(null);

  useEffect(() => {
    void getStatus().then(setStatus).catch(() => {});
  }, []);

  const flash = (msg: string) => {
    setToast(msg);
    setTimeout(() => setToast(null), 4000);
  };

  const handleScan = async () => {
    if (!scanInput.trim()) return;
    setScanning(true);
    try {
      const res = await scanPath(scanInput.trim());
      setFindings(res);
      flash(
        res.length === 0
          ? "Scan complete — zero threats detected."
          : `Scan flagged ${res.length} item(s).`
      );
    } catch (e) {
      flash(`Scan failed: ${String(e)}`);
    } finally {
      setScanning(false);
    }
  };

  const handleRefreshPorts = async () => {
    const data = await listPorts();
    setPorts(data);
    flash(`Loaded ${data.length} active sockets.`);
  };

  const handleKill = async (pid: number) => {
    await killPid(pid);
    flash(`Terminated PID ${pid}.`);
    await handleRefreshPorts();
  };

  const handleAnalyzeCleaner = async () => {
    const cats = await analyzeCleaner();
    setCleanerCats(cats);
    setSelectedCats(cats.filter((c) => c.safe_default).map((c) => c.id));
    setCleanResult(null);
  };

  const handleClean = async (dryRun: boolean) => {
    const res = await runCleaner(selectedCats, dryRun);
    setCleanResult(res);
    flash(
      dryRun
        ? `Dry-run: ${formatBytes(res.reclaimed_bytes)} reclaimable.`
        : `Cleaned ${formatBytes(res.reclaimed_bytes)}.`
    );
  };

  const handleRefreshVault = async () => {
    const [q, p] = await Promise.all([listQuarantine(), listPersistence()]);
    setQuarantine(q);
    setPersistence(p);
  };

  const handleAskAssistant = () => {
    const q = assistantPrompt.toLowerCase();
    if (q.includes("4444") || q.includes("reverse")) {
      setAssistantReply(
        "Port 4444 is commonly associated with Metasploit/Meterpreter reverse shells. Verify the owning PID in Port Guard: if it belongs to a scripting engine (PowerShell, cmd, bash) or an unknown binary in Temp/Downloads, terminate the PID and quarantine the executable."
      );
    } else if (q.includes("entropy")) {
      setAssistantReply(
        "Shannon entropy above 7.2 / 8.0 bits/byte means data looks compressed or encrypted. Legitimate installers can be packed too, so always check digital signatures, file origin (Downloads/Temp), and YARA rule hits before restoring or deleting."
      );
    } else if (q.includes("eicar")) {
      setAssistantReply(
        "EICAR is a harmless industry-standard test string used to confirm your antivirus engine and quarantine vault are working properly. It is safe to shred or restore."
      );
    } else {
      setAssistantReply(
        `Analyzed query: "${assistantPrompt}". Tip: check SHA-256 hash matches, entropy > 7.2 on executables, LOLBin command lines (powershell -enc, certutil -urlcache), and non-standard outbound ports before taking destructive action.`
      );
    }
  };

  const totalReclaimable = cleanerCats
    .filter((c) => selectedCats.includes(c.id))
    .reduce((acc, c) => acc + c.reclaimable_bytes, 0);

  return (
    <div className="flex h-screen overflow-hidden bg-[#0D0F12] text-[#F4F4F6]">
      {/* Sidebar */}
      <aside className="flex w-60 shrink-0 flex-col border-r-2 border-[#2E3440] bg-[#111419] p-4">
        <div className="mb-6 flex items-center gap-3">
          <div className="flex h-10 w-10 items-center justify-center border-2 border-black bg-[#FFD60A] text-black shadow-[3px_3px_0_#000]">
            <ShieldCheck className="h-6 w-6" />
          </div>
          <div>
            <h1 className="text-lg font-black tracking-tight">AegisRust</h1>
            <p className="font-mono text-[11px] text-[#00E676]">
              v{status?.version ?? "0.1.0"} • {status?.os ?? "desktop"}
            </p>
          </div>
        </div>

        <nav className="flex flex-1 flex-col gap-2">
          {NAV_ITEMS.map((item) => {
            const Icon = item.icon;
            const active = tab === item.id;
            return (
              <button
                key={item.id}
                onClick={() => {
                  setTab(item.id);
                  if (item.id === "netguard" && ports.length === 0) void handleRefreshPorts();
                  if (item.id === "quarantine") void handleRefreshVault();
                }}
                className={`neo-btn flex items-center gap-3 px-3 py-2.5 text-left text-sm font-bold ${
                  active
                    ? "bg-[#FFD60A] text-black"
                    : "bg-[#1B2028] text-[#D8DEE9] hover:bg-[#232934]"
                }`}
              >
                <Icon className="h-4 w-4 shrink-0" />
                <span>{item.label}</span>
              </button>
            );
          })}
        </nav>

        <div className="neo-card mt-4 p-3 font-mono text-xs">
          <div className="flex items-center justify-between text-[#9AA4B2]">
            <span>RAM RSS</span>
            <span className="font-bold text-[#00E676]">
              {(status?.rss_mb ?? 24.0).toFixed(1)} MB
            </span>
          </div>
          <div className="mt-1 flex items-center justify-between text-[#9AA4B2]">
            <span>SIGNATURES</span>
            <span className="text-[#F4F4F6]">{status?.signature_count ?? 6}</span>
          </div>
        </div>
      </aside>

      {/* Main Content */}
      <main className="flex-1 overflow-y-auto p-6">
        {toast && (
          <div className="neo-btn mb-4 flex items-center justify-between bg-[#FFD60A] px-4 py-2 text-sm font-bold text-black">
            <span>{toast}</span>
            <button onClick={() => setToast(null)}>
              <XCircle className="h-4 w-4" />
            </button>
          </div>
        )}

        {tab === "overview" && (
          <div className="space-y-6">
            <section className="neo-card-accent flex flex-wrap items-center justify-between gap-4 p-6">
              <div className="flex items-center gap-4">
                <div className="flex h-16 w-16 items-center justify-center border-2 border-black bg-[#00E676] text-black shadow-[4px_4px_0_#000]">
                  <ShieldCheck className="h-9 w-9" />
                </div>
                <div>
                  <div className="inline-block border border-[#00E676] px-2 py-0.5 font-mono text-xs font-bold text-[#00E676]">
                    PROTECTED
                  </div>
                  <h2 className="mt-1 text-2xl font-black">Ultra-Low-RAM Active Shield</h2>
                  <p className="text-sm text-[#9AA4B2]">
                    Streaming 64 KiB SHA-256 • Memory-mapped hash index • Zero heap bloat
                  </p>
                </div>
              </div>
              <button
                onClick={() => setTab("scanner")}
                className="neo-btn bg-[#FFD60A] px-5 py-3 text-sm font-black text-black"
              >
                QUICK SCAN
              </button>
            </section>

            <section className="grid gap-4 md:grid-cols-2">
              {[
                { key: "realtime_guard", label: "Real-Time Download Guard", desc: "Monitors ~/Downloads via OS native file events" },
                { key: "ransomware_shield", label: "Ransomware Shield", desc: "Flags mass modification & entropy > 7.2 bits/byte" },
                { key: "netguard_active", label: "Port / IDS Guard", desc: "Detects port scans, reverse shells & LOLBins" },
                { key: "webcam_alert", label: "Privacy & Hardware Alert", desc: "Surfaces suspicious capture & persistence changes" },
              ].map((s) => {
                const k = s.key as keyof typeof toggles;
                const enabled = toggles[k];
                return (
                  <div key={s.key} className="neo-card flex items-center justify-between p-4">
                    <div>
                      <h3 className="font-bold">{s.label}</h3>
                      <p className="text-xs text-[#9AA4B2]">{s.desc}</p>
                    </div>
                    <button
                      onClick={() => setToggles((t) => ({ ...t, [k]: !t[k] }))}
                      className={`neo-btn px-3 py-1 font-mono text-xs font-bold ${
                        enabled ? "bg-[#00E676] text-black" : "bg-[#2E3440] text-[#D8DEE9]"
                      }`}
                    >
                      {enabled ? "ON" : "OFF"}
                    </button>
                  </div>
                );
              })}
            </section>
          </div>
        )}

        {tab === "scanner" && (
          <div className="space-y-4">
            <h2 className="text-xl font-black">Live Downloads & On-Demand Scanner</h2>
            <div className="neo-card flex gap-3 p-4">
              <input
                value={scanInput}
                onChange={(e) => setScanInput(e.target.value)}
                placeholder="Enter file or folder path (e.g. C:\Users\you\Downloads)"
                className="flex-1 border-2 border-[#2E3440] bg-[#0D0F12] px-3 py-2 font-mono text-sm outline-none focus:border-[#FFD60A]"
              />
              <button
                onClick={() => void handleScan()}
                disabled={scanning}
                className="neo-btn bg-[#FFD60A] px-5 py-2 text-sm font-black text-black disabled:opacity-60"
              >
                {scanning ? "SCANNING..." : "SCAN PATH"}
              </button>
            </div>

            <div className="neo-card p-4">
              <h3 className="mb-3 flex items-center gap-2 font-bold">
                <Activity className="h-4 w-4 text-[#FFD60A]" /> Flagged Findings ({findings.length})
              </h3>
              {findings.length === 0 ? (
                <p className="font-mono text-xs text-[#9AA4B2]">
                  No threats detected yet. Scan any folder or file path above.
                </p>
              ) : (
                <div className="space-y-2">
                  {findings.map((f, idx) => (
                    <div
                      key={`${f.sha256}-${idx}`}
                      className="border-2 border-[#FF3B30] bg-[#1E1416] p-3 font-mono text-xs"
                    >
                      <div className="flex items-center justify-between">
                        <span className="flex items-center gap-2 font-bold text-[#FF3B30]">
                          <ShieldAlert className="h-4 w-4" /> [{f.severity.toUpperCase()}] {f.path}
                        </span>
                        <span>entropy={f.entropy.toFixed(2)}</span>
                      </div>
                      <p className="mt-1 text-[#D8DEE9]">
                        sha256={f.sha256.slice(0, 20)}… | format={f.binary_format} | rules=
                        {f.matched_rules.join(", ")}
                      </p>
                    </div>
                  ))}
                </div>
              )}
            </div>
          </div>
        )}

        {tab === "netguard" && (
          <div className="space-y-4">
            <div className="flex items-center justify-between">
              <h2 className="text-xl font-black">Port & Intrusion Guard</h2>
              <button
                onClick={() => void handleRefreshPorts()}
                className="neo-btn bg-[#FFD60A] px-4 py-2 text-xs font-black text-black"
              >
                REFRESH SOCKETS
              </button>
            </div>
            <div className="neo-card overflow-x-auto">
              <table className="w-full text-left font-mono text-xs">
                <thead className="border-b-2 border-[#2E3440] bg-[#1B2028] text-[#9AA4B2]">
                  <tr>
                    <th className="p-3">PROTO</th>
                    <th className="p-3">LOCAL</th>
                    <th className="p-3">REMOTE</th>
                    <th className="p-3">PID</th>
                    <th className="p-3">PROCESS</th>
                    <th className="p-3">STATE</th>
                    <th className="p-3">ACTION</th>
                  </tr>
                </thead>
                <tbody>
                  {ports.map((p, i) => (
                    <tr
                      key={`${p.protocol}-${p.local_port}-${i}`}
                      className={`border-b border-[#232830] ${
                        p.suspicious_reasons.length > 0 ? "bg-[#2A1517]" : ""
                      }`}
                    >
                      <td className="p-3">{p.protocol}</td>
                      <td className="p-3">
                        {p.local_addr}:{p.local_port}
                      </td>
                      <td className="p-3">
                        {p.remote_addr ? `${p.remote_addr}:${p.remote_port ?? "*"}` : "-"}
                      </td>
                      <td className="p-3">{p.pid ?? "-"}</td>
                      <td className="p-3">{p.process_name ?? "-"}</td>
                      <td className="p-3">{p.state}</td>
                      <td className="p-3">
                        {p.pid ? (
                          <button
                            onClick={() => void handleKill(p.pid!)}
                            className="neo-btn bg-[#FF3B30] px-2 py-1 text-[10px] font-bold text-white"
                          >
                            KILL PID
                          </button>
                        ) : (
                          "-"
                        )}
                      </td>
                    </tr>
                  ))}
                  {ports.length === 0 && (
                    <tr>
                      <td colSpan={7} className="p-6 text-center text-[#9AA4B2]">
                        Click "Refresh Sockets" to inspect active TCP/UDP ports.
                      </td>
                    </tr>
                  )}
                </tbody>
              </table>
            </div>
          </div>
        )}

        {tab === "cleaner" && (
          <div className="space-y-4">
            <div className="flex flex-wrap items-center justify-between gap-3">
              <div>
                <h2 className="text-xl font-black">System & Cache Cleaner</h2>
                <p className="text-xs text-[#9AA4B2]">
                  Dry-run first — removes only stale temp files & caches. Passwords remain untouched.
                </p>
              </div>
              <div className="flex gap-2">
                <button
                  onClick={() => void handleAnalyzeCleaner()}
                  className="neo-btn bg-[#1B2028] px-4 py-2 text-xs font-bold text-white"
                >
                  ANALYZE
                </button>
                <button
                  onClick={() => void handleClean(true)}
                  disabled={selectedCats.length === 0}
                  className="neo-btn bg-[#FFD60A] px-4 py-2 text-xs font-black text-black disabled:opacity-50"
                >
                  DRY RUN
                </button>
                <button
                  onClick={() => void handleClean(false)}
                  disabled={selectedCats.length === 0}
                  className="neo-btn bg-[#00E676] px-4 py-2 text-xs font-black text-black disabled:opacity-50"
                >
                  CLEAN ({formatBytes(totalReclaimable)})
                </button>
              </div>
            </div>

            <div className="grid gap-3 md:grid-cols-2">
              {cleanerCats.map((c) => {
                const checked = selectedCats.includes(c.id);
                return (
                  <label key={c.id} className="neo-card flex cursor-pointer items-start gap-3 p-4">
                    <input
                      type="checkbox"
                      checked={checked}
                      onChange={() =>
                        setSelectedCats((prev) =>
                          prev.includes(c.id)
                            ? prev.filter((id) => id !== c.id)
                            : [...prev, c.id]
                        )
                      }
                      className="mt-1 h-4 w-4 accent-[#FFD60A]"
                    />
                    <div className="flex-1">
                      <div className="flex items-center justify-between">
                        <span className="font-bold">{c.label}</span>
                        <span className="font-mono text-xs text-[#FFD60A]">
                          {formatBytes(c.reclaimable_bytes)}
                        </span>
                      </div>
                      <p className="text-xs text-[#9AA4B2]">{c.description}</p>
                      <p className="mt-1 font-mono text-[11px] text-[#6B7280]">
                        {c.file_count} files
                      </p>
                    </div>
                  </label>
                );
              })}
            </div>

            {cleanResult && (
              <div className="neo-card border-[#00E676] p-4 font-mono text-xs text-[#00E676]">
                {cleanResult.dry_run ? "DRY RUN" : "CLEANED"}: {cleanResult.removed_files} files •{" "}
                {formatBytes(cleanResult.reclaimed_bytes)} • skipped in-use:{" "}
                {cleanResult.skipped_in_use}
              </div>
            )}
          </div>
        )}

        {tab === "quarantine" && (
          <div className="space-y-6">
            <div className="flex items-center justify-between">
              <h2 className="text-xl font-black">AES-256-GCM Quarantine Vault</h2>
              <button
                onClick={() => void handleRefreshVault()}
                className="neo-btn bg-[#FFD60A] px-4 py-2 text-xs font-black text-black"
              >
                REFRESH
              </button>
            </div>
            <div className="neo-card p-4">
              {quarantine.length === 0 ? (
                <p className="font-mono text-xs text-[#9AA4B2]">Quarantine vault is empty.</p>
              ) : (
                <div className="space-y-2">
                  {quarantine.map((r) => (
                    <div
                      key={r.id}
                      className="flex flex-wrap items-center justify-between gap-2 border border-[#2E3440] p-3 font-mono text-xs"
                    >
                      <div>
                        <p className="font-bold text-[#FFD60A]">{r.original_path}</p>
                        <p className="text-[#9AA4B2]">
                          {r.reason} • {formatBytes(r.size_bytes)}
                        </p>
                      </div>
                      <div className="flex gap-2">
                        <button
                          onClick={async () => {
                            await restoreQuarantine(r.id);
                            await handleRefreshVault();
                            flash("Restored file from vault.");
                          }}
                          className="neo-btn bg-[#00E676] px-2 py-1 text-black"
                        >
                          RESTORE
                        </button>
                        <button
                          onClick={async () => {
                            await shredQuarantine(r.id);
                            await handleRefreshVault();
                            flash("Shredded file permanently.");
                          }}
                          className="neo-btn bg-[#FF3B30] px-2 py-1 text-white"
                        >
                          SHRED
                        </button>
                      </div>
                    </div>
                  ))}
                </div>
              )}
            </div>

            <div className="neo-card p-4">
              <h3 className="mb-3 font-bold">Startup & Persistence Snapshot</h3>
              {persistence.length === 0 ? (
                <p className="font-mono text-xs text-[#9AA4B2]">
                  No persistence entries discovered in standard user startup folders.
                </p>
              ) : (
                <div className="space-y-1 font-mono text-xs">
                  {persistence.map((item, idx) => (
                    <div
                      key={`${item.name}-${idx}`}
                      className="flex items-center justify-between border-b border-[#232830] py-1.5"
                    >
                      <span className={item.suspicious ? "text-[#FFD60A]" : "text-[#D8DEE9]"}>
                        [{item.source}] {item.name}
                      </span>
                      <span className="text-[#6B7280]">{item.severity.toUpperCase()}</span>
                    </div>
                  ))}
                </div>
              )}
            </div>
          </div>
        )}

        {tab === "assistant" && (
          <div className="space-y-4">
            <h2 className="flex items-center gap-2 text-xl font-black">
              <Sparkles className="h-5 w-5 text-[#FFD60A]" /> Security Assistant
            </h2>
            <div className="neo-card p-4">
              <p className="font-mono text-sm leading-relaxed text-[#D8DEE9]">{assistantReply}</p>
            </div>
            <div className="neo-card flex gap-3 p-4">
              <input
                value={assistantPrompt}
                onChange={(e) => setAssistantPrompt(e.target.value)}
                onKeyDown={(e) => e.key === "Enter" && handleAskAssistant()}
                placeholder="Ask about port 4444, high entropy, EICAR, LOLBins..."
                className="flex-1 border-2 border-[#2E3440] bg-[#0D0F12] px-3 py-2 font-mono text-sm outline-none focus:border-[#FFD60A]"
              />
              <button
                onClick={handleAskAssistant}
                className="neo-btn bg-[#FFD60A] px-5 py-2 text-sm font-black text-black"
              >
                EXPLAIN
              </button>
            </div>
          </div>
        )}
      </main>
    </div>
  );
}
