//! Active McAfee / Quick Heal-style process blocking, suspend/resume,
//! LOLBin command-line interception, and native OS toast notifications.

use aegis_core::{AlertSeverity, SecurityAlertEvent, ThreatCategory};
use chrono::Utc;
use std::collections::HashSet;
use sysinfo::{get_current_pid, ProcessRefreshKind, ProcessesToUpdate, System};

/// Send a native OS toast notification (respects silent/gaming mode).
pub fn send_os_toast(title: &str, body: &str, silent: bool) {
    if silent {
        return;
    }
    let _ = notify_rust::Notification::new()
        .summary(title)
        .body(body)
        .appname("AegisRust Security")
        .show();
}

/// Suspend (freeze) a non-system process immediately so it cannot execute,
/// encrypt files, or exfiltrate data while waiting for user decision.
pub fn suspend_process(pid: u32) -> Result<(), String> {
    if is_protected_system_pid(pid) {
        return Err("Refusing to suspend protected system/Aegis process.".to_string());
    }
    #[cfg(target_os = "windows")]
    {
        type Handle = *mut core::ffi::c_void;
        const PROCESS_SUSPEND_RESUME: u32 = 0x0800;
        #[link(name = "kernel32")]
        extern "system" {
            fn OpenProcess(access: u32, inherit: i32, pid: u32) -> Handle;
            fn CloseHandle(handle: Handle) -> i32;
        }
        #[link(name = "ntdll")]
        extern "system" {
            fn NtSuspendProcess(handle: Handle) -> i32;
        }
        unsafe {
            let h = OpenProcess(PROCESS_SUSPEND_RESUME, 0, pid);
            if h.is_null() {
                return Err(format!("OpenProcess failed for PID {pid} (may need Admin)."));
            }
            let status = NtSuspendProcess(h);
            CloseHandle(h);
            if status == 0 {
                Ok(())
            } else {
                Err(format!("NtSuspendProcess returned NTSTATUS 0x{status:08X}"))
            }
        }
    }
    #[cfg(unix)]
    {
        let status = std::process::Command::new("kill")
            .args(["-STOP", &pid.to_string()])
            .status()
            .map_err(|e| format!("kill -STOP failed: {e}"))?;
        if status.success() {
            Ok(())
        } else {
            Err(format!("kill -STOP exited with {status}"))
        }
    }
    #[cfg(not(any(target_os = "windows", unix)))]
    {
        let _ = pid;
        Err("Process suspend unsupported on this platform.".to_string())
    }
}

/// Resume a previously suspended process when the user chooses Allow / Trust.
pub fn resume_process(pid: u32) -> Result<(), String> {
    if is_protected_system_pid(pid) {
        return Ok(());
    }
    #[cfg(target_os = "windows")]
    {
        type Handle = *mut core::ffi::c_void;
        const PROCESS_SUSPEND_RESUME: u32 = 0x0800;
        #[link(name = "kernel32")]
        extern "system" {
            fn OpenProcess(access: u32, inherit: i32, pid: u32) -> Handle;
            fn CloseHandle(handle: Handle) -> i32;
        }
        #[link(name = "ntdll")]
        extern "system" {
            fn NtResumeProcess(handle: Handle) -> i32;
        }
        unsafe {
            let h = OpenProcess(PROCESS_SUSPEND_RESUME, 0, pid);
            if h.is_null() {
                return Err(format!("OpenProcess failed for PID {pid}."));
            }
            let status = NtResumeProcess(h);
            CloseHandle(h);
            if status == 0 {
                Ok(())
            } else {
                Err(format!("NtResumeProcess returned NTSTATUS 0x{status:08X}"))
            }
        }
    }
    #[cfg(unix)]
    {
        let status = std::process::Command::new("kill")
            .args(["-CONT", &pid.to_string()])
            .status()
            .map_err(|e| format!("kill -CONT failed: {e}"))?;
        if status.success() {
            Ok(())
        } else {
            Err(format!("kill -CONT exited with {status}"))
        }
    }
    #[cfg(not(any(target_os = "windows", unix)))]
    {
        let _ = pid;
        Err("Process resume unsupported on this platform.".to_string())
    }
}

fn is_protected_system_pid(pid: u32) -> bool {
    if pid <= 4 {
        return true;
    }
    if let Ok(self_pid) = get_current_pid() {
        if pid == self_pid.as_u32() {
            return true;
        }
    }
    false
}

/// Continuously monitors live processes with a persistent `sysinfo::System` cache
/// for high-speed LOLBin & ransomware command-line interception.
pub struct ActiveProcessGuard {
    sys: System,
    seen_flagged: HashSet<u32>,
}

impl ActiveProcessGuard {
    pub fn new() -> Self {
        Self {
            sys: System::new(),
            seen_flagged: HashSet::new(),
        }
    }

    pub fn scan_once(&mut self, trusted_apps: &[String]) -> Vec<SecurityAlertEvent> {
        self.sys.refresh_processes_specifics(
            ProcessesToUpdate::All,
            true,
            ProcessRefreshKind::nothing()
                .with_cmd(sysinfo::UpdateKind::OnlyIfNotSet)
                .with_exe(sysinfo::UpdateKind::OnlyIfNotSet),
        );

        let mut alerts = Vec::new();
        let my_pid = get_current_pid().map(|p| p.as_u32()).unwrap_or(0);

        for (pid, proc_info) in self.sys.processes() {
            let pid_u32 = pid.as_u32();
            if pid_u32 <= 4 || pid_u32 == my_pid || self.seen_flagged.contains(&pid_u32) {
                continue;
            }
            let name = proc_info.name().to_string_lossy().to_string();
            let name_lc = name.to_ascii_lowercase();
            if matches!(
                name_lc.as_str(),
                "aegisrust.exe"
                    | "aegis-daemon.exe"
                    | "aegisrust"
                    | "aegis-daemon"
                    | "explorer.exe"
                    | "lsass.exe"
                    | "csrss.exe"
                    | "wininit.exe"
                    | "services.exe"
            ) {
                continue;
            }
            if trusted_apps.iter().any(|t| t.eq_ignore_ascii_case(&name)) {
                continue;
            }

            let cmdline = proc_info
                .cmd()
                .iter()
                .map(|c| c.to_string_lossy().into_owned())
                .collect::<Vec<_>>()
                .join(" ");
            let cmd_lc = cmdline.to_ascii_lowercase();
            if cmd_lc.is_empty() {
                continue;
            }

            let hit = match_suspicious_cmdline(&name_lc, &cmd_lc);
            if let Some((severity, category, action_desc, reason)) = hit {
                self.seen_flagged.insert(pid_u32);
                alerts.push(SecurityAlertEvent {
                    id: format!("guard-{pid_u32}-{}", Utc::now().timestamp_millis()),
                    severity,
                    category,
                    source: "Active Blocker".to_string(),
                    app_name: Some(name),
                    pid: Some(pid_u32),
                    file_path: proc_info.exe().map(|p| p.to_path_buf()),
                    remote_endpoint: None,
                    action_attempted: action_desc.to_string(),
                    summary: format!(
                        "{reason} — Process paused pending your decision.\nCmd: {}",
                        truncate(&cmdline, 180)
                    ),
                    timestamp: Utc::now(),
                });
            }
        }
        // Cap set size in case of long uptimes.
        if self.seen_flagged.len() > 2048 {
            self.seen_flagged.clear();
        }
        alerts
    }
}

fn match_suspicious_cmdline(
    name_lc: &str,
    cmd_lc: &str,
) -> Option<(AlertSeverity, ThreatCategory, &'static str, &'static str)> {
    // Ransomware shadow-copy / backup destruction
    if (name_lc.contains("vssadmin") && cmd_lc.contains("delete") && cmd_lc.contains("shadows"))
        || (name_lc.contains("wbadmin") && cmd_lc.contains("delete") && cmd_lc.contains("catalog"))
        || (name_lc.contains("bcdedit") && cmd_lc.contains("recoveryenabled") && cmd_lc.contains("no"))
    {
        return Some((
            AlertSeverity::Critical,
            ThreatCategory::RansomwareBehavior,
            "Blocked attempt to delete Windows backup / shadow copies",
            "Matches ransomware recovery-disabling command pattern",
        ));
    }

    // Encoded / download-execute PowerShell LOLBin
    if (name_lc.contains("powershell") || name_lc.contains("pwsh"))
        && (cmd_lc.contains(" -enc ")
            || cmd_lc.contains("-encodedcommand")
            || cmd_lc.contains("frombase64string")
            || cmd_lc.contains("downloadstring")
            || cmd_lc.contains("invoke-expression"))
    {
        return Some((
            AlertSeverity::High,
            ThreatCategory::LolBinAbuse,
            "Intercepted obfuscated or remote-download PowerShell command",
            "Suspicious PowerShell LOLBin flags detected",
        ));
    }

    // Certutil / Bitsadmin / Mshta remote payload droppers
    if (name_lc.contains("certutil") && (cmd_lc.contains("-urlcache") || cmd_lc.contains("-split")))
        || (name_lc.contains("bitsadmin") && cmd_lc.contains("/transfer"))
        || (name_lc.contains("mshta")
            && (cmd_lc.contains("http://")
                || cmd_lc.contains("https://")
                || cmd_lc.contains("javascript:")
                || cmd_lc.contains("vbscript:")))
    {
        return Some((
            AlertSeverity::High,
            ThreatCategory::LolBinAbuse,
            "Intercepted suspicious Living-off-the-Land payload dropper",
            "Abuse of built-in OS download/script binary detected",
        ));
    }

    // Direct CLI registry Run-key persistence tampering
    if name_lc.contains("reg")
        && cmd_lc.contains("add")
        && cmd_lc.contains("currentversion\\run")
    {
        return Some((
            AlertSeverity::High,
            ThreatCategory::PersistenceChange,
            "Intercepted unauthorized startup Registry Run-key edit",
            "Process tried to register a persistent startup entry via reg.exe",
        ));
    }

    None
}

fn truncate(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        s.to_string()
    } else {
        let mut out: String = s.chars().take(max).collect();
        out.push_str("...");
        out
    }
}
