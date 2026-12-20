use std::io;
use std::path::Path;

pub const AUTOSTART_APP_NAME: &str = "AegisRust";

/// Generate a Linux XDG autostart `.desktop` entry launching minimized to tray.
pub fn linux_autostart_desktop_content(exe_path: &Path) -> String {
    format!(
        "[Desktop Entry]\nType=Application\nName={AUTOSTART_APP_NAME}\nComment=AegisRust real-time antivirus & endpoint security\nExec=\"{}\" --minimized\nTerminal=false\nX-GNOME-Autostart-enabled=true\nCategories=System;Security;\n",
        exe_path.display()
    )
}

/// Generate a macOS `LaunchAgents` plist launching minimized to tray on login.
pub fn macos_launch_agent_plist(exe_path: &Path) -> String {
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>com.aegisrust.desktop</string>
  <key>ProgramArguments</key>
  <array>
    <string>{}</string>
    <string>--minimized</string>
  </array>
  <key>RunAtLoad</key><true/>
</dict>
</plist>
"#,
        exe_path.display()
    )
}

/// Generate a Linux user-level systemd unit for `aegis-daemon`.
pub fn linux_daemon_systemd_unit(daemon_exe: &Path) -> String {
    format!(
        "[Unit]\nDescription=AegisRust Background Security Daemon\nAfter=default.target\n\n[Service]\nExecStart=\"{}\"\nRestart=on-failure\nRestartSec=5\n\n[Install]\nWantedBy=default.target\n",
        daemon_exe.display()
    )
}

#[cfg(target_os = "windows")]
pub fn enable_autostart(exe_path: &Path) -> io::Result<()> {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let value = format!("\"{}\" --minimized", exe_path.display());
    let status = std::process::Command::new("reg")
        .args([
            "add",
            r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run",
            "/v",
            AUTOSTART_APP_NAME,
            "/t",
            "REG_SZ",
            "/d",
            &value,
            "/f",
        ])
        .creation_flags(CREATE_NO_WINDOW)
        .status()?;
    if status.success() {
        Ok(())
    } else {
        Err(io::Error::other("reg add autostart failed"))
    }
}

#[cfg(target_os = "windows")]
pub fn disable_autostart() -> io::Result<()> {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let _ = std::process::Command::new("reg")
        .args([
            "delete",
            r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run",
            "/v",
            AUTOSTART_APP_NAME,
            "/f",
        ])
        .creation_flags(CREATE_NO_WINDOW)
        .status()?;
    Ok(())
}

#[cfg(target_os = "windows")]
pub fn is_autostart_enabled() -> bool {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    std::process::Command::new("reg")
        .args([
            "query",
            r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run",
            "/v",
            AUTOSTART_APP_NAME,
        ])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
}

#[cfg(target_os = "linux")]
pub fn enable_autostart(exe_path: &Path) -> io::Result<()> {
    let dir = dirs::config_dir()
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "XDG config dir not found"))?
        .join("autostart");
    std::fs::create_dir_all(&dir)?;
    std::fs::write(
        dir.join("aegisrust.desktop"),
        linux_autostart_desktop_content(exe_path),
    )
}

#[cfg(target_os = "linux")]
pub fn disable_autostart() -> io::Result<()> {
    if let Some(dir) = dirs::config_dir() {
        let p = dir.join("autostart/aegisrust.desktop");
        if p.exists() {
            std::fs::remove_file(p)?;
        }
    }
    Ok(())
}

#[cfg(target_os = "linux")]
pub fn is_autostart_enabled() -> bool {
    dirs::config_dir()
        .map(|d| d.join("autostart/aegisrust.desktop").exists())
        .unwrap_or(false)
}

#[cfg(target_os = "macos")]
pub fn enable_autostart(exe_path: &Path) -> io::Result<()> {
    let dir = dirs::home_dir()
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "home dir not found"))?
        .join("Library/LaunchAgents");
    std::fs::create_dir_all(&dir)?;
    std::fs::write(
        dir.join("com.aegisrust.desktop.plist"),
        macos_launch_agent_plist(exe_path),
    )
}

#[cfg(target_os = "macos")]
pub fn disable_autostart() -> io::Result<()> {
    if let Some(home) = dirs::home_dir() {
        let p = home.join("Library/LaunchAgents/com.aegisrust.desktop.plist");
        if p.exists() {
            std::fs::remove_file(p)?;
        }
    }
    Ok(())
}

#[cfg(target_os = "macos")]
pub fn is_autostart_enabled() -> bool {
    dirs::home_dir()
        .map(|h| h.join("Library/LaunchAgents/com.aegisrust.desktop.plist").exists())
        .unwrap_or(false)
}

/// Spawn `aegis-daemon` silently in the background if located beside the current binary.
pub fn ensure_daemon_running() -> io::Result<bool> {
    let current = std::env::current_exe()?;
    let Some(dir) = current.parent() else {
        return Ok(false);
    };
    let bin_name = if cfg!(target_os = "windows") {
        "aegis-daemon.exe"
    } else {
        "aegis-daemon"
    };
    let daemon_path = dir.join(bin_name);
    if !daemon_path.exists() {
        return Ok(false);
    }
    let mut cmd = std::process::Command::new(daemon_path);
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }
    let _ = cmd.spawn()?;
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generates_valid_linux_and_macos_autostart_files() {
        let desktop = linux_autostart_desktop_content(Path::new("/usr/bin/aegisrust"));
        assert!(desktop.contains("Exec=\"/usr/bin/aegisrust\" --minimized"));
        assert!(desktop.contains("X-GNOME-Autostart-enabled=true"));

        let plist = macos_launch_agent_plist(Path::new("/Applications/AegisRust.app/Contents/MacOS/aegisrust"));
        assert!(plist.contains("com.aegisrust.desktop"));
        assert!(plist.contains("<string>--minimized</string>"));
        assert!(plist.contains("<key>RunAtLoad</key><true/>"));

        let unit = linux_daemon_systemd_unit(Path::new("/usr/bin/aegis-daemon"));
        assert!(unit.contains("ExecStart=\"/usr/bin/aegis-daemon\""));
    }
}
