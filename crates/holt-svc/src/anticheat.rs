//! Upfront detection of kernel-mode anti-cheat loaders and drivers.
//!
//! Kernel-mode anti-cheat engines (Easy Anti-Cheat, BattlEye, Riot Vanguard)
//! require loading Ring 0 drivers and explicitly reject Low-IL restricted tokens
//! and virtualized registries. Detecting them before spawning provides clear,
//! actionable diagnostics instead of obscure bootstrapper failures.

use std::fs;
use std::path::Path;

const MAX_SCAN_ENTRIES: usize = 512;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AntiCheatEngine {
    EasyAntiCheat,
    BattlEye,
    RiotVanguard,
}

impl AntiCheatEngine {
    pub fn display_name(self) -> &'static str {
        match self {
            Self::EasyAntiCheat => "Easy Anti-Cheat",
            Self::BattlEye => "BattlEye",
            Self::RiotVanguard => "Riot Vanguard",
        }
    }
}

/// Inspects `exe_path` and its adjacent application directory (non-recursively
/// plus immediate subdirectories) for known kernel anti-cheat launchers or
/// drivers. Returns an actionable error before sandbox creation if found.
pub fn check_kernel_anticheat(exe_path: &Path) -> Result<(), String> {
    if let Some(name) = exe_path.file_name().and_then(|n| n.to_str())
        && let Some((engine, hit)) = match_anticheat_filename(name)
    {
        return Err(format_unsupported_error(engine, &hit));
    }

    let Some(parent) = exe_path.parent() else {
        return Ok(());
    };
    if is_system_binary_dir(parent) {
        return Ok(());
    }
    if let Some((engine, hit)) = scan_dir(parent, 1) {
        return Err(format_unsupported_error(engine, &hit));
    }
    Ok(())
}

fn format_unsupported_error(engine: AntiCheatEngine, artifact: &str) -> String {
    format!(
        "launch blocked: detected {} component '{}': games requiring kernel-mode anti-cheat drivers cannot run inside Holt's unprivileged Ring 0 sandbox",
        engine.display_name(),
        artifact
    )
}

fn is_system_binary_dir(dir: &Path) -> bool {
    let lower = dir.to_string_lossy().to_ascii_lowercase();
    lower.ends_with(r"\windows\system32")
        || lower.ends_with(r"\windows\syswow64")
        || lower.ends_with("/windows/system32")
        || lower.ends_with("/windows/syswow64")
}

fn scan_dir(dir: &Path, remaining_depth: usize) -> Option<(AntiCheatEngine, String)> {
    let rd = fs::read_dir(dir).ok()?;
    let mut subdirs = Vec::new();
    for entry in rd.take(MAX_SCAN_ENTRIES).flatten() {
        let path = entry.path();
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.file_type().is_symlink() {
            continue;
        }
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if meta.is_file() {
            if let Some(hit) = match_anticheat_filename(name) {
                return Some(hit);
            }
        } else if meta.is_dir() && remaining_depth > 0 {
            let lower = name.to_ascii_lowercase();
            if lower.contains("easyanticheat") || lower == "battleye" || lower.contains("vanguard")
            {
                subdirs.push(path);
            }
        }
    }

    for sub in subdirs {
        if let Some(hit) = scan_dir(&sub, remaining_depth - 1) {
            return Some(hit);
        }
    }
    None
}

fn match_anticheat_filename(name: &str) -> Option<(AntiCheatEngine, String)> {
    let lower = name.to_ascii_lowercase();
    if lower.starts_with("easyanticheat")
        && (lower.ends_with(".exe") || lower.ends_with(".sys") || lower.ends_with(".dll"))
    {
        return Some((AntiCheatEngine::EasyAntiCheat, name.to_string()));
    }
    if (lower.starts_with("beservice") && lower.ends_with(".exe"))
        || lower == "bedaisy.sys"
        || lower == "beload.sys"
        || (lower.starts_with("beclient") && (lower.ends_with(".exe") || lower.ends_with(".dll")))
    {
        return Some((AntiCheatEngine::BattlEye, name.to_string()));
    }
    if lower == "vgtray.exe" || lower == "vgc.exe" || lower == "vgk.sys" {
        return Some((AntiCheatEngine::RiotVanguard, name.to_string()));
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_dir(tag: &str) -> std::path::PathBuf {
        let ns = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let p = std::env::temp_dir().join(format!("holt-ac-{tag}-{ns}"));
        fs::create_dir_all(&p).unwrap();
        p
    }

    #[test]
    fn rejects_direct_and_adjacent_kernel_anticheat_binaries() {
        let root = temp_dir("detect");
        let eac_exe = root.join("EasyAntiCheat_EOS.exe");
        fs::write(&eac_exe, b"mz").unwrap();
        let err = check_kernel_anticheat(&eac_exe).unwrap_err();
        assert!(err.contains("Easy Anti-Cheat"), "{err}");

        let game_dir = root.join("game");
        let be_dir = game_dir.join("BattlEye");
        fs::create_dir_all(&be_dir).unwrap();
        let game_exe = game_dir.join("game.exe");
        fs::write(&game_exe, b"mz").unwrap();
        fs::write(be_dir.join("BEDaisy.sys"), b"sys").unwrap();
        let err = check_kernel_anticheat(&game_exe).unwrap_err();
        assert!(err.contains("BattlEye"), "{err}");
        assert!(err.contains("BEDaisy.sys"), "{err}");

        let vg_exe = root.join("vgc.exe");
        fs::write(&vg_exe, b"mz").unwrap();
        let err = check_kernel_anticheat(&vg_exe).unwrap_err();
        assert!(err.contains("Riot Vanguard"), "{err}");

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn allows_ordinary_executables() {
        let root = temp_dir("clean");
        let app_exe = root.join("notepad.exe");
        fs::write(&app_exe, b"mz").unwrap();
        assert!(check_kernel_anticheat(&app_exe).is_ok());
        let _ = fs::remove_dir_all(&root);
    }
}
