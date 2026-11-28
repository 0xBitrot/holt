//! Transactional application installer (`holt install`):
//! - Fast archive unpack (`.zip`) directly into `C:\HoltApps\<name>\` with
//!   path-traversal and decompression-bomb checks.
//! - Sandboxed installer execution (`.exe` / `.msi`) under offline Ring 0
//!   containment with optional `holt-shim.dll` SCM stubbing, followed by
//!   freezing the installed tree to Read-Only and generating a declarative
//!   profile under `C:\HoltProfiles\<name>.toml`.

use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::{Component, Path};

use zip::ZipArchive;

pub const HOLT_APPS_ROOT: &str = r"C:\HoltApps";
pub const HOLT_SAVES_ROOT: &str = r"C:\HoltSaves";
pub const HOLT_PROFILES_ROOT: &str = r"C:\HoltProfiles";

const MAX_ARCHIVE_FILES: u64 = 50_000;
const MAX_ARCHIVE_BYTES: u64 = 16 * 1024 * 1024 * 1024; // 16 GiB

/// Validates a logical application name (`[A-Za-z0-9_-]`, 1..=48 chars, no reserved device names).
pub fn validate_app_name(name: &str) -> Result<String, String> {
    let trimmed = name.trim();
    if trimmed.is_empty() || trimmed.len() > 48 {
        return Err("app name must be 1..=48 characters".to_string());
    }
    if !trimmed
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(format!(
            "invalid app name '{trimmed}': only ASCII letters, digits, '-' and '_' are allowed"
        ));
    }
    let upper = trimmed.to_ascii_uppercase();
    const RESERVED: &[&str] = &[
        "CON", "PRN", "AUX", "NUL", "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8",
        "COM9", "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
    ];
    if RESERVED.contains(&upper.as_str()) {
        return Err(format!(
            "invalid app name '{trimmed}': reserved Windows name"
        ));
    }
    Ok(trimmed.to_string())
}

/// Safely extracts a `.zip` archive into `dest_dir`, rejecting path traversal,
/// absolute/drive paths, symlinks, and decompression bombs. Returns file count.
pub fn extract_zip_safely(archive_path: &Path, dest_dir: &Path) -> Result<u64, String> {
    let file = File::open(archive_path)
        .map_err(|e| format!("failed opening archive {}: {e}", archive_path.display()))?;
    let mut zip = ZipArchive::new(file)
        .map_err(|e| format!("invalid zip archive {}: {e}", archive_path.display()))?;

    if (zip.len() as u64) > MAX_ARCHIVE_FILES {
        return Err(format!(
            "archive exceeds maximum file count ({MAX_ARCHIVE_FILES})"
        ));
    }

    fs::create_dir_all(dest_dir)
        .map_err(|e| format!("failed creating {}: {e}", dest_dir.display()))?;

    let mut files_extracted = 0u64;
    let mut total_bytes = 0u64;
    let mut copy_buf = vec![0u8; 64 * 1024];

    for idx in 0..zip.len() {
        let mut entry = zip
            .by_index(idx)
            .map_err(|e| format!("failed reading zip entry {idx}: {e}"))?;
        let Some(rel) = entry.enclosed_name() else {
            return Err(format!(
                "archive entry '{}' contains path traversal",
                entry.name()
            ));
        };
        if rel.components().any(|c| {
            matches!(
                c,
                Component::ParentDir | Component::RootDir | Component::Prefix(_)
            )
        }) {
            return Err(format!(
                "archive entry '{}' is not a safe relative path",
                entry.name()
            ));
        }
        let target = dest_dir.join(&rel);
        if entry.is_dir() {
            fs::create_dir_all(&target)
                .map_err(|e| format!("failed creating dir {}: {e}", target.display()))?;
            continue;
        }
        if let Some(parent) = target.parent() {
            fs::create_dir_all(parent)
                .map_err(|e| format!("failed creating parent {}: {e}", parent.display()))?;
        }
        let mut out = File::create(&target)
            .map_err(|e| format!("failed creating {}: {e}", target.display()))?;
        loop {
            let n = entry
                .read(&mut copy_buf)
                .map_err(|e| format!("failed reading {}: {e}", entry.name()))?;
            if n == 0 {
                break;
            }
            total_bytes = total_bytes.saturating_add(n as u64);
            if total_bytes > MAX_ARCHIVE_BYTES {
                return Err(format!(
                    "archive exceeded maximum unpacked size ({MAX_ARCHIVE_BYTES} bytes)"
                ));
            }
            out.write_all(&copy_buf[..n])
                .map_err(|e| format!("failed writing {}: {e}", target.display()))?;
        }
        files_extracted += 1;
    }

    Ok(files_extracted)
}

/// Renders a default offline Ring 0 runtime profile for an installed application.
pub fn render_installed_profile(name: &str, install_dir: &str, save_dir: &str) -> String {
    format!(
        "name = \"{}\"\ntier = \"native\"\nnetwork = \"offline\"\nread_only_app_dir = true\napp_dir = \"{}\"\nsave_paths = [\"{}\"]\n\n[hid]\nallow_gamepads = true\n",
        escape_toml(name),
        escape_toml(install_dir),
        escape_toml(save_dir),
    )
}

/// Lists all TOML profiles stored under `profiles_root`.
pub fn list_profiles_in(profiles_root: &Path) -> Result<Vec<crate::rpc::ProfileEntry>, String> {
    let mut out = Vec::new();
    let entries = match fs::read_dir(profiles_root) {
        Ok(e) => e,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(out),
        Err(e) => return Err(format!("failed reading {}: {e}", profiles_root.display())),
    };
    for entry in entries.flatten() {
        let p = entry.path();
        if p.extension().and_then(|e| e.to_str()) != Some("toml") {
            continue;
        }
        let Some(stem) = p.file_stem().and_then(|s| s.to_str()) else {
            continue;
        };
        if let Ok(toml) = fs::read_to_string(&p) {
            out.push(crate::rpc::ProfileEntry {
                name: stem.to_string(),
                path: p.to_string_lossy().into_owned(),
                toml,
            });
        }
    }
    out.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(out)
}

/// Counts regular files recursively under `dir`.
pub fn count_files_recursive(dir: &Path) -> u64 {
    let Ok(rd) = fs::read_dir(dir) else {
        return 0;
    };
    let mut total = 0u64;
    for entry in rd.flatten() {
        let p = entry.path();
        if let Ok(meta) = entry.metadata() {
            if meta.is_dir() {
                total += count_files_recursive(&p);
            } else if meta.is_file() {
                total += 1;
            }
        }
    }
    total
}

fn escape_toml(s: &str) -> String {
    s.replace('\\', "\\\\").replace('"', "\\\"")
}

#[cfg(windows)]
pub mod win {
    use std::ffi::c_void;
    use std::fs;
    use std::path::{Path, PathBuf};
    use std::ptr::null_mut;

    use windows_sys::Win32::Foundation::{GetLastError, LocalFree};
    use windows_sys::Win32::Security::Authorization::{
        ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1, SE_FILE_OBJECT,
        SetNamedSecurityInfoW,
    };
    use windows_sys::Win32::Security::{
        DACL_SECURITY_INFORMATION, GetSecurityDescriptorDacl, PROTECTED_DACL_SECURITY_INFORMATION,
    };

    use super::{
        HOLT_APPS_ROOT, HOLT_PROFILES_ROOT, HOLT_SAVES_ROOT, count_files_recursive, escape_toml,
        extract_zip_safely, render_installed_profile, validate_app_name,
    };
    use crate::driver::{DriverPort, to_wide_nul};
    use crate::launcher::{create_dir_with_sddl, launch_sandboxed_with_shim};

    pub struct InstallOutcome {
        pub name: String,
        pub method: String,
        pub install_dir: String,
        pub profile_path: String,
        pub box_id_hex: Option<String>,
        pub exit_code: u32,
        pub files_installed: u64,
    }

    /// Runs transactional installation: fast `.zip` unpack or offline sandboxed
    /// installer execution (with optional `holt-shim.dll`), followed by freezing
    /// the installed app tree read-only and writing `C:\HoltProfiles\<name>.toml`.
    pub fn install_application(
        driver: &DriverPort,
        caller_pid: u32,
        name: &str,
        source_path: &str,
        args: &[String],
        use_shim: bool,
    ) -> Result<InstallOutcome, String> {
        let app_name = validate_app_name(name)?;
        let src = Path::new(source_path);
        if !src.is_file() {
            return Err(format!("installer source not found: {source_path}"));
        }

        let ro_root_sddl = "D:(A;OICI;GA;;;SY)(A;OICI;GA;;;BA)(A;OICI;GRGX;;;WD)";
        let low_rw_sddl = "D:(A;OICI;GA;;;SY)(A;OICI;GA;;;BA)(A;OICI;GA;;;WD)S:(ML;OICI;NW;;;LW)";

        create_dir_with_sddl(HOLT_APPS_ROOT, ro_root_sddl)?;
        create_dir_with_sddl(HOLT_SAVES_ROOT, ro_root_sddl)?;
        create_dir_with_sddl(HOLT_PROFILES_ROOT, ro_root_sddl)?;

        let install_dir = format!(r"{HOLT_APPS_ROOT}\{app_name}");
        let save_dir = format!(r"{HOLT_SAVES_ROOT}\{app_name}");
        let profile_path = format!(r"{HOLT_PROFILES_ROOT}\{app_name}.toml");

        create_dir_with_sddl(&install_dir, low_rw_sddl)?;
        create_dir_with_sddl(&save_dir, low_rw_sddl)?;

        let ext = src
            .extension()
            .and_then(|e| e.to_str())
            .map(|s| s.to_ascii_lowercase())
            .unwrap_or_default();

        if ext == "zip" {
            let files_installed = extract_zip_safely(src, Path::new(&install_dir))?;
            freeze_tree_readonly(Path::new(&install_dir))?;
            let profile_toml = render_installed_profile(&app_name, &install_dir, &save_dir);
            fs::write(&profile_path, profile_toml)
                .map_err(|e| format!("failed writing {profile_path}: {e}"))?;
            return Ok(InstallOutcome {
                name: app_name,
                method: "zip-unpack".to_string(),
                install_dir,
                profile_path,
                box_id_hex: None,
                exit_code: 0,
                files_installed,
            });
        }

        // Sandboxed installer execution (`.exe` or `.msi`): offline, `DirectRw` on
        // `install_dir`, `ReadOnly` on the installer source directory, and opt-in
        // `holt-shim.dll` SCM stubbing if `--shim` was requested.
        let src_dir = src
            .parent()
            .and_then(|p| p.to_str())
            .ok_or_else(|| format!("installer path has no parent directory: {source_path}"))?;

        let (exe_path, launch_args): (String, Vec<String>) = if ext == "msi" {
            let mut a = vec![
                "/i".to_string(),
                source_path.to_string(),
                "/qn".to_string(),
                format!("TARGETDIR={install_dir}"),
            ];
            a.extend_from_slice(args);
            (r"C:\Windows\System32\msiexec.exe".to_string(), a)
        } else {
            (source_path.to_string(), args.to_vec())
        };

        let shim_path: Option<PathBuf> = if use_shim {
            let p = locate_trusted_shim_dll()?;
            Some(p)
        } else {
            None
        };

        let install_profile = format!(
            "name = \"install-{}\"\ntier = \"native\"\nnetwork = \"offline\"\nread_only_app_dir = true\napp_dir = \"{}\"\nsave_paths = [\"{}\"]\n\n[hid]\nallow_gamepads = false\n",
            escape_toml(&app_name),
            escape_toml(src_dir),
            escape_toml(&install_dir),
        );

        let outcome = launch_sandboxed_with_shim(
            driver,
            caller_pid,
            &install_profile,
            &exe_path,
            &launch_args,
            Some(&install_dir),
            true,
            shim_path.as_deref(),
        )?;

        let exit_code = outcome.exit_code.unwrap_or(1);
        let box_id_hex = crate::rpc::format_box_id(&outcome.box_id);
        let files_installed = count_files_recursive(Path::new(&install_dir));

        if exit_code == 0 {
            freeze_tree_readonly(Path::new(&install_dir))?;
            let profile_toml = render_installed_profile(&app_name, &install_dir, &save_dir);
            fs::write(&profile_path, profile_toml)
                .map_err(|e| format!("failed writing {profile_path}: {e}"))?;
        }

        Ok(InstallOutcome {
            name: app_name,
            method: if use_shim {
                "sandbox-shim".to_string()
            } else {
                "sandbox".to_string()
            },
            install_dir,
            profile_path,
            box_id_hex: Some(box_id_hex),
            exit_code,
            files_installed,
        })
    }

    fn locate_trusted_shim_dll() -> Result<PathBuf, String> {
        let exe = std::env::current_exe()
            .map_err(|e| format!("failed resolving holt-svc binary path: {e}"))?;
        let dir = exe
            .parent()
            .ok_or_else(|| "holt-svc path has no parent directory".to_string())?;
        let candidate = dir.join("holt_shim.dll");
        if candidate.is_file() {
            return Ok(candidate);
        }
        let alt = dir.join("holt-shim.dll");
        if alt.is_file() {
            return Ok(alt);
        }
        Err(format!(
            "holt-shim DLL not found alongside holt-svc.exe in {}",
            dir.display()
        ))
    }

    /// Replaces the DACL on `root` (and all inherited descendants) with a
    /// Read-Only policy for non-administrators so future `holt run` executions
    /// cannot mutate installed binaries.
    fn freeze_tree_readonly(root: &Path) -> Result<(), String> {
        let sddl = to_wide_nul("D:P(A;OICI;GA;;;SY)(A;OICI;GA;;;BA)(A;OICI;GRGX;;;WD)");
        let mut sd: *mut c_void = null_mut();
        // SAFETY: Valid NUL-terminated SDDL string; freed via `LocalFree`.
        if unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl.as_ptr(),
                SDDL_REVISION_1,
                &mut sd,
                null_mut(),
            )
        } == 0
            || sd.is_null()
        {
            return Err(format!(
                "ConvertStringSecurityDescriptorToSecurityDescriptorW failed: Win32 error {}",
                unsafe { GetLastError() }
            ));
        }

        let mut dacl_present = 0i32;
        let mut dacl_defaulted = 0i32;
        let mut dacl = null_mut();
        // SAFETY: Extracts DACL pointer owned by `sd`.
        let ok = unsafe {
            GetSecurityDescriptorDacl(sd, &mut dacl_present, &mut dacl, &mut dacl_defaulted)
        };
        if ok == 0 || dacl_present == 0 {
            let err = unsafe { GetLastError() };
            unsafe { LocalFree(sd) };
            return Err(format!(
                "GetSecurityDescriptorDacl failed: Win32 error {err}"
            ));
        }

        let mut path_wide = to_wide_nul(&root.to_string_lossy());
        // SAFETY: Applies protected Read-Only DACL onto the installed directory tree.
        let rc = unsafe {
            SetNamedSecurityInfoW(
                path_wide.as_mut_ptr(),
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                null_mut(),
                null_mut(),
                dacl,
                null_mut(),
            )
        };
        // SAFETY: Frees SDDL security descriptor.
        unsafe { LocalFree(sd) };
        if rc != 0 {
            return Err(format!(
                "SetNamedSecurityInfoW({}) failed: Win32 error {rc}",
                root.display()
            ));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;
    use std::time::{SystemTime, UNIX_EPOCH};
    use zip::write::SimpleFileOptions;

    fn temp_dir(tag: &str) -> PathBuf {
        let ns = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let p = std::env::temp_dir().join(format!("holt-installer-{tag}-{ns}"));
        fs::create_dir_all(&p).unwrap();
        p
    }

    #[test]
    fn validates_app_names_and_rejects_traversal_and_reserved() {
        assert_eq!(validate_app_name("my_game-1").unwrap(), "my_game-1");
        assert!(validate_app_name("").is_err());
        assert!(validate_app_name("../evil").is_err());
        assert!(validate_app_name("CON").is_err());
        assert!(validate_app_name("foo/bar").is_err());
    }

    #[test]
    fn unpacks_valid_zip_and_rejects_zip_slip() {
        let dir = temp_dir("zip");
        let good_zip = dir.join("app.zip");
        {
            let f = File::create(&good_zip).unwrap();
            let mut zw = zip::ZipWriter::new(f);
            zw.start_file("bin/app.txt", SimpleFileOptions::default())
                .unwrap();
            zw.write_all(b"hello-holt").unwrap();
            zw.finish().unwrap();
        }
        let dest = dir.join("out");
        let count = extract_zip_safely(&good_zip, &dest).unwrap();
        assert_eq!(count, 1);
        assert_eq!(
            fs::read_to_string(dest.join("bin").join("app.txt")).unwrap(),
            "hello-holt"
        );

        let evil_zip = dir.join("evil.zip");
        {
            let f = File::create(&evil_zip).unwrap();
            let mut zw = zip::ZipWriter::new(f);
            zw.start_file("../escape.txt", SimpleFileOptions::default())
                .unwrap();
            zw.write_all(b"nope").unwrap();
            zw.finish().unwrap();
        }
        let err = extract_zip_safely(&evil_zip, &dir.join("out2")).unwrap_err();
        assert!(err.contains("traversal"));

        let profile = render_installed_profile("demo", r"C:\HoltApps\demo", r"C:\HoltSaves\demo");
        let parsed = holt_policy::Profile::from_toml(&profile).unwrap();
        assert_eq!(parsed.name, "demo");
        assert!(parsed.read_only_app_dir);
        assert_eq!(parsed.app_dir.as_deref(), Some(r"C:\HoltApps\demo"));
        assert_eq!(parsed.save_paths, vec![r"C:\HoltSaves\demo".to_string()]);

        let _ = fs::remove_dir_all(&dir);
    }
}
