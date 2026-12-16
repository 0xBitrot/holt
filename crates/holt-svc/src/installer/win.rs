//! Windows-only sandboxed installer execution, ACL freezing, and profile generation.

use std::cell::{Cell, RefCell};
use std::ffi::OsString;
use std::fs;
use std::os::windows::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::process::Command;

use windows_sys::Win32::Foundation::HANDLE;
use windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT;

use super::{
    HOLT_APPS_ROOT, HOLT_PROFILES_ROOT, HOLT_SAVES_ROOT, InstallManifest, InstallerKind,
    StagedAttempt, classify_installer_source, count_files, detect_primary_exe, escape_toml,
    extract_zip_safely, install_in_place_with_rollback, installer_succeeded,
    remove_previous_install, render_installed_profile_with_exe, try_install_staged,
    validate_app_name, write_install_manifest,
};
use crate::box_registry::{BoxRegistry, wait_registered};
use crate::driver::DriverPort;
use crate::launcher::{InstallShimConfig, launch_sandboxed_with_shim};
use crate::security::{apply_protected_sddl, create_dir_with_sddl};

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
#[allow(clippy::too_many_arguments)]
pub(crate) fn install_application(
    driver: &DriverPort,
    boxes: &BoxRegistry,
    caller_pipe: HANDLE,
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

    create_dir_with_sddl(&save_dir, low_rw_sddl)?;

    let kind = classify_installer_source(src)?;
    let paths = InstallPaths {
        src,
        app_name: &app_name,
        install_dir: &install_dir,
        save_dir: &save_dir,
        profile_path: &profile_path,
        low_rw_sddl,
    };

    match kind {
        InstallerKind::Zip => {
            return finish_staged_install(&paths, "zip-unpack", |s| extract_zip_safely(src, s));
        }
        InstallerKind::SevenZip => {
            let tool = find_tool_exe(
                "7z.exe",
                &[
                    r"C:\Program Files\7-Zip\7z.exe",
                    r"C:\Program Files (x86)\7-Zip\7z.exe",
                ],
            )
            .ok_or_else(|| {
                "7z.exe not found on PATH or under Program Files\\7-Zip to unpack .7z archive"
                    .to_string()
            })?;
            return finish_staged_install(&paths, "7z-unpack", |s| run_7z_unpack(&tool, src, s));
        }
        InstallerKind::Msi => {
            match try_staged_install(&paths, "msi-admin-unpack", |s| run_msi_admin_unpack(src, s)) {
                StagedAttempt::Swapped(staged) => {
                    return finalize_install_outcome(&paths, "msi-admin-unpack", None, 0, staged);
                }
                StagedAttempt::Fatal(err) => return Err(err),
                StagedAttempt::ExtractFailed(_) => {}
            }
        }
        InstallerKind::InnoSetupExe => {
            if let Some(tool) = find_tool_exe("innoextract.exe", &[]) {
                match try_staged_install(&paths, "inno-unpack", |s| run_inno_unpack(&tool, src, s))
                {
                    StagedAttempt::Swapped(staged) => {
                        return finalize_install_outcome(&paths, "inno-unpack", None, 0, staged);
                    }
                    StagedAttempt::Fatal(err) => return Err(err),
                    StagedAttempt::ExtractFailed(_) => {}
                }
            }
        }
        InstallerKind::GenericExe => {}
    }

    run_sandboxed_installer(
        driver,
        boxes,
        caller_pipe,
        caller_pid,
        &paths,
        kind,
        args,
        use_shim,
    )
}

#[allow(clippy::too_many_arguments)]
fn run_sandboxed_installer(
    driver: &DriverPort,
    boxes: &BoxRegistry,
    caller_pipe: HANDLE,
    caller_pid: u32,
    paths: &InstallPaths<'_>,
    kind: InstallerKind,
    args: &[String],
    use_shim: bool,
) -> Result<InstallOutcome, String> {
    let source_path = paths.src.to_string_lossy();
    let src_dir = paths
        .src
        .parent()
        .and_then(|p| p.to_str())
        .ok_or_else(|| format!("installer path has no parent directory: {source_path}"))?;

    let (exe_path, launch_args): (String, Vec<String>) = if kind == InstallerKind::Msi {
        let mut a = vec![
            "/i".to_string(),
            source_path.into_owned(),
            "/qn".to_string(),
            format!("TARGETDIR={}", paths.install_dir),
        ];
        a.extend_from_slice(args);
        (r"C:\Windows\System32\msiexec.exe".to_string(), a)
    } else if kind == InstallerKind::InnoSetupExe {
        let mut a = Vec::with_capacity(args.len() + 1);
        if !args
            .iter()
            .any(|arg| arg.to_ascii_lowercase().starts_with("/dir="))
        {
            a.push(format!("/DIR={}", paths.install_dir));
        }
        a.extend_from_slice(args);
        (source_path.into_owned(), a)
    } else {
        (source_path.into_owned(), args.to_vec())
    };

    let want_shim = use_shim || kind != InstallerKind::Msi;
    let shim_dlls = if want_shim {
        Some(locate_trusted_shim_dlls()?)
    } else {
        None
    };

    let method = if use_shim {
        "sandbox-shim"
    } else if kind == InstallerKind::InnoSetupExe {
        "sandbox-inno"
    } else {
        "sandbox"
    };

    // The installer may need the files beside it (`setup-1.bin`, `Data\`), so
    // its folder is mounted read-only unless that would expose a broad host
    // directory such as Downloads; then only the installer file is mounted.
    let mount_source = if holt_policy::is_broad_host_dir(src_dir) {
        paths.src.to_string_lossy().into_owned()
    } else {
        src_dir.to_string()
    };

    let install_profile = format!(
        "name = \"install-{}\"\ntier = \"native\"\nnetwork = \"offline\"\nread_only_app_dir = true\napp_dir = \"{}\"\nsave_paths = [\"{}\"]\n\n[[mounts]]\npath = \"C:\\\\Program Files\"\nmode = \"overlay-cow\"\n\n[[mounts]]\npath = \"C:\\\\Program Files (x86)\"\nmode = \"overlay-cow\"\n\n[[mounts]]\npath = \"C:\\\\Users\\\\Public\\\\Desktop\"\nmode = \"overlay-cow\"\n\n[[mounts]]\npath = \"C:\\\\Users\\\\Public\\\\Documents\"\nmode = \"overlay-cow\"\n\n[hid]\nallow_gamepads = false\n\n[mitigations]\nallow_low_label_image_loads = true\n",
        escape_toml(paths.app_name),
        escape_toml(&mount_source),
        escape_toml(paths.install_dir),
    );

    let box_id_hex = RefCell::new(String::new());
    let exit_code = Cell::new(0u32);
    let installed = install_in_place_with_rollback(
        Path::new(paths.install_dir),
        |dir| create_dir_with_sddl(&dir.to_string_lossy(), paths.low_rw_sddl),
        |_| {
            let shim_cfg = shim_dlls.as_ref().map(|(x64, x86)| InstallShimConfig {
                dll_x64: x64.as_path(),
                dll_x86: x86.as_deref(),
                stub_scm: use_shim,
            });
            let active = launch_sandboxed_with_shim(
                driver,
                boxes,
                caller_pipe,
                caller_pid,
                &install_profile,
                &exe_path,
                &launch_args,
                Some(paths.install_dir),
                shim_cfg,
            )?;
            let id_hex = crate::rpc::format_box_id(&active.box_id);
            *box_id_hex.borrow_mut() = id_hex.clone();
            let code = wait_registered(driver, boxes, active)?.exit_code;
            exit_code.set(code);
            if installer_succeeded(code) {
                return Ok(());
            }
            Err(format!(
                "installer exited with code {code} in box {id_hex}; {} was rolled back",
                paths.install_dir
            ))
        },
        |dir| {
            let id_hex = box_id_hex.borrow().clone();
            let run_entries = if use_shim && !id_hex.is_empty() {
                crate::reg_hive::capture_run_entries_from_hive(&id_hex).unwrap_or_default()
            } else {
                Vec::new()
            };
            let files_installed = count_files(dir)?;
            write_install_manifest(
                dir,
                &InstallManifest {
                    app_name: paths.app_name.to_string(),
                    method: method.to_string(),
                    install_dir: paths.install_dir.to_string(),
                    files_installed,
                    run_entries,
                },
            )?;
            freeze_tree_readonly(dir)
        },
    )?;
    finalize_install_outcome(
        paths,
        method,
        Some(box_id_hex.into_inner()),
        exit_code.get(),
        installed,
    )
}

struct InstallPaths<'a> {
    src: &'a Path,
    app_name: &'a str,
    install_dir: &'a str,
    save_dir: &'a str,
    profile_path: &'a str,
    low_rw_sddl: &'a str,
}

fn finalize_install_outcome(
    paths: &InstallPaths<'_>,
    method: &str,
    box_id_hex: Option<String>,
    exit_code: u32,
    installed: super::StagedInstall,
) -> Result<InstallOutcome, String> {
    let detected_exe = detect_primary_exe(Path::new(paths.install_dir), paths.app_name)
        .map(|p| p.to_string_lossy().into_owned());
    let profile_toml = render_installed_profile_with_exe(
        paths.app_name,
        paths.install_dir,
        paths.save_dir,
        detected_exe.as_deref(),
    );
    fs::write(paths.profile_path, profile_toml).map_err(|e| {
        format!(
            "installed {}, but failed writing {}: {e}",
            paths.install_dir, paths.profile_path
        )
    })?;
    if let Some(previous) = &installed.previous {
        remove_previous_install(previous, Path::new(paths.install_dir))?;
    }
    Ok(InstallOutcome {
        name: paths.app_name.to_string(),
        method: method.to_string(),
        install_dir: paths.install_dir.to_string(),
        profile_path: paths.profile_path.to_string(),
        box_id_hex,
        exit_code,
        files_installed: installed.files,
    })
}

fn try_staged_install<F: FnOnce(&Path) -> Result<u64, String>>(
    paths: &InstallPaths<'_>,
    method: &str,
    extract: F,
) -> StagedAttempt {
    let manifest_files = Cell::new(0u64);
    try_install_staged(
        paths.src,
        Path::new(paths.install_dir),
        |staging| create_dir_with_sddl(&staging.to_string_lossy(), paths.low_rw_sddl),
        |staging| {
            let files = extract(staging)?;
            manifest_files.set(files);
            Ok(files)
        },
        |staging| {
            write_install_manifest(
                staging,
                &InstallManifest {
                    app_name: paths.app_name.to_string(),
                    method: method.to_string(),
                    install_dir: paths.install_dir.to_string(),
                    files_installed: manifest_files.get(),
                    run_entries: Vec::new(),
                },
            )?;
            freeze_tree_readonly(staging)
        },
    )
}

fn finish_staged_install<F: FnOnce(&Path) -> Result<u64, String>>(
    paths: &InstallPaths<'_>,
    method: &str,
    extract: F,
) -> Result<InstallOutcome, String> {
    match try_staged_install(paths, method, extract) {
        StagedAttempt::Swapped(staged) => finalize_install_outcome(paths, method, None, 0, staged),
        StagedAttempt::ExtractFailed(e) | StagedAttempt::Fatal(e) => Err(e),
    }
}

fn find_tool_exe(name: &str, fallbacks: &[&str]) -> Option<PathBuf> {
    if let Ok(exe) = std::env::current_exe()
        && let Some(parent) = exe.parent()
    {
        let sibling = parent.join(name);
        if sibling.is_file() {
            return Some(sibling);
        }
    }
    if let Ok(path_var) = std::env::var("PATH") {
        for dir in std::env::split_paths(&path_var) {
            let cand = dir.join(name);
            if cand.is_file() {
                return Some(cand);
            }
        }
    }
    fallbacks.iter().map(PathBuf::from).find(|p| p.is_file())
}

fn run_unpack_cmd(
    tool: &Path,
    args: &[OsString],
    label: &str,
    staging: &Path,
) -> Result<u64, String> {
    let status = Command::new(tool)
        .args(args)
        .status()
        .map_err(|e| format!("failed starting {label}: {e}"))?;
    if !status.success() {
        return Err(format!("{label} exited with {status}"));
    }
    count_files(staging)
}

fn run_msi_admin_unpack(msi_path: &Path, staging: &Path) -> Result<u64, String> {
    let args = [
        OsString::from("/a"),
        msi_path.as_os_str().to_os_string(),
        OsString::from("/qn"),
        OsString::from(format!("TARGETDIR={}", staging.display())),
    ];
    run_unpack_cmd(
        Path::new(r"C:\Windows\System32\msiexec.exe"),
        &args,
        "msiexec /a",
        staging,
    )?;
    // `msiexec /a` writes a copy of the `.msi` into `TARGETDIR`; remove it so
    // only extracted payload files are counted and frozen.
    if let Some(name) = msi_path.file_name() {
        let _ = fs::remove_file(staging.join(name));
    }
    count_files(staging)
}

fn run_7z_unpack(tool: &Path, archive: &Path, staging: &Path) -> Result<u64, String> {
    let args = [
        OsString::from("x"),
        OsString::from("-y"),
        OsString::from(format!("-o{}", staging.display())),
        archive.as_os_str().to_os_string(),
    ];
    run_unpack_cmd(tool, &args, "7z", staging)
}

fn run_inno_unpack(tool: &Path, exe: &Path, staging: &Path) -> Result<u64, String> {
    let args = [
        OsString::from("-s"),
        OsString::from("-d"),
        staging.as_os_str().to_os_string(),
        exe.as_os_str().to_os_string(),
    ];
    run_unpack_cmd(tool, &args, "innoextract", staging)
}

fn locate_trusted_shim_dlls() -> Result<(PathBuf, Option<PathBuf>), String> {
    let exe = std::env::current_exe()
        .map_err(|e| format!("failed resolving holt-svc binary path: {e}"))?;
    let dir = exe
        .parent()
        .ok_or_else(|| "holt-svc path has no parent directory".to_string())?;
    let x64 = [dir.join("holt_shim.dll"), dir.join("holt-shim.dll")]
        .into_iter()
        .find(|p| p.is_file())
        .ok_or_else(|| {
            format!(
                "holt-shim DLL not found alongside holt-svc.exe in {}",
                dir.display()
            )
        })?;
    let x86 = [dir.join("holt_shim32.dll"), dir.join("holt-shim32.dll")]
        .into_iter()
        .find(|p| p.is_file());
    Ok((x64, x86))
}

/// Replaces the DACL and mandatory integrity label on `root` and every
/// descendant file/directory so installers cannot leave `PROTECTED_DACL`,
/// Low-IL (`LW`), or reparse-point backdoors inside frozen app dirs.
fn freeze_tree_readonly(root: &Path) -> Result<(), String> {
    const DIR_RO_SDDL: &str =
        "D:P(A;OICI;GA;;;SY)(A;OICI;GA;;;BA)(A;OICI;GRGX;;;WD)S:(ML;OICI;NW;;;ME)";
    const FILE_RO_SDDL: &str = "D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGX;;;WD)S:(ML;;NW;;;ME)";

    freeze_entry_readonly(root, DIR_RO_SDDL, FILE_RO_SDDL)
}

fn freeze_entry_readonly(path: &Path, dir_sddl: &str, file_sddl: &str) -> Result<(), String> {
    let meta = fs::symlink_metadata(path)
        .map_err(|e| format!("failed inspecting {}: {e}", path.display()))?;
    if meta.file_type().is_symlink() || (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
    {
        return Err(format!(
            "refusing to freeze reparse point inside install tree: {}",
            path.display()
        ));
    }
    if meta.is_dir() {
        apply_protected_sddl(path, dir_sddl, true)?;
        let rd = fs::read_dir(path)
            .map_err(|e| format!("failed enumerating {}: {e}", path.display()))?;
        for entry in rd {
            let entry = entry.map_err(|e| format!("failed reading {}: {e}", path.display()))?;
            freeze_entry_readonly(&entry.path(), dir_sddl, file_sddl)?;
        }
    } else {
        apply_protected_sddl(path, file_sddl, true)?;
    }
    Ok(())
}
