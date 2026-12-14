//! Transactional application installer (`holt install`):
//! - Fast archive unpack (`.zip`) into a staging directory with path-traversal
//!   and decompression-bomb checks, swapped into `C:\HoltApps\<name>\` only
//!   after the whole archive extracted and was frozen read-only.
//! - Sandboxed installer execution (`.exe` / `.msi`) under offline Ring 0
//!   containment with optional `holt-shim.dll` SCM stubbing, followed by
//!   freezing the installed tree to Read-Only and generating a declarative
//!   profile under `C:\HoltProfiles\<name>.toml`.

use std::collections::BTreeSet;
use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::{Component, Path, PathBuf};
use std::sync::{Mutex, PoisonError};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use zip::ZipArchive;

pub const HOLT_APPS_ROOT: &str = r"C:\HoltApps";
pub const HOLT_SAVES_ROOT: &str = r"C:\HoltSaves";
pub const HOLT_PROFILES_ROOT: &str = r"C:\HoltProfiles";
pub const INSTALL_MANIFEST_FILE: &str = "holt-install-manifest.json";

/// Detected installer/archive format for `holt install`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InstallerKind {
    Zip,
    SevenZip,
    Msi,
    InnoSetupExe,
    GenericExe,
}

/// Captured `Run` / `RunOnce` entry recorded during sandboxed installation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RunOnceEntry {
    pub registry_key: String,
    pub value_name: String,
    pub command: String,
}

/// Machine-readable installation manifest stored inside the frozen app tree.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InstallManifest {
    pub app_name: String,
    pub method: String,
    pub install_dir: String,
    pub files_installed: u64,
    pub run_entries: Vec<RunOnceEntry>,
}

/// Classifies an archive or installer binary by extension and file signatures
/// (e.g. detecting Inno Setup EXEs for static extraction).
pub fn classify_installer_source(path: &Path) -> Result<InstallerKind, String> {
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_default();
    match ext.as_str() {
        "zip" => Ok(InstallerKind::Zip),
        "7z" => Ok(InstallerKind::SevenZip),
        "msi" => Ok(InstallerKind::Msi),
        "exe" => {
            if file_contains_inno_signature(path)? {
                Ok(InstallerKind::InnoSetupExe)
            } else {
                Ok(InstallerKind::GenericExe)
            }
        }
        _ => {
            let mut f =
                File::open(path).map_err(|e| format!("failed opening {}: {e}", path.display()))?;
            let mut magic = [0u8; 6];
            let n = f
                .read(&mut magic)
                .map_err(|e| format!("failed reading {}: {e}", path.display()))?;
            if n >= 4 && &magic[..4] == b"PK\x03\x04" {
                Ok(InstallerKind::Zip)
            } else if n >= 6 && &magic[..6] == b"7z\xBC\xAF\x27\x1C" {
                Ok(InstallerKind::SevenZip)
            } else {
                Ok(InstallerKind::GenericExe)
            }
        }
    }
}

fn file_contains_inno_signature(path: &Path) -> Result<bool, String> {
    const MARKERS: &[&[u8]] = &[
        b"Inno Setup Setup Data",
        b"Inno Setup Messages",
        b"JR.Inno.Setup",
    ];
    let mut f = File::open(path).map_err(|e| format!("failed opening {}: {e}", path.display()))?;
    let mut buf = vec![0u8; 256 * 1024];
    let mut total_scanned = 0usize;
    const MAX_SCAN_BYTES: usize = 8 * 1024 * 1024;
    let max_marker = MARKERS.iter().map(|m| m.len()).max().unwrap_or(0);
    let mut overlap = 0usize;
    while total_scanned < MAX_SCAN_BYTES {
        let n = f
            .read(&mut buf[overlap..])
            .map_err(|e| format!("failed scanning {}: {e}", path.display()))?;
        if n == 0 {
            break;
        }
        let valid = overlap + n;
        let hay = &buf[..valid];
        if MARKERS
            .iter()
            .any(|m| hay.windows(m.len()).any(|w| w == *m))
        {
            return Ok(true);
        }
        total_scanned += n;
        overlap = valid.min(max_marker.saturating_sub(1));
        if overlap > 0 {
            buf.copy_within(valid - overlap..valid, 0);
        }
    }
    Ok(false)
}

pub fn write_install_manifest(dir: &Path, manifest: &InstallManifest) -> Result<(), String> {
    let json = serde_json::to_string_pretty(manifest)
        .map_err(|e| format!("failed serializing install manifest: {e}"))?;
    let path = dir.join(INSTALL_MANIFEST_FILE);
    fs::write(&path, json).map_err(|e| format!("failed writing {}: {e}", path.display()))
}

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
        let entry_name = entry
            .name()
            .map_err(|e| format!("archive entry {idx} has invalid name: {e}"))?
            .into_owned();
        if entry.is_symlink() {
            return Err(format!("archive entry '{entry_name}' is a symlink"));
        }
        let Some(rel) = entry.enclosed_name() else {
            return Err(format!(
                "archive entry '{entry_name}' contains path traversal"
            ));
        };
        if rel.components().any(|c| {
            matches!(
                c,
                Component::ParentDir | Component::RootDir | Component::Prefix(_)
            )
        }) {
            return Err(format!(
                "archive entry '{entry_name}' is not a safe relative path"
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
                .map_err(|e| format!("failed reading {entry_name}: {e}"))?;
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

/// Result of [`install_zip_staged`] and [`install_in_place_with_rollback`]:
/// the new tree is live at the install directory, and the replaced tree (if
/// any) still needs removing.
#[derive(Debug, PartialEq, Eq)]
pub struct StagedInstall {
    pub files: u64,
    pub previous: Option<PathBuf>,
}

/// Outcome of [`try_install_staged`], separating extraction failures (where
/// MSI/Inno installers may safely fall back to sandboxed execution) from
/// non-retryable finalization, swap, or post-swap errors.
#[derive(Debug, PartialEq, Eq)]
pub enum StagedAttempt {
    Swapped(StagedInstall),
    ExtractFailed(String),
    Fatal(String),
}

/// Install directories that an installation in this process currently owns.
static INSTALLS_IN_PROGRESS: Mutex<BTreeSet<String>> = Mutex::new(BTreeSet::new());

/// Exclusive claim on an install directory for the duration of one install
/// attempt. [`install_in_place_with_rollback`] runs the installer directly in
/// the final directory and its rollback deletes that directory by name, so
/// without this claim a failing attempt would delete whatever a concurrent
/// install had swapped in meanwhile. Concurrent attempts are refused rather
/// than queued, since a sandboxed installer can run indefinitely.
struct InstallDirClaim(String);

impl InstallDirClaim {
    fn acquire(install_dir: &Path) -> Result<Self, String> {
        // Windows paths are case-insensitive: `Foo` and `foo` are one app dir.
        let key = install_dir.to_string_lossy().to_ascii_lowercase();
        let mut claimed = INSTALLS_IN_PROGRESS
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if !claimed.insert(key.clone()) {
            return Err(format!(
                "another installation into {} is already in progress",
                install_dir.display()
            ));
        }
        Ok(Self(key))
    }
}

impl Drop for InstallDirClaim {
    fn drop(&mut self) {
        INSTALLS_IN_PROGRESS
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&self.0);
    }
}

/// Extracts `archive_path` into a fresh sibling of `install_dir`, runs
/// `prepare` before and `finalize` after extraction on that staging tree, and
/// only then swaps it into `install_dir`. Any failure before the swap leaves
/// `install_dir` exactly as it was and removes the staging tree.
pub fn install_zip_staged(
    archive_path: &Path,
    install_dir: &Path,
    prepare: impl FnOnce(&Path) -> Result<(), String>,
    finalize: impl FnOnce(&Path) -> Result<(), String>,
) -> Result<StagedInstall, String> {
    install_staged(
        archive_path,
        install_dir,
        prepare,
        |staging| extract_zip_safely(archive_path, staging),
        finalize,
    )
}

/// Generic transactional staging pipeline shared across static archive/package
/// unpackers (`.zip`, `.7z`, administrative `.msi`, and `innoextract`).
/// Fails without touching anything while another install into `install_dir`
/// is in progress.
pub fn try_install_staged(
    source_path: &Path,
    install_dir: &Path,
    prepare: impl FnOnce(&Path) -> Result<(), String>,
    extract: impl FnOnce(&Path) -> Result<u64, String>,
    finalize: impl FnOnce(&Path) -> Result<(), String>,
) -> StagedAttempt {
    let _claim = match InstallDirClaim::acquire(install_dir) {
        Ok(claim) => claim,
        Err(e) => return StagedAttempt::Fatal(e),
    };
    let staging = match sibling_path(install_dir, "staging") {
        Ok(p) => p,
        Err(e) => return StagedAttempt::Fatal(e),
    };
    if let Err(e) = prepare(&staging) {
        let _ = fs::remove_dir_all(&staging);
        return StagedAttempt::Fatal(e);
    }
    let files = match extract(&staging).and_then(|files| require_files(files, source_path)) {
        Ok(files) => files,
        Err(e) => {
            let _ = fs::remove_dir_all(&staging);
            return StagedAttempt::ExtractFailed(e);
        }
    };
    if let Err(e) = finalize(&staging) {
        let _ = fs::remove_dir_all(&staging);
        return StagedAttempt::Fatal(e);
    }
    match swap_into_place(&staging, install_dir) {
        Ok(previous) => StagedAttempt::Swapped(StagedInstall { files, previous }),
        Err(e) => {
            let _ = fs::remove_dir_all(&staging);
            StagedAttempt::Fatal(e)
        }
    }
}

/// Convenience wrapper over [`try_install_staged`] when no fallback path exists.
pub fn install_staged(
    source_path: &Path,
    install_dir: &Path,
    prepare: impl FnOnce(&Path) -> Result<(), String>,
    extract: impl FnOnce(&Path) -> Result<u64, String>,
    finalize: impl FnOnce(&Path) -> Result<(), String>,
) -> Result<StagedInstall, String> {
    match try_install_staged(source_path, install_dir, prepare, extract, finalize) {
        StagedAttempt::Swapped(staged) => Ok(staged),
        StagedAttempt::ExtractFailed(e) | StagedAttempt::Fatal(e) => Err(e),
    }
}

/// Moves an existing `install_dir` aside, then runs `prepare`, `install`, and
/// `finalize` against a fresh `install_dir`, so installers that record their
/// own absolute install path see the final location. If any step fails or
/// the install produced no files, the new tree is removed and the previous
/// one restored. Fails without touching anything while another install into
/// `install_dir` is in progress.
pub fn install_in_place_with_rollback(
    install_dir: &Path,
    prepare: impl FnOnce(&Path) -> Result<(), String>,
    install: impl FnOnce(&Path) -> Result<(), String>,
    finalize: impl FnOnce(&Path) -> Result<(), String>,
) -> Result<StagedInstall, String> {
    let _claim = InstallDirClaim::acquire(install_dir)?;
    let previous = move_aside(install_dir)?;
    let result = prepare(install_dir)
        .and_then(|()| install(install_dir))
        .and_then(|()| count_files(install_dir))
        .and_then(|files| require_files(files, install_dir))
        .and_then(|files| finalize(install_dir).map(|()| files));
    match result {
        Ok(files) => Ok(StagedInstall { files, previous }),
        Err(cause) => Err(roll_back(install_dir, previous.as_deref(), cause)),
    }
}

fn require_files(files: u64, source: &Path) -> Result<u64, String> {
    if files == 0 {
        return Err(format!(
            "{} produced no files; refusing to replace the installed application",
            source.display()
        ));
    }
    Ok(files)
}

fn roll_back(install_dir: &Path, previous: Option<&Path>, cause: String) -> String {
    if let Err(e) = fs::remove_dir_all(install_dir)
        && e.kind() != std::io::ErrorKind::NotFound
    {
        let kept = previous
            .map(|p| format!("; previous install kept at {}", p.display()))
            .unwrap_or_default();
        return format!(
            "{cause}; failed removing partial install {}: {e}{kept}",
            install_dir.display()
        );
    }
    if let Some(prev) = previous
        && let Err(e) = fs::rename(prev, install_dir)
    {
        return format!(
            "{cause}; failed restoring previous install from {}: {e}",
            prev.display()
        );
    }
    cause
}

/// Deletes the tree [`install_zip_staged`] or [`install_in_place_with_rollback`] moved aside.
pub fn remove_previous_install(previous: &Path, install_dir: &Path) -> Result<(), String> {
    fs::remove_dir_all(previous).map_err(|e| {
        format!(
            "installed {}, but failed removing the previous version at {}: {e}",
            install_dir.display(),
            previous.display()
        )
    })
}

/// Moves `staged` to `target`, first moving an existing `target` aside.
/// Returns where the old tree went.
fn swap_into_place(staged: &Path, target: &Path) -> Result<Option<PathBuf>, String> {
    let previous = move_aside(target)?;
    if let Err(e) = fs::rename(staged, target) {
        if let Some(aside) = &previous
            && let Err(restore) = fs::rename(aside, target)
        {
            return Err(format!(
                "failed moving new install into {}: {e}; previous install left at {}: {restore}",
                target.display(),
                aside.display()
            ));
        }
        return Err(format!(
            "failed moving new install into {}: {e}",
            target.display()
        ));
    }
    Ok(previous)
}

/// Renames an existing `target` to a hidden sibling and returns its new path.
fn move_aside(target: &Path) -> Result<Option<PathBuf>, String> {
    if fs::symlink_metadata(target).is_err() {
        return Ok(None);
    }
    let aside = sibling_path(target, "previous")?;
    fs::rename(target, &aside).map_err(|e| {
        format!(
            "failed moving existing install {} aside (is the app running?): {e}",
            target.display()
        )
    })?;
    Ok(Some(aside))
}

fn sibling_path(path: &Path, tag: &str) -> Result<PathBuf, String> {
    let (Some(parent), Some(name)) = (path.parent(), path.file_name()) else {
        return Err(format!("{} has no parent directory", path.display()));
    };
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    Ok(parent.join(format!(
        ".{}.{tag}-{}-{nanos}",
        name.to_string_lossy(),
        std::process::id()
    )))
}

/// Returns whether a sandboxed installer's exit code means it installed.
/// Windows Installer (and setup engines following it) report success with a
/// pending or started reboot as `ERROR_SUCCESS_REBOOT_REQUIRED` (3010) and
/// `ERROR_SUCCESS_REBOOT_INITIATED` (1641).
pub fn installer_succeeded(exit_code: u32) -> bool {
    matches!(exit_code, 0 | 3010 | 1641)
}

/// Renders a default offline Ring 0 runtime profile for an installed application.
pub fn render_installed_profile(name: &str, install_dir: &str, save_dir: &str) -> String {
    render_installed_profile_with_exe(name, install_dir, save_dir, None)
}

/// Renders a default offline Ring 0 runtime profile, optionally recording the
/// primary launch executable (`default_exe`).
pub fn render_installed_profile_with_exe(
    name: &str,
    install_dir: &str,
    save_dir: &str,
    default_exe: Option<&str>,
) -> String {
    let exe_line = default_exe
        .map(|exe| format!("default_exe = \"{}\"\n", escape_toml(exe)))
        .unwrap_or_default();
    format!(
        "name = \"{}\"\ntier = \"native\"\nnetwork = \"offline\"\nread_only_app_dir = true\napp_dir = \"{}\"\n{exe_line}save_paths = [\"{}\"]\n\n[hid]\nallow_gamepads = true\n",
        escape_toml(name),
        escape_toml(install_dir),
        escape_toml(save_dir),
    )
}

/// Scans `root` (up to depth 4) for candidate application executables,
/// filtering out common uninstallers, crash handlers, and redistributables,
/// ranked with the most likely primary binary first.
pub fn scan_candidate_exes(root: &Path, app_name_hint: &str) -> Vec<PathBuf> {
    let mut candidates: Vec<(i64, PathBuf)> = Vec::new();
    let hint_lower = app_name_hint
        .to_ascii_lowercase()
        .replace(['-', '_', ' '], "");
    collect_exe_candidates(root, 0, &hint_lower, &mut candidates);
    candidates.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
    candidates.into_iter().map(|(_, p)| p).collect()
}

/// Picks the best primary executable inside an installed app directory, if any.
pub fn detect_primary_exe(root: &Path, app_name_hint: &str) -> Option<PathBuf> {
    scan_candidate_exes(root, app_name_hint).into_iter().next()
}

fn collect_exe_candidates(
    dir: &Path,
    depth: usize,
    hint_lower: &str,
    out: &mut Vec<(i64, PathBuf)>,
) {
    if depth > 4 {
        return;
    }
    let Ok(rd) = fs::read_dir(dir) else {
        return;
    };
    for entry in rd.flatten() {
        let path = entry.path();
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.file_type().is_symlink() {
            continue;
        }
        let name = entry.file_name().to_string_lossy().to_string();
        if meta.is_dir() {
            if name.starts_with('.') {
                continue;
            }
            let lower_dir = name.to_ascii_lowercase();
            if matches!(
                lower_dir.as_str(),
                "_redist" | "_commonredist" | "redist" | "directx" | "vcredist" | "md5"
            ) {
                continue;
            }
            collect_exe_candidates(&path, depth + 1, hint_lower, out);
            continue;
        }
        if !meta.is_file() {
            continue;
        }
        let lower = name.to_ascii_lowercase();
        if !lower.ends_with(".exe") {
            continue;
        }
        if is_noise_exe_name(&lower) {
            continue;
        }
        let stem = lower.trim_end_matches(".exe").replace(['-', '_', ' '], "");
        let mut score: i64 = 100 - (depth as i64 * 18);
        // A one- or two-letter stem ("a.exe") is a substring of almost any
        // hint, so only stems long enough to be a real name may match that way.
        if !hint_lower.is_empty()
            && (stem.contains(hint_lower) || (stem.len() >= 3 && hint_lower.contains(&stem)))
        {
            score += 80;
        }
        if lower.ends_with("-win64-shipping.exe") {
            score += 40;
        }
        // Larger binaries are usually the actual game/app rather than tiny stubs.
        let size_mb = (meta.len() / (1024 * 1024)).min(50) as i64;
        score += size_mb;
        out.push((score, path));
    }
}

fn is_noise_exe_name(lower: &str) -> bool {
    const PREFIXES: &[&str] = &[
        "unins",
        "uninstall",
        "vcredist",
        "vc_redist",
        "dxsetup",
        "ueprereq",
        "ue4prereq",
        "unitycrashhandler",
        "crashhandler",
        "crashreport",
        "quicksfv",
        "redist",
        "dotnetfx",
        "ndp4",
        "physx",
        "openal",
    ];
    if PREFIXES.iter().any(|p| lower.starts_with(p)) {
        return true;
    }
    const CONTAINS: &[&str] = &[
        "crashreporter",
        "crashpad",
        "uninstall",
        "prereqsetup",
        "cleanup",
        "updater",
    ];
    CONTAINS.iter().any(|c| lower.contains(c))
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
pub fn count_files(dir: &Path) -> Result<u64, String> {
    let rd = fs::read_dir(dir).map_err(|e| format!("failed reading {}: {e}", dir.display()))?;
    let mut total = 0u64;
    for entry in rd {
        let entry = entry.map_err(|e| format!("failed reading {}: {e}", dir.display()))?;
        let p = entry.path();
        let meta = entry
            .metadata()
            .map_err(|e| format!("failed reading {}: {e}", p.display()))?;
        if meta.is_dir() {
            total += count_files(&p)?;
        } else if meta.is_file() {
            total += 1;
        }
    }
    Ok(total)
}

fn escape_toml(s: &str) -> String {
    s.replace('\\', "\\\\").replace('"', "\\\"")
}

#[cfg(windows)]
pub mod win;

#[cfg(test)]
mod tests;
