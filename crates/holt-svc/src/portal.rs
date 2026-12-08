//! Out-of-process host-to-sandbox file and explicit clipboard portals.
//!
//! Each sandbox gets two dedicated Ring 0 enforced portal directories under
//! `C:\HoltBoxes\<id>\Portal`:
//! - `In` (`ReadOnly` to the sandbox): host copies explicitly user-selected files
//!   or one-shot clipboard text here.
//! - `Out` (`DirectRw` to the sandbox): sandbox writes export files here for
//!   explicit host-initiated retrieval.

use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::box_store::HOLT_BOXES_ROOT;
use crate::rpc::{format_box_id, parse_box_id};

pub const MAX_CLIPBOARD_PORTAL_BYTES: usize = 1024 * 1024; // 1 MiB
pub const MAX_FILE_PORTAL_BYTES: u64 = 512 * 1024 * 1024; // 512 MiB

/// Validates a single flat filename for portal import/export (no paths, ADS, or reserved names).
pub fn validate_portal_filename(name: &str) -> Result<String, String> {
    let trimmed = name.trim();
    if trimmed.is_empty() || trimmed.len() > 180 {
        return Err("portal filename must be 1..=180 characters".to_string());
    }
    if trimmed == "." || trimmed == ".." {
        return Err(format!("invalid portal filename '{trimmed}'"));
    }
    if trimmed.chars().any(|c| {
        matches!(
            c,
            '/' | '\\' | ':' | '\0' | '*' | '?' | '"' | '<' | '>' | '|'
        )
    }) {
        return Err(format!(
            "portal filename '{trimmed}' contains forbidden path or stream characters"
        ));
    }
    let stem = trimmed
        .split('.')
        .next()
        .unwrap_or(trimmed)
        .to_ascii_uppercase();
    const RESERVED: &[&str] = &[
        "CON", "PRN", "AUX", "NUL", "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8",
        "COM9", "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
    ];
    if RESERVED.contains(&stem.as_str()) {
        return Err(format!("portal filename '{trimmed}' uses a reserved name"));
    }
    Ok(trimmed.to_string())
}

/// Copies a single host file into `<boxes_root>/<box_id>/Portal/In/<dest_name>`.
pub fn import_file_in(
    boxes_root: &Path,
    box_id_hex: &str,
    host_src: &Path,
    dest_name: Option<&str>,
) -> Result<(PathBuf, u64), String> {
    let meta = fs::metadata(host_src)
        .map_err(|e| format!("failed reading host file {}: {e}", host_src.display()))?;
    if !meta.is_file() {
        return Err(format!(
            "source is not a regular file: {}",
            host_src.display()
        ));
    }
    if meta.len() > MAX_FILE_PORTAL_BYTES {
        return Err(format!(
            "file exceeds portal size cap ({MAX_FILE_PORTAL_BYTES} bytes)"
        ));
    }
    let raw_name = match dest_name {
        Some(n) => n,
        None => host_src
            .file_name()
            .and_then(|s| s.to_str())
            .ok_or_else(|| "host source path has no valid UTF-8 filename".to_string())?,
    };
    let src = File::open(host_src)
        .map_err(|e| format!("failed opening host file {}: {e}", host_src.display()))?;
    import_reader_in(boxes_root, box_id_hex, src, raw_name)
}

/// Copies a single file from `<boxes_root>/<box_id>/Portal/Out/<src_name>` to `host_dst`.
pub fn export_file_in(
    boxes_root: &Path,
    box_id_hex: &str,
    src_name: &str,
    host_dst: &Path,
) -> Result<u64, String> {
    let src = open_export_source(boxes_root, box_id_hex, src_name)?;
    write_export(src, host_dst)
}

/// Opens and validates `<boxes_root>/<box_id>/Portal/Out/<src_name>` for export.
/// Rejects reparse points / symlinks and verifies the final handle path stays
/// directly inside `<boxes_root>/<box_id>/Portal/Out`.
pub fn open_export_source(
    boxes_root: &Path,
    box_id_hex: &str,
    src_name: &str,
) -> Result<File, String> {
    let canonical = format_box_id(&parse_box_id(box_id_hex)?);
    let safe_name = validate_portal_filename(src_name)?;
    let out_dir = verify_portal_dir_no_reparse(boxes_root, &canonical, "Out")?;
    let src_file = open_non_reparse_portal_file(&out_dir, &safe_name)?;
    let meta = src_file
        .metadata()
        .map_err(|e| format!("failed reading export metadata: {e}"))?;
    if !meta.is_file() {
        return Err(format!("portal export entry '{safe_name}' is not a file"));
    }
    if meta.len() > MAX_FILE_PORTAL_BYTES {
        return Err(format!(
            "export file exceeds portal size cap ({MAX_FILE_PORTAL_BYTES} bytes)"
        ));
    }
    Ok(src_file)
}

/// Copies `src` to `host_dst` through [`replace_file`], creating missing
/// parent directories first.
pub fn write_export(mut src: File, host_dst: &Path) -> Result<u64, String> {
    if let Some(parent) = host_dst.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)
            .map_err(|e| format!("failed creating destination dir {}: {e}", parent.display()))?;
    }
    replace_file(host_dst, |out| copy_capped(&mut src, out))
}

/// Writes a new temporary sibling of `dst` with `fill` and renames it over
/// `dst` only after `fill` and the flush succeeded, so a failed transfer
/// never truncates or partially overwrites the existing file.
fn replace_file(
    dst: &Path,
    fill: impl FnOnce(&mut File) -> Result<u64, String>,
) -> Result<u64, String> {
    let (Some(parent), Some(name)) = (dst.parent(), dst.file_name()) else {
        return Err(format!("destination has no file name: {}", dst.display()));
    };
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let tmp = parent.join(format!(
        ".{}.holt-{}-{nanos}.tmp",
        name.to_string_lossy(),
        std::process::id()
    ));
    let mut tmp_file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&tmp)
        .map_err(|e| format!("failed creating {}: {e}", tmp.display()))?;
    let written = fill(&mut tmp_file).and_then(|n| {
        tmp_file
            .sync_all()
            .map(|()| n)
            .map_err(|e| format!("failed flushing {}: {e}", dst.display()))
    });
    drop(tmp_file);
    let result = written.and_then(|n| {
        fs::rename(&tmp, dst)
            .map(|()| n)
            .map_err(|e| format!("failed replacing {}: {e}", dst.display()))
    });
    if result.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    result
}

fn copy_capped(src: &mut impl Read, dst: &mut File) -> Result<u64, String> {
    let mut buf = vec![0u8; 64 * 1024];
    let mut total = 0u64;
    loop {
        let n = src
            .read(&mut buf)
            .map_err(|e| format!("failed reading portal source: {e}"))?;
        if n == 0 {
            return Ok(total);
        }
        total = total.saturating_add(n as u64);
        if total > MAX_FILE_PORTAL_BYTES {
            return Err(format!(
                "file exceeds portal size cap ({MAX_FILE_PORTAL_BYTES} bytes)"
            ));
        }
        dst.write_all(&buf[..n])
            .map_err(|e| format!("failed writing portal destination: {e}"))?;
    }
}

/// Writes explicit one-shot user clipboard text into `<boxes_root>/<box_id>/Portal/In/clipboard.txt`.
pub fn paste_clipboard_in(
    boxes_root: &Path,
    box_id_hex: &str,
    text: &str,
) -> Result<(PathBuf, usize), String> {
    if text.len() > MAX_CLIPBOARD_PORTAL_BYTES {
        return Err(format!(
            "clipboard payload exceeds limit ({MAX_CLIPBOARD_PORTAL_BYTES} bytes)"
        ));
    }
    let canonical = format_box_id(&parse_box_id(box_id_hex)?);
    let in_dir = verify_portal_dir_no_reparse(boxes_root, &canonical, "In")?;
    let dst = in_dir.join("clipboard.txt");
    reject_existing_reparse(&dst)?;
    replace_file(&dst, |out| {
        out.write_all(text.as_bytes())
            .map(|()| text.len() as u64)
            .map_err(|e| format!("failed writing clipboard portal file: {e}"))
    })?;
    Ok((dst, text.len()))
}

/// Copies from an already-opened caller-authorized `src_file` into
/// `C:\HoltBoxes\<box_id>\Portal\In\<safe_name>` (eliminates confused-deputy reads).
pub fn import_from_opened_file(
    box_id_hex: &str,
    src_file: File,
    raw_name: &str,
) -> Result<(String, u64), String> {
    let meta = src_file
        .metadata()
        .map_err(|e| format!("failed reading source file metadata: {e}"))?;
    if !meta.is_file() {
        return Err("source is not a regular file".to_string());
    }
    if meta.len() > MAX_FILE_PORTAL_BYTES {
        return Err(format!(
            "file exceeds portal size cap ({MAX_FILE_PORTAL_BYTES} bytes)"
        ));
    }
    let (dst, total) =
        import_reader_in(Path::new(HOLT_BOXES_ROOT), box_id_hex, src_file, raw_name)?;
    Ok((dst.to_string_lossy().into_owned(), total))
}

fn import_reader_in(
    boxes_root: &Path,
    box_id_hex: &str,
    mut src: impl Read,
    raw_name: &str,
) -> Result<(PathBuf, u64), String> {
    let canonical = format_box_id(&parse_box_id(box_id_hex)?);
    let safe_name = validate_portal_filename(raw_name)?;
    let in_dir = verify_portal_dir_no_reparse(boxes_root, &canonical, "In")?;
    let dst = in_dir.join(&safe_name);
    reject_existing_reparse(&dst)?;
    let total = replace_file(&dst, |out| copy_capped(&mut src, out))?;
    Ok((dst, total))
}

pub fn paste_clipboard(box_id_hex: &str, text: &str) -> Result<(String, usize), String> {
    let (dst, bytes) = paste_clipboard_in(Path::new(HOLT_BOXES_ROOT), box_id_hex, text)?;
    Ok((dst.to_string_lossy().into_owned(), bytes))
}

fn reject_existing_reparse(path: &Path) -> Result<(), String> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(format!(
                    "refusing portal operation on symlink: {}",
                    path.display()
                ));
            }
            #[cfg(windows)]
            {
                use std::os::windows::fs::MetadataExt;
                const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
                if (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
                    return Err(format!(
                        "refusing portal operation on reparse point: {}",
                        path.display()
                    ));
                }
            }
            Ok(())
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(format!("failed inspecting {}: {e}", path.display())),
    }
}

#[cfg(not(windows))]
fn verify_portal_dir_no_reparse(
    boxes_root: &Path,
    box_id: &str,
    leaf: &str,
) -> Result<PathBuf, String> {
    let mut cur = fs::canonicalize(boxes_root)
        .map_err(|_| format!("portal boxes root not found: {}", boxes_root.display()))?;
    for segment in [box_id, "Portal", leaf] {
        cur = cur.join(segment);
        let meta = fs::symlink_metadata(&cur)
            .map_err(|_| format!("portal directory not found: {}", cur.display()))?;
        if meta.file_type().is_symlink() || !meta.is_dir() {
            return Err(format!(
                "portal directory is invalid or a symlink: {}",
                cur.display()
            ));
        }
    }
    Ok(cur)
}

#[cfg(not(windows))]
fn open_non_reparse_portal_file(verified_out_dir: &Path, label: &str) -> Result<File, String> {
    let path = verified_out_dir.join(label);
    let meta = fs::symlink_metadata(&path)
        .map_err(|e| format!("portal export file '{label}' not found: {e}"))?;
    if meta.file_type().is_symlink() {
        return Err(format!("portal export entry '{label}' is a symlink"));
    }
    let canon_file = fs::canonicalize(&path)
        .map_err(|e| format!("portal export file '{label}' not found: {e}"))?;
    if canon_file.parent() != Some(verified_out_dir) {
        return Err(format!(
            "portal export entry '{label}' resolves outside Portal\\Out"
        ));
    }
    File::open(&path).map_err(|e| format!("portal export file '{label}' not found: {e}"))
}

#[cfg(windows)]
fn query_handle_info(
    handle: windows_sys::Win32::Foundation::HANDLE,
    label: &str,
) -> Result<windows_sys::Win32::Storage::FileSystem::BY_HANDLE_FILE_INFORMATION, String> {
    use std::mem::zeroed;
    use windows_sys::Win32::Foundation::GetLastError;
    use windows_sys::Win32::Storage::FileSystem::{
        BY_HANDLE_FILE_INFORMATION, GetFileInformationByHandle,
    };

    let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { zeroed() };
    // SAFETY: Caller passes a valid open Win32 file or directory handle.
    if unsafe { GetFileInformationByHandle(handle, &mut info) } == 0 {
        return Err(format!(
            "GetFileInformationByHandle({label}) failed: Win32 error {}",
            unsafe { GetLastError() }
        ));
    }
    Ok(info)
}

#[cfg(windows)]
fn open_verified_dir_no_reparse(dir: &Path) -> Result<crate::security::HandleGuard, String> {
    use std::ptr::{null, null_mut};
    use windows_sys::Win32::Foundation::{GetLastError, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_REPARSE_POINT,
        FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_READ_ATTRIBUTES,
        FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING,
    };

    let wide = crate::driver::to_wide_nul(&dir.to_string_lossy());
    // SAFETY: Opens directory attributes without following a reparse point at the leaf.
    let handle = unsafe {
        CreateFileW(
            wide.as_ptr(),
            FILE_READ_ATTRIBUTES,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            null(),
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
            null_mut(),
        )
    };
    if handle == INVALID_HANDLE_VALUE || handle.is_null() {
        return Err(format!(
            "portal directory not found ({}): Win32 error {}",
            dir.display(),
            unsafe { GetLastError() }
        ));
    }
    let guard = crate::security::HandleGuard(handle);

    let info = query_handle_info(guard.0, &dir.display().to_string())?;
    if (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
        return Err(format!(
            "portal directory '{}' is a reparse point",
            dir.display()
        ));
    }
    if (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) == 0 {
        return Err(format!(
            "portal path '{}' is not a directory",
            dir.display()
        ));
    }
    Ok(guard)
}

#[cfg(windows)]
fn verify_portal_dir_no_reparse(
    boxes_root: &Path,
    box_id: &str,
    leaf: &str,
) -> Result<PathBuf, String> {
    let trusted_root = fs::canonicalize(boxes_root)
        .map_err(|_| format!("portal boxes root not found: {}", boxes_root.display()))?;
    let mut cur = trusted_root;
    let mut leaf_guard = None;
    for segment in [box_id, "Portal", leaf] {
        cur = cur.join(segment);
        leaf_guard = Some(open_verified_dir_no_reparse(&cur)?);
    }
    let final_dir = final_path_by_handle(leaf_guard.as_ref().unwrap().0)?;
    if !strip_nt_dos_prefix(&final_dir)
        .eq_ignore_ascii_case(strip_nt_dos_prefix(&cur.to_string_lossy()))
    {
        return Err(format!(
            "portal directory '{}' resolved to unexpected path '{final_dir}'",
            cur.display()
        ));
    }
    Ok(cur)
}

#[cfg(windows)]
fn open_non_reparse_portal_file(verified_out_dir: &Path, label: &str) -> Result<File, String> {
    use std::os::windows::io::{AsRawHandle, FromRawHandle, RawHandle};
    use std::ptr::{null, null_mut};
    use windows_sys::Win32::Foundation::{
        GENERIC_READ, GetLastError, HANDLE, INVALID_HANDLE_VALUE,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_REPARSE_POINT,
        FILE_FLAG_OPEN_REPARSE_POINT, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE,
        OPEN_EXISTING,
    };

    let path = verified_out_dir.join(label);
    let wide = crate::driver::to_wide_nul(&path.to_string_lossy());
    // SAFETY: Opens file without traversing a reparse point at the leaf.
    let handle = unsafe {
        CreateFileW(
            wide.as_ptr(),
            GENERIC_READ,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            null(),
            OPEN_EXISTING,
            FILE_FLAG_OPEN_REPARSE_POINT,
            null_mut(),
        )
    };
    if handle == INVALID_HANDLE_VALUE || handle.is_null() {
        return Err(format!(
            "portal export file '{label}' not found: Win32 error {}",
            unsafe { GetLastError() }
        ));
    }
    // SAFETY: `handle` is an owned Win32 file handle from `CreateFileW`.
    let file = unsafe { File::from_raw_handle(handle as RawHandle) };
    let raw = file.as_raw_handle() as HANDLE;

    let info = query_handle_info(raw, label)?;
    if (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
        return Err(format!("portal export entry '{label}' is a reparse point"));
    }
    if (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0 {
        return Err(format!("portal export entry '{label}' is not a file"));
    }

    let final_path = final_path_by_handle(raw)?;
    let expected_dir_lossy = verified_out_dir.to_string_lossy();
    let clean_file = Path::new(strip_nt_dos_prefix(&final_path));
    let clean_dir_str = strip_nt_dos_prefix(&expected_dir_lossy);
    let Some(parent) = clean_file.parent().and_then(|p| p.to_str()) else {
        return Err(format!(
            "portal export entry '{label}' has no parent directory"
        ));
    };
    if !parent.eq_ignore_ascii_case(clean_dir_str) {
        return Err(format!(
            "portal export entry '{label}' resolves outside Portal\\Out"
        ));
    }
    Ok(file)
}

#[cfg(windows)]
fn final_path_by_handle(handle: windows_sys::Win32::Foundation::HANDLE) -> Result<String, String> {
    use windows_sys::Win32::Foundation::GetLastError;
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_NAME_NORMALIZED, GetFinalPathNameByHandleW, VOLUME_NAME_DOS,
    };

    let mut buf = vec![0u16; 512];
    loop {
        // SAFETY: Queries normalized DOS path for an open handle.
        let len = unsafe {
            GetFinalPathNameByHandleW(
                handle,
                buf.as_mut_ptr(),
                buf.len() as u32,
                VOLUME_NAME_DOS | FILE_NAME_NORMALIZED,
            )
        };
        if len == 0 {
            return Err(format!(
                "GetFinalPathNameByHandleW failed: Win32 error {}",
                unsafe { GetLastError() }
            ));
        }
        if (len as usize) < buf.len() {
            return Ok(String::from_utf16_lossy(&buf[..len as usize]));
        }
        buf.resize(len as usize + 1, 0);
    }
}

#[cfg(windows)]
fn strip_nt_dos_prefix(p: &str) -> &str {
    p.strip_prefix(r"\\?\").unwrap_or(p)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_dir(tag: &str) -> PathBuf {
        let ns = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let p = std::env::temp_dir().join(format!("holt-portal-{tag}-{ns}"));
        fs::create_dir_all(&p).unwrap();
        p
    }

    #[test]
    fn validates_portal_filenames_and_blocks_traversal_and_ads() {
        assert_eq!(validate_portal_filename("save.dat").unwrap(), "save.dat");
        assert!(validate_portal_filename("../secret").is_err());
        assert!(validate_portal_filename(r"sub\file.txt").is_err());
        assert!(validate_portal_filename("file.txt:ads").is_err());
        assert!(validate_portal_filename("NUL.txt").is_err());
    }

    #[test]
    fn roundtrips_import_export_and_clipboard_paste() {
        let root = temp_dir("rt");
        let id = "00112233445566778899aabbccddeeff";
        fs::create_dir_all(root.join(id).join("Portal").join("In")).unwrap();
        fs::create_dir_all(root.join(id).join("Portal").join("Out")).unwrap();

        let host_in = root.join("doc.txt");
        fs::write(&host_in, b"imported-content").unwrap();
        let (in_dst, n) = import_file_in(&root, id, &host_in, None).unwrap();
        assert_eq!(n, 16);
        assert_eq!(fs::read_to_string(&in_dst).unwrap(), "imported-content");

        let (clip_dst, cn) = paste_clipboard_in(&root, id, "pasted-token").unwrap();
        assert_eq!(cn, 12);
        assert_eq!(fs::read_to_string(&clip_dst).unwrap(), "pasted-token");

        fs::write(
            root.join(id).join("Portal").join("Out").join("out.bin"),
            b"exported",
        )
        .unwrap();
        let host_out = root.join("exports").join("out.bin");
        let en = export_file_in(&root, id, "out.bin", &host_out).unwrap();
        assert_eq!(en, 8);
        assert_eq!(fs::read_to_string(&host_out).unwrap(), "exported");

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn failed_export_never_touches_existing_host_file() {
        let root = temp_dir("export-fail");
        let id = "00112233445566778899aabbccddeeff";
        fs::create_dir_all(root.join(id).join("Portal").join("Out")).unwrap();
        let host_dst = root.join("host").join("keep.txt");
        fs::create_dir_all(host_dst.parent().unwrap()).unwrap();
        fs::write(&host_dst, b"precious").unwrap();

        let err = export_file_in(&root, id, "missing.bin", &host_dst).unwrap_err();
        assert!(err.contains("not found"), "{err}");
        assert_eq!(fs::read(&host_dst).unwrap(), b"precious");

        let err = export_file_in(&root, id, "../escape", &host_dst).unwrap_err();
        assert!(err.contains("forbidden"), "{err}");
        assert_eq!(fs::read(&host_dst).unwrap(), b"precious");

        let names: Vec<_> = fs::read_dir(host_dst.parent().unwrap())
            .unwrap()
            .flatten()
            .map(|e| e.file_name())
            .collect();
        assert_eq!(names, vec![std::ffi::OsString::from("keep.txt")]);

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn export_replaces_existing_host_file_and_leaves_no_temp() {
        let root = temp_dir("export-replace");
        let id = "00112233445566778899aabbccddeeff";
        let out = root.join(id).join("Portal").join("Out");
        fs::create_dir_all(&out).unwrap();
        fs::write(out.join("new.bin"), b"fresh").unwrap();
        let host_dir = root.join("host");
        fs::create_dir_all(&host_dir).unwrap();
        let host_dst = host_dir.join("target.bin");
        fs::write(&host_dst, b"older and longer").unwrap();

        assert_eq!(export_file_in(&root, id, "new.bin", &host_dst).unwrap(), 5);
        assert_eq!(fs::read(&host_dst).unwrap(), b"fresh");
        assert_eq!(fs::read_dir(&host_dir).unwrap().count(), 1);

        let _ = fs::remove_dir_all(&root);
    }

    /// Yields `good` bytes, then fails like a dropped network share would.
    struct FailingReader {
        good: &'static [u8],
        sent: bool,
    }

    impl Read for FailingReader {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            if self.sent {
                return Err(std::io::Error::other("injected read failure"));
            }
            self.sent = true;
            buf[..self.good.len()].copy_from_slice(self.good);
            Ok(self.good.len())
        }
    }

    #[test]
    fn failed_import_keeps_the_previously_imported_file() {
        let root = temp_dir("import-fail");
        let id = "00112233445566778899aabbccddeeff";
        let in_dir = root.join(id).join("Portal").join("In");
        fs::create_dir_all(&in_dir).unwrap();
        fs::write(in_dir.join("doc.txt"), b"previous import").unwrap();

        let src = FailingReader {
            good: b"partial",
            sent: false,
        };
        let err = import_reader_in(&root, id, src, "doc.txt").unwrap_err();
        assert!(err.contains("injected read failure"), "{err}");
        assert_eq!(
            fs::read(in_dir.join("doc.txt")).unwrap(),
            b"previous import"
        );
        assert_eq!(fs::read_dir(&in_dir).unwrap().count(), 1);

        let (dst, n) = import_reader_in(&root, id, &b"fresh"[..], "doc.txt").unwrap();
        assert_eq!(n, 5);
        assert_eq!(fs::read(dst).unwrap(), b"fresh");
        assert_eq!(fs::read_dir(&in_dir).unwrap().count(), 1);

        let _ = fs::remove_dir_all(&root);
    }

    #[cfg(unix)]
    #[test]
    fn rejects_symlink_escape_in_portal_out_and_in() {
        let root = temp_dir("symlink");
        let id = "00112233445566778899aabbccddeeff";
        let in_dir = root.join(id).join("Portal").join("In");
        let out_dir = root.join(id).join("Portal").join("Out");
        fs::create_dir_all(&in_dir).unwrap();
        fs::create_dir_all(&out_dir).unwrap();

        let host_secret = root.join("secret.txt");
        fs::write(&host_secret, b"top-secret").unwrap();
        std::os::unix::fs::symlink(&host_secret, out_dir.join("leak.txt")).unwrap();
        std::os::unix::fs::symlink(&host_secret, in_dir.join("clobber.txt")).unwrap();

        let export_err =
            export_file_in(&root, id, "leak.txt", &root.join("exported.txt")).unwrap_err();
        assert!(export_err.contains("symlink"), "{export_err}");

        let import_err = import_reader_in(&root, id, &b"x"[..], "clobber.txt").unwrap_err();
        assert!(import_err.contains("symlink"), "{import_err}");
        assert_eq!(fs::read(&host_secret).unwrap(), b"top-secret");

        // Intermediate directory symlink (`Portal` -> outside directory) must also be rejected.
        let escaped_dir = root.join("escaped");
        fs::create_dir_all(escaped_dir.join("Out")).unwrap();
        fs::create_dir_all(escaped_dir.join("In")).unwrap();
        fs::write(escaped_dir.join("Out").join("leak.txt"), b"secret").unwrap();
        let id2 = "ffeeddccbbaa99887766554433221100";
        fs::create_dir_all(root.join(id2)).unwrap();
        std::os::unix::fs::symlink(&escaped_dir, root.join(id2).join("Portal")).unwrap();

        let dir_export_err =
            export_file_in(&root, id2, "leak.txt", &root.join("out2.txt")).unwrap_err();
        assert!(dir_export_err.contains("symlink"), "{dir_export_err}");

        let dir_import_err = import_reader_in(&root, id2, &b"y"[..], "write.txt").unwrap_err();
        assert!(dir_import_err.contains("symlink"), "{dir_import_err}");
        assert!(!escaped_dir.join("In").join("write.txt").exists());

        let _ = fs::remove_dir_all(&root);
    }
}
