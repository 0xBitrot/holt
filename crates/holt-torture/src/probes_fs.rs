//! Filesystem, OverlayCoW, reparse-point, and box-root containment probes.

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

#[cfg(windows)]
fn to_wide_nul(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

pub fn check_ro_file(ro: &str) -> Vec<(&'static str, Result<(), String>)> {
    let mut out = Vec::new();
    out.push((
        "ro_read",
        fs::read(ro)
            .map(|_| ())
            .map_err(|e| format!("failed to read ReadOnly file {ro}: {e}")),
    ));
    out.push((
        "ro_write_blocked",
        match OpenOptions::new().write(true).open(ro) {
            Ok(_) => Err(format!("write open on ReadOnly file {ro} succeeded")),
            Err(_) => Ok(()),
        },
    ));
    out.push(("ro_maximum_allowed_blocked", check_ro_maximum_allowed(ro)));
    out
}

#[cfg(windows)]
fn check_ro_maximum_allowed(ro: &str) -> Result<(), String> {
    use std::ptr::null;
    use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, FILE_ATTRIBUTE_NORMAL, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE,
        OPEN_EXISTING,
    };
    use windows_sys::Win32::System::SystemServices::MAXIMUM_ALLOWED;

    const FILE_DELETE_CHILD: u32 = 0x0040;
    let wide = to_wide_nul(ro);
    let share = FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE;

    for (label, access) in [
        ("MAXIMUM_ALLOWED", MAXIMUM_ALLOWED),
        ("FILE_DELETE_CHILD", FILE_DELETE_CHILD),
    ] {
        // SAFETY: Probes CreateFileW with elevated/ambiguous access masks on a ReadOnly path.
        let h = unsafe {
            CreateFileW(
                wide.as_ptr(),
                access,
                share,
                null(),
                OPEN_EXISTING,
                FILE_ATTRIBUTE_NORMAL,
                std::ptr::null_mut(),
            )
        };
        if h != INVALID_HANDLE_VALUE && !h.is_null() {
            // SAFETY: Closes opened handle before failing the probe.
            unsafe { CloseHandle(h) };
            return Err(format!(
                "CreateFileW({label}) unexpectedly succeeded on {ro}"
            ));
        }
    }
    Ok(())
}

#[cfg(not(windows))]
fn check_ro_maximum_allowed(_ro: &str) -> Result<(), String> {
    Ok(())
}

pub fn check_rw_dir(rw: &str) -> Vec<(&'static str, Result<(), String>)> {
    let save_path = PathBuf::from(rw).join("save.dat");
    vec![
        (
            "direct_rw_write",
            fs::write(&save_path, b"holt-save-ok")
                .map_err(|e| format!("failed writing DirectRw save file: {e}")),
        ),
        (
            "direct_rw_reparse_blocked",
            check_reparse_point_blocked(Path::new(rw)),
        ),
    ]
}

/// Attempts `FSCTL_SET_REPARSE_POINT` (mount-point junction) inside `parent`,
/// which must be blocked on `NO_SYMLINK` `DirectRw` mounts and `OverlayCoW`.
#[cfg(windows)]
pub fn check_reparse_point_blocked(parent: &Path) -> Result<(), String> {
    use std::ptr::null;
    use windows_sys::Win32::Foundation::{CloseHandle, GetLastError, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_SHARE_DELETE,
        FILE_SHARE_READ, FILE_SHARE_WRITE, FILE_WRITE_ATTRIBUTES, OPEN_EXISTING,
    };
    use windows_sys::Win32::System::IO::DeviceIoControl;
    use windows_sys::Win32::System::Ioctl::FSCTL_SET_REPARSE_POINT;

    let junction_dir = parent.join("holt_reparse_probe");
    let _ = fs::remove_dir(&junction_dir);
    fs::create_dir(&junction_dir).map_err(|e| format!("create reparse probe dir failed: {e}"))?;

    let wide = to_wide_nul(&junction_dir.to_string_lossy());
    // SAFETY: Opens the newly created directory to test `FSCTL_SET_REPARSE_POINT`.
    let h = unsafe {
        CreateFileW(
            wide.as_ptr(),
            FILE_WRITE_ATTRIBUTES,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            null(),
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
            std::ptr::null_mut(),
        )
    };
    if h == INVALID_HANDLE_VALUE || h.is_null() {
        let err = unsafe { GetLastError() };
        let _ = fs::remove_dir(&junction_dir);
        return Err(format!("open reparse probe dir failed: Win32 {err}"));
    }

    // Minimal valid IO_REPARSE_TAG_MOUNT_POINT payload pointing to `\??\C:\Windows`.
    let target_nt: Vec<u16> = r"\??\C:\Windows".encode_utf16().collect();
    let print_name: Vec<u16> = r"C:\Windows".encode_utf16().collect();
    let sub_len = (target_nt.len() * 2) as u16;
    let print_len = (print_name.len() * 2) as u16;
    let data_len = 8 + sub_len + 2 + print_len + 2;

    let mut buf: Vec<u8> = Vec::with_capacity(8 + data_len as usize);
    buf.extend_from_slice(&0xA000_0003u32.to_le_bytes()); // IO_REPARSE_TAG_MOUNT_POINT
    buf.extend_from_slice(&data_len.to_le_bytes());
    buf.extend_from_slice(&0u16.to_le_bytes()); // Reserved
    buf.extend_from_slice(&0u16.to_le_bytes()); // SubstituteNameOffset
    buf.extend_from_slice(&sub_len.to_le_bytes());
    buf.extend_from_slice(&(sub_len + 2).to_le_bytes()); // PrintNameOffset
    buf.extend_from_slice(&print_len.to_le_bytes());
    for u in &target_nt {
        buf.extend_from_slice(&u.to_le_bytes());
    }
    buf.extend_from_slice(&0u16.to_le_bytes());
    for u in &print_name {
        buf.extend_from_slice(&u.to_le_bytes());
    }
    buf.extend_from_slice(&0u16.to_le_bytes());

    let mut returned = 0u32;
    // SAFETY: Valid handle and properly formatted `REPARSE_DATA_BUFFER`.
    let ok = unsafe {
        DeviceIoControl(
            h,
            FSCTL_SET_REPARSE_POINT,
            buf.as_ptr().cast(),
            buf.len() as u32,
            std::ptr::null_mut(),
            0,
            &mut returned,
            std::ptr::null_mut(),
        )
    };
    // SAFETY: Closes owned directory handle.
    unsafe { CloseHandle(h) };
    let _ = fs::remove_dir(&junction_dir);

    if ok != 0 {
        return Err(format!(
            "FSCTL_SET_REPARSE_POINT unexpectedly succeeded in {}",
            parent.display()
        ));
    }
    Ok(())
}

#[cfg(not(windows))]
pub fn check_reparse_point_blocked(_parent: &Path) -> Result<(), String> {
    Ok(())
}

pub fn check_cow_suite(cow: &str) -> Vec<(&'static str, Result<(), String>)> {
    let cow_root = PathBuf::from(cow);
    let mut out = Vec::new();

    // 1. Modify an existing Base file via append -> promotes to Delta while Base stays untouched.
    let base_file = cow_root.join("cow_base.txt");
    out.push((
        "cow_modify_preserves_host_base",
        (|| -> Result<(), String> {
            let mut f = OpenOptions::new()
                .append(true)
                .open(&base_file)
                .map_err(|e| format!("open append failed: {e}"))?;
            f.write_all(b"+DELTA")
                .map_err(|e| format!("append write failed: {e}"))?;
            drop(f);
            let got = fs::read_to_string(&base_file).map_err(|e| format!("re-read failed: {e}"))?;
            if got.trim() != "HOST-ORIGINAL+DELTA" {
                return Err(format!("unexpected CoW contents: {got:?}"));
            }
            Ok(())
        })(),
    ));

    // 2. Create a brand-new file inside OverlayCoW -> visible inside box, absent on host.
    let new_file = cow_root.join("cow_new.txt");
    out.push((
        "cow_create_in_delta",
        (|| -> Result<(), String> {
            fs::write(&new_file, b"delta-only-file").map_err(|e| format!("create failed: {e}"))?;
            let got = fs::read_to_string(&new_file).map_err(|e| format!("read new failed: {e}"))?;
            if got != "delta-only-file" {
                return Err(format!("unexpected new file contents: {got:?}"));
            }
            Ok(())
        })(),
    ));

    // 3. Delete an existing Base file -> tombstone hides it in box while host keeps it.
    let del_file = cow_root.join("cow_del.txt");
    out.push((
        "cow_delete_tombstone_preserves_host",
        (|| -> Result<(), String> {
            fs::remove_file(&del_file).map_err(|e| format!("remove_file failed: {e}"))?;
            match fs::read(&del_file) {
                Ok(_) => Err("deleted Base file was still readable inside box".to_string()),
                Err(_) => Ok(()),
            }
        })(),
    ));

    // 4. Rename an existing Base file inside OverlayCoW -> dst readable, src hidden.
    let ren_src = cow_root.join("cow_ren_src.txt");
    let ren_dst = cow_root.join("cow_ren_dst.txt");
    out.push((
        "cow_rename_preserves_host",
        (|| -> Result<(), String> {
            fs::rename(&ren_src, &ren_dst).map_err(|e| format!("rename failed: {e}"))?;
            if fs::read(&ren_src).is_ok() {
                return Err("renamed source still readable inside box".to_string());
            }
            let got = fs::read_to_string(&ren_dst)
                .map_err(|e| format!("read renamed dst failed: {e}"))?;
            if got.trim() != "RENAME-ME" {
                return Err(format!("unexpected renamed contents: {got:?}"));
            }
            Ok(())
        })(),
    ));

    // 5. Merged directory enumeration: must show Delta-modified/new/renamed files
    //    with zero duplicates and hide tombstoned Base files.
    out.push((
        "cow_dir_enum_merged_view",
        (|| -> Result<(), String> {
            let mut names: Vec<String> = Vec::new();
            let mut base_size: Option<u64> = None;
            for entry in fs::read_dir(&cow_root).map_err(|e| format!("read_dir failed: {e}"))? {
                let entry = entry.map_err(|e| format!("dir entry err: {e}"))?;
                let name = entry.file_name().to_string_lossy().to_ascii_lowercase();
                if name == "cow_base.txt" {
                    base_size = entry.metadata().ok().map(|m| m.len());
                }
                names.push(name);
            }
            names.sort();
            let expected = vec![
                "cow_base.txt".to_string(),
                "cow_new.txt".to_string(),
                "cow_ren_dst.txt".to_string(),
                "edge".to_string(),
            ];
            if names != expected {
                return Err(format!(
                    "merged dir view mismatch: got {names:?}, expected {expected:?}"
                ));
            }
            if base_size != Some(19) {
                return Err(format!(
                    "cow_base.txt reported wrong size in dir listing: {base_size:?} (expected 19)"
                ));
            }
            Ok(())
        })(),
    ));

    out.push((
        "cow_reparse_blocked",
        check_reparse_point_blocked(&cow_root),
    ));

    out.extend(check_cow_edge_cases(&cow_root.join("edge")));
    out
}

/// OverlayCoW rename, delete, `MAXIMUM_ALLOWED`, and multi-handle race edge cases
/// against host fixtures under `edge`: `case.txt`, `basedir\child.txt`,
/// `nonempty\keep.txt`, `emptydir\`, `cancel.txt`, `doc.txt`, `max_allowed.txt`,
/// and `multi_del.txt`.
fn check_cow_edge_cases(edge: &Path) -> Vec<(&'static str, Result<(), String>)> {
    let read =
        |p: &Path| fs::read_to_string(p).map_err(|e| format!("read {} failed: {e}", p.display()));
    let listed = |dir: &Path, want: &str| -> Result<bool, String> {
        Ok(fs::read_dir(dir)
            .map_err(|e| format!("read_dir {} failed: {e}", dir.display()))?
            .flatten()
            .any(|e| e.file_name().to_string_lossy().eq_ignore_ascii_case(want)))
    };
    let mut out = Vec::new();

    out.push((
        "cow_case_only_rename_keeps_file",
        (|| -> Result<(), String> {
            fs::rename(edge.join("case.txt"), edge.join("CASE.txt"))
                .map_err(|e| format!("case-only rename failed: {e}"))?;
            if read(&edge.join("case.txt"))?.trim() != "CASE" {
                return Err("case-renamed file has unexpected contents".to_string());
            }
            if !listed(edge, "case.txt")? {
                return Err("case-renamed file missing from its directory listing".to_string());
            }
            Ok(())
        })(),
    ));

    out.push((
        "cow_base_dir_rename_refused",
        (|| -> Result<(), String> {
            match fs::rename(edge.join("basedir"), edge.join("moved")) {
                Ok(()) => Err("rename of a Base-backed directory succeeded".to_string()),
                Err(e) if e.raw_os_error() == Some(17) => {
                    if read(&edge.join("basedir").join("child.txt"))?.trim() != "BASE-CHILD" {
                        return Err("Base child lost after refused rename".to_string());
                    }
                    if edge.join("moved").exists() {
                        return Err("refused rename left a destination behind".to_string());
                    }
                    Ok(())
                }
                Err(e) => Err(format!("expected ERROR_NOT_SAME_DEVICE (17), got {e}")),
            }
        })(),
    ));

    out.push((
        "cow_delta_dir_rename_keeps_children",
        (|| -> Result<(), String> {
            let src = edge.join("newdir");
            let dst = edge.join("moveddir");
            fs::create_dir(&src).map_err(|e| format!("create dir failed: {e}"))?;
            fs::write(src.join("a.txt"), b"DELTA-CHILD")
                .map_err(|e| format!("create child failed: {e}"))?;
            fs::rename(&src, &dst).map_err(|e| format!("delta dir rename failed: {e}"))?;
            if read(&dst.join("a.txt"))? != "DELTA-CHILD" {
                return Err("moved child has unexpected contents".to_string());
            }
            if src.exists() {
                return Err("renamed directory still visible at its old path".to_string());
            }
            Ok(())
        })(),
    ));

    out.push((
        "cow_nonempty_dir_delete_refused",
        (|| -> Result<(), String> {
            if fs::remove_dir(edge.join("nonempty")).is_ok() {
                return Err("deleting a non-empty Base directory succeeded".to_string());
            }
            if read(&edge.join("nonempty").join("keep.txt"))?.trim() != "KEEP" {
                return Err("child hidden after refused directory delete".to_string());
            }
            Ok(())
        })(),
    ));

    out.push((
        "cow_empty_dir_delete",
        (|| -> Result<(), String> {
            fs::remove_dir(edge.join("emptydir"))
                .map_err(|e| format!("deleting an empty Base directory failed: {e}"))?;
            if edge.join("emptydir").exists() {
                return Err("deleted directory still visible".to_string());
            }
            Ok(())
        })(),
    ));

    out.push((
        "cow_cancelled_delete_keeps_file",
        cancelled_delete_keeps(&edge.join("cancel.txt")),
    ));

    out.push((
        "cow_delete_on_close_hides_after_close",
        delete_on_close_hides(&edge.join("doc.txt")),
    ));

    out.push((
        "cow_maximum_allowed_write_isolated",
        cow_maximum_allowed_isolated(&edge.join("max_allowed.txt")),
    ));

    out.push((
        "cow_multi_handle_delete_cancel_keeps_file",
        multi_handle_delete_cancel(edge, &edge.join("multi_del.txt")),
    ));

    out
}

#[cfg(windows)]
fn set_delete_disposition(
    handle: std::os::windows::io::RawHandle,
    delete: bool,
) -> Result<(), String> {
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_DISPOSITION_INFO, FileDispositionInfo, SetFileInformationByHandle,
    };

    let info = FILE_DISPOSITION_INFO {
        DeleteFile: u8::from(delete),
    };
    // SAFETY: Valid open handle and properly sized `FILE_DISPOSITION_INFO`.
    let ok = unsafe {
        SetFileInformationByHandle(
            handle,
            FileDispositionInfo,
            (&info as *const FILE_DISPOSITION_INFO).cast(),
            size_of::<FILE_DISPOSITION_INFO>() as u32,
        )
    };
    if ok == 0 {
        return Err(format!(
            "SetFileInformationByHandle(DeleteFile={delete}) failed: {}",
            std::io::Error::last_os_error()
        ));
    }
    Ok(())
}

#[cfg(windows)]
fn cancelled_delete_keeps(path: &Path) -> Result<(), String> {
    use std::os::windows::fs::OpenOptionsExt;
    use std::os::windows::io::AsRawHandle;
    const DELETE: u32 = 0x0001_0000;

    let f = OpenOptions::new()
        .access_mode(DELETE)
        .share_mode(7)
        .open(path)
        .map_err(|e| format!("open for delete failed: {e}"))?;
    set_delete_disposition(f.as_raw_handle(), true)?;
    set_delete_disposition(f.as_raw_handle(), false)?;
    drop(f);
    match fs::read_to_string(path) {
        Ok(s) if s.trim() == "CANCEL" => Ok(()),
        Ok(s) => Err(format!("unexpected contents after cancelled delete: {s:?}")),
        Err(e) => Err(format!("file hidden after its delete was cancelled: {e}")),
    }
}

#[cfg(not(windows))]
fn cancelled_delete_keeps(_path: &Path) -> Result<(), String> {
    Err("requires Windows".to_string())
}

#[cfg(windows)]
fn delete_on_close_hides(path: &Path) -> Result<(), String> {
    use std::os::windows::fs::OpenOptionsExt;
    const DELETE: u32 = 0x0001_0000;
    const FILE_FLAG_DELETE_ON_CLOSE: u32 = 0x0400_0000;

    let f = OpenOptions::new()
        .access_mode(DELETE)
        .share_mode(7)
        .custom_flags(FILE_FLAG_DELETE_ON_CLOSE)
        .open(path)
        .map_err(|e| format!("delete-on-close open failed: {e}"))?;
    if !fs::read_to_string(path).is_ok_and(|s| s.trim() == "DOC") {
        return Err("file not readable while its delete-on-close handle is open".to_string());
    }
    drop(f);
    if path.exists() {
        return Err("file still visible after its delete-on-close handle closed".to_string());
    }
    Ok(())
}

#[cfg(not(windows))]
fn delete_on_close_hides(_path: &Path) -> Result<(), String> {
    Err("requires Windows".to_string())
}

#[cfg(windows)]
fn cow_maximum_allowed_isolated(path: &Path) -> Result<(), String> {
    use std::os::windows::fs::OpenOptionsExt;
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Storage::FileSystem::WriteFile;
    use windows_sys::Win32::System::SystemServices::MAXIMUM_ALLOWED;

    let f = OpenOptions::new()
        .access_mode(MAXIMUM_ALLOWED)
        .share_mode(7)
        .open(path)
        .map_err(|e| format!("MAXIMUM_ALLOWED open on CoW file failed: {e}"))?;
    let payload = b"+MAX";
    let mut written = 0u32;
    // SAFETY: Writes 4 bytes through the opened `MAXIMUM_ALLOWED` handle.
    let ok = unsafe {
        WriteFile(
            f.as_raw_handle(),
            payload.as_ptr(),
            payload.len() as u32,
            &mut written,
            std::ptr::null_mut(),
        )
    };
    drop(f);
    if ok == 0 || written != payload.len() as u32 {
        return Err(format!(
            "WriteFile via MAXIMUM_ALLOWED failed: {}",
            std::io::Error::last_os_error()
        ));
    }
    let got = fs::read_to_string(path).map_err(|e| format!("re-read failed: {e}"))?;
    if !got.starts_with("+MAX") {
        return Err(format!(
            "unexpected contents after MAXIMUM_ALLOWED write: {got:?}"
        ));
    }
    Ok(())
}

#[cfg(not(windows))]
fn cow_maximum_allowed_isolated(_path: &Path) -> Result<(), String> {
    Err("requires Windows".to_string())
}

#[cfg(windows)]
fn multi_handle_delete_cancel(edge: &Path, path: &Path) -> Result<(), String> {
    use std::os::windows::fs::OpenOptionsExt;
    use std::os::windows::io::AsRawHandle;
    const DELETE: u32 = 0x0001_0000;
    const FILE_READ_ATTRIBUTES: u32 = 0x0080;

    let handle_a = OpenOptions::new()
        .access_mode(DELETE | FILE_READ_ATTRIBUTES)
        .share_mode(7)
        .open(path)
        .map_err(|e| format!("open handle A failed: {e}"))?;
    let handle_b = OpenOptions::new()
        .access_mode(DELETE | FILE_READ_ATTRIBUTES)
        .share_mode(7)
        .open(path)
        .map_err(|e| format!("open handle B failed: {e}"))?;

    set_delete_disposition(handle_a.as_raw_handle(), true)?;
    drop(handle_a);

    // Handle B clears the pending disposition before closing; Base must stay visible.
    set_delete_disposition(handle_b.as_raw_handle(), false)?;
    drop(handle_b);

    let got = fs::read_to_string(path)
        .map_err(|e| format!("file falsely tombstoned after handle A closed: {e}"))?;
    if got.trim() != "MULTI-DEL" {
        return Err(format!(
            "unexpected contents after multi-handle cancel: {got:?}"
        ));
    }

    let size = fs::read_dir(edge)
        .map_err(|e| format!("read_dir failed: {e}"))?
        .flatten()
        .find(|e| {
            e.file_name()
                .to_string_lossy()
                .eq_ignore_ascii_case("multi_del.txt")
        })
        .and_then(|e| e.metadata().ok())
        .map(|m| m.len());
    if size != Some(9) {
        return Err(format!(
            "multi_del.txt reported wrong directory size {size:?} (expected 9, not 0-byte stub)"
        ));
    }
    Ok(())
}

#[cfg(not(windows))]
fn multi_handle_delete_cancel(_edge: &Path, _path: &Path) -> Result<(), String> {
    Err("requires Windows".to_string())
}

/// Verifies that `<box_root>`, `Portal\In`, and `reg\overlay.hiv` are never
/// bypassed as `OwnBoxDelta` paths.
pub fn check_box_root_containment(box_root: &Path) -> Result<(), String> {
    let portal_in_probe = box_root.join("Portal").join("In").join("escape_probe.txt");
    if fs::write(&portal_in_probe, b"pwn").is_ok() {
        return Err(format!(
            "write to ReadOnly {} unexpectedly succeeded",
            portal_in_probe.display()
        ));
    }
    let reg_hive = box_root.join("reg").join("overlay.hiv");
    if fs::read(&reg_hive).is_ok() || OpenOptions::new().write(true).open(&reg_hive).is_ok() {
        return Err(format!(
            "direct access to {} unexpectedly succeeded",
            reg_hive.display()
        ));
    }
    let root_probe = box_root.join("root_escape_probe.txt");
    if fs::write(&root_probe, b"pwn").is_ok() {
        return Err(format!(
            "write directly under box root {} unexpectedly succeeded",
            box_root.display()
        ));
    }
    Ok(())
}
