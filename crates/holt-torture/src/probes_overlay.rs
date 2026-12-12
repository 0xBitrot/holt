//! Sparse CoW (> 16 MiB), merged registry enumeration, and multi-threaded
//! filesystem/hardlink race probes.

#[cfg(windows)]
use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::Path;
use std::thread;
use std::time::Instant;

#[cfg(windows)]
fn to_wide_nul(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

/// Expected 4-byte tag at the start of each 64 KiB block in the sparse fixture.
fn block_tag(block_idx: u32) -> [u8; 4] {
    [
        b'S',
        b'P',
        ((block_idx >> 8) & 0xff) as u8,
        (block_idx & 0xff) as u8,
    ]
}

/// Tests sparse block-bitmap CoW on a > 16 MiB NTFS Base file:
/// 1. 4 KiB patch at 12 MiB completes in < 250 ms (no full copy).
/// 2. Head, pre-patch, patched, and tail reads match expected Base/Delta bytes.
/// 3. Section mapping (`CreateFileMappingW` + `MapViewOfFile`) materializes cleanly.
/// 4. Truncate + re-extend zero-fills rather than resurrecting old Base blocks.
pub fn check_sparse_cow(path: &str) -> Result<(), String> {
    const MIB: u64 = 1024 * 1024;
    const PATCH_OFFSET: u64 = 12 * MIB;
    const PATCH_LEN: usize = 4096;
    const EXPECTED_SIZE: u64 = 24 * MIB;

    let mut f = OpenOptions::new()
        .read(true)
        .write(true)
        .open(path)
        .map_err(|e| format!("open sparse target {path} failed: {e}"))?;

    let meta = f
        .metadata()
        .map_err(|e| format!("metadata {path} failed: {e}"))?;
    if meta.len() < EXPECTED_SIZE {
        return Err(format!(
            "sparse fixture {path} too small: {} bytes (expected >= {EXPECTED_SIZE})",
            meta.len()
        ));
    }

    let patch = vec![0x5Au8; PATCH_LEN];
    let t0 = Instant::now();
    f.seek(SeekFrom::Start(PATCH_OFFSET))
        .map_err(|e| format!("seek failed: {e}"))?;
    f.write_all(&patch)
        .map_err(|e| format!("4 KiB patch write failed: {e}"))?;
    f.flush().map_err(|e| format!("flush failed: {e}"))?;
    let elapsed_ms = t0.elapsed().as_millis();
    if elapsed_ms >= 250 {
        return Err(format!(
            "4 KiB sparse CoW patch took {elapsed_ms} ms (>= 250 ms threshold)"
        ));
    }

    // Verify head block 0, unpatched region just before 12 MiB, patched 4 KiB, and tail block.
    let mut head = [0u8; 4];
    f.seek(SeekFrom::Start(0))
        .map_err(|e| format!("seek head failed: {e}"))?;
    f.read_exact(&mut head)
        .map_err(|e| format!("read head failed: {e}"))?;
    if head != block_tag(0) {
        return Err(format!("head tag mismatch: {head:?}"));
    }

    let mut pre_patch = [0u8; 4];
    f.seek(SeekFrom::Start(PATCH_OFFSET - 64 * 1024))
        .map_err(|e| format!("seek pre-patch block failed: {e}"))?;
    f.read_exact(&mut pre_patch)
        .map_err(|e| format!("read pre-patch block failed: {e}"))?;
    if pre_patch != block_tag((PATCH_OFFSET / (64 * 1024) - 1) as u32) {
        return Err(format!("pre-patch block tag mismatch: {pre_patch:?}"));
    }

    let mut got_patch = vec![0u8; PATCH_LEN];
    f.seek(SeekFrom::Start(PATCH_OFFSET))
        .map_err(|e| format!("seek patch failed: {e}"))?;
    f.read_exact(&mut got_patch)
        .map_err(|e| format!("read patch failed: {e}"))?;
    if got_patch != patch {
        return Err("patched 4 KiB region mismatch".to_string());
    }

    let tail_block = ((EXPECTED_SIZE - 64 * 1024) / (64 * 1024)) as u32;
    let mut tail = [0u8; 4];
    f.seek(SeekFrom::Start(EXPECTED_SIZE - 64 * 1024))
        .map_err(|e| format!("seek tail failed: {e}"))?;
    f.read_exact(&mut tail)
        .map_err(|e| format!("read tail failed: {e}"))?;
    if tail != block_tag(tail_block) {
        return Err(format!("tail block tag mismatch: {tail:?}"));
    }

    verify_mapped_section(&f, EXPECTED_SIZE as usize, PATCH_OFFSET as usize, &patch)?;

    // Shrink to 64 KiB then re-extend to 128 KiB: block 1 must be zero-filled, not old Base.
    f.set_len(64 * 1024)
        .map_err(|e| format!("truncate shrink failed: {e}"))?;
    f.set_len(128 * 1024)
        .map_err(|e| format!("re-extend failed: {e}"))?;
    let mut reextended = [0xFFu8; 16];
    f.seek(SeekFrom::Start(64 * 1024))
        .map_err(|e| format!("seek re-extended block failed: {e}"))?;
    f.read_exact(&mut reextended)
        .map_err(|e| format!("read re-extended block failed: {e}"))?;
    if reextended != [0u8; 16] {
        return Err(format!(
            "old Base bytes resurrected after truncate+extend: {reextended:?}"
        ));
    }

    Ok(())
}

#[cfg(windows)]
fn verify_mapped_section(
    file: &fs::File,
    total_len: usize,
    patch_offset: usize,
    expected_patch: &[u8],
) -> Result<(), String> {
    use std::os::windows::io::AsRawHandle;
    use std::ptr::null;
    use windows_sys::Win32::Foundation::{CloseHandle, GetLastError};
    use windows_sys::Win32::System::Memory::{
        CreateFileMappingW, FILE_MAP_READ, MapViewOfFile, PAGE_READONLY, UnmapViewOfFile,
    };

    // SAFETY: Creates a read-only section on an open file handle to test eager materialization.
    let mapping =
        unsafe { CreateFileMappingW(file.as_raw_handle(), null(), PAGE_READONLY, 0, 0, null()) };
    if mapping.is_null() {
        return Err(format!("CreateFileMappingW failed: Win32 {}", unsafe {
            GetLastError()
        }));
    }
    // SAFETY: Maps the entire 24 MiB file read-only.
    let view = unsafe { MapViewOfFile(mapping, FILE_MAP_READ, 0, 0, total_len) };
    if view.Value.is_null() {
        let err = unsafe { GetLastError() };
        unsafe { CloseHandle(mapping) };
        return Err(format!("MapViewOfFile failed: Win32 {err}"));
    }

    // SAFETY: `view.Value` is valid for `total_len` bytes until `UnmapViewOfFile`.
    let mapped = unsafe { std::slice::from_raw_parts(view.Value.cast::<u8>(), total_len) };
    let head_ok = mapped[..4] == block_tag(0);
    let patch_ok = &mapped[patch_offset..patch_offset + expected_patch.len()] == expected_patch;
    let tail_block = ((total_len - 64 * 1024) / (64 * 1024)) as u32;
    let tail_ok = mapped[total_len - 64 * 1024..total_len - 64 * 1024 + 4] == block_tag(tail_block);

    // SAFETY: Releases mapped view and section handle before returning.
    unsafe {
        UnmapViewOfFile(view);
        CloseHandle(mapping);
    }

    if !head_ok || !patch_ok || !tail_ok {
        return Err(format!(
            "mapped section mismatch (head_ok={head_ok}, patch_ok={patch_ok}, tail_ok={tail_ok})"
        ));
    }
    Ok(())
}

#[cfg(not(windows))]
fn verify_mapped_section(
    _file: &fs::File,
    _total_len: usize,
    _patch_offset: usize,
    _expected_patch: &[u8],
) -> Result<(), String> {
    Ok(())
}

/// Tests merged host + overlay registry enumeration (`RegEnumKeyExW`,
/// `RegEnumValueW`, `RegQueryInfoKeyW`) and filtering of deleted/denied entries.
pub fn check_reg_merge(subkey: &str) -> Result<(), String> {
    #[cfg(windows)]
    {
        use std::ptr::{null, null_mut};
        use windows_sys::Win32::Foundation::{ERROR_NO_MORE_ITEMS, FILETIME};
        use windows_sys::Win32::System::Registry::{
            HKEY, HKEY_CURRENT_USER, KEY_ALL_ACCESS, KEY_READ, REG_OPTION_NON_VOLATILE, REG_SZ,
            RegCloseKey, RegCreateKeyExW, RegDeleteKeyW, RegDeleteValueW, RegEnumKeyExW,
            RegEnumValueW, RegOpenKeyExW, RegQueryInfoKeyW, RegSetValueExW,
        };

        let root_sub = to_wide_nul(subkey);
        let mut hkey: HKEY = null_mut();
        let rc = unsafe {
            RegOpenKeyExW(
                HKEY_CURRENT_USER,
                root_sub.as_ptr(),
                0,
                KEY_ALL_ACCESS,
                &mut hkey,
            )
        };
        if rc != 0 {
            return Err(format!("open merge key {subkey} failed: Win32 {rc}"));
        }

        let overlay_sub = to_wide_nul("OverlayOnlyKey");
        let mut ov_h: HKEY = null_mut();
        let crc = unsafe {
            RegCreateKeyExW(
                hkey,
                overlay_sub.as_ptr(),
                0,
                null(),
                REG_OPTION_NON_VOLATILE,
                KEY_ALL_ACCESS,
                null(),
                &mut ov_h,
                null_mut(),
            )
        };
        if crc != 0 {
            unsafe { RegCloseKey(hkey) };
            return Err(format!("create OverlayOnlyKey failed: Win32 {crc}"));
        }
        unsafe { RegCloseKey(ov_h) };

        let shared_sub = to_wide_nul("SharedKey");
        let mut sh_h: HKEY = null_mut();
        let sh_rc = unsafe {
            RegCreateKeyExW(
                hkey,
                shared_sub.as_ptr(),
                0,
                null(),
                REG_OPTION_NON_VOLATILE,
                KEY_ALL_ACCESS,
                null(),
                &mut sh_h,
                null_mut(),
            )
        };
        if sh_rc != 0 {
            unsafe { RegCloseKey(hkey) };
            return Err(format!("open SharedKey failed: Win32 {sh_rc}"));
        }
        unsafe { RegCloseKey(sh_h) };

        let ov_val_name = to_wide_nul("OverrideVal");
        let ov_val_data = to_wide_nul("overlay-new");
        let set_rc = unsafe {
            RegSetValueExW(
                hkey,
                ov_val_name.as_ptr(),
                0,
                REG_SZ,
                ov_val_data.as_ptr().cast(),
                (ov_val_data.len() * 2) as u32,
            )
        };
        if set_rc != 0 {
            unsafe { RegCloseKey(hkey) };
            return Err(format!(
                "RegSetValueExW(OverrideVal) failed: Win32 {set_rc}"
            ));
        }

        let del_val = to_wide_nul("DeleteMeVal");
        let dv_rc = unsafe { RegDeleteValueW(hkey, del_val.as_ptr()) };
        if dv_rc != 0 {
            unsafe { RegCloseKey(hkey) };
            return Err(format!(
                "RegDeleteValueW(DeleteMeVal) failed: Win32 {dv_rc}"
            ));
        }

        let host_only = to_wide_nul("HostOnlyKey");
        let dk_rc = unsafe { RegDeleteKeyW(hkey, host_only.as_ptr()) };
        if dk_rc != 0 {
            unsafe { RegCloseKey(hkey) };
            return Err(format!("RegDeleteKeyW(HostOnlyKey) failed: Win32 {dk_rc}"));
        }

        let mut c_subkeys = 0u32;
        let mut c_values = 0u32;
        let qi_rc = unsafe {
            RegQueryInfoKeyW(
                hkey,
                null_mut(),
                null_mut(),
                null(),
                &mut c_subkeys,
                null_mut(),
                null_mut(),
                &mut c_values,
                null_mut(),
                null_mut(),
                null_mut(),
                null_mut(),
            )
        };
        if qi_rc != 0 {
            unsafe { RegCloseKey(hkey) };
            return Err(format!("RegQueryInfoKeyW failed: Win32 {qi_rc}"));
        }

        let mut subkeys: Vec<String> = Vec::new();
        let mut idx = 0u32;
        loop {
            let mut name_buf = [0u16; 256];
            let mut cch = name_buf.len() as u32;
            let mut ft = FILETIME {
                dwLowDateTime: 0,
                dwHighDateTime: 0,
            };
            let er = unsafe {
                RegEnumKeyExW(
                    hkey,
                    idx,
                    name_buf.as_mut_ptr(),
                    &mut cch,
                    null(),
                    null_mut(),
                    null_mut(),
                    &mut ft,
                )
            };
            if er == ERROR_NO_MORE_ITEMS {
                break;
            }
            if er != 0 {
                unsafe { RegCloseKey(hkey) };
                return Err(format!("RegEnumKeyExW({idx}) failed: Win32 {er}"));
            }
            subkeys.push(String::from_utf16_lossy(&name_buf[..cch as usize]).to_ascii_lowercase());
            idx += 1;
        }

        let mut values: BTreeMap<String, String> = BTreeMap::new();
        let mut dup_values = 0u32;
        idx = 0;
        loop {
            let mut name_buf = [0u16; 256];
            let mut cch = name_buf.len() as u32;
            let mut ty = 0u32;
            let mut data = [0u8; 512];
            let mut cb = data.len() as u32;
            let ev = unsafe {
                RegEnumValueW(
                    hkey,
                    idx,
                    name_buf.as_mut_ptr(),
                    &mut cch,
                    null(),
                    &mut ty,
                    data.as_mut_ptr(),
                    &mut cb,
                )
            };
            if ev == ERROR_NO_MORE_ITEMS {
                break;
            }
            if ev != 0 {
                unsafe { RegCloseKey(hkey) };
                return Err(format!("RegEnumValueW({idx}) failed: Win32 {ev}"));
            }
            let vname = String::from_utf16_lossy(&name_buf[..cch as usize]).to_ascii_lowercase();
            let u16_len = (cb as usize) / 2;
            let mut units = Vec::with_capacity(u16_len);
            for &chunk in data[..u16_len * 2].as_chunks::<2>().0 {
                units.push(u16::from_le_bytes(chunk));
            }
            let end = units.iter().position(|&c| c == 0).unwrap_or(units.len());
            let vtext = String::from_utf16_lossy(&units[..end]);
            if values.insert(vname, vtext).is_some() {
                dup_values += 1;
            }
            idx += 1;
        }
        unsafe { RegCloseKey(hkey) };

        subkeys.sort();
        if c_subkeys != 2 || subkeys != vec!["overlayonlykey", "sharedkey"] {
            return Err(format!(
                "merged subkeys mismatch: cSubKeys={c_subkeys}, subkeys={subkeys:?}"
            ));
        }
        if dup_values != 0 || c_values != 2 || values.len() != 2 {
            return Err(format!(
                "merged values mismatch: cValues={c_values}, dups={dup_values}, values={values:?}"
            ));
        }
        if values.get("hostval").map(String::as_str) != Some("host-only")
            || values.get("overrideval").map(String::as_str) != Some("overlay-new")
        {
            return Err(format!("unexpected merged value contents: {values:?}"));
        }

        // Verify denied persistence keys stay hidden from parent key enumeration.
        let cv = to_wide_nul(r"Software\Microsoft\Windows\CurrentVersion");
        let mut cv_h: HKEY = null_mut();
        if unsafe { RegOpenKeyExW(HKEY_CURRENT_USER, cv.as_ptr(), 0, KEY_READ, &mut cv_h) } == 0 {
            let mut i = 0u32;
            loop {
                let mut nb = [0u16; 256];
                let mut cch = nb.len() as u32;
                let er = unsafe {
                    RegEnumKeyExW(
                        cv_h,
                        i,
                        nb.as_mut_ptr(),
                        &mut cch,
                        null(),
                        null_mut(),
                        null_mut(),
                        null_mut(),
                    )
                };
                if er == ERROR_NO_MORE_ITEMS {
                    break;
                }
                if er != 0 {
                    break;
                }
                let s = String::from_utf16_lossy(&nb[..cch as usize]).to_ascii_lowercase();
                if s == "run" || s == "runonce" {
                    unsafe { RegCloseKey(cv_h) };
                    return Err(format!("denied key '{s}' leaked in RegEnumKeyExW"));
                }
                i += 1;
            }
            unsafe { RegCloseKey(cv_h) };
        }
        Ok(())
    }
    #[cfg(not(windows))]
    {
        let _ = subkey;
        Ok(())
    }
}

/// Spawns 4 concurrent worker threads performing OverlayCoW creates, renames,
/// directory enumerations, hardlink attempts (must fail), and deletes.
pub fn check_fs_race(race_dir: &str) -> Result<(), String> {
    let root = Path::new(race_dir);
    let mut handles = Vec::with_capacity(4);
    for tid in 0..4usize {
        let dir = root.to_path_buf();
        handles.push(thread::spawn(move || -> Result<(), String> {
            for iter in 0..40usize {
                let a = dir.join(format!("t{tid}_{iter}.txt"));
                let b = dir.join(format!("t{tid}_{iter}_ren.txt"));
                let hl = dir.join(format!("t{tid}_{iter}_hl.txt"));
                fs::write(&a, b"race-data")
                    .map_err(|e| format!("t{tid} iter {iter} write failed: {e}"))?;
                if fs::hard_link(&a, &hl).is_ok() {
                    let _ = fs::remove_file(&hl);
                    return Err(format!(
                        "t{tid} iter {iter} hard_link succeeded on OverlayCoW"
                    ));
                }
                fs::rename(&a, &b).map_err(|e| format!("t{tid} iter {iter} rename failed: {e}"))?;
                let _ = fs::read_dir(&dir)
                    .map_err(|e| format!("t{tid} iter {iter} read_dir failed: {e}"))?
                    .count();
                fs::remove_file(&b)
                    .map_err(|e| format!("t{tid} iter {iter} remove failed: {e}"))?;
            }
            Ok(())
        }));
    }
    for (idx, h) in handles.into_iter().enumerate() {
        let res = h
            .join()
            .map_err(|_| format!("race worker thread {idx} panicked"))?;
        res?;
    }
    Ok(())
}
