//! Merged Host + Overlay registry enumeration and value-query helpers
//! for `CmRegisterCallbackEx` (`RegKeyCache` snapshots and MDL-backed output writes).

use alloc::vec::Vec;
use core::cell::UnsafeCell;
use core::ffi::c_void;
use core::ptr::{null_mut, slice_from_raw_parts_mut};

use holt_vfs_core::{
    FormatBufferError, KeyInfoClass, KeyValueInfoClass, REG_KEY_READ, RegDecision, RegKeyEntry,
    RegOverlayMatch, RegValueEntry, classify_reg_overlay, classify_registry_path, format_key_info,
    format_value_info, map_reg_to_overlay, merge_subkeys, merge_values, try_fold_utf16,
};

use super::ffi::{
    CmSetCallbackObjectContext, ExGetPreviousMode, IoAllocateMdl, IoFreeMdl, KERNEL_MODE, Mdl,
    MmUnlockPages, NtStatus, STATUS_ACCESS_VIOLATION, STATUS_BUFFER_OVERFLOW,
    STATUS_BUFFER_TOO_SMALL, STATUS_CALLBACK_BYPASS, STATUS_INSUFFICIENT_RESOURCES,
    STATUS_NO_MORE_ENTRIES, STATUS_OBJECT_NAME_NOT_FOUND, STATUS_SUCCESS, UnicodeString,
    ZwEnumerateKey, ZwEnumerateValueKey, ZwQueryKey, ZwQueryValueKey,
    holt_probe_and_lock_pages_seh, map_mdl_safe,
};
use super::reg::{
    REG_A_PREFIX_UPPER, current_reg_cookie, is_reg_a_path, open_key_by_scope, open_or_create_key,
    open_or_create_overlay_key, read_unicode_string, resolve_object_reg_path,
};
use super::state::{BOX_TABLE, KernelPushLock, PoolArc, try_clone_u16};

const KEY_NODE_INFORMATION_CLASS: u32 = 1;
const KEY_FULL_INFORMATION_CLASS: u32 = 2;
const KEY_VALUE_FULL_INFORMATION_CLASS: u32 = 1;
const INITIAL_ENUM_BUF_BYTES: usize = 512;
const INITIAL_VALUE_BUF_BYTES: usize = 4096;

/// Logical (host) and overlay paths of the key a [`RegKeyCache`] is attached to.
struct KeyPaths {
    logical_upper: Vec<u16>,
    overlay_upper: Option<Vec<u16>>,
    from_overlay: bool,
}

pub(super) struct RegKeyCache {
    lock: KernelPushLock,
    box_id: [u8; 16],
    /// Re-resolved from the key object whenever the box's registry generation
    /// moves, so a rename of this key or an ancestor never leaves the cache
    /// enumerating the old path.
    paths: UnsafeCell<KeyPaths>,
    paths_gen: UnsafeCell<u64>,
    cached_gen: UnsafeCell<u64>,
    subkeys: UnsafeCell<Vec<RegKeyEntry>>,
    values: UnsafeCell<Vec<RegValueEntry>>,
    key_meta: UnsafeCell<Option<RegKeyEntry>>,
}

struct LockedUserMdl {
    mdl: *mut Mdl,
    locked: bool,
}

impl Drop for LockedUserMdl {
    fn drop(&mut self) {
        if self.locked {
            // SAFETY: Unlocks pages pinned via `MmProbeAndLockPages`.
            unsafe { MmUnlockPages(self.mdl) };
        }
        if !self.mdl.is_null() {
            // SAFETY: Frees `MDL` allocated by `IoAllocateMdl`.
            unsafe { IoFreeMdl(self.mdl) };
        }
    }
}

fn get_or_attach_key_cache(
    pid: u32,
    box_id: &[u8; 16],
    key_obj: *mut c_void,
    object_context: *mut c_void,
) -> Result<PoolArc<RegKeyCache>, NtStatus> {
    if !object_context.is_null() {
        // SAFETY: `object_context` holds a `PoolArc<RegKeyCache>` reference owned by `Cm`
        // until `RegNtCallbackObjectContextCleanup`. Clone while `Cm` callback is active.
        let borrowed = unsafe { PoolArc::<RegKeyCache>::from_raw(object_context) };
        let cloned = borrowed.clone();
        core::mem::forget(borrowed);
        return Ok(cloned);
    }
    // Read the generation before resolving: a rename racing the resolve bumps
    // it, so the next snapshot re-resolves.
    let paths_gen = BOX_TABLE.reg_generation_for_box(*box_id);
    let paths = resolve_key_paths(pid, box_id, key_obj)?;

    let Some(cache_arc) = PoolArc::try_new_init(
        RegKeyCache {
            lock: KernelPushLock::uninit(),
            box_id: *box_id,
            paths: UnsafeCell::new(paths),
            paths_gen: UnsafeCell::new(paths_gen),
            cached_gen: UnsafeCell::new(0),
            subkeys: UnsafeCell::new(Vec::new()),
            values: UnsafeCell::new(Vec::new()),
            key_meta: UnsafeCell::new(None),
        },
        |c| {
            // SAFETY: `c` is pinned inside `PoolArcInner` at PASSIVE_LEVEL.
            unsafe { c.lock.init_in_place() };
        },
    ) else {
        return Err(STATUS_INSUFFICIENT_RESOURCES);
    };

    let cookie = current_reg_cookie()?;
    let caller_ref = cache_arc.clone();
    let cm_raw = cache_arc.into_raw();
    let mut existing: *mut c_void = null_mut();
    // SAFETY: `key_obj` is valid for the current CM callback at PASSIVE_LEVEL.
    let st = unsafe { CmSetCallbackObjectContext(key_obj, &cookie, cm_raw, &mut existing) };
    if st < 0 {
        // SAFETY: Failed to attach; reclaim `cm_raw` reference.
        drop(unsafe { PoolArc::<RegKeyCache>::from_raw(cm_raw) });
        return Err(st);
    }
    if !existing.is_null() {
        // SAFETY: Releases `Cm`'s displaced `PoolArc` ref without freeing while readers hold clones.
        drop(unsafe { PoolArc::<RegKeyCache>::from_raw(existing) });
    }
    Ok(caller_ref)
}

/// Resolves `key_obj`'s current name and maps it to logical and overlay
/// paths, denying keys the sandbox must not enumerate.
fn resolve_key_paths(
    pid: u32,
    box_id: &[u8; 16],
    key_obj: *mut c_void,
) -> Result<KeyPaths, NtStatus> {
    let full_upper = resolve_object_reg_path(key_obj)?;
    let (logical_upper, overlay_upper, from_overlay) =
        match classify_reg_overlay(&full_upper, box_id) {
            RegOverlayMatch::HostKey => {
                if is_reg_a_path(&full_upper) && full_upper.len() > REG_A_PREFIX_UPPER.len() {
                    BOX_TABLE.record_denied_open(pid);
                    return Err(STATUS_OBJECT_NAME_NOT_FOUND);
                }
                let overlay = map_reg_to_overlay(box_id, &full_upper);
                (full_upper, overlay, false)
            }
            RegOverlayMatch::OwnBoxOverlay {
                logical_key: Some(logical),
            } => (logical, Some(full_upper), true),
            RegOverlayMatch::OwnBoxOverlay { logical_key: None } => (full_upper, None, true),
            RegOverlayMatch::OtherBoxOverlay => {
                BOX_TABLE.record_denied_open(pid);
                return Err(STATUS_OBJECT_NAME_NOT_FOUND);
            }
        };

    if classify_registry_path(&logical_upper) == RegDecision::DenyHostSecret {
        BOX_TABLE.record_denied_open(pid);
        return Err(STATUS_OBJECT_NAME_NOT_FOUND);
    }
    Ok(KeyPaths {
        logical_upper,
        overlay_upper,
        from_overlay,
    })
}

impl RegKeyCache {
    /// Re-resolves the cached paths from `key_obj` when the box's registry
    /// generation moved since they were captured. Caller holds `self.lock`.
    fn revalidate_paths_locked(
        &self,
        pid: u32,
        key_obj: *mut c_void,
        cur_gen: u64,
    ) -> Result<(), NtStatus> {
        // SAFETY: `self.lock` is held exclusively by the caller.
        let paths_gen = unsafe { &mut *self.paths_gen.get() };
        if *paths_gen == cur_gen {
            return Ok(());
        }
        let fresh = resolve_key_paths(pid, &self.box_id, key_obj)?;
        // SAFETY: `self.lock` is held exclusively by the caller.
        unsafe { *self.paths.get() = fresh };
        *paths_gen = cur_gen;
        Ok(())
    }

    /// Runs `f` on the key's current paths.
    fn with_paths<R>(
        &self,
        pid: u32,
        key_obj: *mut c_void,
        f: impl FnOnce(&KeyPaths) -> R,
    ) -> Result<R, NtStatus> {
        let cur_gen = BOX_TABLE.reg_generation_for_box(self.box_id);
        let _guard = self.lock.lock_exclusive();
        self.revalidate_paths_locked(pid, key_obj, cur_gen)?;
        // SAFETY: Protected by `self.lock` for the duration of `f`.
        Ok(f(unsafe { &*self.paths.get() }))
    }

    fn with_snapshot<R>(
        &self,
        pid: u32,
        key_obj: *mut c_void,
        f: impl FnOnce(&[RegKeyEntry], &[RegValueEntry], Option<&RegKeyEntry>) -> R,
    ) -> Result<R, NtStatus> {
        let cur_gen = BOX_TABLE.reg_generation_for_box(self.box_id);
        let _guard = self.lock.lock_exclusive();
        self.revalidate_paths_locked(pid, key_obj, cur_gen)?;
        // SAFETY: `self.lock` serializes all access to `cached_gen`, `subkeys`, `values`, `key_meta`.
        let cached = unsafe { *self.cached_gen.get() };
        if cached != cur_gen || cached == 0 {
            self.refresh_locked()?;
        }
        // SAFETY: Refreshed and protected by `self.lock` for the duration of `f`.
        let res = unsafe {
            f(
                &*self.subkeys.get(),
                &*self.values.get(),
                (*self.key_meta.get()).as_ref(),
            )
        };
        Ok(res)
    }

    /// Rebuilds the merged snapshot. A failed enumeration returns its status
    /// and leaves the previous snapshot and generation untouched, so a partial
    /// listing is never published as complete and the next call retries.
    fn refresh_locked(&self) -> Result<(), NtStatus> {
        // SAFETY: `self.lock` is held exclusively by the caller.
        let paths = unsafe { &*self.paths.get() };
        let mut ov_keys = Vec::new();
        let mut ov_vals = Vec::new();
        let mut ov_full = None;
        if let Some(ref ov_path) = paths.overlay_upper
            && let Ok(h) =
                open_or_create_overlay_key(&self.box_id, ov_path, false, REG_KEY_READ, &mut 0u32)
        {
            enumerate_handle_subkeys(h.0, &mut ov_keys)?;
            enumerate_handle_values(h.0, &mut ov_vals)?;
            ov_full = query_handle_full_info(h.0);
        }

        let mut host_keys = Vec::new();
        let mut host_vals = Vec::new();
        let mut host_full = None;
        if classify_registry_path(&paths.logical_upper) != RegDecision::DenyHostSecret
            && let Ok(h) = open_or_create_key(&paths.logical_upper, false, REG_KEY_READ, &mut 0u32)
        {
            enumerate_handle_subkeys(h.0, &mut host_keys)?;
            enumerate_handle_values(h.0, &mut host_vals)?;
            host_full = query_handle_full_info(h.0);
        }

        let mut merged_keys = Vec::new();
        let mut merged_vals = Vec::new();
        let merge_ok = BOX_TABLE
            .with_reg_overlay(self.box_id, |reg_overlay, reg_gen| {
                let k_ok = merge_subkeys(
                    &ov_keys,
                    &host_keys,
                    &paths.logical_upper,
                    reg_overlay,
                    &mut merged_keys,
                );
                let v_ok = merge_values(
                    &ov_vals,
                    &host_vals,
                    &paths.logical_upper,
                    reg_overlay,
                    &mut merged_vals,
                );
                (k_ok && v_ok).then_some(reg_gen)
            })
            .flatten();

        let Some(reg_gen) = merge_ok else {
            return Err(STATUS_INSUFFICIENT_RESOURCES);
        };

        let meta_src = ov_full.or(host_full);
        let max_name_len = merged_keys
            .iter()
            .map(|k| (k.name.len() * 2) as u32)
            .max()
            .unwrap_or(0);
        let max_class_len = merged_keys
            .iter()
            .map(|k| (k.class_name.len() * 2) as u32)
            .max()
            .unwrap_or(0);
        let max_value_name_len = merged_vals
            .iter()
            .map(|v| (v.name.len() * 2) as u32)
            .max()
            .unwrap_or(0);
        let max_value_data_len = merged_vals
            .iter()
            .map(|v| v.data.len() as u32)
            .max()
            .unwrap_or(0);

        let key_meta = RegKeyEntry {
            name: try_clone_u16(leaf_of_reg_path(&paths.logical_upper))
                .ok_or(STATUS_INSUFFICIENT_RESOURCES)?,
            last_write_time: meta_src.as_ref().map_or(0, |m| m.last_write_time),
            title_index: meta_src.as_ref().map_or(0, |m| m.title_index),
            class_name: meta_src.map_or_else(Vec::new, |m| m.class_name),
            subkeys: merged_keys.len() as u32,
            max_name_len,
            max_class_len,
            values: merged_vals.len() as u32,
            max_value_name_len,
            max_value_data_len,
        };

        // SAFETY: `self.lock` is held exclusively.
        unsafe {
            *self.subkeys.get() = merged_keys;
            *self.values.get() = merged_vals;
            *self.key_meta.get() = Some(key_meta);
            *self.cached_gen.get() = reg_gen;
        }
        Ok(())
    }
}

fn leaf_of_reg_path(path: &[u16]) -> &[u16] {
    match path.iter().rposition(|&c| c == b'\\' as u16) {
        Some(idx) => &path[idx + 1..],
        None => path,
    }
}

pub(super) fn handle_enumerate_key(
    pid: u32,
    box_id: &[u8; 16],
    info: &mut super::ffi::RegEnumerateKeyInformation,
) -> NtStatus {
    let Some(class) = KeyInfoClass::from_nt_class(info.key_information_class) else {
        return STATUS_SUCCESS;
    };
    let cache = match get_or_attach_key_cache(pid, box_id, info.object, info.object_context) {
        Ok(c) => c,
        Err(st) => return st,
    };
    let idx = info.index as usize;
    match cache.with_snapshot(pid, info.object, |subkeys, _, _| {
        let Some(entry) = subkeys.get(idx) else {
            return STATUS_NO_MORE_ENTRIES;
        };
        write_merged_to_caller(
            info.key_information,
            info.length,
            info.result_length,
            |buf| format_key_info(class, entry, buf),
        )
    }) {
        Ok(st) | Err(st) => st,
    }
}

pub(super) fn handle_enumerate_value_key(
    pid: u32,
    box_id: &[u8; 16],
    info: &mut super::ffi::RegEnumerateValueKeyInformation,
) -> NtStatus {
    let Some(class) = KeyValueInfoClass::from_nt_class(info.key_value_information_class) else {
        return STATUS_SUCCESS;
    };
    let cache = match get_or_attach_key_cache(pid, box_id, info.object, info.object_context) {
        Ok(c) => c,
        Err(st) => return st,
    };
    let idx = info.index as usize;
    match cache.with_snapshot(pid, info.object, |_, values, _| {
        let Some(entry) = values.get(idx) else {
            return STATUS_NO_MORE_ENTRIES;
        };
        write_merged_to_caller(
            info.key_value_information,
            info.length,
            info.result_length,
            |buf| format_value_info(class, entry, buf),
        )
    }) {
        Ok(st) | Err(st) => st,
    }
}

pub(super) fn handle_query_key(
    pid: u32,
    box_id: &[u8; 16],
    info: &mut super::ffi::RegQueryKeyInformation,
) -> NtStatus {
    let Some(class) = KeyInfoClass::from_nt_class(info.key_information_class) else {
        return STATUS_SUCCESS;
    };
    let cache = match get_or_attach_key_cache(pid, box_id, info.object, info.object_context) {
        Ok(c) => c,
        Err(st) => return st,
    };
    match class {
        KeyInfoClass::KeyFullInformation | KeyInfoClass::KeyCachedInformation => {
            match cache.with_snapshot(pid, info.object, |_, _, meta| {
                let Some(entry) = meta else {
                    return STATUS_OBJECT_NAME_NOT_FOUND;
                };
                write_merged_to_caller(
                    info.key_information,
                    info.length,
                    info.result_length,
                    |buf| format_key_info(class, entry, buf),
                )
            }) {
                Ok(st) | Err(st) => st,
            }
        }
        KeyInfoClass::KeyNameInformation => {
            let name = match cache.with_paths(pid, info.object, |p| {
                p.from_overlay.then(|| try_clone_u16(&p.logical_upper))
            }) {
                Ok(Some(Some(name))) => name,
                Ok(Some(None)) => return STATUS_INSUFFICIENT_RESOURCES,
                Ok(None) => return STATUS_SUCCESS,
                Err(st) => return st,
            };
            let entry = RegKeyEntry::simple(name, 0);
            write_merged_to_caller(
                info.key_information,
                info.length,
                info.result_length,
                |buf| format_key_info(class, &entry, buf),
            )
        }
        _ => STATUS_SUCCESS,
    }
}

pub(super) fn handle_query_value_key(
    pid: u32,
    box_id: &[u8; 16],
    info: &super::ffi::RegQueryValueKeyInformation,
) -> NtStatus {
    let full_upper = match resolve_object_reg_path(info.object) {
        Ok(p) => p,
        Err(st) => return st,
    };
    let (logical_upper, overlay_upper, from_overlay) =
        match classify_reg_overlay(&full_upper, box_id) {
            RegOverlayMatch::HostKey => {
                if is_reg_a_path(&full_upper) && full_upper.len() > REG_A_PREFIX_UPPER.len() {
                    BOX_TABLE.record_denied_open(pid);
                    return STATUS_OBJECT_NAME_NOT_FOUND;
                }
                let ov = map_reg_to_overlay(box_id, &full_upper);
                (full_upper, ov, false)
            }
            RegOverlayMatch::OwnBoxOverlay {
                logical_key: Some(logical),
            } => (logical, Some(full_upper), true),
            RegOverlayMatch::OwnBoxOverlay { logical_key: None } => return STATUS_SUCCESS,
            RegOverlayMatch::OtherBoxOverlay => {
                BOX_TABLE.record_denied_open(pid);
                return STATUS_OBJECT_NAME_NOT_FOUND;
            }
        };

    match classify_registry_path(&logical_upper) {
        RegDecision::DenyHostSecret => {
            BOX_TABLE.record_denied_open(pid);
            return STATUS_OBJECT_NAME_NOT_FOUND;
        }
        RegDecision::ReadOnlySystem => {
            return if from_overlay {
                serve_single_value(&logical_upper, info)
            } else {
                STATUS_SUCCESS
            };
        }
        RegDecision::OverlayCoW => {}
    }

    let val_raw = match read_unicode_string(info.value_name) {
        Ok(Some(v)) => v,
        Ok(None) => Vec::new(),
        Err(st) => return st,
    };
    let Some(val_upper) = try_fold_utf16(&val_raw) else {
        return STATUS_INSUFFICIENT_RESOURCES;
    };
    let (is_promoted, is_hidden, is_val_tombstoned) =
        BOX_TABLE.reg_query_context_for_pid(pid, &logical_upper, &val_upper);
    if is_val_tombstoned {
        return STATUS_OBJECT_NAME_NOT_FOUND;
    }

    if (is_promoted || from_overlay)
        && let Some(ov_path) = overlay_upper
        && let Some(entry) = query_single_value(Some(box_id), &ov_path, info.value_name)
    {
        let Some(class) = KeyValueInfoClass::from_nt_class(info.key_value_information_class) else {
            return STATUS_SUCCESS;
        };
        return write_merged_to_caller(
            info.key_value_information,
            info.length,
            info.result_length,
            |buf| format_value_info(class, &entry, buf),
        );
    }

    if is_hidden {
        return STATUS_OBJECT_NAME_NOT_FOUND;
    }
    if !from_overlay {
        return STATUS_SUCCESS;
    }
    serve_single_value(&logical_upper, info)
}

fn serve_single_value(
    key_path: &[u16],
    info: &super::ffi::RegQueryValueKeyInformation,
) -> NtStatus {
    let Some(class) = KeyValueInfoClass::from_nt_class(info.key_value_information_class) else {
        return STATUS_SUCCESS;
    };
    let Some(entry) = query_single_value(None, key_path, info.value_name) else {
        return STATUS_OBJECT_NAME_NOT_FOUND;
    };
    write_merged_to_caller(
        info.key_value_information,
        info.length,
        info.result_length,
        |buf| format_value_info(class, &entry, buf),
    )
}

fn write_merged_to_caller(
    raw_buf: *mut c_void,
    len: u32,
    result_length: *mut u32,
    encode: impl FnOnce(&mut [u8]) -> Result<u32, FormatBufferError>,
) -> NtStatus {
    const USER_VA_LIMIT: usize = 0x0000_7FFF_FFFF_0000;
    let empty_us_only = raw_buf.is_null() || len == 0;
    let res = if empty_us_only {
        encode(&mut [])
    } else if unsafe { ExGetPreviousMode() } == KERNEL_MODE {
        // SAFETY: Kernel-mode caller buffer valid for `len` writable bytes.
        let slice = unsafe { &mut *slice_from_raw_parts_mut(raw_buf.cast::<u8>(), len as usize) };
        encode(slice)
    } else {
        let start = raw_buf as usize;
        if start >= USER_VA_LIMIT
            || !start
                .checked_add(len as usize)
                .is_some_and(|end| end <= USER_VA_LIMIT)
        {
            return STATUS_ACCESS_VIOLATION;
        }
        // SAFETY: `raw_buf..raw_buf+len` lies strictly within user-mode VA space.
        let mdl = unsafe { IoAllocateMdl(raw_buf, len, 0, 0, null_mut()) };
        if mdl.is_null() {
            return STATUS_INSUFFICIENT_RESOURCES;
        }
        let mut guard = LockedUserMdl { mdl, locked: false };
        // SAFETY: SEH-guarded probe/lock of caller user-mode pages at PASSIVE_LEVEL.
        let probe_st = unsafe { holt_probe_and_lock_pages_seh(mdl) };
        if probe_st < 0 {
            return probe_st;
        }
        guard.locked = true;
        // SAFETY: `mdl` is locked and valid until `guard` drops.
        let Some(va) = (unsafe { map_mdl_safe(mdl) }) else {
            return STATUS_INSUFFICIENT_RESOURCES;
        };
        // SAFETY: `va` maps `len` writable system bytes for the locked user MDL.
        let slice = unsafe { &mut *slice_from_raw_parts_mut(va, len as usize) };
        encode(slice)
    };

    match res {
        Ok(written) => {
            if !result_length.is_null() {
                // SAFETY: `result_length` is a valid kernel output pointer in `Cm` callbacks.
                unsafe { *result_length = written };
            }
            STATUS_CALLBACK_BYPASS
        }
        Err(err) => {
            if !result_length.is_null() {
                // SAFETY: `result_length` is a valid kernel output pointer in `Cm` callbacks.
                unsafe { *result_length = err.required() };
            }
            err.nt_status()
        }
    }
}

fn or_empty_unicode(
    value_name: *const UnicodeString,
    empty: &UnicodeString,
) -> *const UnicodeString {
    if value_name.is_null() {
        empty as *const UnicodeString
    } else {
        value_name
    }
}

pub(super) fn key_has_value(
    box_id: Option<&[u8; 16]>,
    key_path: &[u16],
    value_name: *const UnicodeString,
) -> bool {
    let Ok(h) = open_key_by_scope(box_id, key_path, REG_KEY_READ) else {
        return false;
    };
    let mut dummy = [0u8; 32];
    let mut needed = 0u32;
    let empty_name = UnicodeString {
        length: 0,
        maximum_length: 0,
        buffer: null_mut(),
    };
    let name_ptr = or_empty_unicode(value_name, &empty_name);
    // SAFETY: `h.0` is a valid kernel key handle and `name_ptr` is readable at PASSIVE_LEVEL.
    let st = unsafe {
        ZwQueryValueKey(
            h.0,
            name_ptr,
            KEY_VALUE_FULL_INFORMATION_CLASS,
            dummy.as_mut_ptr().cast(),
            dummy.len() as u32,
            &mut needed,
        )
    };
    st >= 0 || st == STATUS_BUFFER_OVERFLOW || st == STATUS_BUFFER_TOO_SMALL
}

fn alloc_zeroed_buf(len: usize) -> Option<Vec<u8>> {
    let mut buf = Vec::new();
    buf.try_reserve_exact(len).ok()?;
    buf.resize(len, 0);
    Some(buf)
}

fn zw_query_with_buf(
    buf: &mut Vec<u8>,
    mut query: impl FnMut(*mut c_void, u32, &mut u32) -> NtStatus,
) -> Result<usize, NtStatus> {
    let mut needed = 0u32;
    let mut st = query(buf.as_mut_ptr().cast(), buf.len() as u32, &mut needed);
    if st == STATUS_BUFFER_OVERFLOW || st == STATUS_BUFFER_TOO_SMALL {
        let new_len = (needed as usize).max(buf.len());
        buf.try_reserve_exact(new_len.saturating_sub(buf.len()))
            .map_err(|_| STATUS_INSUFFICIENT_RESOURCES)?;
        buf.resize(new_len, 0);
        st = query(buf.as_mut_ptr().cast(), buf.len() as u32, &mut needed);
    }
    if st < 0 {
        return Err(st);
    }
    Ok((needed as usize).min(buf.len()))
}

fn query_single_value(
    box_id: Option<&[u8; 16]>,
    key_path: &[u16],
    value_name: *const UnicodeString,
) -> Option<RegValueEntry> {
    let h = open_key_by_scope(box_id, key_path, REG_KEY_READ).ok()?;
    let empty_name = UnicodeString {
        length: 0,
        maximum_length: 0,
        buffer: null_mut(),
    };
    let name_ptr = or_empty_unicode(value_name, &empty_name);
    let mut buf = alloc_zeroed_buf(INITIAL_VALUE_BUF_BYTES)?;
    // SAFETY: `h.0` is an open kernel key handle and `name_ptr` is readable at PASSIVE_LEVEL.
    let got = zw_query_with_buf(&mut buf, |p, len, needed| unsafe {
        ZwQueryValueKey(
            h.0,
            name_ptr,
            KEY_VALUE_FULL_INFORMATION_CLASS,
            p,
            len,
            needed,
        )
    })
    .ok()?;
    parse_value_full_info(&buf[..got])
}

/// Collects every subkey of `handle`; `Ok` only when enumeration reached
/// `STATUS_NO_MORE_ENTRIES`.
fn enumerate_handle_subkeys(
    handle: *mut c_void,
    out: &mut Vec<RegKeyEntry>,
) -> Result<(), NtStatus> {
    let Some(mut buf) = alloc_zeroed_buf(INITIAL_ENUM_BUF_BYTES) else {
        return Err(STATUS_INSUFFICIENT_RESOURCES);
    };
    let mut idx = 0u32;
    loop {
        // SAFETY: `handle` is a valid kernel key handle; `buf` is resident.
        let got = match zw_query_with_buf(&mut buf, |p, len, needed| unsafe {
            ZwEnumerateKey(handle, idx, KEY_NODE_INFORMATION_CLASS, p, len, needed)
        }) {
            Ok(got) => got,
            Err(STATUS_NO_MORE_ENTRIES) => return Ok(()),
            Err(st) => return Err(st),
        };
        let Some(entry) = parse_key_node_info(&buf[..got]) else {
            return Err(STATUS_INSUFFICIENT_RESOURCES);
        };
        if out.try_reserve(1).is_err() {
            return Err(STATUS_INSUFFICIENT_RESOURCES);
        }
        out.push(entry);
        idx += 1;
    }
}

/// Collects every value of `handle`; `Ok` only when enumeration reached
/// `STATUS_NO_MORE_ENTRIES`.
fn enumerate_handle_values(
    handle: *mut c_void,
    out: &mut Vec<RegValueEntry>,
) -> Result<(), NtStatus> {
    let Some(mut buf) = alloc_zeroed_buf(INITIAL_VALUE_BUF_BYTES) else {
        return Err(STATUS_INSUFFICIENT_RESOURCES);
    };
    let mut idx = 0u32;
    loop {
        // SAFETY: `handle` is a valid kernel key handle; `buf` is resident.
        let got = match zw_query_with_buf(&mut buf, |p, len, needed| unsafe {
            ZwEnumerateValueKey(
                handle,
                idx,
                KEY_VALUE_FULL_INFORMATION_CLASS,
                p,
                len,
                needed,
            )
        }) {
            Ok(got) => got,
            Err(STATUS_NO_MORE_ENTRIES) => return Ok(()),
            Err(st) => return Err(st),
        };
        let Some(entry) = parse_value_full_info(&buf[..got]) else {
            return Err(STATUS_INSUFFICIENT_RESOURCES);
        };
        if out.try_reserve(1).is_err() {
            return Err(STATUS_INSUFFICIENT_RESOURCES);
        }
        out.push(entry);
        idx += 1;
    }
}

fn query_handle_full_info(handle: *mut c_void) -> Option<RegKeyEntry> {
    let mut buf = alloc_zeroed_buf(256)?;
    // SAFETY: `handle` is a valid kernel key handle; `buf` is resident.
    let got = zw_query_with_buf(&mut buf, |p, len, needed| unsafe {
        ZwQueryKey(handle, KEY_FULL_INFORMATION_CLASS, p, len, needed)
    })
    .ok()?;
    if buf.len() < 44 {
        return None;
    }
    let last_write_time = i64::from_le_bytes(buf[0..8].try_into().ok()?);
    let title_index = u32::from_le_bytes(buf[8..12].try_into().ok()?);
    let class_offset = u32::from_le_bytes(buf[12..16].try_into().ok()?);
    let class_length = u32::from_le_bytes(buf[16..20].try_into().ok()?) as usize;
    let class_name = read_utf16_slice(&buf[..got], class_offset, class_length)?;
    let mut entry = RegKeyEntry::simple(Vec::new(), last_write_time);
    entry.title_index = title_index;
    entry.class_name = class_name;
    Some(entry)
}

fn parse_key_node_info(buf: &[u8]) -> Option<RegKeyEntry> {
    if buf.len() < 24 {
        return None;
    }
    let last_write_time = i64::from_le_bytes(buf[0..8].try_into().ok()?);
    let title_index = u32::from_le_bytes(buf[8..12].try_into().ok()?);
    let class_offset = u32::from_le_bytes(buf[12..16].try_into().ok()?);
    let class_length = u32::from_le_bytes(buf[16..20].try_into().ok()?) as usize;
    let name_length = u32::from_le_bytes(buf[20..24].try_into().ok()?) as usize;
    let name_end = 24usize.checked_add(name_length)?;
    if name_end > buf.len() {
        return None;
    }
    let name = decode_le_u16(&buf[24..name_end])?;
    let class_name = read_utf16_slice(buf, class_offset, class_length)?;
    let mut entry = RegKeyEntry::simple(name, last_write_time);
    entry.title_index = title_index;
    entry.class_name = class_name;
    Some(entry)
}

fn parse_value_full_info(buf: &[u8]) -> Option<RegValueEntry> {
    if buf.len() < 20 {
        return None;
    }
    let title_index = u32::from_le_bytes(buf[0..4].try_into().ok()?);
    let value_type = u32::from_le_bytes(buf[4..8].try_into().ok()?);
    let data_offset = u32::from_le_bytes(buf[8..12].try_into().ok()?) as usize;
    let data_length = u32::from_le_bytes(buf[12..16].try_into().ok()?) as usize;
    let name_length = u32::from_le_bytes(buf[16..20].try_into().ok()?) as usize;
    let name_end = 20usize.checked_add(name_length)?;
    if name_end > buf.len() {
        return None;
    }
    let name = decode_le_u16(&buf[20..name_end])?;
    let data = if data_length == 0 {
        Vec::new()
    } else {
        let data_end = data_offset.checked_add(data_length)?;
        if data_end > buf.len() {
            return None;
        }
        let mut out = Vec::new();
        out.try_reserve_exact(data_length).ok()?;
        out.extend_from_slice(&buf[data_offset..data_end]);
        out
    };
    Some(RegValueEntry {
        name,
        title_index,
        value_type,
        data,
    })
}

fn read_utf16_slice(buf: &[u8], offset: u32, byte_len: usize) -> Option<Vec<u16>> {
    if byte_len == 0 || offset == u32::MAX {
        return Some(Vec::new());
    }
    let start = offset as usize;
    let end = start.checked_add(byte_len)?;
    if end > buf.len() {
        return None;
    }
    decode_le_u16(&buf[start..end])
}

fn decode_le_u16(bytes: &[u8]) -> Option<Vec<u16>> {
    let units = bytes.len() / 2;
    let mut out = Vec::new();
    out.try_reserve_exact(units).ok()?;
    for &chunk in bytes.as_chunks::<2>().0 {
        out.push(u16::from_le_bytes(chunk));
    }
    Some(out)
}
