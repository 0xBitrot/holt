//! Ring 0 persistent overlay journal (`<box_root>\META.LOG`).
//!
//! All file I/O runs strictly at `PASSIVE_LEVEL` under a per-box `EX_PUSH_LOCK`
//! with zero `EX_SPIN_LOCK`s held.

use alloc::vec::Vec;
use core::cell::UnsafeCell;
use core::ffi::c_void;
use core::mem::{offset_of, size_of, zeroed};
use core::ptr::{null, null_mut};
use core::sync::atomic::{AtomicBool, Ordering};

use holt_vfs_core::BoxOverlayIndex;
use holt_vfs_core::meta_log::{
    META_LOG_HEADER_SIZE, MetaLogError, MetaOp, compact_meta_log, encode_header, encode_record,
    replay_meta_log,
};

use super::ffi::{
    DELETE, FILE_ATTRIBUTE_NORMAL, FILE_DISPOSITION_INFORMATION_CLASS,
    FILE_END_OF_FILE_INFORMATION_CLASS, FILE_GENERIC_READ, FILE_GENERIC_WRITE,
    FILE_NON_DIRECTORY_FILE, FILE_OPEN_IF, FILE_OVERWRITE_IF, FILE_RENAME_INFORMATION_CLASS,
    FILE_SHARE_VALID_FLAGS, FILE_STANDARD_INFORMATION_CLASS, FILE_SYNCHRONOUS_IO_NONALERT,
    FILE_WRITE_THROUGH, FileEndOfFileInformation, FileRenameInformationHeader,
    FileStandardInformation, IoStatusBlock, NtStatus, STATUS_DATA_ERROR,
    STATUS_INSUFFICIENT_RESOURCES, STATUS_INVALID_PARAMETER, SYNCHRONIZE, ZwClose, ZwCreateFile,
    ZwFlushBuffersFile, ZwQueryInformationFile, ZwReadFile, ZwSetInformationFile, ZwWriteFile,
    with_nt_object_attributes,
};
use super::state::{KernelPushLock, PoolArc};

const META_LOG_SUFFIX: [u16; 9] = [
    b'\\' as u16,
    b'M' as u16,
    b'E' as u16,
    b'T' as u16,
    b'A' as u16,
    b'.' as u16,
    b'L' as u16,
    b'O' as u16,
    b'G' as u16,
];

const META_TMP_SUFFIX: [u16; 13] = [
    b'\\' as u16,
    b'M' as u16,
    b'E' as u16,
    b'T' as u16,
    b'A' as u16,
    b'.' as u16,
    b'L' as u16,
    b'O' as u16,
    b'G' as u16,
    b'.' as u16,
    b'T' as u16,
    b'M' as u16,
    b'P' as u16,
];

const MAX_META_LOG_READ_BYTES: usize = 64 * 1024 * 1024;
const READ_CHUNK_BYTES: usize = 64 * 1024;

/// Synchronized ordered append writer for `<box_root>\META.LOG`.
pub struct MetaLogWriter {
    lock: KernelPushLock,
    path_upper: Vec<u16>,
    handle: UnsafeCell<*mut c_void>,
    write_offset: UnsafeCell<i64>,
    next_seq: UnsafeCell<u64>,
    pending: UnsafeCell<Vec<(u64, Option<Vec<u8>>)>>,
    needs_compaction: AtomicBool,
}

// SAFETY: Access to `handle`, `write_offset`, `next_seq`, and `pending` is serialized by `lock`;
// `handle` is an `OBJ_KERNEL_HANDLE` valid across process contexts.
unsafe impl Send for MetaLogWriter {}
// SAFETY: Shared callers serialize all mutations via `lock`.
unsafe impl Sync for MetaLogWriter {}

impl Drop for MetaLogWriter {
    fn drop(&mut self) {
        let h = *self.handle.get_mut();
        if !h.is_null() {
            // SAFETY: Closes owned `OBJ_KERNEL_HANDLE` at PASSIVE_LEVEL.
            unsafe { ZwClose(h) };
            *self.handle.get_mut() = null_mut();
        }
    }
}

/// Serialized journal work staged under `BOX_TABLE`'s spinlock and flushed at
/// `PASSIVE_LEVEL` in strict `seq` order.
pub enum PendingJournal {
    Append {
        writer: PoolArc<MetaLogWriter>,
        seq: u64,
        bytes: Option<Vec<u8>>,
    },
    Snapshot {
        writer: PoolArc<MetaLogWriter>,
        seq: u64,
        snapshot: Vec<u8>,
    },
}

impl PendingJournal {
    /// Commits the staged journal record or compaction snapshot to `META.LOG`.
    pub fn flush(self) {
        match self {
            Self::Append { writer, seq, bytes } => {
                writer.append_ordered(seq, bytes.as_deref());
            }
            Self::Snapshot {
                writer,
                seq,
                snapshot,
            } => {
                writer.rewrite_snapshot(seq, &snapshot);
            }
        }
    }
}

impl MetaLogWriter {
    pub fn needs_compaction(&self) -> bool {
        self.needs_compaction.load(Ordering::Acquire)
    }

    fn write_entry_locked(&self, bytes: Option<&[u8]>) {
        let Some(bytes) = bytes else {
            self.needs_compaction.store(true, Ordering::Release);
            return;
        };
        if bytes.is_empty() {
            return;
        }
        // SAFETY: `self.lock` uniquely serializes access to `handle` and `write_offset`.
        let handle = unsafe { *self.handle.get() };
        if handle.is_null() {
            self.needs_compaction.store(true, Ordering::Release);
            return;
        }
        // SAFETY: Serialized by `self.lock`.
        let off = unsafe { *self.write_offset.get() };
        if write_all_at(handle, off, bytes).is_ok() {
            // SAFETY: Serialized by `self.lock`.
            unsafe { *self.write_offset.get() = off.saturating_add(bytes.len() as i64) };
        } else {
            self.needs_compaction.store(true, Ordering::Release);
        }
    }

    fn drain_pending_locked(&self) {
        // SAFETY: `self.lock` serializes `pending` and `next_seq`.
        let pending = unsafe { &mut *self.pending.get() };
        // SAFETY: `self.lock` serializes `next_seq`.
        let next_seq = unsafe { &mut *self.next_seq.get() };
        while let Some(pos) = pending.iter().position(|(s, _)| *s == *next_seq) {
            let (_, entry) = pending.swap_remove(pos);
            self.write_entry_locked(entry.as_deref());
            *next_seq += 1;
        }
    }

    /// Appends serialized journal bytes to `META.LOG` at `PASSIVE_LEVEL` in strict `seq` order.
    pub fn append_ordered(&self, seq: u64, bytes: Option<&[u8]>) {
        let _guard = self.lock.lock_exclusive();
        // SAFETY: `self.lock` serializes `next_seq` and `pending`.
        let next_seq = unsafe { &mut *self.next_seq.get() };
        if seq == *next_seq {
            self.write_entry_locked(bytes);
            *next_seq += 1;
            self.drain_pending_locked();
        } else if seq > *next_seq {
            // SAFETY: `self.lock` serializes `pending`.
            let pending = unsafe { &mut *self.pending.get() };
            let owned = bytes.and_then(|b| {
                let mut v = Vec::new();
                v.try_reserve_exact(b.len()).ok()?;
                v.extend_from_slice(b);
                Some(v)
            });
            if (bytes.is_some() && owned.is_none())
                || pending.len() >= 64
                || pending.try_reserve(1).is_err()
            {
                self.needs_compaction.store(true, Ordering::Release);
            } else {
                pending.push((seq, owned));
            }
        }
    }

    /// Replaces `META.LOG` with a compacted authoritative snapshot covering all records `<= seq`.
    pub fn rewrite_snapshot(&self, seq: u64, snapshot: &[u8]) {
        let _guard = self.lock.lock_exclusive();
        // SAFETY: `self.lock` serializes `next_seq`, `pending`, `handle`, and `write_offset`.
        let next_seq = unsafe { &mut *self.next_seq.get() };
        if seq < *next_seq {
            return;
        }
        // SAFETY: `self.lock` serializes `handle`.
        let old_handle = unsafe { core::ptr::replace(self.handle.get(), null_mut()) };
        if !old_handle.is_null() {
            // SAFETY: Closes owned `OBJ_KERNEL_HANDLE` before replacing the file.
            unsafe { ZwClose(old_handle) };
        }
        if write_compacted_file(&self.path_upper, snapshot).is_err() {
            self.needs_compaction.store(true, Ordering::Release);
        } else if let Ok(new_handle) = open_meta_file(
            &self.path_upper,
            FILE_OPEN_IF,
            FILE_GENERIC_READ | FILE_GENERIC_WRITE,
        ) {
            // SAFETY: `self.lock` serializes `handle`, `write_offset`, and `pending`.
            unsafe {
                *self.handle.get() = new_handle;
                *self.write_offset.get() = snapshot.len() as i64;
                (*self.pending.get()).retain(|(s, _)| *s > seq);
            }
            self.needs_compaction.store(false, Ordering::Release);
        } else {
            self.needs_compaction.store(true, Ordering::Release);
        }
        *next_seq = seq + 1;
        self.drain_pending_locked();
    }

    /// Rewrites `META.LOG` with a compacted snapshot and closes the journal handle.
    pub fn compact_and_close(&self, fs_overlay: &BoxOverlayIndex, reg_overlay: &BoxOverlayIndex) {
        let _guard = self.lock.lock_exclusive();
        // SAFETY: `lock` uniquely serializes access to `handle` and `pending`.
        let old_handle = unsafe { core::ptr::replace(self.handle.get(), null_mut()) };
        if !old_handle.is_null() {
            // SAFETY: Closes owned `OBJ_KERNEL_HANDLE` before atomic rename replacement.
            unsafe { ZwClose(old_handle) };
        }
        // SAFETY: `lock` uniquely serializes `pending`.
        unsafe { (*self.pending.get()).clear() };
        if let Some(snapshot) = compact_meta_log(fs_overlay, reg_overlay) {
            let _ = write_compacted_file(&self.path_upper, &snapshot);
        }
    }
}

/// Encodes a single `META.LOG` record into `buf`, returning `false` on OOM.
pub fn push_record(
    buf: &mut Vec<u8>,
    op: MetaOp,
    a: &[u16],
    b: Option<&[u16]>,
    is_dir: bool,
) -> bool {
    encode_record(op, a, b, is_dir, buf)
}

/// Opens (or initializes) `<box_root>\META.LOG`, replays committed entries into
/// `fs_overlay` and `reg_overlay`, truncates any crash-torn tail, and returns
/// the synchronized append writer.
pub fn open_and_replay(
    box_root_upper: &[u16],
) -> Result<(PoolArc<MetaLogWriter>, BoxOverlayIndex, BoxOverlayIndex), NtStatus> {
    let path_upper = append_suffix(box_root_upper, &META_LOG_SUFFIX)?;
    let handle = open_meta_file(
        &path_upper,
        FILE_OPEN_IF,
        FILE_GENERIC_READ | FILE_GENERIC_WRITE,
    )?;
    let mut fs_overlay = BoxOverlayIndex::new();
    let mut reg_overlay = BoxOverlayIndex::new();

    let eof = query_eof(handle).inspect_err(|_| {
        // SAFETY: Closes opened kernel handle on query error.
        unsafe { ZwClose(handle) };
    })?;

    let write_offset = if eof <= 0 {
        let mut hdr = Vec::new();
        if !encode_header(&mut hdr) {
            // SAFETY: Closes handle on OOM.
            unsafe { ZwClose(handle) };
            return Err(STATUS_INSUFFICIENT_RESOURCES);
        }
        if let Err(st) = write_all_at(handle, 0, &hdr).and_then(|()| flush_file(handle)) {
            // SAFETY: Closes handle on write error.
            unsafe { ZwClose(handle) };
            return Err(st);
        }
        hdr.len() as i64
    } else {
        let len = usize::try_from(eof).unwrap_or(usize::MAX);
        if len > MAX_META_LOG_READ_BYTES {
            // SAFETY: Closes handle on oversized journal.
            unsafe { ZwClose(handle) };
            return Err(STATUS_INSUFFICIENT_RESOURCES);
        }
        let buf = match read_all(handle, len) {
            Ok(b) => b,
            Err(st) => {
                // SAFETY: Closes handle on read error.
                unsafe { ZwClose(handle) };
                return Err(st);
            }
        };
        match replay_meta_log(&buf, &mut fs_overlay, &mut reg_overlay) {
            Ok(valid_len) => {
                if valid_len < buf.len() {
                    let _ = set_eof(handle, valid_len as i64).and_then(|()| flush_file(handle));
                }
                valid_len as i64
            }
            Err(MetaLogError::InvalidHeader) if buf.len() < META_LOG_HEADER_SIZE => {
                let mut hdr = Vec::new();
                if !encode_header(&mut hdr) {
                    // SAFETY: Closes handle on OOM.
                    unsafe { ZwClose(handle) };
                    return Err(STATUS_INSUFFICIENT_RESOURCES);
                }
                if let Err(st) = write_all_at(handle, 0, &hdr)
                    .and_then(|()| set_eof(handle, hdr.len() as i64))
                    .and_then(|()| flush_file(handle))
                {
                    // SAFETY: Closes handle on recovery write error.
                    unsafe { ZwClose(handle) };
                    return Err(st);
                }
                hdr.len() as i64
            }
            Err(MetaLogError::OutOfMemory) => {
                // SAFETY: Closes handle on replay OOM.
                unsafe { ZwClose(handle) };
                return Err(STATUS_INSUFFICIENT_RESOURCES);
            }
            Err(MetaLogError::InvalidHeader | MetaLogError::UnsupportedVersion(_)) => {
                // SAFETY: Closes handle on corrupt/unsupported header.
                unsafe { ZwClose(handle) };
                return Err(STATUS_DATA_ERROR);
            }
        }
    };

    let Some(writer) = PoolArc::try_new_init(
        MetaLogWriter {
            lock: KernelPushLock::uninit(),
            path_upper,
            handle: UnsafeCell::new(handle),
            write_offset: UnsafeCell::new(write_offset),
            next_seq: UnsafeCell::new(0),
            pending: UnsafeCell::new(Vec::new()),
            needs_compaction: AtomicBool::new(false),
        },
        |w| {
            // SAFETY: `w` is pinned inside `PoolArcInner` at PASSIVE_LEVEL.
            unsafe { w.lock.init_in_place() };
        },
    ) else {
        // `PoolArc::try_new_init` already dropped `MetaLogWriter`, closing `handle`.
        return Err(STATUS_INSUFFICIENT_RESOURCES);
    };

    Ok((writer, fs_overlay, reg_overlay))
}

fn append_suffix(prefix: &[u16], suffix: &[u16]) -> Result<Vec<u16>, NtStatus> {
    let mut out = Vec::new();
    out.try_reserve_exact(prefix.len() + suffix.len())
        .map_err(|_| STATUS_INSUFFICIENT_RESOURCES)?;
    out.extend_from_slice(prefix);
    out.extend_from_slice(suffix);
    Ok(out)
}

fn open_meta_file(nt_path: &[u16], disposition: u32, access: u32) -> Result<*mut c_void, NtStatus> {
    with_nt_object_attributes(nt_path, Err(STATUS_INVALID_PARAMETER), |oa| {
        let mut iosb = IoStatusBlock {
            status: 0,
            _pad: 0,
            information: 0,
        };
        let mut handle: *mut c_void = null_mut();
        // SAFETY: PASSIVE_LEVEL `OBJ_KERNEL_HANDLE` I/O skipped by `PreCreate`.
        let st = unsafe {
            ZwCreateFile(
                &mut handle,
                access | SYNCHRONIZE,
                oa,
                &mut iosb,
                null(),
                FILE_ATTRIBUTE_NORMAL,
                FILE_SHARE_VALID_FLAGS,
                disposition,
                FILE_NON_DIRECTORY_FILE | FILE_SYNCHRONOUS_IO_NONALERT | FILE_WRITE_THROUGH,
                null_mut(),
                0,
            )
        };
        if st < 0 || handle.is_null() {
            Err(if st < 0 { st } else { STATUS_INVALID_PARAMETER })
        } else {
            Ok(handle)
        }
    })
}

fn query_eof(handle: *mut c_void) -> Result<i64, NtStatus> {
    let mut info: FileStandardInformation = unsafe { zeroed() };
    let mut iosb = IoStatusBlock {
        status: 0,
        _pad: 0,
        information: 0,
    };
    // SAFETY: `handle` is an open kernel file handle; `info` is resident.
    let st = unsafe {
        ZwQueryInformationFile(
            handle,
            &mut iosb,
            (&mut info as *mut FileStandardInformation).cast(),
            size_of::<FileStandardInformation>() as u32,
            FILE_STANDARD_INFORMATION_CLASS,
        )
    };
    if st < 0 {
        Err(st)
    } else {
        Ok(info.end_of_file)
    }
}

fn set_eof(handle: *mut c_void, end_of_file: i64) -> Result<(), NtStatus> {
    let eof = FileEndOfFileInformation { end_of_file };
    let mut iosb = IoStatusBlock {
        status: 0,
        _pad: 0,
        information: 0,
    };
    // SAFETY: `handle` is an open writable kernel file handle.
    let st = unsafe {
        ZwSetInformationFile(
            handle,
            &mut iosb,
            (&eof as *const FileEndOfFileInformation).cast(),
            size_of::<FileEndOfFileInformation>() as u32,
            FILE_END_OF_FILE_INFORMATION_CLASS,
        )
    };
    if st < 0 { Err(st) } else { Ok(()) }
}

fn read_all(handle: *mut c_void, total_len: usize) -> Result<Vec<u8>, NtStatus> {
    let mut out = Vec::new();
    out.try_reserve_exact(total_len)
        .map_err(|_| STATUS_INSUFFICIENT_RESOURCES)?;
    let mut chunk = Vec::new();
    chunk
        .try_reserve_exact(READ_CHUNK_BYTES)
        .map_err(|_| STATUS_INSUFFICIENT_RESOURCES)?;
    chunk.resize(READ_CHUNK_BYTES, 0);

    let mut off = 0i64;
    while (off as usize) < total_len {
        let want = (total_len - off as usize).min(READ_CHUNK_BYTES) as u32;
        let mut iosb = IoStatusBlock {
            status: 0,
            _pad: 0,
            information: 0,
        };
        // SAFETY: Valid kernel handle and resident `chunk` buffer at PASSIVE_LEVEL.
        let st = unsafe {
            ZwReadFile(
                handle,
                null_mut(),
                null(),
                null_mut(),
                &mut iosb,
                chunk.as_mut_ptr().cast(),
                want,
                &off,
                null(),
            )
        };
        if st < 0 {
            return Err(st);
        }
        let got = iosb.information.min(want as usize);
        if got == 0 {
            break;
        }
        out.extend_from_slice(&chunk[..got]);
        off += got as i64;
    }
    Ok(out)
}

fn write_all_at(handle: *mut c_void, mut offset: i64, bytes: &[u8]) -> Result<(), NtStatus> {
    let mut pos = 0usize;
    while pos < bytes.len() {
        let chunk = &bytes[pos..(pos + READ_CHUNK_BYTES).min(bytes.len())];
        let mut iosb = IoStatusBlock {
            status: 0,
            _pad: 0,
            information: 0,
        };
        // SAFETY: Valid writable kernel handle and resident slice at PASSIVE_LEVEL.
        let st = unsafe {
            ZwWriteFile(
                handle,
                null_mut(),
                null(),
                null_mut(),
                &mut iosb,
                chunk.as_ptr().cast(),
                chunk.len() as u32,
                &offset,
                null(),
            )
        };
        if st < 0 {
            return Err(st);
        }
        let wrote = iosb.information;
        if wrote == 0 {
            return Err(STATUS_DATA_ERROR);
        }
        pos += wrote;
        offset = offset.saturating_add(wrote as i64);
    }
    Ok(())
}

fn flush_file(handle: *mut c_void) -> Result<(), NtStatus> {
    let mut iosb = IoStatusBlock {
        status: 0,
        _pad: 0,
        information: 0,
    };
    // SAFETY: `handle` is an open kernel handle at PASSIVE_LEVEL.
    let st = unsafe { ZwFlushBuffersFile(handle, &mut iosb) };
    if st < 0 { Err(st) } else { Ok(()) }
}

fn write_compacted_file(meta_path: &[u16], snapshot: &[u8]) -> Result<(), NtStatus> {
    // Strip `\META.LOG` to get `box_root_upper`, then append `\META.LOG.TMP`.
    let root_len = meta_path.len().saturating_sub(META_LOG_SUFFIX.len());
    let tmp_path = append_suffix(&meta_path[..root_len], &META_TMP_SUFFIX)?;
    let tmp_handle = open_meta_file(
        &tmp_path,
        FILE_OVERWRITE_IF,
        FILE_GENERIC_READ | FILE_GENERIC_WRITE | DELETE,
    )?;

    let res = (|| {
        write_all_at(tmp_handle, 0, snapshot)?;
        flush_file(tmp_handle)?;
        rename_replace(tmp_handle, meta_path)
    })();

    if res.is_err() {
        let del: u8 = 1;
        let mut iosb = IoStatusBlock {
            status: 0,
            _pad: 0,
            information: 0,
        };
        // SAFETY: Best-effort cleanup of temp file before closing handle.
        let _ = unsafe {
            ZwSetInformationFile(
                tmp_handle,
                &mut iosb,
                (&del as *const u8).cast(),
                1,
                FILE_DISPOSITION_INFORMATION_CLASS,
            )
        };
    }
    // SAFETY: Closes owned `OBJ_KERNEL_HANDLE`.
    unsafe { ZwClose(tmp_handle) };
    // No in-place fallback: truncating the live `META.LOG` before a write that
    // may fail the same way (disk full) would destroy the last valid journal.
    // On failure the old file stays intact and the caller keeps
    // `needs_compaction` set so the next mutation retries.
    res
}

fn rename_replace(handle: *mut c_void, target_nt_path: &[u16]) -> Result<(), NtStatus> {
    let name_bytes = target_nt_path
        .len()
        .checked_mul(2)
        .ok_or(STATUS_INVALID_PARAMETER)?;
    let name_offset = offset_of!(FileRenameInformationHeader, file_name);
    let total_len = name_offset
        .checked_add(name_bytes)
        .ok_or(STATUS_INVALID_PARAMETER)?;
    let mut buf = Vec::new();
    buf.try_reserve_exact(total_len)
        .map_err(|_| STATUS_INSUFFICIENT_RESOURCES)?;
    buf.resize(total_len, 0);

    // SAFETY: `buf` is zero-initialized and sized for `FileRenameInformationHeader` + UTF-16 path.
    unsafe {
        let hdr = &mut *buf.as_mut_ptr().cast::<FileRenameInformationHeader>();
        hdr.flags_or_replace = 1;
        hdr.root_directory = null_mut();
        hdr.file_name_length = name_bytes as u32;
        core::ptr::copy_nonoverlapping(
            target_nt_path.as_ptr(),
            buf.as_mut_ptr().add(name_offset).cast::<u16>(),
            target_nt_path.len(),
        );
    }
    let mut iosb = IoStatusBlock {
        status: 0,
        _pad: 0,
        information: 0,
    };
    // SAFETY: `handle` was opened with `DELETE` access at PASSIVE_LEVEL.
    let st = unsafe {
        ZwSetInformationFile(
            handle,
            &mut iosb,
            buf.as_ptr().cast(),
            total_len as u32,
            FILE_RENAME_INFORMATION_CLASS,
        )
    };
    if st < 0 { Err(st) } else { Ok(()) }
}
