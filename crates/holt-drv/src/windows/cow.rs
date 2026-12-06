//! Ring 0 Copy-on-Write promotion helpers (`OverlayCoW`).
//!
//! All internal I/O executes from kernel mode (`OBJ_KERNEL_HANDLE`,
//! `RequestorMode == KernelMode`), which `holt.sys` skips in `PreCreate` to
//! guarantee zero recursion.

use alloc::vec::Vec;
use core::ffi::c_void;
use core::mem::{size_of, zeroed};
use core::ptr::{null, null_mut};

use holt_vfs_core::{CanonicalNtPath, SPARSE_COW_THRESHOLD, SparseBitmap, delta_ancestor_dirs};

use super::ffi::{
    DELETE, DuplicateExtentsData, FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_NORMAL,
    FILE_DIRECTORY_FILE, FILE_DISPOSITION_INFORMATION_CLASS, FILE_END_OF_FILE_INFORMATION_CLASS,
    FILE_GENERIC_READ, FILE_GENERIC_WRITE, FILE_NON_DIRECTORY_FILE, FILE_OPEN, FILE_OPEN_IF,
    FILE_OVERWRITE_IF, FILE_READ_ATTRIBUTES, FILE_SHARE_VALID_FLAGS,
    FILE_STANDARD_INFORMATION_CLASS, FILE_SYNCHRONOUS_IO_NONALERT, FSCTL_DUPLICATE_EXTENTS_TO_FILE,
    FSCTL_SET_SPARSE, FileEndOfFileInformation, FileSetSparseBuffer, FileStandardInformation,
    IoStatusBlock, NtStatus, STATUS_END_OF_FILE, STATUS_INSUFFICIENT_RESOURCES,
    STATUS_INVALID_PARAMETER, STATUS_OBJECT_NAME_NOT_FOUND, STATUS_OBJECT_PATH_NOT_FOUND,
    STATUS_SUCCESS, STATUS_UNEXPECTED_IO_ERROR, SYNCHRONIZE, ZwClose, ZwCreateFile,
    ZwFsControlFile, ZwQueryInformationFile, ZwReadFile, ZwSetInformationFile, ZwWriteFile,
    with_nt_object_attributes,
};

const COPY_CHUNK_BYTES: usize = 64 * 1024;
const REFS_ALIGN_BYTES: i64 = 64 * 1024;

pub(crate) struct KernelHandle(pub(crate) *mut c_void);

/// Result of promoting a Base entry into the box's Delta layer.
pub enum PromoteOutcome {
    Regular,
    Sparse(SparseBitmap),
}

impl Drop for KernelHandle {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: Owned `OBJ_KERNEL_HANDLE` closed at PASSIVE_LEVEL.
            unsafe { ZwClose(self.0) };
        }
    }
}

/// Ensures every Delta ancestor directory (`<box_root>\FS\<Vol>\...`) exists,
/// and also creates `delta_dir` itself (for `SL_OPEN_TARGET_DIRECTORY` reparses).
pub fn ensure_delta_dir_tree(
    box_root_upper: &[u16],
    dir_base: &CanonicalNtPath,
    delta_dir: &[u16],
) -> NtStatus {
    let st = ensure_delta_ancestors(box_root_upper, dir_base);
    if st < 0 {
        return st;
    }
    ensure_dir_exists(delta_dir)
}

/// Ensures every Delta ancestor directory (`<box_root>\FS\<Vol>\...`) exists.
pub fn ensure_delta_ancestors(box_root_upper: &[u16], base: &CanonicalNtPath) -> NtStatus {
    let Some(dirs) = delta_ancestor_dirs(box_root_upper, base) else {
        return STATUS_INSUFFICIENT_RESOURCES;
    };
    for dir in &dirs {
        let st = ensure_dir_exists(dir);
        if st < 0 {
            return st;
        }
    }
    STATUS_SUCCESS
}

/// Creates a zero-byte Delta placeholder (or empty directory) when Base exists,
/// enabling Low-IL `DELETE`-only opens (`DeleteFileW`/`MoveFileExW`) without
/// copying Base file contents or requiring write access on the host Base volume.
pub fn prepare_delete_stub(
    box_root_upper: &[u16],
    base: &CanonicalNtPath,
    base_upper: &[u16],
    delta_path: &[u16],
) -> Result<(), NtStatus> {
    let src_handle = open_existing_read_result(base_upper)?;
    let std_info = query_standard_info(src_handle.0)?;
    drop(src_handle);

    let st = ensure_delta_ancestors(box_root_upper, base);
    if st < 0 {
        return Err(st);
    }
    if std_info.directory != 0 {
        let st = ensure_dir_exists(delta_path);
        if st < 0 {
            return Err(st);
        }
    } else {
        let _stub = create_delta_file(delta_path)?;
    }
    Ok(())
}

/// Promotes a Base file or directory to `delta_path` before reparsing a write open.
///
/// Uses ReFS zero-copy block cloning when available, sparse block-bitmap CoW
/// for large (`> 16 MiB`) NTFS files, or eager chunked copy otherwise.
pub fn promote_to_delta(
    box_root_upper: &[u16],
    base: &CanonicalNtPath,
    base_upper: &[u16],
    delta_path: &[u16],
    base_hidden: bool,
    truncate_only: bool,
) -> Result<PromoteOutcome, NtStatus> {
    let st = ensure_delta_ancestors(box_root_upper, base);
    if st < 0 {
        return Err(st);
    }

    if base_hidden {
        // Base is tombstoned/opaque, so nothing logically exists at `delta_path`;
        // let the reparsed create create or fail according to its disposition.
        return Ok(PromoteOutcome::Regular);
    }

    // Probe Base object to determine if it exists and whether it is a directory or file.
    let src_handle = match open_existing_read_result(base_upper) {
        Ok(h) => h,
        Err(STATUS_OBJECT_NAME_NOT_FOUND | STATUS_OBJECT_PATH_NOT_FOUND) => {
            // Brand-new file or directory; `PreCreate` reparse will create it in Delta.
            return Ok(PromoteOutcome::Regular);
        }
        Err(st) => return Err(st),
    };

    let std_info = query_standard_info(src_handle.0)?;
    if std_info.directory != 0 {
        let st = ensure_dir_exists(delta_path);
        if st < 0 {
            return Err(st);
        }
        return Ok(PromoteOutcome::Regular);
    }

    if truncate_only || std_info.end_of_file <= 0 {
        // Truncating open or zero-byte Base file: create an empty Delta file directly.
        let _dst = create_delta_file(delta_path)?;
        return Ok(PromoteOutcome::Regular);
    }

    let file_size = std_info.end_of_file;
    let dst_handle = create_delta_file(delta_path)?;
    if let Err(st) = set_end_of_file(dst_handle.0, file_size) {
        mark_for_delete(dst_handle.0);
        return Err(st);
    }

    // Fast path on ReFS / Dev Drive: zero-copy block clone via `FSCTL_DUPLICATE_EXTENTS_TO_FILE`.
    if try_refs_block_clone(src_handle.0, dst_handle.0, file_size) {
        return Ok(PromoteOutcome::Regular);
    }

    // Sparse block-bitmap CoW for large (> 16 MiB) non-ReFS (NTFS) files.
    if (file_size as u64) > SPARSE_COW_THRESHOLD
        && let Some(bitmap) = SparseBitmap::new(file_size as u64)
    {
        drop(dst_handle);
        if let Ok(sparse_dst) = create_sparse_delta_file(delta_path, file_size) {
            drop(sparse_dst);
            return Ok(PromoteOutcome::Sparse(bitmap));
        }
        let fallback_dst = create_delta_file(delta_path)?;
        if let Err(st) = set_end_of_file(fallback_dst.0, file_size)
            .and_then(|()| copy_streams_chunked(src_handle.0, fallback_dst.0, file_size))
        {
            mark_for_delete(fallback_dst.0);
            return Err(st);
        }
        return Ok(PromoteOutcome::Regular);
    }

    let copied = copy_streams_chunked(src_handle.0, dst_handle.0, file_size);
    if copied.is_err() {
        mark_for_delete(dst_handle.0);
    }
    copied.map(|()| PromoteOutcome::Regular)
}

fn zw_create_kernel_file(
    nt_path: &[u16],
    desired_access: u32,
    file_attributes: u32,
    create_disposition: u32,
    create_options: u32,
) -> Result<KernelHandle, NtStatus> {
    with_nt_object_attributes(nt_path, Err(STATUS_INVALID_PARAMETER), |oa| {
        let mut iosb = IoStatusBlock {
            status: 0,
            _pad: 0,
            information: 0,
        };
        let mut handle: *mut c_void = null_mut();
        // SAFETY: PASSIVE_LEVEL file operation with `OBJ_KERNEL_HANDLE` skipped by `PreCreate`.
        let st = unsafe {
            ZwCreateFile(
                &mut handle,
                desired_access,
                oa,
                &mut iosb,
                null(),
                file_attributes,
                FILE_SHARE_VALID_FLAGS,
                create_disposition,
                create_options | FILE_SYNCHRONOUS_IO_NONALERT,
                null_mut(),
                0,
            )
        };
        if st < 0 || handle.is_null() {
            Err(if st < 0 { st } else { STATUS_INVALID_PARAMETER })
        } else {
            Ok(KernelHandle(handle))
        }
    })
}

fn ensure_dir_exists(nt_path: &[u16]) -> NtStatus {
    match zw_create_kernel_file(
        nt_path,
        FILE_GENERIC_READ | FILE_GENERIC_WRITE | SYNCHRONIZE,
        FILE_ATTRIBUTE_DIRECTORY,
        FILE_OPEN_IF,
        FILE_DIRECTORY_FILE,
    ) {
        Ok(_guard) => STATUS_SUCCESS,
        Err(st) => st,
    }
}

pub(crate) fn open_existing_read_result(nt_path: &[u16]) -> Result<KernelHandle, NtStatus> {
    zw_create_kernel_file(
        nt_path,
        FILE_GENERIC_READ | SYNCHRONIZE,
        FILE_ATTRIBUTE_NORMAL,
        FILE_OPEN,
        0,
    )
}

pub(crate) fn open_existing_read(nt_path: &[u16]) -> Option<KernelHandle> {
    open_existing_read_result(nt_path).ok()
}

fn open_existing(nt_path: &[u16], desired_access: u32) -> Option<KernelHandle> {
    zw_create_kernel_file(nt_path, desired_access, FILE_ATTRIBUTE_NORMAL, FILE_OPEN, 0).ok()
}

/// Returns `true` if `nt_path` currently exists on the host volume.
pub fn probe_exists(nt_path: &[u16]) -> bool {
    open_existing(nt_path, FILE_READ_ATTRIBUTES | SYNCHRONIZE).is_some()
}

fn create_delta_file(nt_path: &[u16]) -> Result<KernelHandle, NtStatus> {
    zw_create_kernel_file(
        nt_path,
        FILE_GENERIC_READ | FILE_GENERIC_WRITE | DELETE | SYNCHRONIZE,
        FILE_ATTRIBUTE_NORMAL,
        FILE_OVERWRITE_IF,
        FILE_NON_DIRECTORY_FILE,
    )
}

/// Returns whether `nt_path` is a directory, or `None` if it does not exist.
/// Opens with attribute access only, which never conflicts with the share
/// modes of handles other processes hold on the same file.
pub fn probe_is_dir(nt_path: &[u16]) -> Option<bool> {
    let handle = open_existing(nt_path, FILE_READ_ATTRIBUTES | SYNCHRONIZE)?;
    query_standard_info(handle.0).ok().map(|i| i.directory != 0)
}

/// Returns `true` iff NTFS reports `nt_path` as genuinely gone (not merely
/// `STATUS_DELETE_PENDING` while another open handle keeps the file alive).
pub fn probe_delta_gone(nt_path: &[u16]) -> bool {
    matches!(
        zw_create_kernel_file(
            nt_path,
            FILE_READ_ATTRIBUTES | SYNCHRONIZE,
            FILE_ATTRIBUTE_NORMAL,
            FILE_OPEN,
            0,
        ),
        Err(STATUS_OBJECT_NAME_NOT_FOUND | STATUS_OBJECT_PATH_NOT_FOUND)
    )
}

fn query_standard_info(handle: *mut c_void) -> Result<FileStandardInformation, NtStatus> {
    let mut info: FileStandardInformation = unsafe { zeroed() };
    let mut iosb = IoStatusBlock {
        status: 0,
        _pad: 0,
        information: 0,
    };
    // SAFETY: `handle` is a valid kernel file handle and `info` is properly sized.
    let st = unsafe {
        ZwQueryInformationFile(
            handle,
            &mut iosb,
            (&mut info as *mut FileStandardInformation).cast(),
            size_of::<FileStandardInformation>() as u32,
            FILE_STANDARD_INFORMATION_CLASS,
        )
    };
    if st < 0 { Err(st) } else { Ok(info) }
}

/// Copies Base file contents into an already-open Delta stub file (`FILE_OPEN`)
/// prior to letting NTFS complete an intra-`OverlayCoW` rename in Delta.
pub fn populate_delta_stub(src_base_upper: &[u16], src_delta: &[u16]) -> Result<bool, NtStatus> {
    let src_handle = open_existing_read_result(src_base_upper)?;
    let std_info = query_standard_info(src_handle.0)?;
    if std_info.directory != 0 {
        return Ok(true);
    }
    if std_info.end_of_file <= 0 {
        return Ok(false);
    }
    let dst_handle = open_existing_write(src_delta)?;
    if let Err(st) = set_end_of_file(dst_handle.0, std_info.end_of_file)
        .and_then(|()| copy_streams_with_refs(src_handle.0, dst_handle.0, std_info.end_of_file))
    {
        // Return the stub to zero bytes so no partial Base copy stays behind.
        let _ = set_end_of_file(dst_handle.0, 0);
        return Err(st);
    }
    Ok(false)
}

fn copy_streams_with_refs(
    src_handle: *mut c_void,
    dst_handle: *mut c_void,
    file_size: i64,
) -> Result<(), NtStatus> {
    if try_refs_block_clone(src_handle, dst_handle, file_size) {
        return Ok(());
    }
    copy_streams_chunked(src_handle, dst_handle, file_size)
}

fn create_sparse_delta_file(delta_path: &[u16], file_size: i64) -> Result<KernelHandle, NtStatus> {
    let dst = create_delta_file(delta_path)?;
    let set_sparse = FileSetSparseBuffer { set_sparse: 1 };
    let mut iosb = IoStatusBlock {
        status: 0,
        _pad: 0,
        information: 0,
    };
    // SAFETY: `dst` is an open writable kernel handle on a fresh empty file.
    let fsctl_st = unsafe {
        ZwFsControlFile(
            dst.0,
            null_mut(),
            null(),
            null_mut(),
            &mut iosb,
            FSCTL_SET_SPARSE,
            (&set_sparse as *const FileSetSparseBuffer).cast(),
            size_of::<FileSetSparseBuffer>() as u32,
            null_mut(),
            0,
        )
    };
    if fsctl_st < 0 {
        mark_for_delete(dst.0);
        return Err(fsctl_st);
    }
    if let Err(st) = set_end_of_file(dst.0, file_size) {
        mark_for_delete(dst.0);
        return Err(st);
    }
    Ok(dst)
}

pub(crate) fn open_existing_write(nt_path: &[u16]) -> Result<KernelHandle, NtStatus> {
    zw_create_kernel_file(
        nt_path,
        FILE_GENERIC_WRITE | SYNCHRONIZE,
        FILE_ATTRIBUTE_NORMAL,
        FILE_OPEN,
        FILE_NON_DIRECTORY_FILE,
    )
}

/// Best-effort cleanup on an already-failing path; the caller reports the
/// original copy error either way.
fn mark_for_delete(handle: *mut c_void) {
    let delete_file: u8 = 1;
    let mut iosb = IoStatusBlock {
        status: 0,
        _pad: 0,
        information: 0,
    };
    // SAFETY: `handle` is an open kernel file handle with `DELETE` access;
    // `FILE_DISPOSITION_INFORMATION` is a single `BOOLEAN`.
    let _ = unsafe {
        ZwSetInformationFile(
            handle,
            &mut iosb,
            (&delete_file as *const u8).cast(),
            size_of::<u8>() as u32,
            FILE_DISPOSITION_INFORMATION_CLASS,
        )
    };
}

fn set_end_of_file(handle: *mut c_void, end_of_file: i64) -> Result<(), NtStatus> {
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

fn copy_streams_chunked(
    src_handle: *mut c_void,
    dst_handle: *mut c_void,
    file_size: i64,
) -> Result<(), NtStatus> {
    // Portable NTFS chunked kernel stream copy using a fallibly allocated non-paged buffer.
    let mut chunk: Vec<u8> = Vec::new();
    if chunk.try_reserve_exact(COPY_CHUNK_BYTES).is_err() {
        return Err(STATUS_INSUFFICIENT_RESOURCES);
    }
    chunk.resize(COPY_CHUNK_BYTES, 0);

    let mut offset: i64 = 0;
    while offset < file_size {
        let mut read_iosb = IoStatusBlock {
            status: 0,
            _pad: 0,
            information: 0,
        };
        // SAFETY: Valid kernel handle and resident non-paged `chunk` buffer at PASSIVE_LEVEL.
        let r_st = unsafe {
            ZwReadFile(
                src_handle,
                null_mut(),
                null(),
                null_mut(),
                &mut read_iosb,
                chunk.as_mut_ptr().cast(),
                COPY_CHUNK_BYTES as u32,
                &offset,
                null(),
            )
        };
        if r_st == STATUS_END_OF_FILE {
            break;
        }
        if r_st < 0 {
            return Err(r_st);
        }
        if read_iosb.information == 0 {
            break;
        }

        let got = read_iosb.information as u32;
        let mut write_iosb = IoStatusBlock {
            status: 0,
            _pad: 0,
            information: 0,
        };
        // SAFETY: Valid kernel handle and `got <= COPY_CHUNK_BYTES` bytes in `chunk`.
        let w_st = unsafe {
            ZwWriteFile(
                dst_handle,
                null_mut(),
                null(),
                null_mut(),
                &mut write_iosb,
                chunk.as_ptr().cast(),
                got,
                &offset,
                null(),
            )
        };
        if w_st < 0 {
            return Err(w_st);
        }
        if write_iosb.information != got as usize {
            return Err(STATUS_UNEXPECTED_IO_ERROR);
        }
        offset += got as i64;
    }

    // Base ended before its recorded size (for example, it shrank mid-copy):
    // the pre-sized Delta file would hold zero-filled tail bytes, so it is not
    // a faithful copy and must not be published.
    if offset != file_size {
        return Err(STATUS_UNEXPECTED_IO_ERROR);
    }
    Ok(())
}

fn try_refs_block_clone(src_handle: *mut c_void, dst_handle: *mut c_void, file_size: i64) -> bool {
    let Some(aligned) = file_size
        .checked_add(REFS_ALIGN_BYTES - 1)
        .map(|n| n & !(REFS_ALIGN_BYTES - 1))
    else {
        return false;
    };
    let req = DuplicateExtentsData {
        file_handle: src_handle,
        source_file_offset: 0,
        target_file_offset: 0,
        byte_count: aligned,
    };
    let mut iosb = IoStatusBlock {
        status: 0,
        _pad: 0,
        information: 0,
    };
    // SAFETY: Both handles are open kernel handles at PASSIVE_LEVEL; `req` is resident.
    let st = unsafe {
        ZwFsControlFile(
            dst_handle,
            null_mut(),
            null(),
            null_mut(),
            &mut iosb,
            FSCTL_DUPLICATE_EXTENTS_TO_FILE,
            (&req as *const DuplicateExtentsData).cast(),
            size_of::<DuplicateExtentsData>() as u32,
            null_mut(),
            0,
        )
    };
    st >= 0
}
