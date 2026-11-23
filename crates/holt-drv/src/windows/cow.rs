//! Ring 0 Copy-on-Write promotion helpers (`OverlayCoW`).
//!
//! All internal I/O executes from kernel mode (`OBJ_KERNEL_HANDLE`,
//! `RequestorMode == KernelMode`), which `holt.sys` skips in `PreCreate` to
//! guarantee zero recursion.

use alloc::vec::Vec;
use core::ffi::c_void;
use core::mem::{size_of, zeroed};
use core::ptr::{null, null_mut};

use holt_vfs_core::{CanonicalNtPath, delta_ancestor_dirs};

use super::ffi::{
    DuplicateExtentsData, FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_NORMAL, FILE_DIRECTORY_FILE,
    FILE_END_OF_FILE_INFORMATION_CLASS, FILE_GENERIC_READ, FILE_GENERIC_WRITE,
    FILE_NON_DIRECTORY_FILE, FILE_OPEN, FILE_OPEN_IF, FILE_OVERWRITE_IF, FILE_SHARE_VALID_FLAGS,
    FILE_STANDARD_INFORMATION_CLASS, FILE_SYNCHRONOUS_IO_NONALERT, FSCTL_DUPLICATE_EXTENTS_TO_FILE,
    FileEndOfFileInformation, FileStandardInformation, IoStatusBlock, NtStatus,
    OBJ_CASE_INSENSITIVE, OBJ_KERNEL_HANDLE, ObjectAttributes, STATUS_END_OF_FILE,
    STATUS_INSUFFICIENT_RESOURCES, STATUS_INVALID_PARAMETER, STATUS_SUCCESS, SYNCHRONIZE,
    UnicodeString, ZwClose, ZwCreateFile, ZwFsControlFile, ZwQueryInformationFile, ZwReadFile,
    ZwSetInformationFile, ZwWriteFile,
};

const COPY_CHUNK_BYTES: usize = 64 * 1024;
const REFS_ALIGN_BYTES: i64 = 64 * 1024;

struct KernelHandle(*mut c_void);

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
    let Some(src_handle) = open_existing_read(base_upper) else {
        return Err(super::ffi::STATUS_OBJECT_NAME_NOT_FOUND);
    };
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
/// Returns `Ok(is_dir)` on success. When `base_hidden` is true or the Base path
/// does not exist, prepares Delta ancestor directories without copying Base data.
pub fn promote_to_delta(
    box_root_upper: &[u16],
    base: &CanonicalNtPath,
    base_upper: &[u16],
    delta_path: &[u16],
    base_hidden: bool,
    truncate_only: bool,
    want_dir: bool,
) -> Result<bool, NtStatus> {
    let st = ensure_delta_ancestors(box_root_upper, base);
    if st < 0 {
        return Err(st);
    }

    if base_hidden {
        if want_dir {
            let st = ensure_dir_exists(delta_path);
            if st < 0 {
                return Err(st);
            }
        }
        return Ok(want_dir);
    }

    // Probe Base object to determine if it exists and whether it is a directory or file.
    let Some(src_handle) = open_existing_read(base_upper) else {
        // Brand-new file or directory; `PreCreate` reparse will create it in Delta.
        return Ok(want_dir);
    };

    let std_info = query_standard_info(src_handle.0)?;
    if std_info.directory != 0 {
        let st = ensure_dir_exists(delta_path);
        if st < 0 {
            return Err(st);
        }
        return Ok(true);
    }

    if truncate_only || std_info.end_of_file <= 0 {
        // Truncating open or zero-byte Base file: create an empty Delta file directly.
        let _dst = create_delta_file(delta_path)?;
        return Ok(false);
    }

    copy_handle_to_delta_file(src_handle.0, std_info.end_of_file, delta_path)?;
    Ok(false)
}

fn ensure_dir_exists(nt_path: &[u16]) -> NtStatus {
    let Ok(byte_len) = nt_path
        .len()
        .checked_mul(2)
        .and_then(|n| u16::try_from(n).ok())
        .ok_or(STATUS_INVALID_PARAMETER)
    else {
        return STATUS_INVALID_PARAMETER;
    };
    let mut us = UnicodeString {
        length: byte_len,
        maximum_length: byte_len,
        buffer: nt_path.as_ptr().cast_mut(),
    };
    let mut oa = ObjectAttributes {
        length: size_of::<ObjectAttributes>() as u32,
        root_directory: null_mut(),
        object_name: &mut us,
        attributes: OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE,
        security_descriptor: null_mut(),
        security_quality_of_service: null_mut(),
    };
    let mut iosb = IoStatusBlock {
        status: 0,
        _pad: 0,
        information: 0,
    };
    let mut handle: *mut c_void = null_mut();
    // SAFETY: Running at PASSIVE_LEVEL with valid `ObjectAttributes` and `OBJ_KERNEL_HANDLE`.
    let st = unsafe {
        ZwCreateFile(
            &mut handle,
            FILE_GENERIC_READ | FILE_GENERIC_WRITE | SYNCHRONIZE,
            &mut oa,
            &mut iosb,
            null(),
            FILE_ATTRIBUTE_DIRECTORY,
            FILE_SHARE_VALID_FLAGS,
            FILE_OPEN_IF,
            FILE_DIRECTORY_FILE | FILE_SYNCHRONOUS_IO_NONALERT,
            null_mut(),
            0,
        )
    };
    if st >= 0 && !handle.is_null() {
        let _guard = KernelHandle(handle);
    }
    st
}

fn open_existing_read(nt_path: &[u16]) -> Option<KernelHandle> {
    let byte_len = nt_path
        .len()
        .checked_mul(2)
        .and_then(|n| u16::try_from(n).ok())?;
    let mut us = UnicodeString {
        length: byte_len,
        maximum_length: byte_len,
        buffer: nt_path.as_ptr().cast_mut(),
    };
    let mut oa = ObjectAttributes {
        length: size_of::<ObjectAttributes>() as u32,
        root_directory: null_mut(),
        object_name: &mut us,
        attributes: OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE,
        security_descriptor: null_mut(),
        security_quality_of_service: null_mut(),
    };
    let mut iosb = IoStatusBlock {
        status: 0,
        _pad: 0,
        information: 0,
    };
    let mut handle: *mut c_void = null_mut();
    // SAFETY: PASSIVE_LEVEL read-only probe with `OBJ_KERNEL_HANDLE`.
    let st = unsafe {
        ZwCreateFile(
            &mut handle,
            FILE_GENERIC_READ | SYNCHRONIZE,
            &mut oa,
            &mut iosb,
            null(),
            FILE_ATTRIBUTE_NORMAL,
            FILE_SHARE_VALID_FLAGS,
            FILE_OPEN,
            FILE_SYNCHRONOUS_IO_NONALERT,
            null_mut(),
            0,
        )
    };
    if st >= 0 && !handle.is_null() {
        Some(KernelHandle(handle))
    } else {
        None
    }
}

fn create_delta_file(nt_path: &[u16]) -> Result<KernelHandle, NtStatus> {
    let byte_len = nt_path
        .len()
        .checked_mul(2)
        .and_then(|n| u16::try_from(n).ok())
        .ok_or(STATUS_INVALID_PARAMETER)?;
    let mut us = UnicodeString {
        length: byte_len,
        maximum_length: byte_len,
        buffer: nt_path.as_ptr().cast_mut(),
    };
    let mut oa = ObjectAttributes {
        length: size_of::<ObjectAttributes>() as u32,
        root_directory: null_mut(),
        object_name: &mut us,
        attributes: OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE,
        security_descriptor: null_mut(),
        security_quality_of_service: null_mut(),
    };
    let mut iosb = IoStatusBlock {
        status: 0,
        _pad: 0,
        information: 0,
    };
    let mut handle: *mut c_void = null_mut();
    // SAFETY: PASSIVE_LEVEL file creation with `OBJ_KERNEL_HANDLE`.
    let st = unsafe {
        ZwCreateFile(
            &mut handle,
            FILE_GENERIC_READ | FILE_GENERIC_WRITE | SYNCHRONIZE,
            &mut oa,
            &mut iosb,
            null(),
            FILE_ATTRIBUTE_NORMAL,
            FILE_SHARE_VALID_FLAGS,
            FILE_OVERWRITE_IF,
            FILE_NON_DIRECTORY_FILE | FILE_SYNCHRONOUS_IO_NONALERT,
            null_mut(),
            0,
        )
    };
    if st < 0 || handle.is_null() {
        return Err(if st < 0 { st } else { STATUS_INVALID_PARAMETER });
    }
    Ok(KernelHandle(handle))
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
    let Some(src_handle) = open_existing_read(src_base_upper) else {
        return Err(STATUS_INVALID_PARAMETER);
    };
    let std_info = query_standard_info(src_handle.0)?;
    if std_info.directory != 0 {
        return Ok(true);
    }
    if std_info.end_of_file <= 0 {
        return Ok(false);
    }
    let dst_handle = open_existing_write(src_delta)?;
    copy_streams(src_handle.0, dst_handle.0, std_info.end_of_file)?;
    Ok(false)
}

fn open_existing_write(nt_path: &[u16]) -> Result<KernelHandle, NtStatus> {
    let byte_len = nt_path
        .len()
        .checked_mul(2)
        .and_then(|n| u16::try_from(n).ok())
        .ok_or(STATUS_INVALID_PARAMETER)?;
    let mut us = UnicodeString {
        length: byte_len,
        maximum_length: byte_len,
        buffer: nt_path.as_ptr().cast_mut(),
    };
    let mut oa = ObjectAttributes {
        length: size_of::<ObjectAttributes>() as u32,
        root_directory: null_mut(),
        object_name: &mut us,
        attributes: OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE,
        security_descriptor: null_mut(),
        security_quality_of_service: null_mut(),
    };
    let mut iosb = IoStatusBlock {
        status: 0,
        _pad: 0,
        information: 0,
    };
    let mut handle: *mut c_void = null_mut();
    // SAFETY: PASSIVE_LEVEL open of existing Delta stub with `OBJ_KERNEL_HANDLE`.
    let st = unsafe {
        ZwCreateFile(
            &mut handle,
            FILE_GENERIC_WRITE | SYNCHRONIZE,
            &mut oa,
            &mut iosb,
            null(),
            FILE_ATTRIBUTE_NORMAL,
            FILE_SHARE_VALID_FLAGS,
            FILE_OPEN,
            FILE_NON_DIRECTORY_FILE | FILE_SYNCHRONOUS_IO_NONALERT,
            null_mut(),
            0,
        )
    };
    if st < 0 || handle.is_null() {
        return Err(if st < 0 { st } else { STATUS_INVALID_PARAMETER });
    }
    Ok(KernelHandle(handle))
}

fn copy_handle_to_delta_file(
    src_handle: *mut c_void,
    file_size: i64,
    dst_delta: &[u16],
) -> Result<(), NtStatus> {
    let dst_handle = create_delta_file(dst_delta)?;
    copy_streams(src_handle, dst_handle.0, file_size)
}

fn copy_streams(
    src_handle: *mut c_void,
    dst_handle: *mut c_void,
    file_size: i64,
) -> Result<(), NtStatus> {
    // Pre-size Delta file so ReFS block cloning and NTFS extent allocation succeed cleanly.
    let eof = FileEndOfFileInformation {
        end_of_file: file_size,
    };
    let mut iosb = IoStatusBlock {
        status: 0,
        _pad: 0,
        information: 0,
    };
    // SAFETY: `dst_handle` is an open writable kernel file handle.
    let _ = unsafe {
        ZwSetInformationFile(
            dst_handle,
            &mut iosb,
            (&eof as *const FileEndOfFileInformation).cast(),
            size_of::<FileEndOfFileInformation>() as u32,
            FILE_END_OF_FILE_INFORMATION_CLASS,
        )
    };

    // Fast path on ReFS / Dev Drive: zero-copy block clone via `FSCTL_DUPLICATE_EXTENTS_TO_FILE`.
    if try_refs_block_clone(src_handle, dst_handle, file_size) {
        return Ok(());
    }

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
        if r_st == STATUS_END_OF_FILE || read_iosb.information == 0 {
            break;
        }
        if r_st < 0 {
            return Err(r_st);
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
        offset += got as i64;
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
