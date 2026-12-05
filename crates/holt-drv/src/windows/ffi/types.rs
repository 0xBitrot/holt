//! `#[repr(C)]` WDK structures with compile-time layout checks, plus the
//! small helpers that build or map them.

use core::ffi::c_void;
use core::mem::{offset_of, size_of};
use core::ptr::null_mut;

use super::*;

#[repr(C)]
#[derive(Clone, Copy)]
pub struct ObjectNameInformation {
    pub name: UnicodeString,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct Guid {
    pub data1: u32,
    pub data2: u16,
    pub data3: u16,
    pub data4: [u8; 8],
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct UnicodeString {
    pub length: u16,
    pub maximum_length: u16,
    pub buffer: *mut u16,
}

impl UnicodeString {
    pub const fn from_static(units: &'static [u16]) -> Self {
        let bytes = (units.len() * 2) as u16;
        Self {
            length: bytes,
            maximum_length: bytes,
            buffer: units.as_ptr().cast_mut(),
        }
    }
}

#[repr(C)]
pub struct ObjectAttributes {
    pub length: u32,
    pub root_directory: *mut c_void,
    pub object_name: *mut UnicodeString,
    pub attributes: u32,
    pub security_descriptor: *mut c_void,
    pub security_quality_of_service: *mut c_void,
}

/// Builds a case-insensitive `OBJ_KERNEL_HANDLE` `UNICODE_STRING` + `OBJECT_ATTRIBUTES`
/// relative to `root_dir` (`null_mut()` for an absolute NT path) on the stack, returning
/// `err` if `rel_path` overflows `u16` byte length.
pub fn with_nt_rel_object_attributes<R>(
    root_dir: *mut c_void,
    rel_path: &[u16],
    err: R,
    f: impl FnOnce(&mut ObjectAttributes) -> R,
) -> R {
    let Some(byte_len) = rel_path
        .len()
        .checked_mul(2)
        .and_then(|n| u16::try_from(n).ok())
    else {
        return err;
    };
    let mut us = UnicodeString {
        length: byte_len,
        maximum_length: byte_len,
        buffer: if rel_path.is_empty() {
            null_mut()
        } else {
            rel_path.as_ptr().cast_mut()
        },
    };
    let mut oa = ObjectAttributes {
        length: size_of::<ObjectAttributes>() as u32,
        root_directory: root_dir,
        object_name: &mut us,
        attributes: OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE,
        security_descriptor: null_mut(),
        security_quality_of_service: null_mut(),
    };
    f(&mut oa)
}

/// Builds a case-insensitive `OBJ_KERNEL_HANDLE` `UNICODE_STRING` + `OBJECT_ATTRIBUTES`
/// for `nt_path` on the stack, returning `err` if `nt_path` overflows `u16` byte length.
pub fn with_nt_object_attributes<R>(
    nt_path: &[u16],
    err: R,
    f: impl FnOnce(&mut ObjectAttributes) -> R,
) -> R {
    with_nt_rel_object_attributes(null_mut(), nt_path, err, f)
}

#[repr(C)]
pub struct IoStatusBlock {
    pub status: NtStatus,
    pub _pad: u32,
    pub information: usize,
}

#[repr(C)]
pub struct SidIdentifierAuthority {
    pub value: [u8; 6],
}

#[repr(C)]
pub struct FltOperationRegistration {
    pub major_function: u8,
    pub flags: u32,
    pub pre_operation: Option<
        unsafe extern "system" fn(
            *mut FltCallbackData,
            *const FltRelatedObjects,
            *mut *mut c_void,
        ) -> i32,
    >,
    pub post_operation: Option<
        unsafe extern "system" fn(
            *mut FltCallbackData,
            *const FltRelatedObjects,
            *mut c_void,
            u32,
        ) -> i32,
    >,
    pub reserved1: *const c_void,
}

// SAFETY: Static callback table containing only function pointers and null.
unsafe impl Sync for FltOperationRegistration {}

#[repr(C)]
pub struct FltRegistration {
    pub size: u16,
    pub version: u16,
    pub flags: u32,
    pub context_registration: *const c_void,
    pub operation_registration: *const FltOperationRegistration,
    pub filter_unload_callback: Option<unsafe extern "system" fn(u32) -> NtStatus>,
    pub instance_setup_callback: *const c_void,
    pub instance_query_teardown_callback: *const c_void,
    pub instance_teardown_start_callback: *const c_void,
    pub instance_teardown_complete_callback: *const c_void,
    pub generate_file_name_callback: *const c_void,
    pub normalize_name_component_callback: *const c_void,
    pub normalize_context_cleanup_callback: *const c_void,
    pub transaction_notification_callback: *const c_void,
    pub normalize_name_component_ex_callback: *const c_void,
    pub section_notification_callback: *const c_void,
}

// SAFETY: Immutable static registration metadata read by `FltRegisterFilter`.
unsafe impl Sync for FltRegistration {}

#[repr(C)]
pub struct IoSecurityContext {
    pub security_qos: *mut c_void,
    pub access_state: *mut c_void,
    pub desired_access: u32,
    pub full_create_options: u32,
}

#[repr(C)]
pub struct FltCreateParameters {
    pub security_context: *mut IoSecurityContext,
    pub options: u32,
    pub _pad0: u32,
    pub file_attributes: u16,
    pub share_access: u16,
    pub _pad1: u32,
    pub ea_length: u32,
    pub _pad2: u32,
    pub ea_buffer: *mut c_void,
    pub allocation_size: i64,
}

#[repr(C)]
pub struct FileStandardInformation {
    pub allocation_size: i64,
    pub end_of_file: i64,
    pub number_of_links: u32,
    pub delete_pending: u8,
    pub directory: u8,
    pub _pad: [u8; 2],
}

#[repr(C)]
pub struct FileEndOfFileInformation {
    pub end_of_file: i64,
}

#[repr(C)]
pub struct DuplicateExtentsData {
    pub file_handle: *mut c_void,
    pub source_file_offset: i64,
    pub target_file_offset: i64,
    pub byte_count: i64,
}

/// Exact x64 `REG_CREATE_KEY_INFORMATION_V1` / `REG_OPEN_KEY_INFORMATION_V1` (`wdm.h`).
#[repr(C)]
pub struct RegCreateKeyInformationV1 {
    pub complete_name: *mut UnicodeString,
    pub root_object: *mut c_void,
    pub object_type: *mut c_void,
    pub options: u32,
    pub _pad0: u32,
    pub class: *mut UnicodeString,
    pub security_descriptor: *mut c_void,
    pub security_qos: *mut c_void,
    pub desired_access: u32,
    pub granted_access: u32,
    pub disposition: *mut u32,
    pub result_object: *mut *mut c_void,
    pub call_context: *mut c_void,
    pub root_object_context: *mut c_void,
    pub transaction: *mut c_void,
    pub version: usize,
    pub remaining_name: *mut UnicodeString,
    pub wow64_flags: u32,
    pub attributes: u32,
    pub check_access_mode: i8,
}

#[repr(C)]
pub struct RegDeleteKeyInformation {
    pub object: *mut c_void,
    pub call_context: *mut c_void,
    pub object_context: *mut c_void,
    pub reserved: *mut c_void,
}

#[repr(C)]
pub struct RegSetValueKeyInformation {
    pub object: *mut c_void,
    pub value_name: *mut UnicodeString,
    pub title_index: u32,
    pub value_type: u32,
    pub data: *mut c_void,
    pub data_size: u32,
    pub _pad0: u32,
    pub call_context: *mut c_void,
    pub object_context: *mut c_void,
    pub reserved: *mut c_void,
}

#[repr(C)]
pub struct RegDeleteValueKeyInformation {
    pub object: *mut c_void,
    pub value_name: *mut UnicodeString,
    pub call_context: *mut c_void,
    pub object_context: *mut c_void,
    pub reserved: *mut c_void,
}

#[repr(C)]
pub struct RegSetInformationKeyInformation {
    pub object: *mut c_void,
    pub key_set_information_class: u32,
    pub _pad0: u32,
    pub key_set_information: *mut c_void,
    pub key_set_information_length: u32,
    pub _pad1: u32,
    pub call_context: *mut c_void,
    pub object_context: *mut c_void,
    pub reserved: *mut c_void,
}

#[repr(C)]
pub struct RegRenameKeyInformation {
    pub object: *mut c_void,
    pub new_name: *mut UnicodeString,
    pub call_context: *mut c_void,
    pub object_context: *mut c_void,
    pub reserved: *mut c_void,
}

#[repr(C)]
pub struct RegPostOperationInformation {
    pub object: *mut c_void,
    pub status: NtStatus,
    pub _pad0: u32,
    pub pre_information: *mut c_void,
    pub return_status: NtStatus,
    pub _pad1: u32,
    pub call_context: *mut c_void,
    pub object_context: *mut c_void,
    pub reserved: *mut c_void,
}

#[repr(C)]
pub struct RegEnumerateKeyInformation {
    pub object: *mut c_void,
    pub index: u32,
    pub key_information_class: u32,
    pub key_information: *mut c_void,
    pub length: u32,
    pub _pad0: u32,
    pub result_length: *mut u32,
    pub call_context: *mut c_void,
    pub object_context: *mut c_void,
    pub reserved: *mut c_void,
}

#[repr(C)]
pub struct RegEnumerateValueKeyInformation {
    pub object: *mut c_void,
    pub index: u32,
    pub key_value_information_class: u32,
    pub key_value_information: *mut c_void,
    pub length: u32,
    pub _pad0: u32,
    pub result_length: *mut u32,
    pub call_context: *mut c_void,
    pub object_context: *mut c_void,
    pub reserved: *mut c_void,
}

#[repr(C)]
pub struct RegQueryKeyInformation {
    pub object: *mut c_void,
    pub key_information_class: u32,
    pub _pad0: u32,
    pub key_information: *mut c_void,
    pub length: u32,
    pub _pad1: u32,
    pub result_length: *mut u32,
    pub call_context: *mut c_void,
    pub object_context: *mut c_void,
    pub reserved: *mut c_void,
}

#[repr(C)]
pub struct RegQueryValueKeyInformation {
    pub object: *mut c_void,
    pub value_name: *mut UnicodeString,
    pub key_value_information_class: u32,
    pub _pad0: u32,
    pub key_value_information: *mut c_void,
    pub length: u32,
    pub _pad1: u32,
    pub result_length: *mut u32,
    pub call_context: *mut c_void,
    pub object_context: *mut c_void,
    pub reserved: *mut c_void,
}

#[repr(C)]
pub struct RegCallbackContextCleanupInformation {
    pub object: *mut c_void,
    pub object_context: *mut c_void,
    pub reserved: *mut c_void,
}

const _: () = assert!(offset_of!(RegCreateKeyInformationV1, root_object) == 8);
const _: () = assert!(offset_of!(RegCreateKeyInformationV1, options) == 24);
const _: () = assert!(offset_of!(RegCreateKeyInformationV1, desired_access) == 56);
const _: () = assert!(offset_of!(RegCreateKeyInformationV1, granted_access) == 60);
const _: () = assert!(offset_of!(RegCreateKeyInformationV1, disposition) == 64);
const _: () = assert!(offset_of!(RegCreateKeyInformationV1, result_object) == 72);

/// Exact x64 `FLT_CONTEXT_REGISTRATION` layout (`fltKernel.h`).
#[repr(C)]
pub struct FltContextRegistration {
    pub context_type: u16,
    pub flags: u16,
    pub _pad0: u32,
    pub context_cleanup_callback: Option<unsafe extern "system" fn(*mut c_void, u16)>,
    pub size: usize,
    pub pool_tag: u32,
    pub _pad1: u32,
    pub context_allocate_callback: *const c_void,
    pub context_free_callback: *const c_void,
    pub reserved1: *const c_void,
}

// SAFETY: Static registration metadata containing only constants and function pointers.
unsafe impl Sync for FltContextRegistration {}

/// Exact x64 `FLT_PARAMETERS.DirectoryControl.QueryDirectory` layout (`fltKernel.h`).
#[repr(C)]
pub struct FltQueryDirectoryParams {
    pub length: u32,
    pub _pad0: u32,
    pub file_name: *mut UnicodeString,
    pub file_information_class: u32,
    pub _pad1: u32,
    pub file_index: u32,
    pub _pad2: u32,
    pub directory_buffer: *mut c_void,
    pub mdl_address: *mut Mdl,
}

/// Exact x64 `MDL` header layout (`wdm.h`).
#[repr(C)]
pub struct Mdl {
    pub next: *mut Mdl,
    pub size: i16,
    pub mdl_flags: i16,
    pub _pad0: u32,
    pub process: *mut c_void,
    pub mapped_system_va: *mut c_void,
    pub start_va: *mut c_void,
    pub byte_count: u32,
    pub byte_offset: u32,
}

/// Maps a locked `MDL` to a non-executable system virtual address.
///
/// # Safety
/// `mdl` must be a valid locked `MDL` whose backing pages remain pinned for
/// the lifetime of the returned pointer.
pub unsafe fn map_mdl_safe(mdl: *mut Mdl) -> Option<*mut u8> {
    if mdl.is_null() {
        return None;
    }
    // SAFETY: `mdl` is a valid locked `MDL` from `FltMgr` or `MmProbeAndLockPages`.
    let flags = unsafe { (*mdl).mdl_flags };
    let va = if (flags & (MDL_MAPPED_TO_SYSTEM_VA | MDL_SOURCE_IS_NONPAGED_POOL)) != 0 {
        // SAFETY: `MDL` is already mapped into kernel system space.
        unsafe { (*mdl).mapped_system_va }
    } else {
        // SAFETY: Non-executable mapping (`NORMAL_PAGE_PRIORITY_NO_EXECUTE`) valid at IRQL <= DISPATCH_LEVEL.
        unsafe {
            MmMapLockedPagesSpecifyCache(
                mdl,
                KERNEL_MODE,
                MM_CACHED,
                null_mut(),
                0,
                NORMAL_PAGE_PRIORITY_NO_EXECUTE,
            )
        }
    };
    (!va.is_null()).then_some(va.cast::<u8>())
}

const _: () = assert!(offset_of!(FltQueryDirectoryParams, file_name) == 8);
const _: () = assert!(offset_of!(FltQueryDirectoryParams, file_information_class) == 16);
const _: () = assert!(offset_of!(FltQueryDirectoryParams, file_index) == 24);
const _: () = assert!(offset_of!(FltQueryDirectoryParams, directory_buffer) == 32);
const _: () = assert!(offset_of!(FltQueryDirectoryParams, mdl_address) == 40);
const _: () = assert!(offset_of!(Mdl, mapped_system_va) == 24);
const _: () = assert!(offset_of!(FltContextRegistration, context_cleanup_callback) == 8);
const _: () = assert!(offset_of!(FltContextRegistration, size) == 16);
const _: () = assert!(offset_of!(FltContextRegistration, pool_tag) == 24);

/// Exact x64 `FLT_PARAMETERS.FileSystemControl.Buffered` layout (`fltKernel.h`).
#[repr(C)]
pub struct FltFileSystemControlBufferedParams {
    pub output_buffer_length: u32,
    pub _pad0: u32,
    pub input_buffer_length: u32,
    pub _pad1: u32,
    pub fs_control_code: u32,
    pub _pad2: u32,
    pub system_buffer: *mut c_void,
}

#[repr(C)]
pub struct FileSetSparseBuffer {
    pub set_sparse: Boolean,
}

/// Exact x64 `FLT_PARAMETERS.Read` / `.Write` layout (`fltKernel.h`).
#[repr(C)]
pub struct FltReadWriteParams {
    pub length: u32,
    pub _pad0: u32,
    pub key: u32,
    pub _pad1: u32,
    pub byte_offset: i64,
    pub buffer: *mut c_void,
    pub mdl_address: *mut Mdl,
}

/// Exact x64 `FLT_PARAMETERS.AcquireForSectionSynchronization` layout (`fltKernel.h`).
#[repr(C)]
pub struct FltAcquireForSectionSyncParams {
    pub sync_type: u32,
    pub page_protection: u32,
    pub output_information: *mut c_void,
    pub flags: u32,
    pub allocation_attributes: u32,
}

/// Exact x64 `FLT_PARAMETERS.SetFileInformation` layout (`fltKernel.h`).
#[repr(C)]
pub struct FltSetFileInformationParams {
    pub length: u32,
    pub _pad0: u32,
    pub file_information_class: u32,
    pub _pad1: u32,
    pub parent_of_target: *mut c_void,
    pub delete_handle_or_flags: usize,
    pub info_buffer: *mut c_void,
}

/// Layout of `FILE_RENAME_INFORMATION` / `FILE_RENAME_INFORMATION_EX` on x64 (`ntifs.h`).
#[repr(C)]
pub struct FileRenameInformationHeader {
    pub flags_or_replace: u32,
    pub _pad0: u32,
    pub root_directory: *mut c_void,
    pub file_name_length: u32,
    pub file_name: [u16; 1],
}

const _: () = assert!(offset_of!(FileRenameInformationHeader, root_directory) == 8);
const _: () = assert!(offset_of!(FileRenameInformationHeader, file_name_length) == 16);
const _: () = assert!(offset_of!(FileRenameInformationHeader, file_name) == 20);
const _: () = assert!(size_of::<FileStandardInformation>() == 24);
const _: () = assert!(offset_of!(FltFileSystemControlBufferedParams, fs_control_code) == 16);
const _: () = assert!(offset_of!(FltFileSystemControlBufferedParams, system_buffer) == 24);
const _: () = assert!(size_of::<RegDeleteKeyInformation>() == 32);
const _: () = assert!(offset_of!(RegDeleteKeyInformation, call_context) == 8);
const _: () = assert!(size_of::<RegSetValueKeyInformation>() == 64);
const _: () = assert!(offset_of!(RegSetValueKeyInformation, data_size) == 32);
const _: () = assert!(offset_of!(RegSetValueKeyInformation, call_context) == 40);
const _: () = assert!(size_of::<RegDeleteValueKeyInformation>() == 40);
const _: () = assert!(offset_of!(RegDeleteValueKeyInformation, call_context) == 16);
const _: () = assert!(size_of::<RegSetInformationKeyInformation>() == 56);
const _: () =
    assert!(offset_of!(RegSetInformationKeyInformation, key_set_information_length) == 24);
const _: () = assert!(offset_of!(RegSetInformationKeyInformation, call_context) == 32);
const _: () = assert!(size_of::<RegRenameKeyInformation>() == 40);
const _: () = assert!(offset_of!(RegRenameKeyInformation, call_context) == 16);
const _: () = assert!(size_of::<RegPostOperationInformation>() == 56);
const _: () = assert!(offset_of!(RegPostOperationInformation, pre_information) == 16);
const _: () = assert!(offset_of!(RegPostOperationInformation, call_context) == 32);
const _: () = assert!(size_of::<RegEnumerateKeyInformation>() == 64);
const _: () = assert!(offset_of!(RegEnumerateKeyInformation, key_information) == 16);
const _: () = assert!(offset_of!(RegEnumerateKeyInformation, result_length) == 32);
const _: () = assert!(size_of::<RegEnumerateValueKeyInformation>() == 64);
const _: () = assert!(offset_of!(RegEnumerateValueKeyInformation, key_value_information) == 16);
const _: () = assert!(offset_of!(RegEnumerateValueKeyInformation, result_length) == 32);
const _: () = assert!(size_of::<RegQueryKeyInformation>() == 64);
const _: () = assert!(offset_of!(RegQueryKeyInformation, key_information) == 16);
const _: () = assert!(offset_of!(RegQueryKeyInformation, result_length) == 32);
const _: () = assert!(size_of::<RegQueryValueKeyInformation>() == 72);
const _: () = assert!(offset_of!(RegQueryValueKeyInformation, value_name) == 8);
const _: () = assert!(offset_of!(RegQueryValueKeyInformation, key_value_information) == 24);
const _: () = assert!(offset_of!(RegQueryValueKeyInformation, result_length) == 40);
const _: () = assert!(size_of::<RegCallbackContextCleanupInformation>() == 24);
const _: () = assert!(offset_of!(RegCallbackContextCleanupInformation, object_context) == 8);
const _: () = assert!(size_of::<FltReadWriteParams>() == 40);
const _: () = assert!(offset_of!(FltReadWriteParams, byte_offset) == 16);
const _: () = assert!(offset_of!(FltReadWriteParams, buffer) == 24);
const _: () = assert!(offset_of!(FltReadWriteParams, mdl_address) == 32);
const _: () = assert!(size_of::<FltAcquireForSectionSyncParams>() == 24);
const _: () = assert!(offset_of!(FltAcquireForSectionSyncParams, flags) == 16);
const _: () = assert!(size_of::<FileSetSparseBuffer>() == 1);
#[repr(C)]
pub struct FileObjectHeader {
    pub _head: [u8; 80],
    pub flags: u32,
    pub _pad0: u32,
    pub file_name: UnicodeString,
    pub current_byte_offset: i64,
}

const _: () = assert!(offset_of!(FileObjectHeader, flags) == 80);
const _: () = assert!(offset_of!(FileObjectHeader, file_name) == 88);
const _: () = assert!(offset_of!(FileObjectHeader, current_byte_offset) == 104);
const _: () = assert!(size_of::<ObjectNameInformation>() == 16);
const _: () = assert!(offset_of!(FltSetFileInformationParams, file_information_class) == 8);
const _: () = assert!(offset_of!(FltSetFileInformationParams, info_buffer) == 32);

#[repr(C)]
pub struct FltIoParameterBlock {
    pub irp_flags: u32,
    pub major_function: u8,
    pub minor_function: u8,
    pub operation_flags: u8,
    pub reserved: u8,
    pub target_file_object: *mut c_void,
    pub target_instance: *mut c_void,
    pub create_params: FltCreateParameters,
}

#[repr(C)]
pub struct FltCallbackData {
    pub flags: u32,
    pub thread: *mut c_void,
    pub iopb: *mut FltIoParameterBlock,
    pub io_status: IoStatusBlock,
    pub tag_data: *mut c_void,
    pub filter_context: [*mut c_void; 4],
    pub requestor_mode: i8,
}

#[repr(C)]
pub struct FltRelatedObjects {
    pub size: u16,
    pub transaction_context: u16,
    pub filter: *mut c_void,
    pub volume: *mut c_void,
    pub instance: *mut c_void,
    pub file_object: *mut c_void,
    pub transaction: *mut c_void,
}

#[repr(C)]
pub struct FltFileNameInformation {
    pub size: u16,
    pub names_parsed: u16,
    pub format: u32,
    pub name: UnicodeString,
    pub volume: UnicodeString,
}

#[repr(C)]
pub struct PsCreateNotifyInfo {
    pub size: usize,
    pub flags: u32,
    pub parent_process_id: *mut c_void,
    pub creating_process_id: *mut c_void,
    pub creating_thread_id: *mut c_void,
    pub file_object: *mut c_void,
    pub image_file_name: *const UnicodeString,
    pub command_line: *const UnicodeString,
    pub creation_status: NtStatus,
}

#[repr(C)]
pub struct ObOperationRegistration {
    pub object_type: *const *mut c_void,
    pub operations: u32,
    pub pre_operation:
        Option<unsafe extern "system" fn(*mut c_void, *mut ObPreOperationInformation) -> i32>,
    pub post_operation: *const c_void,
}

#[repr(C)]
pub struct ObCallbackRegistration {
    pub version: u16,
    pub operation_registration_count: u16,
    pub altitude: UnicodeString,
    pub registration_context: *mut c_void,
    pub operation_registration: *mut ObOperationRegistration,
}

#[repr(C)]
pub struct ObPreHandleInformation {
    pub desired_access: u32,
    pub original_desired_access: u32,
}

#[repr(C)]
pub struct ObPreOperationInformation {
    pub operation: u32,
    pub flags: u32,
    pub object: *mut c_void,
    pub object_type: *mut c_void,
    pub call_context: *mut c_void,
    pub parameters: *mut ObPreHandleInformation,
}

const _: () = {
    assert!(size_of::<FltRegistration>() == 112);
    assert!(offset_of!(FltRegistration, filter_unload_callback) == 24);
    assert!(offset_of!(FltRegistration, section_notification_callback) == 104);
    assert!(size_of::<FltOperationRegistration>() == 32);
    assert!(offset_of!(FltCallbackData, iopb) == 16);
    assert!(offset_of!(FltCallbackData, io_status) == 24);
    assert!(offset_of!(FltCallbackData, requestor_mode) == 80);
    assert!(offset_of!(FltFileNameInformation, name) == 8);
    assert!(offset_of!(PsCreateNotifyInfo, parent_process_id) == 16);
    assert!(offset_of!(PsCreateNotifyInfo, creation_status) == 64);
    assert!(offset_of!(ObPreOperationInformation, parameters) == 32);
};
