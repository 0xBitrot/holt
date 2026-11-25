//! Minimal audited WDK FFI types, constants, and imports for `x86_64` Windows 11.

use core::ffi::c_void;
use core::mem::{offset_of, size_of};

pub type NtStatus = i32;
pub type Kirql = u8;
pub type Boolean = u8;

pub const POOL_TAG: u32 = u32::from_le_bytes(*b"Holt");
pub const POOL_FLAG_NON_PAGED: u64 = 0x0000_0000_0000_0040;

pub const FLT_REGISTRATION_VERSION: u16 = 0x0203;
pub const FLTFL_REGISTRATION_SUPPORT_NPFS_MSFS: u32 = 0x0000_0002;
pub const OB_FLT_REGISTRATION_VERSION: u16 = 0x0100;

pub const STATUS_SUCCESS: NtStatus = 0;
pub const STATUS_REPARSE: NtStatus = 0x0000_0104;
pub const STATUS_BUFFER_OVERFLOW: NtStatus = 0x8000_0005u32 as i32;
pub const STATUS_NO_MORE_FILES: NtStatus = 0x8000_0006u32 as i32;
pub const IO_REPARSE: usize = 0;
pub const STATUS_INVALID_PARAMETER: NtStatus = 0xC000_000Du32 as i32;
pub const STATUS_NO_SUCH_FILE: NtStatus = 0xC000_000Fu32 as i32;
pub const STATUS_END_OF_FILE: NtStatus = 0xC000_0011u32 as i32;
pub const STATUS_ACCESS_DENIED: NtStatus = 0xC000_0022u32 as i32;
pub const STATUS_BUFFER_TOO_SMALL: NtStatus = 0xC000_0023u32 as i32;
pub const STATUS_OBJECT_NAME_NOT_FOUND: NtStatus = 0xC000_0034u32 as i32;
pub const STATUS_OBJECT_NAME_COLLISION: NtStatus = 0xC000_0035u32 as i32;
pub const STATUS_INSUFFICIENT_RESOURCES: NtStatus = 0xC000_009Au32 as i32;
pub const STATUS_CALLBACK_BYPASS: NtStatus = 0xC000_0503u32 as i32;

pub const REG_NT_PRE_DELETE_KEY: usize = 0;
pub const REG_NT_PRE_CREATE_KEY_EX: usize = 26;
pub const REG_NT_PRE_OPEN_KEY_EX: usize = 28;

pub const KEY_ALL_ACCESS: u32 = 0x000F_003F;
pub const KEY_WRITE_MASK: u32 = 0x0000_0002 // KEY_SET_VALUE
    | 0x0000_0004 // KEY_CREATE_SUB_KEY
    | 0x0001_0000 // DELETE
    | 0x0004_0000 // WRITE_DAC
    | 0x0008_0000 // WRITE_OWNER
    | 0x4000_0000 // GENERIC_WRITE
    | 0x1000_0000; // GENERIC_ALL

pub const IRP_MJ_CREATE: u8 = 0x00;
pub const IRP_MJ_CREATE_NAMED_PIPE: u8 = 0x01;
pub const IRP_MJ_SET_INFORMATION: u8 = 0x06;
pub const IRP_MJ_DIRECTORY_CONTROL: u8 = 0x0C;
pub const IRP_MJ_OPERATION_END: u8 = 0x80;
pub const IRP_MN_QUERY_DIRECTORY: u8 = 0x01;

pub const SL_RESTART_SCAN: u8 = 0x01;
pub const SL_RETURN_SINGLE_ENTRY: u8 = 0x02;

pub const FLT_STREAMHANDLE_CONTEXT: u16 = 0x0010;
pub const FLT_CONTEXT_END: u16 = 0xFFFF;
pub const FLT_SET_CONTEXT_REPLACE_IF_EXISTS: u32 = 0;
pub const NON_PAGED_POOL_NX: u32 = 512;

pub const MDL_MAPPED_TO_SYSTEM_VA: i16 = 0x0001;
pub const MDL_SOURCE_IS_NONPAGED_POOL: i16 = 0x0004;
pub const NORMAL_PAGE_PRIORITY_NO_EXECUTE: u32 = 16 | 0x4000_0000;
pub const MM_CACHED: u32 = 1;

pub const FLT_PREOP_SUCCESS_NO_CALLBACK: i32 = 1;
pub const FLT_PREOP_COMPLETE: i32 = 4;

pub const FLT_FILE_NAME_NORMALIZED: u32 = 0x0001;
pub const FLT_FILE_NAME_OPENED: u32 = 0x0002;
pub const FLT_FILE_NAME_QUERY_DEFAULT: u32 = 0x0100;

pub const FLT_PORT_ALL_ACCESS: u32 = 0x001F_0001;
pub const OBJ_CASE_INSENSITIVE: u32 = 0x0000_0040;
pub const OBJ_KERNEL_HANDLE: u32 = 0x0000_0200;

pub const ACL_REVISION: u32 = 2;
pub const SECURITY_DESCRIPTOR_REVISION: u32 = 1;

pub const OB_OPERATION_HANDLE_CREATE: u32 = 1;
pub const OB_OPERATION_HANDLE_DUPLICATE: u32 = 2;
pub const OB_PREOP_SUCCESS: i32 = 0;

pub const FILE_SUPERSEDE: u32 = 0;
pub const FILE_OPEN: u32 = 1;
pub const FILE_CREATE: u32 = 2;
pub const FILE_OPEN_IF: u32 = 3;
pub const FILE_OVERWRITE: u32 = 4;
pub const FILE_OVERWRITE_IF: u32 = 5;

pub const FILE_DIRECTORY_FILE: u32 = 0x0000_0001;
pub const FILE_SYNCHRONOUS_IO_NONALERT: u32 = 0x0000_0020;
pub const FILE_NON_DIRECTORY_FILE: u32 = 0x0000_0040;
pub const FILE_DELETE_ON_CLOSE: u32 = 0x0000_1000;

pub const FILE_ATTRIBUTE_DIRECTORY: u32 = 0x0000_0010;
pub const FILE_ATTRIBUTE_NORMAL: u32 = 0x0000_0080;
pub const FILE_SHARE_VALID_FLAGS: u32 = 0x0000_0007;

pub const SYNCHRONIZE: u32 = 0x0010_0000;
pub const FILE_GENERIC_READ: u32 = 0x0012_0089;
pub const FILE_GENERIC_WRITE: u32 = 0x0012_0116;

pub const FILE_STANDARD_INFORMATION_CLASS: u32 = 5;
pub const FILE_RENAME_INFORMATION_CLASS: u32 = 10;
pub const FILE_LINK_INFORMATION_CLASS: u32 = 11;
pub const FILE_DISPOSITION_INFORMATION_CLASS: u32 = 13;
pub const FILE_END_OF_FILE_INFORMATION_CLASS: u32 = 20;
pub const FILE_RENAME_INFORMATION_BYPASS_CLASS: u32 = 56;
pub const FILE_LINK_INFORMATION_BYPASS_CLASS: u32 = 57;
pub const FILE_DISPOSITION_INFORMATION_EX_CLASS: u32 = 64;
pub const FILE_RENAME_INFORMATION_EX_CLASS: u32 = 65;
pub const FILE_RENAME_INFORMATION_EX_BYPASS_CLASS: u32 = 66;
pub const FILE_LINK_INFORMATION_EX_CLASS: u32 = 72;
pub const FILE_LINK_INFORMATION_EX_BYPASS_CLASS: u32 = 73;

pub const FSCTL_DUPLICATE_EXTENTS_TO_FILE: u32 = 0x0009_8344;

pub const WRITE_ACCESS_MASK: u32 = 0x4000_0000 // GENERIC_WRITE
    | 0x1000_0000 // GENERIC_ALL
    | 0x0001_0000 // DELETE
    | 0x0004_0000 // WRITE_DAC
    | 0x0008_0000 // WRITE_OWNER
    | 0x0000_0002 // FILE_WRITE_DATA
    | 0x0000_0004 // FILE_APPEND_DATA
    | 0x0000_0010 // FILE_WRITE_EA
    | 0x0000_0100; // FILE_WRITE_ATTRIBUTES

pub const PROCESS_DENY_OUTBOUND_MASK: u32 = 0x0001 // PROCESS_TERMINATE
    | 0x0002 // PROCESS_CREATE_THREAD
    | 0x0008 // PROCESS_VM_OPERATION
    | 0x0010 // PROCESS_VM_READ
    | 0x0020 // PROCESS_VM_WRITE
    | 0x0040 // PROCESS_DUP_HANDLE
    | 0x0080 // PROCESS_CREATE_PROCESS
    | 0x0100 // PROCESS_SET_QUOTA
    | 0x0200 // PROCESS_SET_INFORMATION
    | 0x0800; // PROCESS_SUSPEND_RESUME

pub const THREAD_DENY_OUTBOUND_MASK: u32 = 0x0001 // THREAD_TERMINATE
    | 0x0002 // THREAD_SUSPEND_RESUME
    | 0x0008 // THREAD_GET_CONTEXT
    | 0x0010 // THREAD_SET_CONTEXT
    | 0x0020 // THREAD_SET_INFORMATION
    | 0x0100 // THREAD_IMPERSONATE
    | 0x0200 // THREAD_DIRECT_IMPERSONATION
    | 0x0080; // THREAD_SET_THREAD_TOKEN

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
    pub post_operation: *const c_void,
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

const _: () = assert!(offset_of!(FltQueryDirectoryParams, file_name) == 8);
const _: () = assert!(offset_of!(FltQueryDirectoryParams, file_information_class) == 16);
const _: () = assert!(offset_of!(FltQueryDirectoryParams, file_index) == 24);
const _: () = assert!(offset_of!(FltQueryDirectoryParams, directory_buffer) == 32);
const _: () = assert!(offset_of!(FltQueryDirectoryParams, mdl_address) == 40);
const _: () = assert!(offset_of!(Mdl, mapped_system_va) == 24);
const _: () = assert!(offset_of!(FltContextRegistration, context_cleanup_callback) == 8);
const _: () = assert!(offset_of!(FltContextRegistration, size) == 16);
const _: () = assert!(offset_of!(FltContextRegistration, pool_tag) == 24);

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
    pub creating_thread_process: *mut c_void,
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
    assert!(offset_of!(ObPreOperationInformation, parameters) == 32);
};

#[link(name = "ntoskrnl")]
unsafe extern "C" {
    pub static PsProcessType: *mut c_void;
    pub static PsThreadType: *mut c_void;
}

unsafe extern "system" {
    pub fn ExAllocatePool2(flags: u64, number_of_bytes: usize, tag: u32) -> *mut c_void;
    pub fn ExFreePoolWithTag(p: *mut c_void, tag: u32);
    pub fn ExAcquireSpinLockShared(spin_lock: *mut u32) -> Kirql;
    pub fn ExReleaseSpinLockShared(spin_lock: *mut u32, old_irql: Kirql);
    pub fn ExAcquireSpinLockExclusive(spin_lock: *mut u32) -> Kirql;
    pub fn ExReleaseSpinLockExclusive(spin_lock: *mut u32, old_irql: Kirql);

    pub fn PsSetCreateProcessNotifyRoutineEx(
        notify_routine: unsafe extern "system" fn(
            *mut c_void,
            *mut c_void,
            *mut PsCreateNotifyInfo,
        ),
        remove: Boolean,
    ) -> NtStatus;
    pub fn PsLookupProcessByProcessId(
        process_id: *mut c_void,
        process: *mut *mut c_void,
    ) -> NtStatus;
    pub fn PsGetProcessId(process: *mut c_void) -> *mut c_void;
    pub fn PsGetCurrentProcessId() -> *mut c_void;
    pub fn PsGetThreadProcessId(thread: *mut c_void) -> *mut c_void;
    pub fn PsGetProcessCreateTimeQuadPart(process: *mut c_void) -> i64;
    pub fn PsIsProtectedProcess(process: *mut c_void) -> Boolean;
    pub fn ObfDereferenceObject(object: *mut c_void);

    pub fn ObRegisterCallbacks(
        callback_registration: *mut ObCallbackRegistration,
        registration_handle: *mut *mut c_void,
    ) -> NtStatus;
    pub fn ObUnRegisterCallbacks(registration_handle: *mut c_void);

    pub fn RtlInitializeSid(
        sid: *mut c_void,
        identifier_authority: *const SidIdentifierAuthority,
        sub_authority_count: u8,
    ) -> NtStatus;
    pub fn RtlSubAuthoritySid(sid: *mut c_void, sub_authority: u32) -> *mut u32;
    pub fn RtlCreateAcl(acl: *mut c_void, acl_length: u32, acl_revision: u32) -> NtStatus;
    pub fn RtlAddAccessAllowedAce(
        acl: *mut c_void,
        ace_revision: u32,
        access_mask: u32,
        sid: *mut c_void,
    ) -> NtStatus;
    pub fn RtlCreateSecurityDescriptor(security_descriptor: *mut c_void, revision: u32)
    -> NtStatus;
    pub fn RtlSetDaclSecurityDescriptor(
        security_descriptor: *mut c_void,
        dacl_present: Boolean,
        dacl: *mut c_void,
        dacl_defaulted: Boolean,
    ) -> NtStatus;

    pub fn IoCreateDevice(
        driver_object: *mut c_void,
        device_extension_size: u32,
        device_name: *const UnicodeString,
        device_type: u32,
        device_characteristics: u32,
        exclusive: Boolean,
        device_object: *mut *mut c_void,
    ) -> NtStatus;
    pub fn IoDeleteDevice(device_object: *mut c_void);
    pub fn IoReplaceFileObjectName(
        file_object: *mut c_void,
        new_file_name: *const u16,
        file_name_length: u16,
    ) -> NtStatus;

    pub fn ZwCreateFile(
        file_handle: *mut *mut c_void,
        desired_access: u32,
        object_attributes: *mut ObjectAttributes,
        io_status_block: *mut IoStatusBlock,
        allocation_size: *const i64,
        file_attributes: u32,
        share_access: u32,
        create_disposition: u32,
        create_options: u32,
        ea_buffer: *mut c_void,
        ea_length: u32,
    ) -> NtStatus;
    pub fn ZwReadFile(
        file_handle: *mut c_void,
        event: *mut c_void,
        apc_routine: *const c_void,
        apc_context: *mut c_void,
        io_status_block: *mut IoStatusBlock,
        buffer: *mut c_void,
        length: u32,
        byte_offset: *const i64,
        key: *const u32,
    ) -> NtStatus;
    pub fn ZwWriteFile(
        file_handle: *mut c_void,
        event: *mut c_void,
        apc_routine: *const c_void,
        apc_context: *mut c_void,
        io_status_block: *mut IoStatusBlock,
        buffer: *const c_void,
        length: u32,
        byte_offset: *const i64,
        key: *const u32,
    ) -> NtStatus;
    pub fn ZwQueryInformationFile(
        file_handle: *mut c_void,
        io_status_block: *mut IoStatusBlock,
        file_information: *mut c_void,
        length: u32,
        file_information_class: u32,
    ) -> NtStatus;
    pub fn ZwSetInformationFile(
        file_handle: *mut c_void,
        io_status_block: *mut IoStatusBlock,
        file_information: *const c_void,
        length: u32,
        file_information_class: u32,
    ) -> NtStatus;
    pub fn ZwFsControlFile(
        file_handle: *mut c_void,
        event: *mut c_void,
        apc_routine: *const c_void,
        apc_context: *mut c_void,
        io_status_block: *mut IoStatusBlock,
        fs_control_code: u32,
        input_buffer: *const c_void,
        input_buffer_length: u32,
        output_buffer: *mut c_void,
        output_buffer_length: u32,
    ) -> NtStatus;
    pub fn ZwClose(handle: *mut c_void) -> NtStatus;
    pub fn ZwCreateKey(
        key_handle: *mut *mut c_void,
        desired_access: u32,
        object_attributes: *mut ObjectAttributes,
        title_index: u32,
        class: *mut UnicodeString,
        create_options: u32,
        disposition: *mut u32,
    ) -> NtStatus;
    pub fn ZwOpenKey(
        key_handle: *mut *mut c_void,
        desired_access: u32,
        object_attributes: *mut ObjectAttributes,
    ) -> NtStatus;
    pub fn ObReferenceObjectByHandle(
        handle: *mut c_void,
        desired_access: u32,
        object_type: *mut c_void,
        access_mode: i8,
        object: *mut *mut c_void,
        handle_information: *mut c_void,
    ) -> NtStatus;
    pub fn ExGetPreviousMode() -> i8;
    pub fn CmRegisterCallbackEx(
        function: unsafe extern "system" fn(*mut c_void, *mut c_void, *mut c_void) -> NtStatus,
        altitude: *const UnicodeString,
        driver: *mut c_void,
        context: *mut c_void,
        cookie: *mut i64,
        reserved: *mut c_void,
    ) -> NtStatus;
    pub fn CmUnRegisterCallback(cookie: i64) -> NtStatus;
    pub fn CmCallbackGetKeyObjectIDEx(
        cookie: *mut i64,
        object: *mut c_void,
        object_id: *mut usize,
        object_name: *mut *const UnicodeString,
        flags: u32,
    ) -> NtStatus;
    pub fn CmCallbackReleaseKeyObjectIDEx(object_name: *const UnicodeString);
    pub fn ZwQueryDirectoryFile(
        file_handle: *mut c_void,
        event: *mut c_void,
        apc_routine: *const c_void,
        apc_context: *mut c_void,
        io_status_block: *mut IoStatusBlock,
        file_information: *mut c_void,
        length: u32,
        file_information_class: u32,
        return_single_entry: Boolean,
        file_name: *const UnicodeString,
        restart_scan: Boolean,
    ) -> NtStatus;
    pub fn MmMapLockedPagesSpecifyCache(
        memory_descriptor_list: *mut Mdl,
        access_mode: i8,
        cache_type: u32,
        requested_address: *mut c_void,
        bug_check_on_failure: u32,
        priority: u32,
    ) -> *mut c_void;

    pub fn FltRegisterFilter(
        driver: *mut c_void,
        registration: *const FltRegistration,
        ret_filter: *mut *mut c_void,
    ) -> NtStatus;
    pub fn FltStartFiltering(filter: *mut c_void) -> NtStatus;
    pub fn FltUnregisterFilter(filter: *mut c_void);

    pub fn FltCreateCommunicationPort(
        filter: *mut c_void,
        server_port: *mut *mut c_void,
        object_attributes: *mut ObjectAttributes,
        server_port_cookie: *mut c_void,
        connect_notify: unsafe extern "system" fn(
            *mut c_void,
            *mut c_void,
            *mut c_void,
            u32,
            *mut *mut c_void,
        ) -> NtStatus,
        disconnect_notify: unsafe extern "system" fn(*mut c_void),
        message_notify: Option<
            unsafe extern "system" fn(
                *mut c_void,
                *mut c_void,
                u32,
                *mut c_void,
                u32,
                *mut u32,
            ) -> NtStatus,
        >,
        max_connections: i32,
    ) -> NtStatus;
    pub fn FltCloseCommunicationPort(server_port: *mut c_void);
    pub fn FltCloseClientPort(filter: *mut c_void, client_port: *mut *mut c_void);
    pub fn FltGetFileNameInformation(
        callback_data: *mut FltCallbackData,
        name_options: u32,
        file_name_information: *mut *mut FltFileNameInformation,
    ) -> NtStatus;
    pub fn FltGetDestinationFileNameInformation(
        instance: *mut c_void,
        file_object: *mut c_void,
        root_directory: *mut c_void,
        file_name: *const u16,
        file_name_length: u32,
        name_options: u32,
        ret_file_name_information: *mut *mut FltFileNameInformation,
    ) -> NtStatus;
    pub fn FltReleaseFileNameInformation(file_name_information: *mut FltFileNameInformation);
    pub fn FltSetCallbackDataDirty(callback_data: *mut FltCallbackData);
    pub fn FltLockUserBuffer(callback_data: *mut FltCallbackData) -> NtStatus;
    pub fn FltAllocateContext(
        filter: *mut c_void,
        context_type: u16,
        context_size: usize,
        pool_type: u32,
        returned_context: *mut *mut c_void,
    ) -> NtStatus;
    pub fn FltSetStreamHandleContext(
        instance: *mut c_void,
        file_object: *mut c_void,
        operation: u32,
        new_context: *mut c_void,
        old_context: *mut *mut c_void,
    ) -> NtStatus;
    pub fn FltGetStreamHandleContext(
        instance: *mut c_void,
        file_object: *mut c_void,
        context: *mut *mut c_void,
    ) -> NtStatus;
    pub fn FltReleaseContext(context: *mut c_void);

    #[cfg(not(test))]
    pub fn KeBugCheckEx(
        bug_check_code: u32,
        param1: usize,
        param2: usize,
        param3: usize,
        param4: usize,
    ) -> !;
}
