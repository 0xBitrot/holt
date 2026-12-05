//! Kernel, Filter Manager, and SEH-shim function imports.

use core::ffi::c_void;

use super::*;

#[link(name = "ntoskrnl")]
unsafe extern "C" {
    pub static CmKeyObjectType: *mut c_void;
    pub static PsProcessType: *mut c_void;
    pub static PsThreadType: *mut c_void;
    pub static ExDesktopObjectType: *mut c_void;
}

unsafe extern "C" {
    pub fn holt_probe_and_lock_pages_seh(mdl: *mut Mdl) -> NtStatus;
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
    pub fn PsGetCurrentThreadId() -> *mut c_void;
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
    pub fn ZwFlushBuffersFile(
        file_handle: *mut c_void,
        io_status_block: *mut IoStatusBlock,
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
    pub fn ZwEnumerateKey(
        key_handle: *mut c_void,
        index: u32,
        key_information_class: u32,
        key_information: *mut c_void,
        length: u32,
        result_length: *mut u32,
    ) -> NtStatus;
    pub fn ZwEnumerateValueKey(
        key_handle: *mut c_void,
        index: u32,
        key_value_information_class: u32,
        key_value_information: *mut c_void,
        length: u32,
        result_length: *mut u32,
    ) -> NtStatus;
    pub fn ZwQueryKey(
        key_handle: *mut c_void,
        key_information_class: u32,
        key_information: *mut c_void,
        length: u32,
        result_length: *mut u32,
    ) -> NtStatus;
    pub fn ZwQueryValueKey(
        key_handle: *mut c_void,
        value_name: *const UnicodeString,
        key_value_information_class: u32,
        key_value_information: *mut c_void,
        length: u32,
        result_length: *mut u32,
    ) -> NtStatus;
    pub fn ObReferenceObjectByHandle(
        handle: *mut c_void,
        desired_access: u32,
        object_type: *mut c_void,
        access_mode: i8,
        object: *mut *mut c_void,
        handle_information: *mut c_void,
    ) -> NtStatus;
    pub fn ObOpenObjectByPointer(
        object: *mut c_void,
        handle_attributes: u32,
        passed_access_state: *mut c_void,
        desired_access: u32,
        object_type: *mut c_void,
        access_mode: i8,
        handle: *mut *mut c_void,
    ) -> NtStatus;
    pub fn ObQueryNameString(
        object: *mut c_void,
        object_name_info: *mut ObjectNameInformation,
        length: u32,
        return_length: *mut u32,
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
    pub fn CmSetCallbackObjectContext(
        object: *mut c_void,
        cookie: *const i64,
        new_context: *mut c_void,
        old_context: *mut *mut c_void,
    ) -> NtStatus;
    pub fn KeEnterCriticalRegion();
    pub fn KeLeaveCriticalRegion();
    pub fn IoAllocateMdl(
        virtual_address: *mut c_void,
        length: u32,
        secondary_buffer: Boolean,
        charge_quota: Boolean,
        irp: *mut c_void,
    ) -> *mut Mdl;
    pub fn IoFreeMdl(mdl: *mut Mdl);
    pub fn MmUnlockPages(memory_descriptor_list: *mut Mdl);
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
    pub fn FltCancelFileOpen(instance: *mut c_void, file_object: *mut c_void);
    pub fn FltQueryInformationFile(
        instance: *mut c_void,
        file_object: *mut c_void,
        file_information: *mut c_void,
        length: u32,
        file_information_class: u32,
        length_returned: *mut u32,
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
    pub fn FltSetStreamContext(
        instance: *mut c_void,
        file_object: *mut c_void,
        operation: u32,
        new_context: *mut c_void,
        old_context: *mut *mut c_void,
    ) -> NtStatus;
    pub fn FltGetStreamContext(
        instance: *mut c_void,
        file_object: *mut c_void,
        context: *mut *mut c_void,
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
    pub fn FltInitializePushLock(push_lock: *mut usize);
    pub fn FltDeletePushLock(push_lock: *mut usize);
    pub fn FltAcquirePushLockExclusive(push_lock: *mut usize);
    pub fn FltReleasePushLock(push_lock: *mut usize);
    pub fn FltReadFile(
        initiating_instance: *mut c_void,
        file_object: *mut c_void,
        byte_offset: *const i64,
        length: u32,
        buffer: *mut c_void,
        flags: u32,
        bytes_read: *mut u32,
        callback_routine: *const c_void,
        callback_context: *mut c_void,
    ) -> NtStatus;
    pub fn FltWriteFile(
        initiating_instance: *mut c_void,
        file_object: *mut c_void,
        byte_offset: *const i64,
        length: u32,
        buffer: *const c_void,
        flags: u32,
        bytes_written: *mut u32,
        callback_routine: *const c_void,
        callback_context: *mut c_void,
    ) -> NtStatus;
    pub fn FltCreateFileEx(
        filter: *mut c_void,
        instance: *mut c_void,
        file_handle: *mut *mut c_void,
        file_object: *mut *mut c_void,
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
        flags: u32,
    ) -> NtStatus;
    pub fn FltClose(file_handle: *mut c_void) -> NtStatus;

    #[cfg(not(test))]
    pub fn KeBugCheckEx(
        bug_check_code: u32,
        param1: usize,
        param2: usize,
        param3: usize,
        param4: usize,
    ) -> !;
}
