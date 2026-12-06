//! `SYSTEM`-only `FltMgr` control communication port (`\HoltControlPort`).
//!
//! Copies every incoming user-mode buffer into a fresh non-paged kernel buffer
//! before decoding via `holt-abi` to eliminate double-fetch TOCTOU bugs, and
//! enforces anti-BYOVD process checks on `RegisterBox`.

use alloc::alloc::{alloc, dealloc};
use alloc::vec::Vec;
use core::alloc::Layout;
use core::ffi::c_void;
use core::mem::size_of;
use core::ptr::{null_mut, slice_from_raw_parts};

use holt_abi::{
    DecodedMessage, HOLT_ABI_VERSION, MAX_MESSAGE_BYTES, MessageHeader, MessageKind, NetworkMode,
    ReplyStatsPayload, ReplyStatusPayload, decode_message,
};

use super::ffi::{
    ACL_REVISION, CmKeyObjectType, FLT_PORT_ALL_ACCESS, FltCloseClientPort,
    FltCloseCommunicationPort, FltCreateCommunicationPort, KERNEL_MODE, KEY_ALL_ACCESS, NtStatus,
    OBJ_CASE_INSENSITIVE, OBJ_KERNEL_HANDLE, ObOpenObjectByPointer, ObReferenceObjectByHandle,
    ObfDereferenceObject, ObjectAttributes, PsGetProcessCreateTimeQuadPart, PsIsProtectedProcess,
    PsLookupProcessByProcessId, RtlAddAccessAllowedAce, RtlCreateAcl, RtlCreateSecurityDescriptor,
    RtlInitializeSid, RtlSetDaclSecurityDescriptor, RtlSubAuthoritySid,
    SECURITY_DESCRIPTOR_REVISION, STATUS_ACCESS_DENIED, STATUS_BUFFER_TOO_SMALL,
    STATUS_INSUFFICIENT_RESOURCES, STATUS_INVALID_PARAMETER, STATUS_OBJECT_NAME_NOT_FOUND,
    STATUS_SUCCESS, SidIdentifierAuthority, USER_MODE, UnicodeString,
};
use super::state::{BOX_TABLE, KernelHiveRoot, PoolArc};

// `\HoltControlPort` in UTF-16.
static PORT_NAME_UTF16: [u16; 16] = [
    b'\\' as u16,
    b'H' as u16,
    b'o' as u16,
    b'l' as u16,
    b't' as u16,
    b'C' as u16,
    b'o' as u16,
    b'n' as u16,
    b't' as u16,
    b'r' as u16,
    b'o' as u16,
    b'l' as u16,
    b'P' as u16,
    b'o' as u16,
    b'r' as u16,
    b't' as u16,
];

/// Creates `\HoltControlPort` with a strict `LocalSystem` (`S-1-5-18`)-only DACL.
pub fn create(filter: *mut c_void, out_server_port: &mut *mut c_void) -> NtStatus {
    // Stack-allocated `S-1-5-18` (NT AUTHORITY\SYSTEM) SID, ACL, and SECURITY_DESCRIPTOR.
    let mut sid_buf = [0u64; 4]; // 32 bytes (SID with 1 sub-authority is 12 bytes).
    let mut acl_buf = [0u64; 16]; // 128 bytes (header + single ACCESS_ALLOWED_ACE is 32 bytes).
    let mut sd_buf = [0u64; 8]; // 64 bytes (`SECURITY_DESCRIPTOR` on x64 is 40 bytes).

    let nt_authority = SidIdentifierAuthority {
        value: [0, 0, 0, 0, 0, 5],
    };

    // SAFETY: Running at PASSIVE_LEVEL with properly aligned stack buffers
    // exceeding minimum SID/ACL/SECURITY_DESCRIPTOR sizes on x64 Windows.
    let status = unsafe {
        let s = RtlInitializeSid(sid_buf.as_mut_ptr().cast(), &nt_authority, 1);
        if s < 0 {
            return s;
        }
        *RtlSubAuthoritySid(sid_buf.as_mut_ptr().cast(), 0) = 18; // SECURITY_LOCAL_SYSTEM_RID

        let s = RtlCreateAcl(
            acl_buf.as_mut_ptr().cast(),
            size_of::<[u64; 16]>() as u32,
            ACL_REVISION,
        );
        if s < 0 {
            return s;
        }
        let s = RtlAddAccessAllowedAce(
            acl_buf.as_mut_ptr().cast(),
            ACL_REVISION,
            FLT_PORT_ALL_ACCESS,
            sid_buf.as_mut_ptr().cast(),
        );
        if s < 0 {
            return s;
        }
        let s =
            RtlCreateSecurityDescriptor(sd_buf.as_mut_ptr().cast(), SECURITY_DESCRIPTOR_REVISION);
        if s < 0 {
            return s;
        }
        RtlSetDaclSecurityDescriptor(
            sd_buf.as_mut_ptr().cast(),
            1,
            acl_buf.as_mut_ptr().cast(),
            0,
        )
    };
    if status < 0 {
        return status;
    }

    let mut port_name = UnicodeString::from_static(&PORT_NAME_UTF16);
    let mut oa = ObjectAttributes {
        length: size_of::<ObjectAttributes>() as u32,
        root_directory: null_mut(),
        object_name: &mut port_name,
        attributes: OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE,
        security_descriptor: sd_buf.as_mut_ptr().cast(),
        security_quality_of_service: null_mut(),
    };

    // SAFETY: Running at PASSIVE_LEVEL; `FltCreateCommunicationPort` copies the
    // security descriptor and object attributes before returning. `filter` is a
    // valid `PFLT_FILTER` passed as cookie so disconnect can close client ports.
    unsafe {
        FltCreateCommunicationPort(
            filter,
            out_server_port,
            &mut oa,
            filter,
            on_connect,
            on_disconnect,
            Some(on_message),
            8,
        )
    }
}

pub fn close(server_port: *mut c_void) {
    if !server_port.is_null() {
        // SAFETY: Running at PASSIVE_LEVEL during `FilterUnload` or init rollback.
        unsafe { FltCloseCommunicationPort(server_port) };
    }
}

#[repr(C)]
struct PortClientContext {
    filter: *mut c_void,
    client_port: *mut c_void,
}

/// # Safety
/// Invoked by `FltMgr` at `PASSIVE_LEVEL` when a `SYSTEM` client connects.
unsafe extern "system" fn on_connect(
    client_port: *mut c_void,
    server_port_cookie: *mut c_void,
    _connection_context: *mut c_void,
    _size_of_context: u32,
    connection_port_cookie: *mut *mut c_void,
) -> NtStatus {
    // Store `(filter, client_port)` in non-paged pool for clean close on disconnect.
    // SAFETY: Non-zero-sized layout; returns null on pool exhaustion.
    let ptr = unsafe { alloc(Layout::new::<PortClientContext>()) }.cast::<PortClientContext>();
    if ptr.is_null() {
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    // SAFETY: `ptr` is uniquely owned and aligned for `PortClientContext`.
    unsafe {
        ptr.write(PortClientContext {
            filter: server_port_cookie,
            client_port,
        });
    }
    if !connection_port_cookie.is_null() {
        // SAFETY: `connection_port_cookie` is a valid kernel output pointer.
        unsafe { *connection_port_cookie = ptr.cast() };
    } else {
        // SAFETY: Releases unused context if FltMgr provided no out-pointer.
        unsafe { dealloc(ptr.cast(), Layout::new::<PortClientContext>()) };
    }
    STATUS_SUCCESS
}

/// # Safety
/// Invoked by `FltMgr` at `PASSIVE_LEVEL` when a client disconnects.
unsafe extern "system" fn on_disconnect(connection_cookie: *mut c_void) {
    if connection_cookie.is_null() {
        return;
    }
    let ptr = connection_cookie.cast::<PortClientContext>();
    // SAFETY: `connection_cookie` was allocated with `Layout::new::<PortClientContext>()` in `on_connect`.
    let mut ctx = unsafe {
        let val = ptr.read();
        dealloc(ptr.cast(), Layout::new::<PortClientContext>());
        val
    };
    if !ctx.filter.is_null() && !ctx.client_port.is_null() {
        // SAFETY: Running at PASSIVE_LEVEL during port disconnect.
        unsafe { FltCloseClientPort(ctx.filter, &mut ctx.client_port) };
    }
}

/// # Safety
/// Invoked by `FltMgr` at `PASSIVE_LEVEL` when `holt-svc` calls `FilterSendMessage`.
unsafe extern "system" fn on_message(
    _port_cookie: *mut c_void,
    input_buffer: *mut c_void,
    input_buffer_len: u32,
    output_buffer: *mut c_void,
    output_buffer_len: u32,
    return_output_len: *mut u32,
) -> NtStatus {
    if !return_output_len.is_null() {
        // SAFETY: `return_output_len` is a valid kernel pointer provided by FltMgr.
        unsafe { *return_output_len = 0 };
    }
    let in_len = input_buffer_len as usize;
    if input_buffer.is_null() || in_len == 0 || in_len > MAX_MESSAGE_BYTES {
        return STATUS_INVALID_PARAMETER;
    }

    // Capture user input into private non-paged kernel memory before decoding
    // to prevent double-fetch TOCTOU attacks.
    let mut kbuf: Vec<u8> = Vec::new();
    if kbuf.try_reserve_exact(in_len).is_err() {
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    kbuf.resize(in_len, 0);
    // SAFETY: `FltMgr` validates and probes `input_buffer` for `input_buffer_len`
    // bytes before invoking `MessageNotifyCallback` at PASSIVE_LEVEL.
    let src = unsafe { &*slice_from_raw_parts(input_buffer.cast::<u8>(), in_len) };
    kbuf.copy_from_slice(src);

    let Ok(msg) = decode_message(&kbuf) else {
        return write_status_reply(
            0,
            STATUS_INVALID_PARAMETER,
            1,
            output_buffer,
            output_buffer_len,
            return_output_len,
        );
    };

    match msg {
        DecodedMessage::Ping { header } => write_status_reply(
            header.seq_id,
            STATUS_SUCCESS,
            HOLT_ABI_VERSION,
            output_buffer,
            output_buffer_len,
            return_output_len,
        ),
        DecodedMessage::RegisterBox { header, payload } => {
            let reg = payload.header;
            // Anti-BYOVD boundary: reject SYSTEM/Idle PIDs, PPL processes, or
            // stale PIDs whose kernel creation time does not match the suspended
            // process created by `holt-svc`.
            if reg.root_pid <= 4 {
                return write_status_reply(
                    header.seq_id,
                    STATUS_ACCESS_DENIED,
                    10,
                    output_buffer,
                    output_buffer_len,
                    return_output_len,
                );
            }

            let mut eprocess: *mut c_void = null_mut();
            // SAFETY: Running at PASSIVE_LEVEL; `PsLookupProcessByProcessId`
            // increments refcount on success and is paired with `ObfDereferenceObject`.
            let lookup_status = unsafe {
                PsLookupProcessByProcessId(reg.root_pid as usize as *mut c_void, &mut eprocess)
            };
            if lookup_status < 0 || eprocess.is_null() {
                return write_status_reply(
                    header.seq_id,
                    STATUS_OBJECT_NAME_NOT_FOUND,
                    11,
                    output_buffer,
                    output_buffer_len,
                    return_output_len,
                );
            }

            // SAFETY: `eprocess` is a valid referenced `PEPROCESS` from lookup above.
            let is_ppl = unsafe { PsIsProtectedProcess(eprocess) } != 0;
            // SAFETY: `eprocess` is a valid referenced `PEPROCESS`.
            let actual_ctime = unsafe { PsGetProcessCreateTimeQuadPart(eprocess) } as u64;
            // SAFETY: Releases the exact reference acquired by `PsLookupProcessByProcessId`.
            unsafe { ObfDereferenceObject(eprocess) };

            if is_ppl {
                return write_status_reply(
                    header.seq_id,
                    STATUS_ACCESS_DENIED,
                    12,
                    output_buffer,
                    output_buffer_len,
                    return_output_len,
                );
            }
            if reg.creation_time == 0 || actual_ctime != reg.creation_time {
                return write_status_reply(
                    header.seq_id,
                    STATUS_ACCESS_DENIED,
                    13,
                    output_buffer,
                    output_buffer_len,
                    return_output_len,
                );
            }

            // Parse and canonicalize `box_root_utf16le` into uppercase `\DEVICE\...`.
            let mut raw_root_units: Vec<u16> = Vec::new();
            if raw_root_units
                .try_reserve_exact(payload.box_root_utf16le.len() / 2)
                .is_err()
            {
                return STATUS_INSUFFICIENT_RESOURCES;
            }
            for &pair in payload.box_root_utf16le.as_chunks::<2>().0 {
                raw_root_units.push(u16::from_le_bytes(pair));
            }
            let Ok(parsed_root) = holt_vfs_core::CanonicalNtPath::parse_utf16(&raw_root_units)
            else {
                return write_status_reply(
                    header.seq_id,
                    STATUS_INVALID_PARAMETER,
                    14,
                    output_buffer,
                    output_buffer_len,
                    return_output_len,
                );
            };
            let Some(box_root_upper) = holt_vfs_core::canonical_nt_utf16(&parsed_root) else {
                return STATUS_INSUFFICIENT_RESOURCES;
            };

            // Copy validated policy blob out of `kbuf` into owned kernel storage.
            let blob_len = reg.policy_blob_len as usize;
            let blob_start = kbuf.len().saturating_sub(blob_len);
            let mut blob: Vec<u8> = Vec::new();
            if blob.try_reserve_exact(blob_len).is_err() {
                return STATUS_INSUFFICIENT_RESOURCES;
            }
            blob.extend_from_slice(&kbuf[blob_start..]);

            let (meta_writer, fs_overlay, reg_overlay) =
                match super::meta::open_and_replay(&box_root_upper) {
                    Ok(v) => v,
                    Err(st) => {
                        return write_status_reply(
                            header.seq_id,
                            st,
                            15,
                            output_buffer,
                            output_buffer_len,
                            return_output_len,
                        );
                    }
                };

            let user_hive_handle = reg.hive_root_handle as usize as *mut c_void;
            if user_hive_handle.is_null() {
                return write_status_reply(
                    header.seq_id,
                    STATUS_INVALID_PARAMETER,
                    16,
                    output_buffer,
                    output_buffer_len,
                    return_output_len,
                );
            }
            let mut key_obj: *mut c_void = null_mut();
            // SAFETY: `CmKeyObjectType` is the kernel registry key object type; `USER_MODE`
            // validates the handle against the calling `holt-svc` process handle table.
            let ref_st = unsafe {
                ObReferenceObjectByHandle(
                    user_hive_handle,
                    KEY_ALL_ACCESS,
                    CmKeyObjectType,
                    USER_MODE,
                    &mut key_obj,
                    null_mut(),
                )
            };
            if ref_st < 0 || key_obj.is_null() {
                return write_status_reply(
                    header.seq_id,
                    if ref_st < 0 {
                        ref_st
                    } else {
                        STATUS_ACCESS_DENIED
                    },
                    17,
                    output_buffer,
                    output_buffer_len,
                    return_output_len,
                );
            }
            let mut kernel_hive_handle: *mut c_void = null_mut();
            // SAFETY: `key_obj` is a referenced `CM_KEY_BODY`; `OBJ_KERNEL_HANDLE` yields
            // a kernel handle usable across all sandbox threads regardless of service handle table.
            let open_st = unsafe {
                ObOpenObjectByPointer(
                    key_obj,
                    OBJ_KERNEL_HANDLE,
                    null_mut(),
                    KEY_ALL_ACCESS,
                    CmKeyObjectType,
                    KERNEL_MODE,
                    &mut kernel_hive_handle,
                )
            };
            // SAFETY: Releases the reference acquired by `ObReferenceObjectByHandle`.
            unsafe { ObfDereferenceObject(key_obj) };
            if open_st < 0 || kernel_hive_handle.is_null() {
                return write_status_reply(
                    header.seq_id,
                    if open_st < 0 {
                        open_st
                    } else {
                        STATUS_ACCESS_DENIED
                    },
                    18,
                    output_buffer,
                    output_buffer_len,
                    return_output_len,
                );
            }
            let Some(hive_root) = PoolArc::try_new_init(KernelHiveRoot(kernel_hive_handle), |_| {})
            else {
                // `PoolArc::try_new_init` already dropped `KernelHiveRoot`, closing the handle.
                return STATUS_INSUFFICIENT_RESOURCES;
            };

            let net = NetworkMode::from_u8(reg.network_mode).unwrap_or(NetworkMode::Offline);
            let st = BOX_TABLE.register_box(
                reg.box_id,
                reg.root_pid,
                actual_ctime,
                net,
                box_root_upper,
                blob,
                fs_overlay,
                reg_overlay,
                Some(hive_root),
                Some(meta_writer),
            );
            write_status_reply(
                header.seq_id,
                st,
                0,
                output_buffer,
                output_buffer_len,
                return_output_len,
            )
        }
        DecodedMessage::UnregisterBox { header, payload } => {
            let st = BOX_TABLE.unregister_box(payload.box_id);
            write_status_reply(
                header.seq_id,
                st,
                0,
                output_buffer,
                output_buffer_len,
                return_output_len,
            )
        }
        DecodedMessage::UpdateHidAllowlist { header, payload } => {
            let mut entries: Vec<Vec<u16>> = Vec::new();
            if entries
                .try_reserve_exact(payload.header.entry_count as usize)
                .is_err()
            {
                return STATUS_INSUFFICIENT_RESOURCES;
            }
            for raw_le in payload.entries() {
                let mut units: Vec<u16> = Vec::new();
                if units.try_reserve_exact(raw_le.len() / 2).is_err() {
                    return STATUS_INSUFFICIENT_RESOURCES;
                }
                for &pair in raw_le.as_chunks::<2>().0 {
                    units.push(u16::from_le_bytes(pair));
                }
                if let Ok(parsed) = holt_vfs_core::CanonicalNtPath::parse_utf16(&units) {
                    let norm = super::flt::canonical_device_path_utf16(&parsed);
                    if !norm.is_empty() {
                        entries.push(norm);
                    }
                }
            }
            let st = BOX_TABLE.update_hid_allowlist(payload.header.box_id, entries);
            write_status_reply(
                header.seq_id,
                st,
                0,
                output_buffer,
                output_buffer_len,
                return_output_len,
            )
        }
        DecodedMessage::QueryStats { header, payload } => {
            let Some(stats) = BOX_TABLE.query_stats(payload.box_id) else {
                return write_status_reply(
                    header.seq_id,
                    STATUS_OBJECT_NAME_NOT_FOUND,
                    0,
                    output_buffer,
                    output_buffer_len,
                    return_output_len,
                );
            };
            write_stats_reply(
                header.seq_id,
                stats,
                output_buffer,
                output_buffer_len,
                return_output_len,
            )
        }
        DecodedMessage::ReplyStatus { .. } | DecodedMessage::ReplyStats { .. } => {
            STATUS_INVALID_PARAMETER
        }
    }
}

fn write_reply_frame(
    kind: MessageKind,
    seq_id: u64,
    payload_len: usize,
    output_buffer: *mut c_void,
    output_buffer_len: u32,
    return_output_len: *mut u32,
    encode_payload: impl FnOnce(&mut [u8]),
) -> NtStatus {
    let total = MessageHeader::SIZE + payload_len;
    if output_buffer.is_null() || (output_buffer_len as usize) < total {
        return STATUS_BUFFER_TOO_SMALL;
    }
    let mut reply = [0u8; MessageHeader::SIZE + ReplyStatsPayload::SIZE];
    let _ = MessageHeader::new(kind, seq_id, payload_len as u32)
        .encode(&mut reply[..MessageHeader::SIZE]);
    encode_payload(&mut reply[MessageHeader::SIZE..total]);

    // SAFETY: `FltMgr` validated `output_buffer` for `output_buffer_len >= total` bytes.
    let dst = unsafe { core::slice::from_raw_parts_mut(output_buffer.cast::<u8>(), total) };
    dst.copy_from_slice(&reply[..total]);
    if !return_output_len.is_null() {
        // SAFETY: Valid kernel pointer provided by FltMgr.
        unsafe { *return_output_len = total as u32 };
    }
    STATUS_SUCCESS
}

fn write_status_reply(
    seq_id: u64,
    nt_status: NtStatus,
    detail_code: u32,
    output_buffer: *mut c_void,
    output_buffer_len: u32,
    return_output_len: *mut u32,
) -> NtStatus {
    write_reply_frame(
        MessageKind::ReplyStatus,
        seq_id,
        ReplyStatusPayload::SIZE,
        output_buffer,
        output_buffer_len,
        return_output_len,
        |buf| {
            let _ = ReplyStatusPayload {
                nt_status,
                detail_code,
            }
            .encode(buf);
        },
    )
}

fn write_stats_reply(
    seq_id: u64,
    stats: ReplyStatsPayload,
    output_buffer: *mut c_void,
    output_buffer_len: u32,
    return_output_len: *mut u32,
) -> NtStatus {
    write_reply_frame(
        MessageKind::ReplyStats,
        seq_id,
        ReplyStatsPayload::SIZE,
        output_buffer,
        output_buffer_len,
        return_output_len,
        |buf| {
            let _ = stats.encode(buf);
        },
    )
}
