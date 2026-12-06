//! Windows Filtering Platform (WFP) callout driver implementing per-sandbox
//! `offline` (including loopback `127.0.0.1`/`::1`) and `wan-only` kill-switches.

use core::ffi::c_void;
use core::mem::{offset_of, size_of};
use core::ptr::{null, null_mut};

use crate::policy_net::{
    NetDecision, classify_ipv4_connect, classify_ipv6_connect, classify_listen,
    classify_resource_assignment,
};

use super::ffi::{Guid, IoCreateDevice, IoDeleteDevice, NtStatus, STATUS_SUCCESS};
use super::state::BOX_TABLE;

const FILE_DEVICE_NETWORK: u32 = 0x0000_0012;
const RPC_C_AUTHN_WINNT: u32 = 10;

const FWP_EMPTY: u32 = 0;
const FWP_UINT32: u32 = 3;
const FWP_BYTE_ARRAY16_TYPE: u32 = 11;

const FWP_ACTION_BLOCK: u32 = 0x0000_1001;
const FWP_ACTION_PERMIT: u32 = 0x0000_1002;
const FWP_ACTION_CALLOUT_TERMINATING: u32 = 0x0000_5003;

const FWPS_RIGHT_ACTION_WRITE: u32 = 1;
const FWPM_SESSION_FLAG_DYNAMIC: u32 = 1;
const FWPS_METADATA_FIELD_PROCESS_ID: u32 = 0x0000_0020;

const FIELD_ALE_AUTH_CONNECT_IP_REMOTE_ADDRESS: usize = 6;

const FWPM_LAYER_ALE_AUTH_CONNECT_V4: Guid = Guid {
    data1: 0xc38d57d1,
    data2: 0x05a7,
    data3: 0x4c33,
    data4: [0x90, 0x4f, 0x7f, 0xbc, 0xee, 0xe6, 0x0e, 0x82],
};
const FWPM_LAYER_ALE_AUTH_CONNECT_V6: Guid = Guid {
    data1: 0x4a72393b,
    data2: 0x319f,
    data3: 0x44bc,
    data4: [0x84, 0xc3, 0xba, 0x54, 0xdc, 0xb3, 0xb6, 0xb4],
};
const FWPM_LAYER_ALE_AUTH_LISTEN_V4: Guid = Guid {
    data1: 0x88bb5dad,
    data2: 0x76d7,
    data3: 0x4227,
    data4: [0x9c, 0x71, 0xdf, 0x0a, 0x3e, 0xd7, 0xbe, 0x7e],
};
const FWPM_LAYER_ALE_AUTH_LISTEN_V6: Guid = Guid {
    data1: 0x7ac9de24,
    data2: 0x17dd,
    data3: 0x4814,
    data4: [0xb4, 0xbd, 0xa9, 0xfb, 0xc9, 0x5a, 0x32, 0x1b],
};
const FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4: Guid = Guid {
    data1: 0xe1cd9fe7,
    data2: 0xf4b5,
    data3: 0x4273,
    data4: [0x96, 0xc0, 0x59, 0x2e, 0x48, 0x7b, 0x86, 0x50],
};
const FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6: Guid = Guid {
    data1: 0xa3b42c97,
    data2: 0x9f04,
    data3: 0x4672,
    data4: [0xb8, 0x7e, 0xce, 0xe9, 0xc4, 0x83, 0x25, 0x7f],
};
const FWPM_LAYER_ALE_RESOURCE_ASSIGNMENT_V4: Guid = Guid {
    data1: 0x1247d66d,
    data2: 0x0b60,
    data3: 0x4a15,
    data4: [0x8d, 0x44, 0x71, 0x55, 0xd0, 0xf5, 0x3a, 0x0c],
};
const FWPM_LAYER_ALE_RESOURCE_ASSIGNMENT_V6: Guid = Guid {
    data1: 0x55a650e1,
    data2: 0x5f0a,
    data3: 0x4eca,
    data4: [0xa6, 0x53, 0x88, 0xf5, 0x3b, 0x26, 0xaa, 0x8c],
};

// Static Holt WFP sublayer and callout GUIDs.
const HOLT_SUBLAYER_GUID: Guid = Guid {
    data1: 0x7a2f4b10,
    data2: 0x9c4e,
    data3: 0x4d11,
    data4: [0x8a, 0x31, 0x6f, 0x12, 0x90, 0x48, 0x4f, 0x01],
};
const CALLOUT_CONNECT_V4_GUID: Guid = Guid {
    data1: 0x7a2f4b11,
    data2: 0x9c4e,
    data3: 0x4d11,
    data4: [0x8a, 0x31, 0x6f, 0x12, 0x90, 0x48, 0x4f, 0x02],
};
const CALLOUT_CONNECT_V6_GUID: Guid = Guid {
    data1: 0x7a2f4b12,
    data2: 0x9c4e,
    data3: 0x4d11,
    data4: [0x8a, 0x31, 0x6f, 0x12, 0x90, 0x48, 0x4f, 0x03],
};
const CALLOUT_LISTEN_V4_GUID: Guid = Guid {
    data1: 0x7a2f4b13,
    data2: 0x9c4e,
    data3: 0x4d11,
    data4: [0x8a, 0x31, 0x6f, 0x12, 0x90, 0x48, 0x4f, 0x04],
};
const CALLOUT_LISTEN_V6_GUID: Guid = Guid {
    data1: 0x7a2f4b14,
    data2: 0x9c4e,
    data3: 0x4d11,
    data4: [0x8a, 0x31, 0x6f, 0x12, 0x90, 0x48, 0x4f, 0x05],
};
const CALLOUT_RECV_ACCEPT_V4_GUID: Guid = Guid {
    data1: 0x7a2f4b15,
    data2: 0x9c4e,
    data3: 0x4d11,
    data4: [0x8a, 0x31, 0x6f, 0x12, 0x90, 0x48, 0x4f, 0x06],
};
const CALLOUT_RECV_ACCEPT_V6_GUID: Guid = Guid {
    data1: 0x7a2f4b16,
    data2: 0x9c4e,
    data3: 0x4d11,
    data4: [0x8a, 0x31, 0x6f, 0x12, 0x90, 0x48, 0x4f, 0x07],
};
const CALLOUT_RESOURCE_ASSIGN_V4_GUID: Guid = Guid {
    data1: 0x7a2f4b17,
    data2: 0x9c4e,
    data3: 0x4d11,
    data4: [0x8a, 0x31, 0x6f, 0x12, 0x90, 0x48, 0x4f, 0x08],
};
const CALLOUT_RESOURCE_ASSIGN_V6_GUID: Guid = Guid {
    data1: 0x7a2f4b18,
    data2: 0x9c4e,
    data3: 0x4d11,
    data4: [0x8a, 0x31, 0x6f, 0x12, 0x90, 0x48, 0x4f, 0x09],
};

static DISPLAY_NAME: [u16; 10] = [
    b'H' as u16,
    b'o' as u16,
    b'l' as u16,
    b't' as u16,
    b' ' as u16,
    b'W' as u16,
    b'F' as u16,
    b'P' as u16,
    0,
    0,
];

#[repr(C)]
#[derive(Clone, Copy)]
struct FwpByteBlob {
    size: u32,
    data: *mut u8,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct FwpmDisplayData0 {
    name: *mut u16,
    description: *mut u16,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct FwpValue0 {
    value_type: u32,
    _pad: u32,
    raw: u64,
}

#[repr(C)]
struct FwpsIncomingValue0 {
    value: FwpValue0,
}

#[repr(C)]
struct FwpsIncomingValues0 {
    layer_id: u16,
    value_count: u32,
    incoming_value: *const FwpsIncomingValue0,
}

#[repr(C)]
struct FwpsDiscardMetadata0 {
    discard_module: u32,
    discard_reason: u32,
    filter_id: u64,
}

#[repr(C)]
struct FwpsIncomingMetadataValues0 {
    current_metadata_values: u32,
    flags: u32,
    reserved: u64,
    discard_metadata: FwpsDiscardMetadata0,
    flow_handle: u64,
    ip_header_size: u32,
    transport_header_size: u32,
    process_path: *mut FwpByteBlob,
    token: u64,
    process_id: u64,
}

#[repr(C)]
struct FwpsClassifyOut0 {
    action_type: u32,
    _pad: u32,
    out_context: u64,
    filter_id: u64,
    rights: u32,
    flags: u32,
    reserved: u32,
}

#[repr(C)]
struct FwpsCallout2 {
    callout_key: Guid,
    flags: u32,
    classify_fn: unsafe extern "system" fn(
        *const FwpsIncomingValues0,
        *const FwpsIncomingMetadataValues0,
        *mut c_void,
        *const c_void,
        *const c_void,
        u64,
        *mut FwpsClassifyOut0,
    ),
    notify_fn: unsafe extern "system" fn(u32, *const Guid, *mut c_void) -> NtStatus,
    flow_delete_fn: Option<unsafe extern "system" fn(u16, u32, u64)>,
}

#[repr(C)]
struct FwpmSession0 {
    session_key: Guid,
    display_data: FwpmDisplayData0,
    flags: u32,
    txn_wait_timeout_in_msec: u32,
    process_id: u32,
    sid: *mut c_void,
    username: *mut u16,
    kernel_mode: i32,
}

#[repr(C)]
struct FwpmSublayer0 {
    sub_layer_key: Guid,
    display_data: FwpmDisplayData0,
    flags: u32,
    provider_key: *mut Guid,
    provider_data: FwpByteBlob,
    weight: u16,
}

#[repr(C)]
struct FwpmCallout0 {
    callout_key: Guid,
    display_data: FwpmDisplayData0,
    flags: u32,
    provider_key: *mut Guid,
    provider_data: FwpByteBlob,
    applicable_layer: Guid,
    callout_id: u32,
}

#[repr(C)]
struct FwpmAction0 {
    action_type: u32,
    callout_key: Guid,
}

#[repr(C)]
struct FwpmFilter0 {
    filter_key: Guid,
    display_data: FwpmDisplayData0,
    flags: u32,
    provider_key: *mut Guid,
    provider_data: FwpByteBlob,
    layer_key: Guid,
    sub_layer_key: Guid,
    weight: FwpValue0,
    num_filter_conditions: u32,
    filter_condition: *mut c_void,
    action: FwpmAction0,
    raw_context: [u8; 16],
    reserved: *mut Guid,
    filter_id: u64,
    effective_weight: FwpValue0,
}

const _: () = {
    assert!(offset_of!(FwpsIncomingMetadataValues0, process_id) == 64);
    assert!(size_of::<FwpsClassifyOut0>() == 40);
    assert!(offset_of!(FwpsClassifyOut0, rights) == 24);
    assert!(size_of::<FwpsCallout2>() == 48);
    assert!(size_of::<FwpValue0>() == 16);
};

unsafe extern "system" {
    fn FwpsCalloutRegister2(
        device_object: *mut c_void,
        callout: *const FwpsCallout2,
        callout_id: *mut u32,
    ) -> NtStatus;
    fn FwpsCalloutUnregisterById0(callout_id: u32) -> NtStatus;

    fn FwpmEngineOpen0(
        server_name: *const u16,
        authn_service: u32,
        auth_identity: *mut c_void,
        session: *const FwpmSession0,
        engine_handle: *mut *mut c_void,
    ) -> NtStatus;
    fn FwpmEngineClose0(engine_handle: *mut c_void) -> NtStatus;
    fn FwpmTransactionBegin0(engine_handle: *mut c_void, flags: u32) -> NtStatus;
    fn FwpmTransactionCommit0(engine_handle: *mut c_void) -> NtStatus;
    fn FwpmTransactionAbort0(engine_handle: *mut c_void) -> NtStatus;
    fn FwpmSubLayerAdd0(
        engine_handle: *mut c_void,
        sub_layer: *const FwpmSublayer0,
        sd: *mut c_void,
    ) -> NtStatus;
    fn FwpmCalloutAdd0(
        engine_handle: *mut c_void,
        callout: *const FwpmCallout0,
        sd: *mut c_void,
        id: *mut u32,
    ) -> NtStatus;
    fn FwpmFilterAdd0(
        engine_handle: *mut c_void,
        filter: *const FwpmFilter0,
        sd: *mut c_void,
        id: *mut u64,
    ) -> NtStatus;
}

/// Active WFP registration handles owned by `DriverState` for deterministic teardown.
#[repr(C)]
pub struct WfpHandles {
    pub device_object: *mut c_void,
    pub engine_handle: *mut c_void,
    pub callout_ids: [u32; 8],
}

impl WfpHandles {
    pub const fn empty() -> Self {
        Self {
            device_object: null_mut(),
            engine_handle: null_mut(),
            callout_ids: [0; 8],
        }
    }
}

pub fn register(driver_object: *mut c_void, out: &mut WfpHandles) -> NtStatus {
    let mut dev_obj: *mut c_void = null_mut();
    // SAFETY: Running at PASSIVE_LEVEL during `DriverEntry`; unnamed control
    // device is owned by `driver_object` and deleted in `unregister`.
    let status = unsafe {
        IoCreateDevice(
            driver_object,
            0,
            null(),
            FILE_DEVICE_NETWORK,
            0,
            0,
            &mut dev_obj,
        )
    };
    if status < 0 {
        return status;
    }
    out.device_object = dev_obj;

    let display = FwpmDisplayData0 {
        name: DISPLAY_NAME.as_ptr().cast_mut(),
        description: DISPLAY_NAME.as_ptr().cast_mut(),
    };

    let session = FwpmSession0 {
        session_key: Guid {
            data1: 0,
            data2: 0,
            data3: 0,
            data4: [0; 8],
        },
        display_data: display,
        // Dynamic session automatically removes sublayer/callouts/filters on `FwpmEngineClose0`.
        flags: FWPM_SESSION_FLAG_DYNAMIC,
        txn_wait_timeout_in_msec: 0,
        process_id: 0,
        sid: null_mut(),
        username: null_mut(),
        kernel_mode: 0,
    };

    let mut engine: *mut c_void = null_mut();
    // SAFETY: Running at PASSIVE_LEVEL; `FwpmEngineOpen0` opens a dynamic WFP session.
    let status =
        unsafe { FwpmEngineOpen0(null(), RPC_C_AUTHN_WINNT, null_mut(), &session, &mut engine) };
    if status < 0 {
        unregister(out);
        return status;
    }
    out.engine_handle = engine;

    // SAFETY: `engine` is a valid open WFP engine handle at PASSIVE_LEVEL.
    let status = unsafe { FwpmTransactionBegin0(engine, 0) };
    if status < 0 {
        unregister(out);
        return status;
    }

    let sublayer = FwpmSublayer0 {
        sub_layer_key: HOLT_SUBLAYER_GUID,
        display_data: display,
        flags: 0,
        provider_key: null_mut(),
        provider_data: FwpByteBlob {
            size: 0,
            data: null_mut(),
        },
        weight: 0xFFFF,
    };
    // SAFETY: Inside active WFP transaction at PASSIVE_LEVEL.
    let status = unsafe { FwpmSubLayerAdd0(engine, &sublayer, null_mut()) };
    if status < 0 {
        // SAFETY: Aborts the active transaction on failure.
        unsafe { FwpmTransactionAbort0(engine) };
        unregister(out);
        return status;
    }

    type ClassifyFn = unsafe extern "system" fn(
        *const FwpsIncomingValues0,
        *const FwpsIncomingMetadataValues0,
        *mut c_void,
        *const c_void,
        *const c_void,
        u64,
        *mut FwpsClassifyOut0,
    );

    let specs: [(Guid, Guid, ClassifyFn); 8] = [
        (
            CALLOUT_CONNECT_V4_GUID,
            FWPM_LAYER_ALE_AUTH_CONNECT_V4,
            classify_connect_v4,
        ),
        (
            CALLOUT_CONNECT_V6_GUID,
            FWPM_LAYER_ALE_AUTH_CONNECT_V6,
            classify_connect_v6,
        ),
        (
            CALLOUT_LISTEN_V4_GUID,
            FWPM_LAYER_ALE_AUTH_LISTEN_V4,
            classify_listen_any,
        ),
        (
            CALLOUT_LISTEN_V6_GUID,
            FWPM_LAYER_ALE_AUTH_LISTEN_V6,
            classify_listen_any,
        ),
        (
            CALLOUT_RECV_ACCEPT_V4_GUID,
            FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4,
            classify_connect_v4,
        ),
        (
            CALLOUT_RECV_ACCEPT_V6_GUID,
            FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6,
            classify_connect_v6,
        ),
        (
            CALLOUT_RESOURCE_ASSIGN_V4_GUID,
            FWPM_LAYER_ALE_RESOURCE_ASSIGNMENT_V4,
            classify_resource_assignment_any,
        ),
        (
            CALLOUT_RESOURCE_ASSIGN_V6_GUID,
            FWPM_LAYER_ALE_RESOURCE_ASSIGNMENT_V6,
            classify_resource_assignment_any,
        ),
    ];

    for (idx, (callout_key, layer_key, classify_fn)) in specs.into_iter().enumerate() {
        let reg = FwpsCallout2 {
            callout_key,
            flags: 0,
            classify_fn,
            notify_fn: on_callout_notify,
            flow_delete_fn: None,
        };
        let mut id: u32 = 0;
        // SAFETY: Running at PASSIVE_LEVEL with valid `device_object` and `'static` callback fns.
        let st = unsafe { FwpsCalloutRegister2(dev_obj, &reg, &mut id) };
        if st < 0 {
            // SAFETY: Aborts active WFP transaction before cleanup.
            unsafe { FwpmTransactionAbort0(engine) };
            unregister(out);
            return st;
        }
        out.callout_ids[idx] = id;

        let fwpm_callout = FwpmCallout0 {
            callout_key,
            display_data: display,
            flags: 0,
            provider_key: null_mut(),
            provider_data: FwpByteBlob {
                size: 0,
                data: null_mut(),
            },
            applicable_layer: layer_key,
            callout_id: 0,
        };
        // SAFETY: Inside active WFP transaction at PASSIVE_LEVEL.
        let st = unsafe { FwpmCalloutAdd0(engine, &fwpm_callout, null_mut(), null_mut()) };
        if st < 0 {
            // SAFETY: Aborts active WFP transaction before cleanup.
            unsafe { FwpmTransactionAbort0(engine) };
            unregister(out);
            return st;
        }

        let filter = FwpmFilter0 {
            filter_key: Guid {
                data1: 0,
                data2: 0,
                data3: 0,
                data4: [0; 8],
            },
            display_data: display,
            flags: 0,
            provider_key: null_mut(),
            provider_data: FwpByteBlob {
                size: 0,
                data: null_mut(),
            },
            layer_key,
            sub_layer_key: HOLT_SUBLAYER_GUID,
            weight: FwpValue0 {
                value_type: FWP_EMPTY,
                _pad: 0,
                raw: 0,
            },
            num_filter_conditions: 0,
            filter_condition: null_mut(),
            action: FwpmAction0 {
                action_type: FWP_ACTION_CALLOUT_TERMINATING,
                callout_key,
            },
            raw_context: [0; 16],
            reserved: null_mut(),
            filter_id: 0,
            effective_weight: FwpValue0 {
                value_type: FWP_EMPTY,
                _pad: 0,
                raw: 0,
            },
        };
        // SAFETY: Inside active WFP transaction at PASSIVE_LEVEL.
        let st = unsafe { FwpmFilterAdd0(engine, &filter, null_mut(), null_mut()) };
        if st < 0 {
            // SAFETY: Aborts active WFP transaction before cleanup.
            unsafe { FwpmTransactionAbort0(engine) };
            unregister(out);
            return st;
        }
    }

    // SAFETY: Commits all dynamic WFP objects atomically at PASSIVE_LEVEL.
    let status = unsafe { FwpmTransactionCommit0(engine) };
    if status < 0 {
        // SAFETY: Aborts failed commit before cleanup.
        unsafe { FwpmTransactionAbort0(engine) };
        unregister(out);
        return status;
    }

    STATUS_SUCCESS
}

pub fn unregister(handles: &mut WfpHandles) {
    // Closing the dynamic engine handle removes all filters, callouts, and sublayer first.
    if !handles.engine_handle.is_null() {
        // SAFETY: Running at PASSIVE_LEVEL during unload or init rollback.
        let _ = unsafe { FwpmEngineClose0(handles.engine_handle) };
        handles.engine_handle = null_mut();
    }
    for id in &mut handles.callout_ids {
        if *id != 0 {
            // SAFETY: Dynamic filters referencing this callout were removed by `FwpmEngineClose0`.
            let _ = unsafe { FwpsCalloutUnregisterById0(*id) };
            *id = 0;
        }
    }
    if !handles.device_object.is_null() {
        // SAFETY: All callouts attached to `device_object` are unregistered.
        unsafe { IoDeleteDevice(handles.device_object) };
        handles.device_object = null_mut();
    }
}

unsafe extern "system" fn on_callout_notify(
    _notify_type: u32,
    _filter_key: *const Guid,
    _filter: *mut c_void,
) -> NtStatus {
    STATUS_SUCCESS
}

fn apply_decision(pid: u32, decision: NetDecision, classify_out: *mut FwpsClassifyOut0) {
    if classify_out.is_null() {
        return;
    }
    // SAFETY: `classify_out` is a valid kernel output struct provided by WFP.
    let out = unsafe { &mut *classify_out };
    if (out.rights & FWPS_RIGHT_ACTION_WRITE) == 0 {
        return;
    }
    match decision {
        NetDecision::Permit => {
            out.action_type = FWP_ACTION_PERMIT;
        }
        NetDecision::Block => {
            BOX_TABLE.record_blocked_net(pid);
            out.action_type = FWP_ACTION_BLOCK;
            out.rights &= !FWPS_RIGHT_ACTION_WRITE;
        }
    }
}

fn extract_pid(meta: *const FwpsIncomingMetadataValues0) -> Option<u32> {
    if meta.is_null() {
        return None;
    }
    // SAFETY: `meta` is valid for the duration of `classifyFn`.
    let m = unsafe { &*meta };
    if (m.current_metadata_values & FWPS_METADATA_FIELD_PROCESS_ID) == 0 {
        return None;
    }
    Some(m.process_id as u32)
}

unsafe extern "system" fn classify_connect_v4(
    in_fixed: *const FwpsIncomingValues0,
    in_meta: *const FwpsIncomingMetadataValues0,
    _layer_data: *mut c_void,
    _classify_ctx: *const c_void,
    _filter: *const c_void,
    _flow_ctx: u64,
    classify_out: *mut FwpsClassifyOut0,
) {
    let Some(pid) = extract_pid(in_meta) else {
        apply_decision(0, NetDecision::Permit, classify_out);
        return;
    };
    let Some(mode) = BOX_TABLE.network_mode_for_pid(pid) else {
        apply_decision(pid, NetDecision::Permit, classify_out);
        return;
    };

    let mut remote_ip = 0u32;
    if !in_fixed.is_null() {
        // SAFETY: `in_fixed` is provided by WFP for `ALE_AUTH_CONNECT_V4`.
        let fixed = unsafe { &*in_fixed };
        if (fixed.value_count as usize) > FIELD_ALE_AUTH_CONNECT_IP_REMOTE_ADDRESS
            && !fixed.incoming_value.is_null()
        {
            // SAFETY: Bounds checked against `fixed.value_count` above.
            let val = unsafe {
                &(*fixed
                    .incoming_value
                    .add(FIELD_ALE_AUTH_CONNECT_IP_REMOTE_ADDRESS))
                .value
            };
            if val.value_type == FWP_UINT32 {
                remote_ip = val.raw as u32;
            }
        }
    }
    apply_decision(pid, classify_ipv4_connect(mode, remote_ip), classify_out);
}

unsafe extern "system" fn classify_connect_v6(
    in_fixed: *const FwpsIncomingValues0,
    in_meta: *const FwpsIncomingMetadataValues0,
    _layer_data: *mut c_void,
    _classify_ctx: *const c_void,
    _filter: *const c_void,
    _flow_ctx: u64,
    classify_out: *mut FwpsClassifyOut0,
) {
    let Some(pid) = extract_pid(in_meta) else {
        apply_decision(0, NetDecision::Permit, classify_out);
        return;
    };
    let Some(mode) = BOX_TABLE.network_mode_for_pid(pid) else {
        apply_decision(pid, NetDecision::Permit, classify_out);
        return;
    };

    let mut remote_ip = [0u8; 16];
    if !in_fixed.is_null() {
        // SAFETY: `in_fixed` is provided by WFP for `ALE_AUTH_CONNECT_V6`.
        let fixed = unsafe { &*in_fixed };
        if (fixed.value_count as usize) > FIELD_ALE_AUTH_CONNECT_IP_REMOTE_ADDRESS
            && !fixed.incoming_value.is_null()
        {
            // SAFETY: Bounds checked against `fixed.value_count` above.
            let val = unsafe {
                &(*fixed
                    .incoming_value
                    .add(FIELD_ALE_AUTH_CONNECT_IP_REMOTE_ADDRESS))
                .value
            };
            if val.value_type == FWP_BYTE_ARRAY16_TYPE && val.raw != 0 {
                let ptr = val.raw as usize as *const [u8; 16];
                // SAFETY: `FWP_BYTE_ARRAY16_TYPE` points to a resident 16-byte IPv6 address.
                remote_ip = unsafe { *ptr };
            }
        }
    }
    apply_decision(pid, classify_ipv6_connect(mode, remote_ip), classify_out);
}

fn classify_mode_only(
    in_meta: *const FwpsIncomingMetadataValues0,
    policy_fn: fn(holt_abi::NetworkMode) -> NetDecision,
    classify_out: *mut FwpsClassifyOut0,
) {
    let Some(pid) = extract_pid(in_meta) else {
        apply_decision(0, NetDecision::Permit, classify_out);
        return;
    };
    let Some(mode) = BOX_TABLE.network_mode_for_pid(pid) else {
        apply_decision(pid, NetDecision::Permit, classify_out);
        return;
    };
    apply_decision(pid, policy_fn(mode), classify_out);
}

unsafe extern "system" fn classify_listen_any(
    _in_fixed: *const FwpsIncomingValues0,
    in_meta: *const FwpsIncomingMetadataValues0,
    _layer_data: *mut c_void,
    _classify_ctx: *const c_void,
    _filter: *const c_void,
    _flow_ctx: u64,
    classify_out: *mut FwpsClassifyOut0,
) {
    classify_mode_only(in_meta, classify_listen, classify_out);
}

unsafe extern "system" fn classify_resource_assignment_any(
    _in_fixed: *const FwpsIncomingValues0,
    in_meta: *const FwpsIncomingMetadataValues0,
    _layer_data: *mut c_void,
    _classify_ctx: *const c_void,
    _filter: *const c_void,
    _flow_ctx: u64,
    classify_out: *mut FwpsClassifyOut0,
) {
    classify_mode_only(in_meta, classify_resource_assignment, classify_out);
}
