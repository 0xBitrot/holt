//! Compile-time ABI size, alignment, and field-offset assertions.

use core::mem::{align_of, offset_of, size_of};

use crate::messages::{
    HidAllowlistHeader, MessageHeader, QueryStatsPayload, RegisterBoxHeader, ReplyStatsPayload,
    ReplyStatusPayload, UnregisterBoxPayload,
};
use crate::policy::{PolicyBlobHeader, PolicyEdge, PolicyNode};

const _: () = {
    assert!(size_of::<MessageHeader>() == 32);
    assert!(align_of::<MessageHeader>() == 8);
    assert!(offset_of!(MessageHeader, magic) == 0);
    assert!(offset_of!(MessageHeader, version) == 4);
    assert!(offset_of!(MessageHeader, kind) == 8);
    assert!(offset_of!(MessageHeader, flags) == 12);
    assert!(offset_of!(MessageHeader, payload_len) == 16);
    assert!(offset_of!(MessageHeader, reserved) == 20);
    assert!(offset_of!(MessageHeader, seq_id) == 24);

    assert!(size_of::<RegisterBoxHeader>() == 56);
    assert!(align_of::<RegisterBoxHeader>() == 8);
    assert!(offset_of!(RegisterBoxHeader, box_id) == 0);
    assert!(offset_of!(RegisterBoxHeader, creation_time) == 16);
    assert!(offset_of!(RegisterBoxHeader, hive_root_handle) == 24);
    assert!(offset_of!(RegisterBoxHeader, root_pid) == 32);
    assert!(offset_of!(RegisterBoxHeader, root_tid) == 36);
    assert!(offset_of!(RegisterBoxHeader, box_root_utf16_len) == 40);
    assert!(offset_of!(RegisterBoxHeader, policy_blob_len) == 44);
    assert!(offset_of!(RegisterBoxHeader, flags) == 48);
    assert!(offset_of!(RegisterBoxHeader, network_mode) == 52);
    assert!(offset_of!(RegisterBoxHeader, tier_mode) == 53);
    assert!(offset_of!(RegisterBoxHeader, reserved) == 54);

    assert!(size_of::<UnregisterBoxPayload>() == 24);
    assert!(align_of::<UnregisterBoxPayload>() == 4);
    assert!(offset_of!(UnregisterBoxPayload, box_id) == 0);
    assert!(offset_of!(UnregisterBoxPayload, flags) == 16);
    assert!(offset_of!(UnregisterBoxPayload, reserved) == 20);

    assert!(size_of::<HidAllowlistHeader>() == 24);
    assert!(align_of::<HidAllowlistHeader>() == 4);
    assert!(offset_of!(HidAllowlistHeader, box_id) == 0);
    assert!(offset_of!(HidAllowlistHeader, entry_count) == 16);
    assert!(offset_of!(HidAllowlistHeader, reserved) == 20);

    assert!(size_of::<QueryStatsPayload>() == 24);
    assert!(align_of::<QueryStatsPayload>() == 4);
    assert!(offset_of!(QueryStatsPayload, box_id) == 0);
    assert!(offset_of!(QueryStatsPayload, flags) == 16);
    assert!(offset_of!(QueryStatsPayload, reserved) == 20);

    assert!(size_of::<ReplyStatusPayload>() == 8);
    assert!(align_of::<ReplyStatusPayload>() == 4);
    assert!(offset_of!(ReplyStatusPayload, nt_status) == 0);
    assert!(offset_of!(ReplyStatusPayload, detail_code) == 4);

    assert!(size_of::<ReplyStatsPayload>() == 40);
    assert!(align_of::<ReplyStatsPayload>() == 8);
    assert!(offset_of!(ReplyStatsPayload, active_processes) == 0);
    assert!(offset_of!(ReplyStatsPayload, denied_opens) == 4);
    assert!(offset_of!(ReplyStatsPayload, cow_promotions) == 8);
    assert!(offset_of!(ReplyStatsPayload, tombstone_count) == 16);
    assert!(offset_of!(ReplyStatsPayload, blocked_hid_opens) == 24);
    assert!(offset_of!(ReplyStatsPayload, blocked_net_flows) == 32);

    assert!(size_of::<PolicyBlobHeader>() == 28);
    assert!(align_of::<PolicyBlobHeader>() == 4);
    assert!(offset_of!(PolicyBlobHeader, magic) == 0);
    assert!(offset_of!(PolicyBlobHeader, version) == 4);
    assert!(offset_of!(PolicyBlobHeader, default_mode) == 8);
    assert!(offset_of!(PolicyBlobHeader, reserved) == 9);
    assert!(offset_of!(PolicyBlobHeader, node_count) == 12);
    assert!(offset_of!(PolicyBlobHeader, edge_count) == 16);
    assert!(offset_of!(PolicyBlobHeader, segment_pool_u16_len) == 20);
    assert!(offset_of!(PolicyBlobHeader, flags) == 24);

    assert!(size_of::<PolicyNode>() == 16);
    assert!(align_of::<PolicyNode>() == 4);
    assert!(offset_of!(PolicyNode, mode) == 0);
    assert!(offset_of!(PolicyNode, reserved) == 1);
    assert!(offset_of!(PolicyNode, first_edge) == 4);
    assert!(offset_of!(PolicyNode, edge_count) == 8);
    assert!(offset_of!(PolicyNode, flags) == 12);

    assert!(size_of::<PolicyEdge>() == 16);
    assert!(align_of::<PolicyEdge>() == 4);
    assert!(offset_of!(PolicyEdge, segment_offset) == 0);
    assert!(offset_of!(PolicyEdge, segment_len) == 4);
    assert!(offset_of!(PolicyEdge, target_node) == 8);
    assert!(offset_of!(PolicyEdge, reserved) == 12);
};
