#![no_std]
#![deny(unsafe_op_in_unsafe_fn)]
#![forbid(unsafe_code)]

//! Versioned `#[repr(C)]` control protocol and compiled mount policy ABI shared
//! between user-mode services and `holt.sys`.

mod layout;
mod messages;
mod policy;
mod types;

pub use messages::{
    DecodedMessage, HidAllowlistHeader, HidAllowlistIter, HidAllowlistView, MessageHeader,
    QueryStatsPayload, RegisterBoxHeader, RegisterBoxView, ReplyStatsPayload, ReplyStatusPayload,
    UnregisterBoxPayload, decode_message,
};
pub use policy::{PolicyBlobHeader, PolicyBlobView, PolicyEdge, PolicyNode};
pub use types::{
    AbiError, HOLT_ABI_MAGIC, HOLT_ABI_VERSION, HOLT_POLICY_MAGIC, HOLT_POLICY_VERSION,
    MAX_HID_ALLOWLIST_ENTRIES, MAX_MESSAGE_BYTES, MAX_POLICY_NODES, MAX_POLICY_SEGMENTS_U16,
    MAX_UTF16_PATH_UNITS, MessageKind, MountMode, NODE_MODE_INHERIT, NetworkMode,
    POLICY_NODE_FLAG_MOUNT_ROOT, POLICY_NODE_FLAG_NO_SYMLINK, POLICY_NODE_FLAGS_MASK, TierMode,
    align4, read_utf16le_unit,
};

#[cfg(test)]
mod tests {
    extern crate std;
    use super::*;
    use crate::types::put_u32;
    use std::vec;
    use std::vec::Vec;

    fn encode_utf16le(s: &str) -> Vec<u8> {
        let mut out = Vec::new();
        for cu in s.encode_utf16() {
            out.extend_from_slice(&cu.to_le_bytes());
        }
        out
    }

    fn sample_policy_blob() -> Vec<u8> {
        let seg_device = encode_utf16le("DEVICE");
        let seg_vol = encode_utf16le("HARDDISKVOLUME3");
        let mut pool = Vec::new();
        pool.extend_from_slice(&seg_device);
        pool.extend_from_slice(&seg_vol);

        let header = PolicyBlobHeader {
            magic: HOLT_POLICY_MAGIC,
            version: HOLT_POLICY_VERSION,
            default_mode: MountMode::Deny as u8,
            reserved: [0; 3],
            node_count: 3,
            edge_count: 2,
            segment_pool_u16_len: (pool.len() / 2) as u32,
            flags: 0,
        };
        let nodes = [
            PolicyNode {
                mode: NODE_MODE_INHERIT,
                reserved: [0; 3],
                first_edge: 0,
                edge_count: 1,
                flags: 0,
            },
            PolicyNode {
                mode: NODE_MODE_INHERIT,
                reserved: [0; 3],
                first_edge: 1,
                edge_count: 1,
                flags: 0,
            },
            PolicyNode {
                mode: MountMode::ReadOnly as u8,
                reserved: [0; 3],
                first_edge: 2,
                edge_count: 0,
                flags: POLICY_NODE_FLAG_MOUNT_ROOT,
            },
        ];
        let edges = [
            PolicyEdge {
                segment_offset: 0,
                segment_len: 6,
                target_node: 1,
                reserved: 0,
            },
            PolicyEdge {
                segment_offset: 6,
                segment_len: 15,
                target_node: 2,
                reserved: 0,
            },
        ];

        let mut buf =
            vec![
                0u8;
                PolicyBlobHeader::SIZE + 3 * PolicyNode::SIZE + 2 * PolicyEdge::SIZE + pool.len()
            ];
        let mut off = 0;
        off += header.encode(&mut buf[off..]).unwrap();
        for n in nodes {
            off += n.encode(&mut buf[off..]).unwrap();
        }
        for e in edges {
            off += e.encode(&mut buf[off..]).unwrap();
        }
        buf[off..].copy_from_slice(&pool);
        buf
    }

    #[test]
    fn roundtrip_ping_and_replies() {
        let mut buf = [0u8; MessageHeader::SIZE];
        MessageHeader::new(MessageKind::Ping, 42, 0)
            .encode(&mut buf)
            .unwrap();
        match decode_message(&buf).unwrap() {
            DecodedMessage::Ping { header } => assert_eq!(header.seq_id, 42),
            other => panic!("unexpected variant: {other:?}"),
        }

        let mut reply = [0u8; MessageHeader::SIZE + ReplyStatsPayload::SIZE];
        MessageHeader::new(MessageKind::ReplyStats, 7, ReplyStatsPayload::SIZE as u32)
            .encode(&mut reply)
            .unwrap();
        let stats = ReplyStatsPayload {
            active_processes: 3,
            denied_opens: 19,
            cow_promotions: 4,
            tombstone_count: 2,
            blocked_hid_opens: 1,
            blocked_net_flows: 99,
        };
        stats.encode(&mut reply[MessageHeader::SIZE..]).unwrap();
        match decode_message(&reply).unwrap() {
            DecodedMessage::ReplyStats { header, payload } => {
                assert_eq!(header.seq_id, 7);
                assert_eq!(payload, stats);
            }
            other => panic!("unexpected variant: {other:?}"),
        }
    }

    #[test]
    fn roundtrip_register_box_with_odd_utf16_padding() {
        let root_str = r"\Device\HarddiskVolume3\Boxes\A";
        let root_bytes = encode_utf16le(root_str);
        assert_eq!(root_bytes.len() % 4, 2);
        let policy = sample_policy_blob();
        let padded_root = align4(root_bytes.len()).unwrap();
        let payload_len = RegisterBoxHeader::SIZE + padded_root + policy.len();

        let mut buf = vec![0u8; MessageHeader::SIZE + payload_len];
        MessageHeader::new(MessageKind::RegisterBox, 1, payload_len as u32)
            .encode(&mut buf)
            .unwrap();
        let reg = RegisterBoxHeader {
            box_id: [0xAB; 16],
            creation_time: 133_000_000_000_000_000,
            hive_root_handle: 0x1234,
            root_pid: 1234,
            root_tid: 5678,
            box_root_utf16_len: (root_bytes.len() / 2) as u32,
            policy_blob_len: policy.len() as u32,
            flags: 0,
            network_mode: NetworkMode::Offline as u8,
            tier_mode: TierMode::Native as u8,
            reserved: [0; 2],
        };
        let mut off = MessageHeader::SIZE;
        off += reg.encode(&mut buf[off..]).unwrap();
        buf[off..off + root_bytes.len()].copy_from_slice(&root_bytes);
        off += padded_root;
        buf[off..off + policy.len()].copy_from_slice(&policy);

        match decode_message(&buf).unwrap() {
            DecodedMessage::RegisterBox { payload, .. } => {
                assert_eq!(payload.header.root_pid, 1234);
                assert_eq!(payload.box_root_utf16le, root_bytes.as_slice());
                let root = payload.policy_blob.node(0).unwrap();
                let seg: Vec<u16> = "DEVICE".encode_utf16().collect();
                assert_eq!(payload.policy_blob.find_child(root, &seg).unwrap(), Some(1));
            }
            other => panic!("unexpected variant: {other:?}"),
        }

        buf[MessageHeader::SIZE + RegisterBoxHeader::SIZE + root_bytes.len()] = 0x01;
        assert_eq!(decode_message(&buf).unwrap_err(), AbiError::NonZeroPadding);
    }

    #[test]
    fn roundtrip_hid_allowlist() {
        let e1 = encode_utf16le(r"\Device\Hid001");
        let e2 = encode_utf16le(r"\Device\Hid002a");
        let p1 = align4(e1.len()).unwrap();
        let p2 = align4(e2.len()).unwrap();
        let payload_len = HidAllowlistHeader::SIZE + 4 + p1 + 4 + p2;
        let mut buf = vec![0u8; MessageHeader::SIZE + payload_len];
        MessageHeader::new(MessageKind::UpdateHidAllowlist, 9, payload_len as u32)
            .encode(&mut buf)
            .unwrap();
        let mut off = MessageHeader::SIZE;
        off += HidAllowlistHeader {
            box_id: [1; 16],
            entry_count: 2,
            reserved: 0,
        }
        .encode(&mut buf[off..])
        .unwrap();
        put_u32(&mut buf, off, (e1.len() / 2) as u32);
        off += 4;
        buf[off..off + e1.len()].copy_from_slice(&e1);
        off += p1;
        put_u32(&mut buf, off, (e2.len() / 2) as u32);
        off += 4;
        buf[off..off + e2.len()].copy_from_slice(&e2);

        match decode_message(&buf).unwrap() {
            DecodedMessage::UpdateHidAllowlist { payload, .. } => {
                let items: Vec<&[u8]> = payload.entries().collect();
                assert_eq!(items, vec![e1.as_slice(), e2.as_slice()]);
            }
            other => panic!("unexpected variant: {other:?}"),
        }
    }

    #[test]
    fn rejects_cycle_and_unsorted_policy_edges() {
        let mut blob = sample_policy_blob();
        let edge0_target_off = PolicyBlobHeader::SIZE + 3 * PolicyNode::SIZE + 8;
        put_u32(&mut blob, edge0_target_off, 0);
        assert_eq!(
            PolicyBlobView::parse(&blob).unwrap_err(),
            AbiError::InvalidPolicyTopology
        );

        let seg_z = encode_utf16le("Z");
        let seg_a = encode_utf16le("A");
        let mut pool = Vec::new();
        pool.extend_from_slice(&seg_z);
        pool.extend_from_slice(&seg_a);
        let mut bad =
            vec![
                0u8;
                PolicyBlobHeader::SIZE + 3 * PolicyNode::SIZE + 2 * PolicyEdge::SIZE + pool.len()
            ];
        let mut off = 0;
        off += PolicyBlobHeader {
            magic: HOLT_POLICY_MAGIC,
            version: HOLT_POLICY_VERSION,
            default_mode: MountMode::Deny as u8,
            reserved: [0; 3],
            node_count: 3,
            edge_count: 2,
            segment_pool_u16_len: 2,
            flags: 0,
        }
        .encode(&mut bad[off..])
        .unwrap();
        off += PolicyNode {
            mode: NODE_MODE_INHERIT,
            reserved: [0; 3],
            first_edge: 0,
            edge_count: 2,
            flags: 0,
        }
        .encode(&mut bad[off..])
        .unwrap();
        off += PolicyNode {
            mode: MountMode::ReadOnly as u8,
            reserved: [0; 3],
            first_edge: 2,
            edge_count: 0,
            flags: 0,
        }
        .encode(&mut bad[off..])
        .unwrap();
        off += PolicyNode {
            mode: MountMode::ReadOnly as u8,
            reserved: [0; 3],
            first_edge: 2,
            edge_count: 0,
            flags: 0,
        }
        .encode(&mut bad[off..])
        .unwrap();
        off += PolicyEdge {
            segment_offset: 0,
            segment_len: 1,
            target_node: 1,
            reserved: 0,
        }
        .encode(&mut bad[off..])
        .unwrap();
        off += PolicyEdge {
            segment_offset: 1,
            segment_len: 1,
            target_node: 2,
            reserved: 0,
        }
        .encode(&mut bad[off..])
        .unwrap();
        bad[off..].copy_from_slice(&pool);
        assert_eq!(
            PolicyBlobView::parse(&bad).unwrap_err(),
            AbiError::UnsortedPolicyEdges
        );
    }

    #[test]
    fn parse_trusted_matches_full_parse_for_valid_blobs() {
        let blob = sample_policy_blob();
        let full = PolicyBlobView::parse(&blob).unwrap();
        let trusted = PolicyBlobView::parse_trusted(&blob).unwrap();
        assert_eq!(trusted.header(), full.header());
        let seg: Vec<u16> = "DEVICE".encode_utf16().collect();
        assert_eq!(
            trusted.find_child(trusted.node(0).unwrap(), &seg).unwrap(),
            Some(1)
        );
        assert!(PolicyBlobView::parse_trusted(&blob[..blob.len() - 1]).is_none());
    }
}
