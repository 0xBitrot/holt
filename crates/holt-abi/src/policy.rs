//! Binary mount policy radix trie structs and zero-copy validator.

use core::cmp::Ordering;
use core::mem::size_of;

use crate::types::{
    AbiError, HOLT_POLICY_MAGIC, HOLT_POLICY_VERSION, MAX_MESSAGE_BYTES, MAX_POLICY_NODES,
    MAX_POLICY_SEGMENTS_U16, MAX_UTF16_PATH_UNITS, MountMode, NODE_MODE_INHERIT,
    POLICY_NODE_FLAGS_MASK, compare_utf16le, compare_utf16le_with_slice, get_u32, put_u32,
    validate_segment_utf16le,
};

/// Header for a compiled binary mount policy radix trie.
///
/// The trie uses canonical BFS numbering:
/// - Node `0` is the root.
/// - Nodes occupy `node_count` contiguous [`PolicyNode`] records.
/// - Edges occupy `edge_count` (`node_count - 1`) contiguous [`PolicyEdge`] records.
/// - Each node's outgoing edges are sorted strictly in UTF-16 code-unit order,
///   and global edge `i` targets node `i + 1` with `target_node > parent_node`.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PolicyBlobHeader {
    pub magic: u32,
    pub version: u32,
    pub default_mode: u8,
    pub reserved: [u8; 3],
    pub node_count: u32,
    pub edge_count: u32,
    pub segment_pool_u16_len: u32,
    pub flags: u32,
}

impl PolicyBlobHeader {
    pub const SIZE: usize = size_of::<Self>();

    pub fn encode(&self, out: &mut [u8]) -> Result<usize, AbiError> {
        if out.len() < Self::SIZE {
            return Err(AbiError::OutputBufferTooSmall);
        }
        put_u32(out, 0, self.magic);
        put_u32(out, 4, self.version);
        out[8] = self.default_mode;
        out[9..12].copy_from_slice(&self.reserved);
        put_u32(out, 12, self.node_count);
        put_u32(out, 16, self.edge_count);
        put_u32(out, 20, self.segment_pool_u16_len);
        put_u32(out, 24, self.flags);
        Ok(Self::SIZE)
    }

    pub fn decode(buf: &[u8]) -> Result<Self, AbiError> {
        if buf.len() < Self::SIZE {
            return Err(AbiError::BufferTooShort);
        }
        let magic = get_u32(buf, 0)?;
        if magic != HOLT_POLICY_MAGIC {
            return Err(AbiError::InvalidMagic(magic));
        }
        let version = get_u32(buf, 4)?;
        if version != HOLT_POLICY_VERSION {
            return Err(AbiError::UnsupportedVersion(version));
        }
        let default_mode = buf[8];
        let _ = MountMode::from_u8(default_mode)?;
        let reserved = [buf[9], buf[10], buf[11]];
        if reserved != [0, 0, 0] {
            return Err(AbiError::NonZeroReserved);
        }
        let node_count = get_u32(buf, 12)?;
        let edge_count = get_u32(buf, 16)?;
        let segment_pool_u16_len = get_u32(buf, 20)?;
        let flags = get_u32(buf, 24)?;
        if flags != 0 {
            return Err(AbiError::UnknownFlags(flags));
        }
        Ok(Self {
            magic,
            version,
            default_mode,
            reserved,
            node_count,
            edge_count,
            segment_pool_u16_len,
            flags,
        })
    }
}

/// Single node in a compiled mount policy radix trie.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PolicyNode {
    pub mode: u8,
    pub reserved: [u8; 3],
    pub first_edge: u32,
    pub edge_count: u32,
    pub flags: u32,
}

impl PolicyNode {
    pub const SIZE: usize = size_of::<Self>();

    pub fn encode(&self, out: &mut [u8]) -> Result<usize, AbiError> {
        if out.len() < Self::SIZE {
            return Err(AbiError::OutputBufferTooSmall);
        }
        out[0] = self.mode;
        out[1..4].copy_from_slice(&self.reserved);
        put_u32(out, 4, self.first_edge);
        put_u32(out, 8, self.edge_count);
        put_u32(out, 12, self.flags);
        Ok(Self::SIZE)
    }

    pub fn decode(buf: &[u8]) -> Result<Self, AbiError> {
        if buf.len() < Self::SIZE {
            return Err(AbiError::BufferTooShort);
        }
        let mode = buf[0];
        if mode != NODE_MODE_INHERIT {
            let _ = MountMode::from_u8(mode)?;
        }
        let reserved = [buf[1], buf[2], buf[3]];
        if reserved != [0, 0, 0] {
            return Err(AbiError::NonZeroReserved);
        }
        let first_edge = get_u32(buf, 4)?;
        let edge_count = get_u32(buf, 8)?;
        let flags = get_u32(buf, 12)?;
        if (flags & !POLICY_NODE_FLAGS_MASK) != 0 {
            return Err(AbiError::UnknownFlags(flags));
        }
        Ok(Self {
            mode,
            reserved,
            first_edge,
            edge_count,
            flags,
        })
    }

    pub const fn mount_mode(&self) -> Option<MountMode> {
        match self.mode {
            0 => Some(MountMode::Deny),
            1 => Some(MountMode::ReadOnly),
            2 => Some(MountMode::OverlayCoW),
            3 => Some(MountMode::DirectRw),
            _ => None,
        }
    }
}

/// Directed edge from a parent [`PolicyNode`] to a child node labeled by a
/// canonical `$UpCase`-folded UTF-16 path segment.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PolicyEdge {
    pub segment_offset: u32,
    pub segment_len: u32,
    pub target_node: u32,
    pub reserved: u32,
}

impl PolicyEdge {
    pub const SIZE: usize = size_of::<Self>();

    pub fn encode(&self, out: &mut [u8]) -> Result<usize, AbiError> {
        if out.len() < Self::SIZE {
            return Err(AbiError::OutputBufferTooSmall);
        }
        put_u32(out, 0, self.segment_offset);
        put_u32(out, 4, self.segment_len);
        put_u32(out, 8, self.target_node);
        put_u32(out, 12, self.reserved);
        Ok(Self::SIZE)
    }

    pub fn decode(buf: &[u8]) -> Result<Self, AbiError> {
        if buf.len() < Self::SIZE {
            return Err(AbiError::BufferTooShort);
        }
        let segment_offset = get_u32(buf, 0)?;
        let segment_len = get_u32(buf, 4)?;
        let target_node = get_u32(buf, 8)?;
        let reserved = get_u32(buf, 12)?;
        if reserved != 0 {
            return Err(AbiError::NonZeroReserved);
        }
        Ok(Self {
            segment_offset,
            segment_len,
            target_node,
            reserved,
        })
    }
}

/// Validated zero-copy view over a binary mount policy trie.
#[derive(Debug, Clone, Copy)]
pub struct PolicyBlobView<'a> {
    header: PolicyBlobHeader,
    nodes_bytes: &'a [u8],
    edges_bytes: &'a [u8],
    segment_pool_bytes: &'a [u8],
}

impl<'a> PolicyBlobView<'a> {
    fn parse_layout(buf: &'a [u8]) -> Result<Self, AbiError> {
        if buf.len() > MAX_MESSAGE_BYTES {
            return Err(AbiError::BufferTooLarge);
        }
        let header = PolicyBlobHeader::decode(buf)?;
        if header.node_count == 0 || header.node_count > MAX_POLICY_NODES {
            return Err(AbiError::InvalidPolicyNodeCount);
        }
        if header.edge_count != header.node_count - 1 {
            return Err(AbiError::InvalidPolicyEdgeCount);
        }
        if header.segment_pool_u16_len > MAX_POLICY_SEGMENTS_U16 {
            return Err(AbiError::InvalidPolicySegment);
        }

        let nodes_len = (header.node_count as usize)
            .checked_mul(PolicyNode::SIZE)
            .ok_or(AbiError::ArithmeticOverflow)?;
        let edges_len = (header.edge_count as usize)
            .checked_mul(PolicyEdge::SIZE)
            .ok_or(AbiError::ArithmeticOverflow)?;
        let pool_len = (header.segment_pool_u16_len as usize)
            .checked_mul(2)
            .ok_or(AbiError::ArithmeticOverflow)?;

        let nodes_start = PolicyBlobHeader::SIZE;
        let edges_start = nodes_start
            .checked_add(nodes_len)
            .ok_or(AbiError::ArithmeticOverflow)?;
        let pool_start = edges_start
            .checked_add(edges_len)
            .ok_or(AbiError::ArithmeticOverflow)?;
        let total_len = pool_start
            .checked_add(pool_len)
            .ok_or(AbiError::ArithmeticOverflow)?;

        if buf.len() < total_len {
            return Err(AbiError::BufferTooShort);
        }
        if buf.len() > total_len {
            return Err(AbiError::TrailingBytes);
        }

        Ok(Self {
            header,
            nodes_bytes: &buf[nodes_start..edges_start],
            edges_bytes: &buf[edges_start..pool_start],
            segment_pool_bytes: &buf[pool_start..total_len],
        })
    }

    /// Creates a zero-copy view over a policy blob whose topology and UTF-16
    /// segments were already validated by [`Self::parse`] (O(1) header/bounds check).
    pub fn parse_trusted(buf: &'a [u8]) -> Option<Self> {
        Self::parse_layout(buf).ok()
    }

    /// Parses and structurally validates a compiled binary mount policy blob.
    pub fn parse(buf: &'a [u8]) -> Result<Self, AbiError> {
        let view = Self::parse_layout(buf)?;
        let header = view.header;

        let mut edge_cursor: u32 = 0;
        for node_idx in 0..header.node_count {
            let node = view.node(node_idx)?;
            if node.first_edge != edge_cursor {
                return Err(AbiError::InvalidPolicyEdgeRange);
            }
            let edge_end = edge_cursor
                .checked_add(node.edge_count)
                .ok_or(AbiError::ArithmeticOverflow)?;
            if edge_end > header.edge_count {
                return Err(AbiError::InvalidPolicyEdgeRange);
            }

            let mut prev_edge: Option<PolicyEdge> = None;
            for edge_idx in edge_cursor..edge_end {
                let edge = view.edge(edge_idx)?;
                let expected_target = edge_idx
                    .checked_add(1)
                    .ok_or(AbiError::ArithmeticOverflow)?;
                if edge.target_node != expected_target || edge.target_node <= node_idx {
                    return Err(AbiError::InvalidPolicyTopology);
                }
                if edge.segment_len == 0 || edge.segment_len > MAX_UTF16_PATH_UNITS {
                    return Err(AbiError::InvalidPolicySegment);
                }
                let seg_end = edge
                    .segment_offset
                    .checked_add(edge.segment_len)
                    .ok_or(AbiError::ArithmeticOverflow)?;
                if seg_end > header.segment_pool_u16_len {
                    return Err(AbiError::InvalidPolicySegment);
                }
                let seg_bytes = view.edge_segment_le_bytes(edge)?;
                validate_segment_utf16le(seg_bytes)?;

                if let Some(prev) = prev_edge {
                    let prev_bytes = view.edge_segment_le_bytes(prev)?;
                    if compare_utf16le(prev_bytes, seg_bytes) != Ordering::Less {
                        return Err(AbiError::UnsortedPolicyEdges);
                    }
                }
                prev_edge = Some(edge);
            }
            edge_cursor = edge_end;
        }

        if edge_cursor != header.edge_count {
            return Err(AbiError::InvalidPolicyEdgeRange);
        }

        Ok(view)
    }

    pub const fn header(&self) -> PolicyBlobHeader {
        self.header
    }

    pub const fn default_mode(&self) -> MountMode {
        match self.header.default_mode {
            0 => MountMode::Deny,
            1 => MountMode::ReadOnly,
            2 => MountMode::OverlayCoW,
            _ => MountMode::DirectRw,
        }
    }

    pub fn node(&self, index: u32) -> Result<PolicyNode, AbiError> {
        if index >= self.header.node_count {
            return Err(AbiError::InvalidPolicyTopology);
        }
        let offset = (index as usize) * PolicyNode::SIZE;
        PolicyNode::decode(&self.nodes_bytes[offset..offset + PolicyNode::SIZE])
    }

    pub fn edge(&self, index: u32) -> Result<PolicyEdge, AbiError> {
        if index >= self.header.edge_count {
            return Err(AbiError::InvalidPolicyEdgeRange);
        }
        let offset = (index as usize) * PolicyEdge::SIZE;
        PolicyEdge::decode(&self.edges_bytes[offset..offset + PolicyEdge::SIZE])
    }

    pub fn edge_segment_le_bytes(&self, edge: PolicyEdge) -> Result<&'a [u8], AbiError> {
        let start = (edge.segment_offset as usize)
            .checked_mul(2)
            .ok_or(AbiError::ArithmeticOverflow)?;
        let len = (edge.segment_len as usize)
            .checked_mul(2)
            .ok_or(AbiError::ArithmeticOverflow)?;
        let end = start.checked_add(len).ok_or(AbiError::ArithmeticOverflow)?;
        self.segment_pool_bytes
            .get(start..end)
            .ok_or(AbiError::InvalidPolicySegment)
    }

    /// Binary-searches outgoing edges of `node` for an exact UTF-16 code-unit match.
    pub fn find_child(&self, node: PolicyNode, segment: &[u16]) -> Result<Option<u32>, AbiError> {
        let mut lo = 0u32;
        let mut hi = node.edge_count;
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            let edge = self.edge(node.first_edge + mid)?;
            let edge_bytes = self.edge_segment_le_bytes(edge)?;
            match compare_utf16le_with_slice(edge_bytes, segment) {
                Ordering::Less => lo = mid + 1,
                Ordering::Greater => hi = mid,
                Ordering::Equal => return Ok(Some(edge.target_node)),
            }
        }
        Ok(None)
    }
}
