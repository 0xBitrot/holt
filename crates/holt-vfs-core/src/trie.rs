//! Immutable mount-policy Radix Trie backed by the `holt-abi` binary format.

use alloc::collections::{BTreeMap, VecDeque};
use alloc::vec;
use alloc::vec::Vec;

use holt_abi::{
    AbiError, HOLT_POLICY_MAGIC, HOLT_POLICY_VERSION, MountMode, NODE_MODE_INHERIT,
    POLICY_NODE_FLAGS_MASK, PolicyBlobHeader, PolicyBlobView, PolicyEdge, PolicyNode,
};

use crate::path::CanonicalNtPath;

/// Result of resolving a [`CanonicalNtPath`] against a [`RadixTrie`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MountResolution {
    /// Effective enforcement mode from the longest matching prefix (or default).
    pub mode: MountMode,
    /// Policy flags attached to the governing rule node.
    pub flags: u32,
    /// Index of the trie node that established `mode` (`0` for root/default).
    pub rule_node: u32,
    /// Number of path segments matched by `rule_node`.
    pub matched_depth: usize,
}

/// Immutable mount-policy radix trie stored directly in validated `holt-abi`
/// binary representation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RadixTrie {
    blob: Vec<u8>,
}

impl RadixTrie {
    /// Validates and wraps a compiled `holt-abi` policy blob.
    pub fn from_blob(blob: Vec<u8>) -> Result<Self, AbiError> {
        let _ = PolicyBlobView::parse(&blob)?;
        Ok(Self { blob })
    }

    /// Returns the underlying `holt-abi` binary policy blob.
    pub fn as_blob(&self) -> &[u8] {
        &self.blob
    }

    /// Returns a zero-copy validated view over the underlying binary trie.
    pub fn view(&self) -> PolicyBlobView<'_> {
        PolicyBlobView::parse_trusted(&self.blob).expect("RadixTrie blob validated at construction")
    }

    /// Resolves `path` via longest segment-boundary prefix match.
    pub fn lookup(&self, path: &CanonicalNtPath) -> MountResolution {
        self.lookup_segments(path.all_segments())
    }

    /// Resolves a slice of canonical `$UpCase` segments.
    pub fn lookup_segments(&self, segments: &[Vec<u16>]) -> MountResolution {
        let view = self.view();
        let root = view.node(0).expect("root node exists");
        let mut best = MountResolution {
            mode: root.mount_mode().unwrap_or_else(|| view.default_mode()),
            flags: root.flags,
            rule_node: 0,
            matched_depth: 0,
        };

        let mut curr_idx = 0u32;
        for (depth, seg) in segments.iter().enumerate() {
            let curr = view.node(curr_idx).expect("valid trie node");
            let Some(next_idx) = view.find_child(curr, seg).expect("valid edge slice") else {
                break;
            };
            curr_idx = next_idx;
            let next_node = view.node(curr_idx).expect("valid child node");
            if let Some(mode) = next_node.mount_mode() {
                best = MountResolution {
                    mode,
                    flags: next_node.flags,
                    rule_node: curr_idx,
                    matched_depth: depth + 1,
                };
            }
        }
        best
    }

    /// Returns `true` if any strict descendant of `dir` carries an explicit
    /// policy rule (used to decide whether directory enumeration or directory
    /// rename/delete intersects a child mount boundary).
    pub fn has_descendant_rules(&self, dir: &CanonicalNtPath) -> bool {
        let view = self.view();
        let mut curr_idx = 0u32;
        for seg in dir.all_segments() {
            let curr = view.node(curr_idx).expect("valid trie node");
            let Some(next_idx) = view.find_child(curr, seg).expect("valid edge slice") else {
                return false;
            };
            curr_idx = next_idx;
        }
        let node = view.node(curr_idx).expect("valid trie node");
        node.edge_count > 0
    }

    /// Returns `true` if any strict descendant of `dir` has a non-`Deny` mount
    /// rule (`ReadOnly`, `OverlayCoW`, or `DirectRw`).
    pub fn has_allowed_descendant(&self, dir: &CanonicalNtPath) -> bool {
        has_allowed_descendant_view(self.view(), dir)
    }
}

/// Zero-allocation check on a validated [`PolicyBlobView`] returning `true` iff
/// `dir` is a strict ancestor of at least one non-`Deny` mount rule (`ReadOnly`,
/// `OverlayCoW`, or `DirectRw`). Used by `holt.sys` to allow attribute-only
/// volume/ancestor queries (`GetFileAttributesW("C:\\")`, `GetDiskFreeSpaceExW`)
/// without permitting directory listing or exposing unmounted drives/subtrees.
pub fn has_allowed_descendant_view(view: PolicyBlobView<'_>, dir: &CanonicalNtPath) -> bool {
    let mut curr_idx = 0u32;
    for seg in dir.all_segments() {
        let Ok(curr) = view.node(curr_idx) else {
            return false;
        };
        let Ok(Some(next_idx)) = view.find_child(curr, seg) else {
            return false;
        };
        curr_idx = next_idx;
    }

    let Ok(start_node) = view.node(curr_idx) else {
        return false;
    };
    if start_node.edge_count == 0 {
        return false;
    }

    // Iterative DFS over strict descendants with a fixed stack (zero heap alloc).
    let mut stack = [0u32; 128];
    let mut sp = 0usize;
    for offset in 0..start_node.edge_count {
        let Ok(edge) = view.edge(start_node.first_edge + offset) else {
            return false;
        };
        if sp < stack.len() {
            stack[sp] = edge.target_node;
            sp += 1;
        }
    }

    while sp > 0 {
        sp -= 1;
        let idx = stack[sp];
        let Ok(node) = view.node(idx) else {
            continue;
        };
        if matches!(
            node.mount_mode(),
            Some(MountMode::ReadOnly | MountMode::OverlayCoW | MountMode::DirectRw)
        ) {
            return true;
        }
        for offset in 0..node.edge_count {
            let Ok(edge) = view.edge(node.first_edge + offset) else {
                break;
            };
            if sp < stack.len() {
                stack[sp] = edge.target_node;
                sp += 1;
            }
        }
    }
    false
}

#[derive(Default)]
struct BuildNode {
    mode: Option<MountMode>,
    flags: u32,
    children: BTreeMap<Vec<u16>, BuildNode>,
}

/// Builder that compiles mount policy rules into a canonical BFS-ordered
/// `holt-abi` binary [`RadixTrie`].
pub struct RadixTrieBuilder {
    default_mode: MountMode,
    root: BuildNode,
}

impl RadixTrieBuilder {
    pub fn new(default_mode: MountMode) -> Self {
        Self {
            default_mode,
            root: BuildNode::default(),
        }
    }

    /// Inserts or updates a rule at `path`.
    pub fn insert(
        &mut self,
        path: &CanonicalNtPath,
        mode: MountMode,
        flags: u32,
    ) -> Result<(), AbiError> {
        if (flags & !POLICY_NODE_FLAGS_MASK) != 0 {
            return Err(AbiError::UnknownFlags(flags));
        }
        let mut cur = &mut self.root;
        for seg in path.all_segments() {
            cur = cur.children.entry(seg.clone()).or_default();
        }
        cur.mode = Some(mode);
        cur.flags = flags;
        Ok(())
    }

    /// Compiles all inserted rules into a validated [`RadixTrie`].
    pub fn build(self) -> Result<RadixTrie, AbiError> {
        let mut nodes: Vec<PolicyNode> = Vec::new();
        let mut edges: Vec<PolicyEdge> = Vec::new();
        let mut pool_u16: Vec<u16> = Vec::new();

        // BFS traversal assigns sequential node IDs so edge `i` targets node `i + 1`.
        let mut queue: VecDeque<&BuildNode> = VecDeque::new();
        queue.push_back(&self.root);

        let mut next_node_id: u32 = 1;
        while let Some(bn) = queue.pop_front() {
            let first_edge = edges.len() as u32;
            let edge_count = bn.children.len() as u32;
            nodes.push(PolicyNode {
                mode: bn.mode.map(|m| m as u8).unwrap_or(NODE_MODE_INHERIT),
                reserved: [0; 3],
                first_edge,
                edge_count,
                flags: bn.flags,
            });

            // `BTreeMap` iterates segments in strict UTF-16 code-unit order.
            for (seg, child) in &bn.children {
                let segment_offset =
                    u32::try_from(pool_u16.len()).map_err(|_| AbiError::ArithmeticOverflow)?;
                let segment_len =
                    u32::try_from(seg.len()).map_err(|_| AbiError::ArithmeticOverflow)?;
                pool_u16.extend_from_slice(seg);
                let target_node = next_node_id;
                next_node_id = next_node_id
                    .checked_add(1)
                    .ok_or(AbiError::ArithmeticOverflow)?;
                edges.push(PolicyEdge {
                    segment_offset,
                    segment_len,
                    target_node,
                    reserved: 0,
                });
                queue.push_back(child);
            }
        }

        let header = PolicyBlobHeader {
            magic: HOLT_POLICY_MAGIC,
            version: HOLT_POLICY_VERSION,
            default_mode: self.default_mode as u8,
            reserved: [0; 3],
            node_count: u32::try_from(nodes.len()).map_err(|_| AbiError::InvalidPolicyNodeCount)?,
            edge_count: u32::try_from(edges.len()).map_err(|_| AbiError::InvalidPolicyEdgeCount)?,
            segment_pool_u16_len: u32::try_from(pool_u16.len())
                .map_err(|_| AbiError::InvalidPolicySegment)?,
            flags: 0,
        };

        let total_len = PolicyBlobHeader::SIZE
            + nodes.len() * PolicyNode::SIZE
            + edges.len() * PolicyEdge::SIZE
            + pool_u16.len() * 2;
        let mut blob = vec![0u8; total_len];
        let mut off = 0;
        off += header.encode(&mut blob[off..])?;
        for n in &nodes {
            off += n.encode(&mut blob[off..])?;
        }
        for e in &edges {
            off += e.encode(&mut blob[off..])?;
        }
        for cu in &pool_u16 {
            blob[off..off + 2].copy_from_slice(&cu.to_le_bytes());
            off += 2;
        }

        RadixTrie::from_blob(blob)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use holt_abi::{POLICY_NODE_FLAG_MOUNT_ROOT, POLICY_NODE_FLAG_NO_SYMLINK};

    #[test]
    fn longest_prefix_and_segment_boundary_matching() {
        let mut b = RadixTrieBuilder::new(MountMode::Deny);
        b.insert(
            &CanonicalNtPath::parse_str(r"\Device\HarddiskVolume3\Windows").unwrap(),
            MountMode::ReadOnly,
            POLICY_NODE_FLAG_MOUNT_ROOT,
        )
        .unwrap();
        b.insert(
            &CanonicalNtPath::parse_str(r"\Device\HarddiskVolume3\Users\Alice").unwrap(),
            MountMode::Deny,
            POLICY_NODE_FLAG_MOUNT_ROOT,
        )
        .unwrap();
        b.insert(
            &CanonicalNtPath::parse_str(r"\Device\HarddiskVolume3\Users\Alice\Saved Games\RPG")
                .unwrap(),
            MountMode::DirectRw,
            POLICY_NODE_FLAG_MOUNT_ROOT | POLICY_NODE_FLAG_NO_SYMLINK,
        )
        .unwrap();
        b.insert(
            &CanonicalNtPath::parse_str(r"\Device\HarddiskVolume3\ProgramData").unwrap(),
            MountMode::OverlayCoW,
            POLICY_NODE_FLAG_MOUNT_ROOT,
        )
        .unwrap();

        let trie = b.build().unwrap();

        assert_eq!(
            trie.lookup(
                &CanonicalNtPath::parse_str(r"\Device\HarddiskVolume3\windows\system32\ntdll.dll")
                    .unwrap()
            )
            .mode,
            MountMode::ReadOnly
        );
        // Segment boundary: `\Windows2` must NOT match `\Windows`.
        assert_eq!(
            trie.lookup(
                &CanonicalNtPath::parse_str(r"\Device\HarddiskVolume3\Windows2\foo").unwrap()
            )
            .mode,
            MountMode::Deny
        );
        assert_eq!(
            trie.lookup(
                &CanonicalNtPath::parse_str(r"\Device\HarddiskVolume3\Users\Alice\.ssh\id_ed25519")
                    .unwrap()
            )
            .mode,
            MountMode::Deny
        );
        let save_res = trie.lookup(
            &CanonicalNtPath::parse_str(
                r"\Device\HarddiskVolume3\Users\Alice\Saved Games\RPG\slot1.sav:Zone.Identifier",
            )
            .unwrap(),
        );
        assert_eq!(save_res.mode, MountMode::DirectRw);
        assert_eq!(
            save_res.flags,
            POLICY_NODE_FLAG_MOUNT_ROOT | POLICY_NODE_FLAG_NO_SYMLINK
        );
        assert!(trie.has_descendant_rules(
            &CanonicalNtPath::parse_str(r"\Device\HarddiskVolume3\Users\Alice").unwrap()
        ));
        // Ancestors of allowed mounts vs denied-only / unmounted paths.
        assert!(trie.has_allowed_descendant(
            &CanonicalNtPath::parse_str(r"\Device\HarddiskVolume3").unwrap()
        ));
        assert!(trie.has_allowed_descendant(
            &CanonicalNtPath::parse_str(r"\Device\HarddiskVolume3\Users\Alice").unwrap()
        ));
        assert!(!trie.has_allowed_descendant(
            &CanonicalNtPath::parse_str(r"\Device\HarddiskVolume3\Users\Alice\.ssh").unwrap()
        ));
        assert!(!trie.has_allowed_descendant(
            &CanonicalNtPath::parse_str(r"\Device\HarddiskVolume5").unwrap()
        ));

        // A Deny rule with no allowed descendants must not be treated as a mount ancestor.
        let mut deny_only = RadixTrieBuilder::new(MountMode::Deny);
        deny_only
            .insert(
                &CanonicalNtPath::parse_str(r"\Device\HarddiskVolume3\Users\Bob").unwrap(),
                MountMode::Deny,
                POLICY_NODE_FLAG_MOUNT_ROOT,
            )
            .unwrap();
        let deny_trie = deny_only.build().unwrap();
        assert!(!deny_trie.has_allowed_descendant(
            &CanonicalNtPath::parse_str(r"\Device\HarddiskVolume3\Users\Bob").unwrap()
        ));
        assert!(!deny_trie.has_allowed_descendant(
            &CanonicalNtPath::parse_str(r"\Device\HarddiskVolume3").unwrap()
        ));
    }
}
