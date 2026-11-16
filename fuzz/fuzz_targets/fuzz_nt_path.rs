#![no_main]

use holt_abi::{MountMode, POLICY_NODE_FLAG_MOUNT_ROOT};
use holt_vfs_core::{CanonicalNtPath, RadixTrieBuilder};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let units: Vec<u16> = data
        .chunks_exact(2)
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .collect();

    if let Ok(path) = CanonicalNtPath::parse_utf16(&units) {
        // Normalization must be idempotent when serialized back to UTF-16.
        let formatted = path.to_utf16();
        let reparsed = CanonicalNtPath::parse_utf16(&formatted)
            .expect("formatted canonical path must re-parse");
        assert_eq!(reparsed, path.without_ads());

        // Trie insertion and lookup on arbitrary normalized paths must round-trip cleanly.
        let mut builder = RadixTrieBuilder::new(MountMode::Deny);
        if builder
            .insert(&path, MountMode::OverlayCoW, POLICY_NODE_FLAG_MOUNT_ROOT)
            .is_ok()
        {
            if let Ok(trie) = builder.build() {
                assert_eq!(trie.lookup(&path).mode, MountMode::OverlayCoW);
            }
        }
    }
});
