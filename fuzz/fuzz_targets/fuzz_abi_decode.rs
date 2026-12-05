#![no_main]

use holt_abi::{DecodedMessage, PolicyBlobView, decode_message};
use holt_vfs_core::{CanonicalNtPath, RadixTrie};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(msg) = decode_message(data) {
        if let DecodedMessage::UpdateHidAllowlist { payload, .. } = msg {
            let count = payload.entries().count();
            assert_eq!(count, payload.header.entry_count as usize);
        }
        if let DecodedMessage::RegisterBox { payload, .. } = msg {
            let _ = payload.policy_blob.node(0).expect("root node must exist");
        }
    }

    if PolicyBlobView::parse(data).is_ok() {
        let trie = RadixTrie::from_blob(data.to_vec())
            .expect("validated policy blob must construct RadixTrie");
        let probe =
            CanonicalNtPath::parse_str(r"\Device\HarddiskVolume3\Windows\System32").unwrap();
        let _ = trie.lookup(&probe);
    }
});
