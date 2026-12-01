#![no_main]

use holt_abi::MountMode;
use holt_vfs_core::{
    CanonicalNtPath, DirEnumCursor, DirInfoClass, RadixTrieBuilder, pack_dir_buffer,
    parse_dir_buffer,
};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if data.is_empty() {
        return;
    }
    let class = match data[0] % 3 {
        0 => DirInfoClass::FileBothDirectoryInformation,
        1 => DirInfoClass::FileIdFullDirectoryInformation,
        _ => DirInfoClass::FileNamesInformation,
    };
    let raw = &data[1..];

    if let Ok(entries) = parse_dir_buffer(class, raw) {
        if entries.is_empty() {
            return;
        }
        // Re-pack parsed entries and verify round-trip + alignment.
        let mut out = vec![0u8; raw.len().saturating_add(512)];
        if let Ok(pack) = pack_dir_buffer(class, &entries, &mut out, false) {
            if pack.bytes_written > 0 {
                let reparsed = parse_dir_buffer(class, &out[..pack.bytes_written])
                    .expect("packed QueryDirectory buffer must re-parse cleanly");
                assert_eq!(reparsed.len(), pack.entries_written);
            }
        }

        // Exercise cursor pagination over the same entries.
        let dir = CanonicalNtPath::parse_str(r"\Device\HarddiskVolume3\Dir").unwrap();
        let trie = RadixTrieBuilder::new(MountMode::OverlayCoW)
            .build()
            .unwrap();
        let mut cursor = DirEnumCursor::build_merged(&dir, &trie, &entries, &[], &[], false, None);
        let mut page = vec![0u8; 256];
        for _ in 0..8 {
            match cursor.next_page(class, &mut page, false, false) {
                Ok(p) if p.entries_written == 0 => break,
                Ok(p) => {
                    let _ = parse_dir_buffer(class, &page[..p.bytes_written])
                        .expect("cursor page must be valid QueryDirectory buffer");
                }
                Err(_) => break,
            }
        }
    }
});
