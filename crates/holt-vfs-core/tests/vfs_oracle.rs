use holt_abi::{MountMode, POLICY_NODE_FLAG_MOUNT_ROOT};
use holt_vfs_core::{
    CanonicalNtPath, DirEntry, DirEnumCursor, DirInfoClass, MemFs, OverlayVfs, RadixTrie,
    RadixTrieBuilder, VfsError, fold_utf16, parse_dir_buffer,
};
use proptest::prelude::*;

const VOL: &str = r"\Device\HarddiskVolume3";
const COW_ROOT: &str = r"\Device\HarddiskVolume3\Cow";
const DENY_SUB: &str = r"\Device\HarddiskVolume3\Cow\Secret";
const RO_ROOT: &str = r"\Device\HarddiskVolume3\Ro";
const DIRECT_ROOT: &str = r"\Device\HarddiskVolume3\Direct";

const NAMES: &[&str] = &[
    "a", "A", "b.txt", "B.TXT", "dir1", "Dir1", "sub", "x", "y.dat",
];

#[derive(Debug, Clone)]
enum Op {
    CreateDir {
        parent: Vec<usize>,
        name: usize,
    },
    WriteFile {
        parent: Vec<usize>,
        name: usize,
        data: Vec<u8>,
        create_if_missing: bool,
        truncate: bool,
    },
    ReadFile {
        parent: Vec<usize>,
        name: usize,
    },
    Delete {
        parent: Vec<usize>,
        name: usize,
    },
    Rename {
        src_parent: Vec<usize>,
        src_name: usize,
        dst_parent: Vec<usize>,
        dst_name: usize,
        replace: bool,
    },
    ListAndQueryDir {
        dir: Vec<usize>,
        class_idx: usize,
        buf_size: usize,
        single_entry: bool,
    },
    TryDenyAccess,
    TryReadOnlyWrite,
    TryCrossMountRename {
        name: usize,
    },
}

fn seg_path_strategy() -> impl Strategy<Value = Vec<usize>> {
    prop::collection::vec(0..NAMES.len(), 0..=2)
}

fn op_strategy() -> impl Strategy<Value = Op> {
    prop_oneof![
        3 => (seg_path_strategy(), 0..NAMES.len())
            .prop_map(|(parent, name)| Op::CreateDir { parent, name }),
        5 => (
            seg_path_strategy(),
            0..NAMES.len(),
            prop::collection::vec(any::<u8>(), 0..24),
            any::<bool>(),
            any::<bool>(),
        )
            .prop_map(|(parent, name, data, create_if_missing, truncate)| Op::WriteFile {
                parent,
                name,
                data,
                create_if_missing,
                truncate,
            }),
        3 => (seg_path_strategy(), 0..NAMES.len())
            .prop_map(|(parent, name)| Op::ReadFile { parent, name }),
        3 => (seg_path_strategy(), 0..NAMES.len())
            .prop_map(|(parent, name)| Op::Delete { parent, name }),
        4 => (
            seg_path_strategy(),
            0..NAMES.len(),
            seg_path_strategy(),
            0..NAMES.len(),
            any::<bool>(),
        )
            .prop_map(|(src_parent, src_name, dst_parent, dst_name, replace)| Op::Rename {
                src_parent,
                src_name,
                dst_parent,
                dst_name,
                replace,
            }),
        3 => (seg_path_strategy(), 0usize..3, 128usize..512, any::<bool>()).prop_map(
            |(dir, class_idx, buf_size, single_entry)| Op::ListAndQueryDir {
                dir,
                class_idx,
                buf_size,
                single_entry,
            }
        ),
        1 => Just(Op::TryDenyAccess),
        1 => Just(Op::TryReadOnlyWrite),
        1 => (0..NAMES.len()).prop_map(|name| Op::TryCrossMountRename { name }),
    ]
}

fn build_cow_path(parent: &[usize], leaf: Option<usize>) -> (CanonicalNtPath, Vec<u16>) {
    let mut s = String::from(COW_ROOT);
    for &idx in parent {
        s.push('\\');
        s.push_str(NAMES[idx]);
    }
    let display = if let Some(l) = leaf {
        s.push('\\');
        s.push_str(NAMES[l]);
        NAMES[l].encode_utf16().collect()
    } else {
        s.rsplit('\\').next().unwrap().encode_utf16().collect()
    };
    (CanonicalNtPath::parse_str(&s).unwrap(), display)
}

fn setup_harness() -> (OverlayVfs, MemFs, MemFs) {
    let mut base = MemFs::new();
    base.create_dir_all(&CanonicalNtPath::parse_str(COW_ROOT).unwrap())
        .unwrap();
    base.create_dir_all(&CanonicalNtPath::parse_str(DENY_SUB).unwrap())
        .unwrap();
    base.create_dir_all(&CanonicalNtPath::parse_str(RO_ROOT).unwrap())
        .unwrap();
    base.create_dir_all(&CanonicalNtPath::parse_str(DIRECT_ROOT).unwrap())
        .unwrap();

    // Seed Base with initial directories and files inside CoW, Deny, and Ro.
    let seed_dir = CanonicalNtPath::parse_str(&format!(r"{COW_ROOT}\dir1")).unwrap();
    base.create_dir(&seed_dir, &"dir1".encode_utf16().collect::<Vec<u16>>())
        .unwrap();
    let seed_file = CanonicalNtPath::parse_str(&format!(r"{COW_ROOT}\dir1\b.txt")).unwrap();
    base.write_file(
        &seed_file,
        &"b.txt".encode_utf16().collect::<Vec<u16>>(),
        b"base-initial",
        true,
        true,
    )
    .unwrap();
    let seed_root_file = CanonicalNtPath::parse_str(&format!(r"{COW_ROOT}\a")).unwrap();
    base.write_file(
        &seed_root_file,
        &"a".encode_utf16().collect::<Vec<u16>>(),
        b"root-a",
        true,
        true,
    )
    .unwrap();
    let secret_file = CanonicalNtPath::parse_str(&format!(r"{DENY_SUB}\key.pem")).unwrap();
    base.write_file(
        &secret_file,
        &"key.pem".encode_utf16().collect::<Vec<u16>>(),
        b"PRIVATE-KEY",
        true,
        true,
    )
    .unwrap();
    let ro_file = CanonicalNtPath::parse_str(&format!(r"{RO_ROOT}\dll.bin")).unwrap();
    base.write_file(
        &ro_file,
        &"dll.bin".encode_utf16().collect::<Vec<u16>>(),
        b"MZ-readonly",
        true,
        true,
    )
    .unwrap();

    // Reference oracle starts with the visible subset of the CoW tree (no Secret).
    let mut oracle = MemFs::new();
    oracle
        .create_dir_all(&CanonicalNtPath::parse_str(COW_ROOT).unwrap())
        .unwrap();
    oracle
        .create_dir(&seed_dir, &"dir1".encode_utf16().collect::<Vec<u16>>())
        .unwrap();
    oracle
        .write_file(
            &seed_file,
            &"b.txt".encode_utf16().collect::<Vec<u16>>(),
            b"base-initial",
            true,
            true,
        )
        .unwrap();
    oracle
        .write_file(
            &seed_root_file,
            &"a".encode_utf16().collect::<Vec<u16>>(),
            b"root-a",
            true,
            true,
        )
        .unwrap();

    let mut builder = RadixTrieBuilder::new(MountMode::Deny);
    builder
        .insert(
            &CanonicalNtPath::parse_str(COW_ROOT).unwrap(),
            MountMode::OverlayCoW,
            POLICY_NODE_FLAG_MOUNT_ROOT,
        )
        .unwrap();
    builder
        .insert(
            &CanonicalNtPath::parse_str(DENY_SUB).unwrap(),
            MountMode::Deny,
            POLICY_NODE_FLAG_MOUNT_ROOT,
        )
        .unwrap();
    builder
        .insert(
            &CanonicalNtPath::parse_str(RO_ROOT).unwrap(),
            MountMode::ReadOnly,
            POLICY_NODE_FLAG_MOUNT_ROOT,
        )
        .unwrap();
    builder
        .insert(
            &CanonicalNtPath::parse_str(DIRECT_ROOT).unwrap(),
            MountMode::DirectRw,
            POLICY_NODE_FLAG_MOUNT_ROOT,
        )
        .unwrap();

    let trie = builder.build().unwrap();
    let base_snapshot = base.clone();
    let vfs = OverlayVfs::new(trie, base);
    (vfs, oracle, base_snapshot)
}

fn verify_query_directory_matches(
    vfs: &OverlayVfs,
    dir: &CanonicalNtPath,
    class: DirInfoClass,
    buf_size: usize,
    single_entry: bool,
) {
    let listed = vfs.list_dir(dir).unwrap();
    // Feed merged listing through `DirEnumCursor` + `pack_dir_buffer` + `parse_dir_buffer`.
    let delta_entries: Vec<DirEntry> = listed
        .iter()
        .map(|e| {
            let attrs = if e.is_dir { 0x10 } else { 0x20 };
            DirEntry::simple(
                e.display_name.clone(),
                e.size as i64,
                attrs,
                e.file_id as i64,
            )
        })
        .collect();
    // Also inject a synthetic Deny child ("Secret") to verify cursor filtering.
    let base_with_secret = vec![DirEntry::simple(
        "Secret".encode_utf16().collect(),
        0,
        0x10,
        777,
    )];

    let mut cursor = DirEnumCursor::build_merged(
        dir,
        vfs.trie(),
        &base_with_secret,
        &delta_entries,
        &[],
        false,
        None,
    );

    let mut roundtripped = Vec::new();
    let mut page = vec![0u8; buf_size];
    loop {
        let pack = cursor
            .next_page(class, &mut page, false, single_entry)
            .unwrap();
        if pack.entries_written == 0 {
            break;
        }
        let parsed = parse_dir_buffer(class, &page[..pack.bytes_written]).unwrap();
        assert_eq!(parsed.len(), pack.entries_written);
        roundtripped.extend(parsed);
    }

    let expected_keys: Vec<Vec<u16>> = listed.iter().map(|e| e.canonical_name.clone()).collect();
    let actual_keys: Vec<Vec<u16>> = roundtripped
        .iter()
        .map(|e| fold_utf16(&e.file_name))
        .collect();
    // If `dir` is `COW_ROOT`, `"Secret"` was filtered out by the trie's `Deny` rule.
    if dir == &CanonicalNtPath::parse_str(COW_ROOT).unwrap() {
        assert!(!actual_keys.contains(&fold_utf16(&"Secret".encode_utf16().collect::<Vec<u16>>())));
        assert_eq!(actual_keys, expected_keys);
    }
}

proptest! {
    #![proptest_config(ProptestConfig {
        cases: 256,
        .. ProptestConfig::default()
    })]

    #[test]
    fn overlay_vfs_matches_reference_memfs_oracle(ops in prop::collection::vec(op_strategy(), 1..48)) {
        let (mut vfs, mut oracle, base_snapshot) = setup_harness();

        for op in ops {
            match op {
                Op::CreateDir { parent, name } => {
                    let (path, disp) = build_cow_path(&parent, Some(name));
                    let got = vfs.create_dir(&path, &disp);
                    let exp = oracle.create_dir(&path, &disp);
                    prop_assert_eq!(got, exp);
                }
                Op::WriteFile { parent, name, data, create_if_missing, truncate } => {
                    let (path, disp) = build_cow_path(&parent, Some(name));
                    let got = vfs.write_file(&path, &disp, &data, create_if_missing, truncate);
                    let exp = oracle.write_file(&path, &disp, &data, create_if_missing, truncate);
                    prop_assert_eq!(got, exp);
                }
                Op::ReadFile { parent, name } => {
                    let (path, _) = build_cow_path(&parent, Some(name));
                    let got = vfs.read_file(&path).map(|b| b.to_vec());
                    let exp = oracle.read_file(&path).map(|b| b.to_vec());
                    prop_assert_eq!(got, exp);
                }
                Op::Delete { parent, name } => {
                    let (path, _) = build_cow_path(&parent, Some(name));
                    let got = vfs.delete(&path);
                    let exp = oracle.delete(&path);
                    prop_assert_eq!(got, exp);
                }
                Op::Rename { src_parent, src_name, dst_parent, dst_name, replace } => {
                    let (src, _) = build_cow_path(&src_parent, Some(src_name));
                    let (dst, dst_disp) = build_cow_path(&dst_parent, Some(dst_name));
                    let got = vfs.rename(&src, &dst, &dst_disp, replace);
                    let exp = oracle.rename(&src, &dst, &dst_disp, replace);
                    prop_assert_eq!(got, exp);
                }
                Op::ListAndQueryDir { dir, class_idx, buf_size, single_entry } => {
                    let (dir_path, _) = build_cow_path(&dir, None);
                    let got = vfs.list_dir(&dir_path);
                    let exp = oracle.list_dir(&dir_path);
                    match (got, exp) {
                        (Ok(g), Ok(e)) => {
                            // Compare canonical names, entry kinds, and file sizes.
                            let g_summary: Vec<_> = g.iter().map(|x| (&x.canonical_name, x.is_dir, x.size)).collect();
                            let e_summary: Vec<_> = e.iter().map(|x| (&x.canonical_name, x.is_dir, x.size)).collect();
                            prop_assert_eq!(g_summary, e_summary);

                            let class = match class_idx {
                                0 => DirInfoClass::FileBothDirectoryInformation,
                                1 => DirInfoClass::FileIdFullDirectoryInformation,
                                _ => DirInfoClass::FileNamesInformation,
                            };
                            verify_query_directory_matches(&vfs, &dir_path, class, buf_size, single_entry);
                        }
                        (Err(ge), Err(ee)) => prop_assert_eq!(ge, ee),
                        (g, e) => prop_assert!(false, "list_dir mismatch: got={g:?} exp={e:?}"),
                    }
                }
                Op::TryDenyAccess => {
                    let secret = CanonicalNtPath::parse_str(&format!(r"{DENY_SUB}\key.pem")).unwrap();
                    prop_assert_eq!(vfs.read_file(&secret).unwrap_err(), VfsError::NotFound);
                    prop_assert_eq!(
                        vfs.write_file(&secret, &"key.pem".encode_utf16().collect::<Vec<u16>>(), b"x", true, true)
                            .unwrap_err(),
                        VfsError::NotFound
                    );
                }
                Op::TryReadOnlyWrite => {
                    let ro = CanonicalNtPath::parse_str(&format!(r"{RO_ROOT}\dll.bin")).unwrap();
                    prop_assert_eq!(vfs.read_file(&ro).unwrap(), b"MZ-readonly");
                    prop_assert_eq!(
                        vfs.write_file(&ro, &"dll.bin".encode_utf16().collect::<Vec<u16>>(), b"pwn", true, true)
                            .unwrap_err(),
                        VfsError::AccessDenied
                    );
                }
                Op::TryCrossMountRename { name } => {
                    let (src, _) = build_cow_path(&[], Some(name));
                    let dst = CanonicalNtPath::parse_str(&format!(r"{DIRECT_ROOT}\escaped.bin")).unwrap();
                    let err = vfs
                        .rename(&src, &dst, &"escaped.bin".encode_utf16().collect::<Vec<u16>>(), true)
                        .unwrap_err();
                    prop_assert_eq!(err, VfsError::CrossMountDenied);
                }
            }
        }

        // Host Base volume must never have been mutated by any CoW/Ro/Deny operation.
        prop_assert_eq!(vfs.base(), &base_snapshot);
    }

    #[test]
    fn canonical_path_normalization_is_idempotent(
        segs in prop::collection::vec("[a-zA-Z0-9_.-]{1,12}", 1..6),
        ads in prop::option::of("[a-zA-Z0-9_.$]{1,10}"),
    ) {
        let mut raw = String::from(VOL);
        for seg in &segs {
            raw.push('\\');
            raw.push_str(seg);
        }
        if let Some(stream) = &ads {
            raw.push(':');
            raw.push_str(stream);
        }
        if let Ok(parsed) = CanonicalNtPath::parse_str(&raw) {
            let formatted = parsed.to_utf16();
            let reparsed = CanonicalNtPath::parse_utf16(&formatted).unwrap();
            prop_assert_eq!(reparsed, parsed.without_ads());
        }
    }

    #[test]
    fn radix_trie_matches_linear_longest_prefix_oracle(
        rules in prop::collection::vec(
            (prop::collection::vec("[a-d]{1,3}", 1..4), 0u8..4),
            1..12
        ),
        query_segs in prop::collection::vec("[a-d]{1,3}", 1..5),
    ) {
        let mut builder = RadixTrieBuilder::new(MountMode::Deny);
        let mut linear: Vec<(CanonicalNtPath, MountMode)> = Vec::new();
        for (segs, mode_u8) in rules {
            let mut s = String::from(VOL);
            for seg in segs {
                s.push('\\');
                s.push_str(&seg);
            }
            let path = CanonicalNtPath::parse_str(&s).unwrap();
            let mode = MountMode::from_u8(mode_u8).unwrap();
            builder.insert(&path, mode, POLICY_NODE_FLAG_MOUNT_ROOT).unwrap();
            // Last insert wins for duplicate path.
            if let Some(existing) = linear.iter_mut().find(|(p, _)| p == &path) {
                existing.1 = mode;
            } else {
                linear.push((path, mode));
            }
        }
        let trie: RadixTrie = builder.build().unwrap();

        let mut qs = String::from(VOL);
        for seg in query_segs {
            qs.push('\\');
            qs.push_str(&seg);
        }
        let query = CanonicalNtPath::parse_str(&qs).unwrap();

        let mut expected_mode = MountMode::Deny;
        let mut best_len = 0usize;
        for (rule_path, mode) in &linear {
            if rule_path.is_prefix_of(&query) && rule_path.all_segments().len() >= best_len {
                best_len = rule_path.all_segments().len();
                expected_mode = *mode;
            }
        }
        prop_assert_eq!(trie.lookup(&query).mode, expected_mode);
    }
}
