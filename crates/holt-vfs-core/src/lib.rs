#![no_std]
#![deny(unsafe_op_in_unsafe_fn)]
#![forbid(unsafe_code)]

//! Platform-independent Windows NT virtual filesystem core.

extern crate alloc;

pub mod delta;
#[cfg(any(test, feature = "oracle"))]
pub mod memfs;
pub mod meta_log;
#[cfg(any(test, feature = "oracle"))]
pub mod overlay;
pub mod path;
pub mod pipe;
pub mod query_dir;
pub mod reg;
pub mod reg_merge;
pub mod sparse_cow;
pub mod trie;
pub mod upcase;

pub use delta::{
    BoxOverlayIndex, DeltaPathMatch, RegValueTombstones, canonical_nt_utf16, classify_delta_path,
    delta_ancestor_dirs, map_base_to_delta,
};

pub use holt_abi::MountMode;
#[cfg(any(test, feature = "oracle"))]
pub use memfs::{FsEntry, ListedEntry, MemFs, VfsError};
pub use meta_log::{
    META_LOG_HEADER_SIZE, META_LOG_MAGIC, META_LOG_VERSION, META_RECORD_TAG, MetaLogError, MetaOp,
    compact_meta_log, encode_header, encode_record, replay_meta_log,
};
#[cfg(any(test, feature = "oracle"))]
pub use overlay::OverlayVfs;
pub use path::{CanonicalNtPath, PathError};
pub use pipe::{
    PipeAction, PipeDecision, classify_mailslot_path, classify_named_pipe,
    classify_named_pipe_for_box,
};
pub use query_dir::{
    DirEntry, DirEnumCursor, DirInfoClass, PackResult, QueryDirError, pack_dir_buffer,
    parse_dir_buffer,
};
pub use reg::{
    REG_KEY_ALL_ACCESS, REG_KEY_READ, RegDecision, RegOverlayMatch, box_reg_root_upper,
    classify_reg_overlay, classify_registry_path, map_reg_to_overlay, normalize_reg_granted_access,
    normalize_reg_path, reg_ancestor_keys,
};
pub use reg_merge::{
    FormatBufferError, KeyInfoClass, KeyValueInfoClass, RegKeyEntry, RegValueEntry,
    format_key_info, format_value_info, merge_subkeys, merge_values,
};
pub use sparse_cow::{
    BlockSource, ReadSegment, SPARSE_BLOCK_BYTES, SPARSE_COW_THRESHOLD, SparseBitmap,
};
pub use trie::{MountResolution, RadixTrie, RadixTrieBuilder, has_allowed_descendant_view};
pub use upcase::{
    cmp_ignore_case, eq_ignore_case, fold_str, fold_utf16, nt_upcase_unit, try_fold_utf16,
};
