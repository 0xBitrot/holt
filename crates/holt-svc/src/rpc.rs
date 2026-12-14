//! Length-prefixed JSON RPC messages exchanged between `holt-cli` and `holt-svc`
//! over `\\.\pipe\holt-broker`.

use std::hash::{DefaultHasher, Hash, Hasher};
use std::io::{self, Read, Write};

use serde::{Deserialize, Serialize};

/// Named pipe path hosted by `holt-svc` (blocked for sandboxed processes by `holt.sys`).
pub const BROKER_PIPE_NAME: &str = r"\\.\pipe\holt-broker";

/// Maximum broker RPC frame size (1 MiB).
pub const MAX_RPC_FRAME_BYTES: usize = 1024 * 1024;

/// Bytes of serialized diff entries per reply, leaving headroom in the frame
/// for the response envelope.
pub const DIFF_PAGE_BUDGET_BYTES: usize = MAX_RPC_FRAME_BYTES - 64 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BoxStats {
    pub active_processes: u32,
    pub denied_opens: u32,
    pub cow_promotions: u64,
    pub tombstone_count: u64,
    pub blocked_hid_opens: u64,
    pub blocked_net_flows: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BoxSummary {
    pub box_id_hex: String,
    pub name: String,
    pub root_pid: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct StoredBoxSummary {
    pub box_id_hex: String,
    /// Profile name the box was launched with; `None` for boxes created
    /// before the broker recorded it.
    #[serde(default)]
    pub name: Option<String>,
    pub active: bool,
    pub fs_file_count: u64,
    pub fs_total_bytes: u64,
    pub has_reg_hive: bool,
    /// Set when the box's Delta tree could not be fully read; the counts
    /// above are then not meaningful.
    #[serde(default)]
    pub fs_scan_error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Hash)]
pub struct DiffFsEntry {
    pub logical_path: String,
    pub size_bytes: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Hash)]
pub struct DiffRegEntry {
    pub key_path: String,
    pub values: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ProfileEntry {
    pub name: String,
    pub path: String,
    pub toml: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "cmd", rename_all = "kebab-case")]
pub enum BrokerRequest {
    Ping,
    /// Launches `exe_path` under `profile_toml`. An empty `exe_path` launches
    /// the profile's `default_exe`; a missing `cwd` starts the process in its
    /// executable's directory.
    Run {
        profile_toml: String,
        exe_path: String,
        args: Vec<String>,
        cwd: Option<String>,
        wait: bool,
    },
    Install {
        name: String,
        source_path: String,
        args: Vec<String>,
        use_shim: bool,
    },
    Stats {
        box_id_hex: String,
    },
    List,
    StoredBoxes,
    /// Requests the diff entries starting at `offset`, counting filesystem
    /// entries first and registry entries after them. Every request after
    /// the first page carries the `snapshot` returned with that first page.
    Diff {
        box_id_hex: String,
        #[serde(default)]
        offset: u64,
        #[serde(default)]
        snapshot: Option<u64>,
    },
    Wipe {
        box_id_hex: String,
    },
    Kill {
        box_id_hex: String,
    },
    PortalImportFile {
        box_id_hex: String,
        host_src_path: String,
        dest_name: Option<String>,
    },
    PortalExportFile {
        box_id_hex: String,
        src_name: String,
        host_dst_path: String,
    },
    PortalPasteText {
        box_id_hex: String,
        text: String,
    },
    ListProfiles,
    SaveProfile {
        name: String,
        toml: String,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "status", rename_all = "kebab-case")]
pub enum BrokerResponse {
    Pong {
        abi_version: u32,
    },
    Launched {
        box_id_hex: String,
        root_pid: u32,
        exit_code: Option<u32>,
        stats: Option<BoxStats>,
    },
    Installed {
        name: String,
        method: String,
        install_dir: String,
        profile_path: String,
        box_id_hex: Option<String>,
        exit_code: u32,
        files_installed: u64,
    },
    Stats {
        stats: BoxStats,
    },
    Boxes {
        boxes: Vec<BoxSummary>,
    },
    StoredBoxes {
        boxes: Vec<StoredBoxSummary>,
    },
    /// One page of a box diff. `next_offset` is set while entries remain;
    /// `snapshot` identifies the full listing the page was cut from.
    Diff {
        box_id_hex: String,
        fs_entries: Vec<DiffFsEntry>,
        reg_entries: Vec<DiffRegEntry>,
        total_entries: u64,
        next_offset: Option<u64>,
        snapshot: u64,
    },
    /// The box diff changed since the snapshot a continuation request named;
    /// the client must start again from offset 0.
    DiffChanged {
        box_id_hex: String,
    },
    Profiles {
        profiles: Vec<ProfileEntry>,
    },
    PortalTransferred {
        path: String,
        bytes: u64,
    },
    Ok,
    Error {
        message: String,
    },
}

/// Serializes `msg` into a length-prefixed frame, failing if it exceeds
/// [`MAX_RPC_FRAME_BYTES`].
pub fn encode_frame<T: Serialize>(msg: &T) -> Result<Vec<u8>, String> {
    let payload = serde_json::to_vec(msg).map_err(|e| format!("failed encoding RPC frame: {e}"))?;
    if payload.len() > MAX_RPC_FRAME_BYTES {
        return Err(format!(
            "RPC payload of {} bytes exceeds the {MAX_RPC_FRAME_BYTES}-byte frame limit",
            payload.len()
        ));
    }
    let mut frame = Vec::with_capacity(4 + payload.len());
    frame.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    frame.extend_from_slice(&payload);
    Ok(frame)
}

pub fn write_frame<W: Write, T: Serialize>(w: &mut W, msg: &T) -> io::Result<()> {
    let frame = encode_frame(msg).map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    w.write_all(&frame)?;
    w.flush()
}

/// A page of diff entries cut from the full filesystem + registry listing.
#[derive(Debug, PartialEq, Eq)]
pub struct DiffPage {
    pub fs_entries: Vec<DiffFsEntry>,
    pub reg_entries: Vec<DiffRegEntry>,
    pub total_entries: u64,
    pub next_offset: Option<u64>,
    pub snapshot: u64,
}

#[derive(Debug, PartialEq, Eq)]
pub enum DiffPageError {
    /// The listing no longer matches the snapshot the request continued from.
    Changed,
    Invalid(String),
}

/// Largest integer a JavaScript client can carry through JSON exactly.
const JS_SAFE_INTEGER_MASK: u64 = (1 << 53) - 1;

/// Fingerprint of a full diff listing. Pages are only consistent with each
/// other when they were cut from listings with the same fingerprint. Kept to
/// 53 bits so the UI, which parses replies into JavaScript numbers, echoes
/// it back unchanged.
pub fn diff_snapshot(fs: &[DiffFsEntry], reg: &[DiffRegEntry]) -> u64 {
    let mut h = DefaultHasher::new();
    fs.hash(&mut h);
    reg.hash(&mut h);
    h.finish() & JS_SAFE_INTEGER_MASK
}

/// Selects the entries starting at `offset` (filesystem entries first, then
/// registry entries) whose serialized size fits in `budget_bytes`. A request
/// past the first page must name the `snapshot` of the listing it started
/// from, so entries are never skipped or repeated when the box changes
/// between requests.
pub fn diff_page(
    fs: Vec<DiffFsEntry>,
    reg: Vec<DiffRegEntry>,
    offset: u64,
    snapshot: Option<u64>,
    budget_bytes: usize,
) -> Result<DiffPage, DiffPageError> {
    let current = diff_snapshot(&fs, &reg);
    match snapshot {
        Some(expected) if expected != current => return Err(DiffPageError::Changed),
        None if offset != 0 => {
            return Err(DiffPageError::Invalid(
                "a diff request past the first page must carry the first page's snapshot"
                    .to_string(),
            ));
        }
        _ => {}
    }
    let fs_len = fs.len();
    let total = fs_len + reg.len();
    let start = usize::try_from(offset)
        .ok()
        .filter(|&o| o <= total)
        .ok_or_else(|| {
            DiffPageError::Invalid(format!(
                "diff offset {offset} is past the end ({total} entries)"
            ))
        })?;

    let mut end = start;
    let mut used = 0usize;
    while end < total {
        let size = if end < fs_len {
            serialized_len(&fs[end])
        } else {
            serialized_len(&reg[end - fs_len])
        }
        .map_err(DiffPageError::Invalid)?;
        if used + size > budget_bytes {
            if end == start {
                return Err(DiffPageError::Invalid(format!(
                    "diff entry {end} is {size} bytes, larger than one broker reply can carry"
                )));
            }
            break;
        }
        used += size;
        end += 1;
    }

    Ok(DiffPage {
        fs_entries: fs.into_iter().take(end).skip(start).collect(),
        reg_entries: reg
            .into_iter()
            .take(end.saturating_sub(fs_len))
            .skip(start.saturating_sub(fs_len))
            .collect(),
        total_entries: total as u64,
        next_offset: (end < total).then_some(end as u64),
        snapshot: current,
    })
}

/// JSON size of `entry` plus its separating comma.
fn serialized_len<T: Serialize>(entry: &T) -> Result<usize, String> {
    serde_json::to_vec(entry)
        .map(|v| v.len() + 1)
        .map_err(|e| format!("failed encoding diff entry: {e}"))
}

pub fn read_frame<R: Read, T: for<'de> Deserialize<'de>>(r: &mut R) -> io::Result<T> {
    let mut len_buf = [0u8; 4];
    r.read_exact(&mut len_buf)?;
    let len = u32::from_le_bytes(len_buf) as usize;
    if len == 0 || len > MAX_RPC_FRAME_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("invalid RPC frame length: {len}"),
        ));
    }
    let mut buf = vec![0u8; len];
    r.read_exact(&mut buf)?;
    serde_json::from_slice(&buf)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))
}

pub fn format_box_id(id: &[u8; 16]) -> String {
    let mut out = String::with_capacity(32);
    for b in id {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

pub fn parse_box_id(hex: &str) -> Result<[u8; 16], String> {
    let clean = hex.trim().replace('-', "");
    // Byte offsets below are only char boundaries once every char is ASCII.
    if !clean.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("box id must contain only hex digits".to_string());
    }
    if clean.len() != 32 {
        return Err(format!("box id must be 32 hex chars, got {}", clean.len()));
    }
    let mut out = [0u8; 16];
    for (idx, slot) in out.iter_mut().enumerate() {
        let pair = &clean[idx * 2..idx * 2 + 2];
        *slot = u8::from_str_radix(pair, 16)
            .map_err(|_| format!("invalid hex byte '{pair}' in box id"))?;
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn roundtrips_rpc_frames_and_box_ids() {
        let req = BrokerRequest::Run {
            profile_toml: "name = 'test'\n".to_string(),
            exe_path: r"C:\app\test.exe".to_string(),
            args: vec!["--flag".to_string()],
            cwd: None,
            wait: true,
        };
        let mut wire = Vec::new();
        write_frame(&mut wire, &req).unwrap();
        let decoded: BrokerRequest = read_frame(&mut Cursor::new(&wire)).unwrap();
        assert_eq!(decoded, req);

        let id = [
            0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0, 1, 2, 3, 4, 5, 6, 7,
        ];
        let hex = format_box_id(&id);
        assert_eq!(parse_box_id(&hex).unwrap(), id);
    }

    #[test]
    fn rejects_non_ascii_box_ids_without_panicking() {
        // 32 bytes of UTF-8 where byte offset 1 splits a character.
        let two_byte = "é".repeat(16);
        assert_eq!(two_byte.len(), 32);
        assert!(parse_box_id(&two_byte).is_err());

        let mixed = format!("0{}{}", "é", "0".repeat(29));
        assert_eq!(mixed.len(), 32);
        assert!(parse_box_id(&mixed).is_err());

        assert!(parse_box_id(&"g".repeat(32)).is_err());
        assert!(parse_box_id(&"0".repeat(31)).is_err());
        assert!(parse_box_id("0123-4567-89ab-cdef-0123-4567-89ab-cdef").is_ok());
    }

    fn fs_entry(i: usize, pad: usize) -> DiffFsEntry {
        DiffFsEntry {
            logical_path: format!(r"\Device\HarddiskVolume3\f{i:06}{}", "x".repeat(pad)),
            size_bytes: i as u64,
        }
    }

    fn reg_entry(i: usize, pad: usize) -> DiffRegEntry {
        DiffRegEntry {
            key_path: format!(r"\REGISTRY\MACHINE\k{i:06}"),
            values: vec!["v".repeat(pad)],
        }
    }

    #[test]
    fn diff_pages_cover_every_entry_once_and_fit_in_a_frame() {
        // About 4 MiB of entries, well past one frame.
        let fs: Vec<_> = (0..3000).map(|i| fs_entry(i, 900)).collect();
        let reg: Vec<_> = (0..1500).map(|i| reg_entry(i, 900)).collect();

        let mut got_fs = Vec::new();
        let mut got_reg = Vec::new();
        let mut offset = 0u64;
        let mut snapshot = None;
        let mut pages = 0;
        loop {
            let page = diff_page(
                fs.clone(),
                reg.clone(),
                offset,
                snapshot,
                DIFF_PAGE_BUDGET_BYTES,
            )
            .unwrap();
            assert_eq!(page.total_entries, 4500);
            snapshot = Some(page.snapshot);
            let reply = BrokerResponse::Diff {
                box_id_hex: "0".repeat(32),
                fs_entries: page.fs_entries.clone(),
                reg_entries: page.reg_entries.clone(),
                total_entries: page.total_entries,
                next_offset: page.next_offset,
                snapshot: page.snapshot,
            };
            assert!(
                encode_frame(&reply).is_ok(),
                "page {pages} does not fit in a frame"
            );
            got_fs.extend(page.fs_entries);
            got_reg.extend(page.reg_entries);
            pages += 1;
            match page.next_offset {
                Some(next) => {
                    assert!(next > offset);
                    offset = next;
                }
                None => break,
            }
        }
        assert!(pages >= 4, "expected several pages, got {pages}");
        assert_eq!(got_fs, fs);
        assert_eq!(got_reg, reg);
    }

    #[test]
    fn diff_page_rejects_bad_offsets_and_unsendable_entries() {
        let fs = vec![fs_entry(0, 10)];
        let reg = vec![reg_entry(0, 10)];

        let snap = Some(diff_snapshot(&fs, &reg));
        let end = diff_page(fs.clone(), reg.clone(), 2, snap, DIFF_PAGE_BUDGET_BYTES).unwrap();
        assert!(end.fs_entries.is_empty() && end.reg_entries.is_empty());
        assert_eq!(end.next_offset, None);
        assert!(matches!(
            diff_page(fs.clone(), reg.clone(), 3, snap, DIFF_PAGE_BUDGET_BYTES),
            Err(DiffPageError::Invalid(_))
        ));
        assert!(matches!(
            diff_page(fs.clone(), reg.clone(), 1, None, DIFF_PAGE_BUDGET_BYTES),
            Err(DiffPageError::Invalid(_))
        ));

        let huge = vec![reg_entry(1, MAX_RPC_FRAME_BYTES)];
        let err = diff_page(Vec::new(), huge, 0, None, DIFF_PAGE_BUDGET_BYTES).unwrap_err();
        let DiffPageError::Invalid(msg) = err else {
            panic!("expected Invalid, got {err:?}");
        };
        assert!(msg.contains("larger than one broker reply"), "{msg}");
    }

    #[test]
    fn continuing_a_diff_after_the_box_changed_is_refused() {
        let fs: Vec<_> = (0..16_000).map(|i| fs_entry(i, 40)).collect();
        let first = diff_page(fs.clone(), Vec::new(), 0, None, DIFF_PAGE_BUDGET_BYTES).unwrap();
        let next = first
            .next_offset
            .expect("16,000 entries span several pages");

        // One file disappears between pages: continuing would shift every
        // later entry down by one and skip the entry at `next`.
        let mut changed = fs.clone();
        changed.remove(10);
        assert_eq!(
            diff_page(
                changed.clone(),
                Vec::new(),
                next,
                Some(first.snapshot),
                DIFF_PAGE_BUDGET_BYTES
            ),
            Err(DiffPageError::Changed)
        );

        let mut grown = fs.clone();
        grown.push(fs_entry(99_999, 40));
        assert_eq!(
            diff_page(
                grown,
                Vec::new(),
                next,
                Some(first.snapshot),
                DIFF_PAGE_BUDGET_BYTES
            ),
            Err(DiffPageError::Changed)
        );

        let unchanged = diff_page(
            fs,
            Vec::new(),
            next,
            Some(first.snapshot),
            DIFF_PAGE_BUDGET_BYTES,
        )
        .unwrap();
        assert_eq!(unchanged.fs_entries[0], fs_entry(next as usize, 40));

        // The UI holds the snapshot as a JavaScript number and echoes it back.
        assert!(first.snapshot < (1 << 53));
        assert_eq!(first.snapshot as f64 as u64, first.snapshot);
    }

    #[test]
    fn oversized_frames_are_refused_before_writing() {
        let big = BrokerResponse::Error {
            message: "x".repeat(MAX_RPC_FRAME_BYTES),
        };
        let mut wire = Vec::new();
        assert!(write_frame(&mut wire, &big).is_err());
        assert!(wire.is_empty());
    }

    #[test]
    fn diff_requests_without_offset_start_at_zero() {
        let req: BrokerRequest =
            serde_json::from_str(r#"{"cmd":"diff","box_id_hex":"ab"}"#).unwrap();
        assert_eq!(
            req,
            BrokerRequest::Diff {
                box_id_hex: "ab".to_string(),
                offset: 0,
                snapshot: None,
            }
        );
    }
}
