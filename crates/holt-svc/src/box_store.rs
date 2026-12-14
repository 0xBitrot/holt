//! Persisted sandbox storage inspection (`C:\HoltBoxes\<id>`), FS/registry diff
//! generation, and clean box wiping.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

use holt_vfs_core::delta::BoxOverlayIndex;
use holt_vfs_core::meta_log::replay_meta_log;

use crate::rpc::{DiffFsEntry, DiffRegEntry, StoredBoxSummary, parse_box_id};

pub const HOLT_BOXES_ROOT: &str = r"C:\HoltBoxes";
pub const OWNER_SID_FILE: &str = "owner.sid";
/// Broker-written file holding the profile name a box was launched with.
pub const BOX_NAME_FILE: &str = "box.name";
/// Per-box scratch directory mounted as the sandbox's `%TEMP%`.
pub const BOX_TEMP_DIR: &str = "Temp";
const MAX_BOX_NAME_CHARS: usize = 128;

/// Verified identity of a `\\.\pipe\holt-broker` RPC client.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CallerIdentity {
    pub pid: u32,
    pub sid: String,
    pub is_admin: bool,
}

impl CallerIdentity {
    /// Returns `Ok(())` iff the caller owns the box or holds elevated admin/SYSTEM rights.
    /// Fails closed when `owner_sid` is absent for non-admin callers.
    pub fn authorize_box(&self, box_id_hex: &str, owner_sid: Option<&str>) -> Result<(), String> {
        if self.is_admin {
            return Ok(());
        }
        match owner_sid {
            Some(owner) if owner.eq_ignore_ascii_case(&self.sid) => Ok(()),
            _ => Err(format!(
                "access denied: box '{box_id_hex}' does not belong to the calling user"
            )),
        }
    }
}

/// Reads the persisted owner SID from `<boxes_root>/<box_id>/owner.sid`, if present.
pub fn read_box_owner_in(boxes_root: &Path, box_id_hex: &str) -> Option<String> {
    let parsed = parse_box_id(box_id_hex).ok()?;
    let canonical = crate::rpc::format_box_id(&parsed);
    let raw = fs::read_to_string(boxes_root.join(canonical).join(OWNER_SID_FILE)).ok()?;
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_string())
    }
}

/// Reads the profile name recorded in `<boxes_root>/<box_id>/box.name`, if any.
pub fn read_box_name_in(boxes_root: &Path, box_id_hex: &str) -> Option<String> {
    let parsed = parse_box_id(box_id_hex).ok()?;
    let canonical = crate::rpc::format_box_id(&parsed);
    let raw = fs::read_to_string(boxes_root.join(canonical).join(BOX_NAME_FILE)).ok()?;
    let name: String = raw
        .lines()
        .next()?
        .trim()
        .chars()
        .filter(|c| !c.is_control())
        .take(MAX_BOX_NAME_CHARS)
        .collect();
    (!name.is_empty()).then_some(name)
}

/// Deletes a stopped box's scratch `%TEMP%` directory. Temp files are not
/// part of a box's diff and nothing reads them once its processes are gone,
/// so keeping them would only leak disk space until the box is wiped.
pub fn remove_box_temp_in(boxes_root: &Path, box_id_hex: &str) -> Result<(), String> {
    let parsed = parse_box_id(box_id_hex)?;
    let temp = boxes_root
        .join(crate::rpc::format_box_id(&parsed))
        .join(BOX_TEMP_DIR);
    match fs::remove_dir_all(&temp) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(format!("failed removing {}: {e}", temp.display())),
    }
}

/// Enumerates persisted box directories under `boxes_root` visible to `caller`.
pub fn list_stored_boxes_in(
    boxes_root: &Path,
    active_ids: &BTreeSet<String>,
    caller: &CallerIdentity,
) -> Result<Vec<StoredBoxSummary>, String> {
    let mut out = Vec::new();
    let entries = match fs::read_dir(boxes_root) {
        Ok(e) => e,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(out),
        Err(e) => return Err(format!("failed reading {}: {e}", boxes_root.display())),
    };

    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().to_ascii_lowercase();
        if parse_box_id(&name).is_err() {
            continue;
        }
        let box_dir = entry.path();
        if !box_dir.is_dir() {
            continue;
        }
        let owner = read_box_owner_in(boxes_root, &name);
        if caller.authorize_box(&name, owner.as_deref()).is_err() {
            continue;
        }
        let (fs_entries, fs_scan_error) = match collect_box_fs_diff(&box_dir) {
            Ok(entries) => (entries, None),
            Err(e) => (Vec::new(), Some(e)),
        };
        let fs_file_count = fs_entries.len() as u64;
        let fs_total_bytes = fs_entries.iter().map(|e| e.size_bytes).sum();
        let has_reg_hive = box_dir.join("reg").join("overlay.hiv").is_file();

        out.push(StoredBoxSummary {
            active: active_ids.contains(&name),
            name: read_box_name_in(boxes_root, &name),
            box_id_hex: name,
            fs_file_count,
            fs_total_bytes,
            has_reg_hive,
            fs_scan_error,
        });
    }
    out.sort_by(|a, b| a.box_id_hex.cmp(&b.box_id_hex));
    Ok(out)
}

/// Collects all Delta filesystem entries under `<box_dir>\FS` plus any
/// tombstones or opaque directories recorded in `<box_dir>\META.LOG`.
///
/// Any directory or entry that cannot be read fails the whole collection so
/// an incomplete forensic diff is never reported as complete. Entries that
/// vanish mid-walk (the box is still running) are skipped.
pub fn collect_box_fs_diff(box_dir: &Path) -> Result<Vec<DiffFsEntry>, String> {
    Ok(collect_fs_and_meta(box_dir)?.0)
}

fn collect_fs_and_meta(box_dir: &Path) -> Result<(Vec<DiffFsEntry>, BoxOverlayIndex), String> {
    let fs_dir = box_dir.join("FS");
    let mut fs_entries = Vec::new();
    collect_fs_entries(&fs_dir, &fs_dir, &mut fs_entries)?;
    let (fs_overlay, reg_overlay) = replay_box_meta_log(box_dir)?;
    append_fs_meta_entries(&fs_overlay, &mut fs_entries);
    fs_entries.sort_by(|a, b| a.logical_path.cmp(&b.logical_path));
    Ok((fs_entries, reg_overlay))
}

fn replay_box_meta_log(box_dir: &Path) -> Result<(BoxOverlayIndex, BoxOverlayIndex), String> {
    let mut fs_overlay = BoxOverlayIndex::new();
    let mut reg_overlay = BoxOverlayIndex::new();
    let meta_path = ["META.LOG", "meta.log"]
        .into_iter()
        .map(|name| box_dir.join(name))
        .find(|p| p.is_file());
    let Some(path) = meta_path else {
        return Ok((fs_overlay, reg_overlay));
    };
    let bytes = fs::read(&path).map_err(|e| format!("failed reading {}: {e}", path.display()))?;
    replay_meta_log(&bytes, &mut fs_overlay, &mut reg_overlay)
        .map_err(|e| format!("failed replaying {}: {e:?}", path.display()))?;
    Ok((fs_overlay, reg_overlay))
}

fn append_fs_meta_entries(fs_overlay: &BoxOverlayIndex, out: &mut Vec<DiffFsEntry>) {
    for path in fs_overlay.tombstone_entries() {
        out.push(DiffFsEntry {
            logical_path: format!("[deleted] {}", String::from_utf16_lossy(path)),
            size_bytes: 0,
        });
    }
    for path in fs_overlay.opaque_entries() {
        out.push(DiffFsEntry {
            logical_path: format!("[opaque dir] {}", String::from_utf16_lossy(path)),
            size_bytes: 0,
        });
    }
}

fn merge_reg_meta_entries(
    live_reg: Vec<DiffRegEntry>,
    reg_overlay: &BoxOverlayIndex,
) -> Vec<DiffRegEntry> {
    let mut by_key: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for entry in live_reg {
        by_key
            .entry(entry.key_path)
            .or_default()
            .extend(entry.values);
    }
    for key_u16 in reg_overlay.tombstone_entries() {
        let key = String::from_utf16_lossy(key_u16);
        let vals = by_key.entry(key).or_default();
        let tag = "[deleted key]".to_string();
        if !vals.contains(&tag) {
            vals.push(tag);
        }
    }
    for (key_u16, val_u16) in reg_overlay.value_tombstones().iter() {
        let key = String::from_utf16_lossy(key_u16);
        let val_name = if val_u16.is_empty() {
            "(Default)".to_string()
        } else {
            String::from_utf16_lossy(val_u16)
        };
        let vals = by_key.entry(key).or_default();
        let tag = format!("[deleted value] {val_name}");
        if !vals.contains(&tag) {
            vals.push(tag);
        }
    }
    by_key
        .into_iter()
        .map(|(key_path, values)| DiffRegEntry { key_path, values })
        .collect()
}

/// Combines Delta FS entries, live/offline overlay hive entries, and `META.LOG`
/// tombstones/opaques for a single box directory.
pub fn collect_box_diff_in(
    box_dir: &Path,
    live_reg: Vec<DiffRegEntry>,
) -> Result<(Vec<DiffFsEntry>, Vec<DiffRegEntry>), String> {
    let (fs_entries, reg_overlay) = collect_fs_and_meta(box_dir)?;
    let reg_entries = merge_reg_meta_entries(live_reg, &reg_overlay);
    Ok((fs_entries, reg_entries))
}

fn collect_fs_entries(root: &Path, cur: &Path, out: &mut Vec<DiffFsEntry>) -> Result<(), String> {
    let rd = match fs::read_dir(cur) {
        Ok(rd) => rd,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(format!("failed reading {}: {e}", cur.display())),
    };
    for entry in rd {
        let entry = entry.map_err(|e| format!("failed reading {}: {e}", cur.display()))?;
        let path = entry.path();
        let meta = match fs::symlink_metadata(&path) {
            Ok(meta) => meta,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => return Err(format!("failed reading {}: {e}", path.display())),
        };
        if is_reparse_or_symlink(&meta) {
            continue;
        }
        if meta.is_dir() {
            collect_fs_entries(root, &path, out)?;
        } else if meta.is_file() {
            let rel = path.strip_prefix(root).unwrap_or(&path);
            out.push(DiffFsEntry {
                logical_path: format_delta_relative_path(rel),
                size_bytes: meta.len(),
            });
        }
    }
    Ok(())
}

#[cfg(windows)]
fn is_reparse_or_symlink(meta: &fs::Metadata) -> bool {
    use std::os::windows::fs::MetadataExt;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
    meta.file_type().is_symlink() || (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
}

#[cfg(not(windows))]
fn is_reparse_or_symlink(meta: &fs::Metadata) -> bool {
    meta.file_type().is_symlink()
}

/// Maps a Delta-relative path (such as `HarddiskVolume3/foo/bar.txt`) into a
/// human-readable NT/logical display path.
pub fn format_delta_relative_path(rel: &Path) -> String {
    let parts: Vec<String> = rel
        .components()
        .map(|c| c.as_os_str().to_string_lossy().into_owned())
        .collect();
    if parts.is_empty() {
        return String::new();
    }
    if parts[0].eq_ignore_ascii_case("Device") && parts.len() >= 2 {
        return format!("\\{}", parts.join("\\"));
    }
    if parts[0].len() == 1 && parts[0].as_bytes()[0].is_ascii_alphabetic() {
        let drive = parts[0].to_ascii_uppercase();
        if parts.len() == 1 {
            return format!("{drive}:\\");
        }
        return format!("{drive}:\\{}", parts[1..].join("\\"));
    }
    format!("\\Device\\{}", parts.join("\\"))
}

/// Deletes a persisted sandbox directory after validating its 32-hex ID and
/// confirming the box is no longer active.
pub fn wipe_box_in(boxes_root: &Path, box_id_hex: &str, is_active: bool) -> Result<(), String> {
    if is_active {
        return Err(format!(
            "cannot wipe active box '{box_id_hex}'; stop it with `holt kill` first"
        ));
    }
    let parsed = parse_box_id(box_id_hex)?;
    let canonical = crate::rpc::format_box_id(&parsed);
    let target = boxes_root.join(&canonical);
    if !target.exists() {
        return Err(format!("box '{canonical}' does not exist"));
    }
    fs::remove_dir_all(&target)
        .map_err(|e| format!("failed removing {}: {e}", target.display()))?;
    Ok(())
}

/// Computes both filesystem Delta and registry overlay hive diff entries for `box_id_hex`.
#[cfg(windows)]
pub fn diff_box(
    box_id_hex: &str,
    active_hive_root: Option<crate::security::HandleGuard>,
) -> Result<(String, Vec<DiffFsEntry>, Vec<DiffRegEntry>), String> {
    let parsed = parse_box_id(box_id_hex)?;
    let canonical = crate::rpc::format_box_id(&parsed);
    let box_dir = Path::new(HOLT_BOXES_ROOT).join(&canonical);
    if !box_dir.is_dir() {
        return Err(format!("box '{canonical}' not found"));
    }
    let live_reg = crate::reg_hive::enumerate_box_hive(&canonical, active_hive_root)?;
    let (fs_entries, reg_entries) = collect_box_diff_in(&box_dir, live_reg)?;
    Ok((canonical, fs_entries, reg_entries))
}

#[cfg(not(windows))]
pub fn diff_box(
    box_id_hex: &str,
    _is_active: bool,
) -> Result<(String, Vec<DiffFsEntry>, Vec<DiffRegEntry>), String> {
    let parsed = parse_box_id(box_id_hex)?;
    let canonical = crate::rpc::format_box_id(&parsed);
    let box_dir = Path::new(HOLT_BOXES_ROOT).join(&canonical);
    if !box_dir.is_dir() {
        return Err(format!("box '{canonical}' not found"));
    }
    let (fs_entries, reg_entries) = collect_box_diff_in(&box_dir, Vec::new())?;
    Ok((canonical, fs_entries, reg_entries))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_dir(tag: &str) -> std::path::PathBuf {
        let ns = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let p = std::env::temp_dir().join(format!("holt-box-store-{tag}-{ns}"));
        fs::create_dir_all(&p).unwrap();
        p
    }

    #[test]
    fn stored_boxes_carry_their_recorded_name() {
        let root = temp_dir("name");
        let named = "0123456789abcdef0123456789abcdef";
        let unnamed = "fedcba9876543210fedcba9876543210";
        for id in [named, unnamed] {
            fs::create_dir_all(root.join(id).join("FS")).unwrap();
        }
        // Only the first line counts; control characters and overlong names
        // cannot reach a client's terminal or UI.
        fs::write(
            root.join(named).join(BOX_NAME_FILE),
            "  elden-\u{7}ring \r\nsecond line\n",
        )
        .unwrap();

        let admin = CallerIdentity {
            pid: 1,
            sid: "S-1-5-18".to_string(),
            is_admin: true,
        };
        let listed = list_stored_boxes_in(&root, &BTreeSet::new(), &admin).unwrap();
        assert_eq!(listed.len(), 2);
        assert_eq!(listed[0].box_id_hex, named);
        assert_eq!(listed[0].name.as_deref(), Some("elden-ring"));
        assert_eq!(listed[1].name, None);

        fs::write(root.join(unnamed).join(BOX_NAME_FILE), "x".repeat(4096)).unwrap();
        assert_eq!(
            read_box_name_in(&root, unnamed).unwrap().len(),
            MAX_BOX_NAME_CHARS
        );
        fs::write(root.join(unnamed).join(BOX_NAME_FILE), " \n").unwrap();
        assert_eq!(read_box_name_in(&root, unnamed), None);
        assert_eq!(read_box_name_in(&root, "not-a-box-id"), None);

        // Replies from a broker that predates the field still parse.
        let old: StoredBoxSummary = serde_json::from_str(
            r#"{"box_id_hex":"ab","active":false,"fs_file_count":0,"fs_total_bytes":0,"has_reg_hive":false}"#,
        )
        .unwrap();
        assert_eq!(old.name, None);

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn releasing_a_box_reclaims_only_its_temp_dir() {
        let root = temp_dir("temp");
        let id = "0123456789abcdef0123456789abcdef";
        let other = "fedcba9876543210fedcba9876543210";
        let box_dir = root.join(id);
        let delta = box_dir.join("FS").join("C").join("save.dat");
        let scratch = box_dir
            .join(BOX_TEMP_DIR)
            .join("is-ABC.tmp")
            .join("setup.dll");
        let other_scratch = root.join(other).join(BOX_TEMP_DIR).join("keep.tmp");
        for f in [&delta, &scratch, &other_scratch] {
            fs::create_dir_all(f.parent().unwrap()).unwrap();
            fs::write(f, b"data").unwrap();
        }

        remove_box_temp_in(&root, id).unwrap();
        assert!(!box_dir.join(BOX_TEMP_DIR).exists());
        assert!(delta.is_file(), "the box's delta must survive");
        assert!(other_scratch.is_file(), "another box's temp must survive");

        // Already gone, or a box that never had one, is not an error.
        remove_box_temp_in(&root, id).unwrap();
        assert!(remove_box_temp_in(&root, r"..\..\Windows").is_err());

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn lists_diffs_and_wipes_stored_boxes() {
        let root = temp_dir("diff");
        let id = "0123456789abcdef0123456789abcdef";
        let fpath = root
            .join(id)
            .join("FS")
            .join("C")
            .join("game")
            .join("cfg.ini");
        fs::create_dir_all(fpath.parent().unwrap()).unwrap();
        fs::write(&fpath, b"volume=80").unwrap();
        fs::create_dir_all(root.join(id).join("reg")).unwrap();
        fs::write(root.join(id).join("reg").join("overlay.hiv"), b"hive").unwrap();
        fs::write(root.join(id).join(OWNER_SID_FILE), "S-1-5-21-100-1001").unwrap();

        let user_a = CallerIdentity {
            pid: 100,
            sid: "S-1-5-21-100-1001".to_string(),
            is_admin: false,
        };
        let user_b = CallerIdentity {
            pid: 200,
            sid: "S-1-5-21-100-1002".to_string(),
            is_admin: false,
        };
        let admin = CallerIdentity {
            pid: 300,
            sid: "S-1-5-21-100-500".to_string(),
            is_admin: true,
        };

        let active = BTreeSet::new();
        let listed = list_stored_boxes_in(&root, &active, &user_a).unwrap();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].box_id_hex, id);
        assert_eq!(listed[0].fs_file_count, 1);
        assert_eq!(listed[0].fs_total_bytes, 9);
        assert!(listed[0].has_reg_hive);

        assert!(
            list_stored_boxes_in(&root, &active, &user_b)
                .unwrap()
                .is_empty()
        );
        assert!(user_b.authorize_box(id, Some(&user_a.sid)).is_err());
        assert!(user_b.authorize_box(id, None).is_err());
        assert!(user_a.authorize_box(id, Some(&user_a.sid)).is_ok());
        assert!(admin.authorize_box(id, Some(&user_a.sid)).is_ok());
        assert!(admin.authorize_box(id, None).is_ok());

        let diff = collect_box_fs_diff(&root.join(id)).unwrap();
        assert_eq!(diff.len(), 1);
        assert_eq!(diff[0].logical_path, r"C:\game\cfg.ini");
        assert_eq!(diff[0].size_bytes, 9);

        assert!(wipe_box_in(&root, id, true).is_err());
        assert!(wipe_box_in(&root, "../escape", false).is_err());
        wipe_box_in(&root, id, false).unwrap();
        assert!(!root.join(id).exists());

        let _ = fs::remove_dir_all(&root);
    }

    #[cfg(unix)]
    #[test]
    fn unreadable_delta_entries_fail_the_diff_and_flag_the_listing() {
        use std::os::unix::fs::PermissionsExt;

        let root = temp_dir("unreadable");
        let id = "0123456789abcdef0123456789abcdef";
        let fs_root = root.join(id).join("FS").join("C");
        let hidden = fs_root.join("hidden");
        fs::create_dir_all(&hidden).unwrap();
        fs::write(fs_root.join("visible.txt"), b"ok").unwrap();
        fs::write(hidden.join("secret.bin"), b"payload").unwrap();
        fs::set_permissions(&hidden, fs::Permissions::from_mode(0o000)).unwrap();

        let err = collect_box_fs_diff(&root.join(id)).unwrap_err();
        assert!(err.contains("hidden"), "{err}");

        let admin = CallerIdentity {
            pid: 1,
            sid: "S-1-5-18".to_string(),
            is_admin: true,
        };
        let listed = list_stored_boxes_in(&root, &BTreeSet::new(), &admin).unwrap();
        assert_eq!(listed.len(), 1);
        assert!(listed[0].fs_scan_error.is_some());

        fs::set_permissions(&hidden, fs::Permissions::from_mode(0o755)).unwrap();
        assert_eq!(collect_box_fs_diff(&root.join(id)).unwrap().len(), 2);
        let _ = fs::remove_dir_all(&root);
    }

    #[cfg(unix)]
    #[test]
    fn skips_symlink_directory_loops_without_recursing() {
        let root = temp_dir("symlink-loop");
        let id = "0123456789abcdef0123456789abcdef";
        let c_dir = root.join(id).join("FS").join("C");
        fs::create_dir_all(&c_dir).unwrap();
        fs::write(c_dir.join("real.txt"), b"ok").unwrap();
        std::os::unix::fs::symlink(&c_dir, c_dir.join("loop")).unwrap();

        let diff = collect_box_fs_diff(&root.join(id)).unwrap();
        assert_eq!(diff.len(), 1);
        assert_eq!(diff[0].logical_path, r"C:\real.txt");
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn replays_meta_log_tombstones_and_opaques_into_box_diff() {
        use holt_vfs_core::meta_log::{MetaOp, encode_header, encode_record};

        let root = temp_dir("meta-diff");
        let id = "0123456789abcdef0123456789abcdef";
        let box_dir = root.join(id);
        fs::create_dir_all(box_dir.join("FS").join("C")).unwrap();
        fs::write(box_dir.join("FS").join("C").join("new.txt"), b"hi").unwrap();

        let mut log = Vec::new();
        assert!(encode_header(&mut log));
        let fs_del: Vec<u16> = r"\DEVICE\HARDDISKVOLUME3\DATA\OLD.TXT"
            .encode_utf16()
            .collect();
        assert!(encode_record(
            MetaOp::FsTombstoneAdd,
            &fs_del,
            None,
            false,
            &mut log
        ));
        let fs_op: Vec<u16> = r"\DEVICE\HARDDISKVOLUME3\DATA\NEWDIR"
            .encode_utf16()
            .collect();
        assert!(encode_record(
            MetaOp::FsOpaqueAdd,
            &fs_op,
            None,
            true,
            &mut log
        ));

        let reg_k: Vec<u16> = r"\REGISTRY\USER\S-1-5-21\SOFTWARE\APP"
            .encode_utf16()
            .collect();
        let reg_v: Vec<u16> = "TOKEN".encode_utf16().collect();
        assert!(encode_record(
            MetaOp::RegValueTombstoneAdd,
            &reg_k,
            Some(&reg_v),
            false,
            &mut log
        ));
        let reg_del: Vec<u16> = r"\REGISTRY\USER\S-1-5-21\SOFTWARE\OLD"
            .encode_utf16()
            .collect();
        assert!(encode_record(
            MetaOp::RegTombstoneAdd,
            &reg_del,
            None,
            true,
            &mut log
        ));
        fs::write(box_dir.join("META.LOG"), &log).unwrap();

        let live_reg = vec![DiffRegEntry {
            key_path: r"\REGISTRY\USER\S-1-5-21\SOFTWARE\APP".to_string(),
            values: vec!["LiveVal".to_string()],
        }];
        let (fs_diff, reg_diff) = collect_box_diff_in(&box_dir, live_reg).unwrap();
        assert!(
            fs_diff
                .iter()
                .any(|e| e.logical_path == r"[deleted] \DEVICE\HARDDISKVOLUME3\DATA\OLD.TXT")
        );
        assert!(
            fs_diff
                .iter()
                .any(|e| e.logical_path == r"[opaque dir] \DEVICE\HARDDISKVOLUME3\DATA\NEWDIR")
        );
        assert!(
            fs_diff
                .iter()
                .any(|e| e.logical_path == r"C:\new.txt" && e.size_bytes == 2)
        );
        assert_eq!(reg_diff.len(), 2);
        assert!(
            reg_diff
                .iter()
                .any(|r| r.key_path == r"\REGISTRY\USER\S-1-5-21\SOFTWARE\APP"
                    && r.values.contains(&"[deleted value] TOKEN".to_string()))
        );
        assert!(
            reg_diff
                .iter()
                .any(|r| r.key_path == r"\REGISTRY\USER\S-1-5-21\SOFTWARE\OLD"
                    && r.values == vec!["[deleted key]".to_string()])
        );

        let _ = fs::remove_dir_all(&root);
    }
}
