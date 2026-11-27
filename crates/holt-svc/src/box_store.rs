//! Persisted sandbox storage inspection (`C:\HoltBoxes\<id>`), FS/registry diff
//! generation, and clean box wiping.

use std::collections::BTreeSet;
use std::fs;
use std::path::Path;

use crate::rpc::{DiffFsEntry, DiffRegEntry, StoredBoxSummary, parse_box_id};

pub const HOLT_BOXES_ROOT: &str = r"C:\HoltBoxes";

/// Enumerates all persisted box directories under `boxes_root` along with file
/// counts, total Delta bytes, and registry hive presence.
pub fn list_stored_boxes_in(
    boxes_root: &Path,
    active_ids: &BTreeSet<String>,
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
        let fs_dir = box_dir.join("FS");
        let mut fs_entries = Vec::new();
        collect_fs_entries(&fs_dir, &fs_dir, &mut fs_entries);
        let fs_file_count = fs_entries.len() as u64;
        let fs_total_bytes = fs_entries.iter().map(|e| e.size_bytes).sum();
        let has_reg_hive = box_dir.join("reg").join("overlay.hiv").is_file();

        out.push(StoredBoxSummary {
            active: active_ids.contains(&name),
            box_id_hex: name,
            fs_file_count,
            fs_total_bytes,
            has_reg_hive,
        });
    }
    out.sort_by(|a, b| a.box_id_hex.cmp(&b.box_id_hex));
    Ok(out)
}

/// Collects all Delta filesystem entries under `<box_dir>\FS`.
pub fn collect_box_fs_diff(box_dir: &Path) -> Vec<DiffFsEntry> {
    let fs_dir = box_dir.join("FS");
    let mut out = Vec::new();
    collect_fs_entries(&fs_dir, &fs_dir, &mut out);
    out.sort_by(|a, b| a.logical_path.cmp(&b.logical_path));
    out
}

fn collect_fs_entries(root: &Path, cur: &Path, out: &mut Vec<DiffFsEntry>) {
    let Ok(rd) = fs::read_dir(cur) else {
        return;
    };
    for entry in rd.flatten() {
        let path = entry.path();
        if let Ok(meta) = entry.metadata() {
            if meta.is_dir() {
                collect_fs_entries(root, &path, out);
            } else if meta.is_file() {
                let rel = path.strip_prefix(root).unwrap_or(&path);
                out.push(DiffFsEntry {
                    logical_path: format_delta_relative_path(rel),
                    size_bytes: meta.len(),
                });
            }
        }
    }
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
    #[cfg(windows)]
    {
        let _ = crate::reg_hive::unmount_box_hive(&canonical);
    }
    fs::remove_dir_all(&target)
        .map_err(|e| format!("failed removing {}: {e}", target.display()))?;
    Ok(())
}

/// Computes both filesystem Delta and registry overlay hive diff entries for `box_id_hex`.
pub fn diff_box(
    box_id_hex: &str,
    is_active: bool,
) -> Result<(String, Vec<DiffFsEntry>, Vec<DiffRegEntry>), String> {
    let parsed = parse_box_id(box_id_hex)?;
    let canonical = crate::rpc::format_box_id(&parsed);
    let box_dir = Path::new(HOLT_BOXES_ROOT).join(&canonical);
    if !box_dir.is_dir() {
        return Err(format!("box '{canonical}' not found"));
    }
    let fs_entries = collect_box_fs_diff(&box_dir);
    #[cfg(windows)]
    let reg_entries = crate::reg_hive::enumerate_box_hive(&canonical, is_active)?;
    #[cfg(not(windows))]
    let reg_entries = {
        let _ = is_active;
        Vec::new()
    };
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

        let active = BTreeSet::new();
        let listed = list_stored_boxes_in(&root, &active).unwrap();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].box_id_hex, id);
        assert_eq!(listed[0].fs_file_count, 1);
        assert_eq!(listed[0].fs_total_bytes, 9);
        assert!(listed[0].has_reg_hive);

        let diff = collect_box_fs_diff(&root.join(id));
        assert_eq!(diff.len(), 1);
        assert_eq!(diff[0].logical_path, r"C:\game\cfg.ini");
        assert_eq!(diff[0].size_bytes, 9);

        assert!(wipe_box_in(&root, id, true).is_err());
        assert!(wipe_box_in(&root, "../escape", false).is_err());
        wipe_box_in(&root, id, false).unwrap();
        assert!(!root.join(id).exists());

        let _ = fs::remove_dir_all(&root);
    }
}
