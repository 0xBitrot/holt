//! Out-of-process host-to-sandbox file and explicit clipboard portals.
//!
//! Each sandbox gets two dedicated Ring 0 enforced portal directories under
//! `C:\HoltBoxes\<id>\Portal`:
//! - `In` (`ReadOnly` to the sandbox): host copies explicitly user-selected files
//!   or one-shot clipboard text here.
//! - `Out` (`DirectRw` to the sandbox): sandbox writes export files here for
//!   explicit host-initiated retrieval.

use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use crate::box_store::HOLT_BOXES_ROOT;
use crate::rpc::{format_box_id, parse_box_id};

pub const MAX_CLIPBOARD_PORTAL_BYTES: usize = 1024 * 1024; // 1 MiB
pub const MAX_FILE_PORTAL_BYTES: u64 = 512 * 1024 * 1024; // 512 MiB

/// Validates a single flat filename for portal import/export (no paths, ADS, or reserved names).
pub fn validate_portal_filename(name: &str) -> Result<String, String> {
    let trimmed = name.trim();
    if trimmed.is_empty() || trimmed.len() > 180 {
        return Err("portal filename must be 1..=180 characters".to_string());
    }
    if trimmed == "." || trimmed == ".." {
        return Err(format!("invalid portal filename '{trimmed}'"));
    }
    if trimmed.chars().any(|c| {
        matches!(
            c,
            '/' | '\\' | ':' | '\0' | '*' | '?' | '"' | '<' | '>' | '|'
        )
    }) {
        return Err(format!(
            "portal filename '{trimmed}' contains forbidden path or stream characters"
        ));
    }
    let stem = trimmed
        .split('.')
        .next()
        .unwrap_or(trimmed)
        .to_ascii_uppercase();
    const RESERVED: &[&str] = &[
        "CON", "PRN", "AUX", "NUL", "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8",
        "COM9", "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
    ];
    if RESERVED.contains(&stem.as_str()) {
        return Err(format!("portal filename '{trimmed}' uses a reserved name"));
    }
    Ok(trimmed.to_string())
}

/// Copies a single host file into `<boxes_root>/<box_id>/Portal/In/<dest_name>`.
pub fn import_file_in(
    boxes_root: &Path,
    box_id_hex: &str,
    host_src: &Path,
    dest_name: Option<&str>,
) -> Result<(PathBuf, u64), String> {
    let canonical = format_box_id(&parse_box_id(box_id_hex)?);
    let meta = fs::metadata(host_src)
        .map_err(|e| format!("failed reading host file {}: {e}", host_src.display()))?;
    if !meta.is_file() {
        return Err(format!(
            "source is not a regular file: {}",
            host_src.display()
        ));
    }
    if meta.len() > MAX_FILE_PORTAL_BYTES {
        return Err(format!(
            "file exceeds portal size cap ({MAX_FILE_PORTAL_BYTES} bytes)"
        ));
    }
    let raw_name = match dest_name {
        Some(n) => n.to_string(),
        None => host_src
            .file_name()
            .and_then(|s| s.to_str())
            .ok_or_else(|| "host source path has no valid UTF-8 filename".to_string())?
            .to_string(),
    };
    let safe_name = validate_portal_filename(&raw_name)?;
    let in_dir = boxes_root.join(&canonical).join("Portal").join("In");
    if !in_dir.is_dir() {
        return Err(format!("box '{canonical}' portal directory not found"));
    }
    let dst = in_dir.join(&safe_name);
    let copied = fs::copy(host_src, &dst)
        .map_err(|e| format!("failed copying into portal {}: {e}", dst.display()))?;
    Ok((dst, copied))
}

/// Copies a single file from `<boxes_root>/<box_id>/Portal/Out/<src_name>` to `host_dst`.
pub fn export_file_in(
    boxes_root: &Path,
    box_id_hex: &str,
    src_name: &str,
    host_dst: &Path,
) -> Result<u64, String> {
    let canonical = format_box_id(&parse_box_id(box_id_hex)?);
    let safe_name = validate_portal_filename(src_name)?;
    let src = boxes_root
        .join(&canonical)
        .join("Portal")
        .join("Out")
        .join(&safe_name);
    let meta = fs::metadata(&src)
        .map_err(|e| format!("portal export file '{safe_name}' not found: {e}"))?;
    if !meta.is_file() {
        return Err(format!("portal export entry '{safe_name}' is not a file"));
    }
    if meta.len() > MAX_FILE_PORTAL_BYTES {
        return Err(format!(
            "export file exceeds portal size cap ({MAX_FILE_PORTAL_BYTES} bytes)"
        ));
    }
    if let Some(parent) = host_dst.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)
            .map_err(|e| format!("failed creating destination dir {}: {e}", parent.display()))?;
    }
    fs::copy(&src, host_dst).map_err(|e| format!("failed exporting to {}: {e}", host_dst.display()))
}

/// Writes explicit one-shot user clipboard text into `<boxes_root>/<box_id>/Portal/In/clipboard.txt`.
pub fn paste_clipboard_in(
    boxes_root: &Path,
    box_id_hex: &str,
    text: &str,
) -> Result<(PathBuf, usize), String> {
    if text.len() > MAX_CLIPBOARD_PORTAL_BYTES {
        return Err(format!(
            "clipboard payload exceeds limit ({MAX_CLIPBOARD_PORTAL_BYTES} bytes)"
        ));
    }
    let canonical = format_box_id(&parse_box_id(box_id_hex)?);
    let in_dir = boxes_root.join(&canonical).join("Portal").join("In");
    if !in_dir.is_dir() {
        return Err(format!("box '{canonical}' portal directory not found"));
    }
    let dst = in_dir.join("clipboard.txt");
    fs::write(&dst, text.as_bytes())
        .map_err(|e| format!("failed writing clipboard portal file: {e}"))?;
    Ok((dst, text.len()))
}

/// Copies from an already-opened caller-authorized `src_file` into
/// `C:\HoltBoxes\<box_id>\Portal\In\<safe_name>` (eliminates confused-deputy reads).
pub fn import_from_opened_file(
    box_id_hex: &str,
    mut src_file: File,
    raw_name: &str,
) -> Result<(String, u64), String> {
    let canonical = format_box_id(&parse_box_id(box_id_hex)?);
    let meta = src_file
        .metadata()
        .map_err(|e| format!("failed reading source file metadata: {e}"))?;
    if !meta.is_file() {
        return Err("source is not a regular file".to_string());
    }
    if meta.len() > MAX_FILE_PORTAL_BYTES {
        return Err(format!(
            "file exceeds portal size cap ({MAX_FILE_PORTAL_BYTES} bytes)"
        ));
    }
    let safe_name = validate_portal_filename(raw_name)?;
    let in_dir = Path::new(HOLT_BOXES_ROOT)
        .join(&canonical)
        .join("Portal")
        .join("In");
    if !in_dir.is_dir() {
        return Err(format!("box '{canonical}' portal directory not found"));
    }
    let dst = in_dir.join(&safe_name);
    let mut out = File::create(&dst)
        .map_err(|e| format!("failed creating portal file {}: {e}", dst.display()))?;
    let mut buf = vec![0u8; 64 * 1024];
    let mut total = 0u64;
    loop {
        let n = src_file
            .read(&mut buf)
            .map_err(|e| format!("failed reading host source: {e}"))?;
        if n == 0 {
            break;
        }
        total = total.saturating_add(n as u64);
        if total > MAX_FILE_PORTAL_BYTES {
            return Err(format!(
                "file exceeds portal size cap ({MAX_FILE_PORTAL_BYTES} bytes)"
            ));
        }
        out.write_all(&buf[..n])
            .map_err(|e| format!("failed writing portal file: {e}"))?;
    }
    Ok((dst.to_string_lossy().into_owned(), total))
}

/// Copies `C:\HoltBoxes\<box_id>\Portal\Out\<src_name>` into an already-opened
/// caller-authorized `dst_file` (eliminates confused-deputy writes).
pub fn export_to_opened_file(
    box_id_hex: &str,
    src_name: &str,
    mut dst_file: File,
) -> Result<u64, String> {
    let canonical = format_box_id(&parse_box_id(box_id_hex)?);
    let safe_name = validate_portal_filename(src_name)?;
    let src = Path::new(HOLT_BOXES_ROOT)
        .join(&canonical)
        .join("Portal")
        .join("Out")
        .join(&safe_name);
    let mut src_file =
        File::open(&src).map_err(|e| format!("portal export file '{safe_name}' not found: {e}"))?;
    let meta = src_file
        .metadata()
        .map_err(|e| format!("failed reading export metadata: {e}"))?;
    if !meta.is_file() {
        return Err(format!("portal export entry '{safe_name}' is not a file"));
    }
    if meta.len() > MAX_FILE_PORTAL_BYTES {
        return Err(format!(
            "export file exceeds portal size cap ({MAX_FILE_PORTAL_BYTES} bytes)"
        ));
    }
    let mut buf = vec![0u8; 64 * 1024];
    let mut total = 0u64;
    loop {
        let n = src_file
            .read(&mut buf)
            .map_err(|e| format!("failed reading portal export: {e}"))?;
        if n == 0 {
            break;
        }
        total = total.saturating_add(n as u64);
        if total > MAX_FILE_PORTAL_BYTES {
            return Err(format!(
                "export file exceeds portal size cap ({MAX_FILE_PORTAL_BYTES} bytes)"
            ));
        }
        dst_file
            .write_all(&buf[..n])
            .map_err(|e| format!("failed writing export destination: {e}"))?;
    }
    Ok(total)
}

pub fn import_file(
    box_id_hex: &str,
    host_src: &str,
    dest_name: Option<&str>,
) -> Result<(String, u64), String> {
    let (dst, bytes) = import_file_in(
        Path::new(HOLT_BOXES_ROOT),
        box_id_hex,
        Path::new(host_src),
        dest_name,
    )?;
    Ok((dst.to_string_lossy().into_owned(), bytes))
}

pub fn export_file(box_id_hex: &str, src_name: &str, host_dst: &str) -> Result<u64, String> {
    export_file_in(
        Path::new(HOLT_BOXES_ROOT),
        box_id_hex,
        src_name,
        Path::new(host_dst),
    )
}

pub fn paste_clipboard(box_id_hex: &str, text: &str) -> Result<(String, usize), String> {
    let (dst, bytes) = paste_clipboard_in(Path::new(HOLT_BOXES_ROOT), box_id_hex, text)?;
    Ok((dst.to_string_lossy().into_owned(), bytes))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_dir(tag: &str) -> PathBuf {
        let ns = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let p = std::env::temp_dir().join(format!("holt-portal-{tag}-{ns}"));
        fs::create_dir_all(&p).unwrap();
        p
    }

    #[test]
    fn validates_portal_filenames_and_blocks_traversal_and_ads() {
        assert_eq!(validate_portal_filename("save.dat").unwrap(), "save.dat");
        assert!(validate_portal_filename("../secret").is_err());
        assert!(validate_portal_filename(r"sub\file.txt").is_err());
        assert!(validate_portal_filename("file.txt:ads").is_err());
        assert!(validate_portal_filename("NUL.txt").is_err());
    }

    #[test]
    fn roundtrips_import_export_and_clipboard_paste() {
        let root = temp_dir("rt");
        let id = "00112233445566778899aabbccddeeff";
        fs::create_dir_all(root.join(id).join("Portal").join("In")).unwrap();
        fs::create_dir_all(root.join(id).join("Portal").join("Out")).unwrap();

        let host_in = root.join("doc.txt");
        fs::write(&host_in, b"imported-content").unwrap();
        let (in_dst, n) = import_file_in(&root, id, &host_in, None).unwrap();
        assert_eq!(n, 16);
        assert_eq!(fs::read_to_string(&in_dst).unwrap(), "imported-content");

        let (clip_dst, cn) = paste_clipboard_in(&root, id, "pasted-token").unwrap();
        assert_eq!(cn, 12);
        assert_eq!(fs::read_to_string(&clip_dst).unwrap(), "pasted-token");

        fs::write(
            root.join(id).join("Portal").join("Out").join("out.bin"),
            b"exported",
        )
        .unwrap();
        let host_out = root.join("exports").join("out.bin");
        let en = export_file_in(&root, id, "out.bin", &host_out).unwrap();
        assert_eq!(en, 8);
        assert_eq!(fs::read_to_string(&host_out).unwrap(), "exported");

        let _ = fs::remove_dir_all(&root);
    }
}
