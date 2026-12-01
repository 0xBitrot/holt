//! Pure `#![no_std]` NT registry path normalizer, host-secret firewall, and
//! per-box registry hive overlay mapper (`\REGISTRY\A\HOLT_<box_hex>\...`).

use alloc::vec::Vec;

use crate::upcase::nt_upcase_unit;

const REGISTRY_ROOT_UPPER: &[u8] = b"\\REGISTRY\\";
const MACHINE_PREFIX_UPPER: &[u8] = b"\\REGISTRY\\MACHINE\\";
const USER_PREFIX_UPPER: &[u8] = b"\\REGISTRY\\USER\\";
const SOFTWARE_PREFIX_UPPER: &[u8] = b"\\REGISTRY\\MACHINE\\SOFTWARE";
const HOLTBOX_PREFIX_UPPER: &[u8] = b"\\REGISTRY\\A\\HOLT_";
const HEX_UPPER: &[u8; 16] = b"0123456789ABCDEF";

/// Exact prefixes under `\REGISTRY\MACHINE\` unconditionally hidden from sandboxes.
const DENIED_MACHINE_PREFIXES: &[&[u8]] = &[
    b"\\REGISTRY\\MACHINE\\SAM",
    b"\\REGISTRY\\MACHINE\\SECURITY",
    b"\\REGISTRY\\MACHINE\\SOFTWARE\\MICROSOFT\\WINDOWS\\CURRENTVERSION\\RUN",
    b"\\REGISTRY\\MACHINE\\SOFTWARE\\MICROSOFT\\WINDOWS\\CURRENTVERSION\\RUNONCE",
    b"\\REGISTRY\\MACHINE\\SOFTWARE\\WOW6432NODE\\MICROSOFT\\WINDOWS\\CURRENTVERSION\\RUN",
    b"\\REGISTRY\\MACHINE\\SOFTWARE\\WOW6432NODE\\MICROSOFT\\WINDOWS\\CURRENTVERSION\\RUNONCE",
    b"\\REGISTRY\\MACHINE\\SOFTWARE\\MICROSOFT\\WINDOWS NT\\CURRENTVERSION\\WINLOGON",
    b"\\REGISTRY\\MACHINE\\SOFTWARE\\MICROSOFT\\WINDOWS NT\\CURRENTVERSION\\IMAGE FILE EXECUTION OPTIONS",
];

/// Subkey suffixes under any `\REGISTRY\USER\<SID>\` unconditionally hidden from sandboxes.
const DENIED_USER_SUBKEYS: &[&[u8]] = &[
    b"\\SOFTWARE\\MICROSOFT\\WINDOWS\\CURRENTVERSION\\RUN",
    b"\\SOFTWARE\\MICROSOFT\\WINDOWS\\CURRENTVERSION\\RUNONCE",
    b"\\SOFTWARE\\SIMONTATHAM\\PUTTY\\SESSIONS",
    b"\\SOFTWARE\\MARTIN PRIKRYL\\WINSCP",
    b"\\SOFTWARE\\VALVE\\STEAM",
    b"\\SOFTWARE\\DISCORD",
    b"\\SOFTWARE\\GOOGLE\\CHROME",
    b"\\SOFTWARE\\MICROSOFT\\EDGE",
    b"\\SOFTWARE\\MOZILLA",
    b"\\SOFTWARE\\1PASSWORD",
    b"\\SOFTWARE\\BITWARDEN",
];

/// Classification of a normalized registry path relative to sandbox overlay roots.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RegOverlayMatch {
    HostKey,
    /// Key resides inside the caller's own `\REGISTRY\A\HOLT_<box_hex>` hive.
    OwnBoxOverlay {
        logical_key: Option<Vec<u16>>,
    },
    /// Key targets another sandbox's overlay hive.
    OtherBoxOverlay,
}

/// Policy decision for a normalized host registry key path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RegDecision {
    DenyHostSecret,
    OverlayCoW,
    ReadOnlySystem,
}

/// Combines optional `RootObject` name and `CompleteName` into a normalized
/// uppercase `\REGISTRY\...` UTF-16 path (collapsing `\\` and stripping trailing `\`).
pub fn normalize_reg_path(root: Option<&[u16]>, complete_name: Option<&[u16]>) -> Option<Vec<u16>> {
    let raw_rel = complete_name.unwrap_or(&[]);
    let is_abs = starts_with_ci_ascii(raw_rel, REGISTRY_ROOT_UPPER);

    let mut out = Vec::new();
    let est = root.map_or(0, |r| r.len()) + raw_rel.len() + 2;
    out.try_reserve_exact(est).ok()?;

    if !is_abs && let Some(r) = root {
        push_folded_clean(&mut out, r);
    }
    if !raw_rel.is_empty() {
        if !out.is_empty() && *out.last().unwrap_or(&0) != b'\\' as u16 {
            out.push(b'\\' as u16);
        }
        push_folded_clean(&mut out, raw_rel);
    }

    while out.len() > 1 && *out.last().unwrap_or(&0) == b'\\' as u16 {
        out.pop();
    }

    if !starts_with_ascii(&out, REGISTRY_ROOT_UPPER) {
        return None;
    }
    Some(out)
}

/// Builds `\REGISTRY\A\HOLT_<32-UPPER-HEX>` for `box_id`.
pub fn box_reg_root_upper(box_id: &[u8; 16]) -> Option<Vec<u16>> {
    let total = HOLTBOX_PREFIX_UPPER.len() + 32;
    let mut out = Vec::new();
    out.try_reserve_exact(total).ok()?;
    for &b in HOLTBOX_PREFIX_UPPER {
        out.push(b as u16);
    }
    for &b in box_id {
        out.push(HEX_UPPER[(b >> 4) as usize] as u16);
        out.push(HEX_UPPER[(b & 0x0F) as usize] as u16);
    }
    Some(out)
}

/// Classifies `full_upper` relative to the calling sandbox's overlay hive root.
pub fn classify_reg_overlay(full_upper: &[u16], box_id: &[u8; 16]) -> RegOverlayMatch {
    if !starts_with_ascii(full_upper, HOLTBOX_PREFIX_UPPER) {
        return RegOverlayMatch::HostKey;
    }
    let Some(own_root) = box_reg_root_upper(box_id) else {
        return RegOverlayMatch::OtherBoxOverlay;
    };
    if full_upper.len() >= own_root.len()
        && full_upper[..own_root.len()] == *own_root
        && (full_upper.len() == own_root.len() || full_upper[own_root.len()] == b'\\' as u16)
    {
        if full_upper.len() == own_root.len() {
            return RegOverlayMatch::OwnBoxOverlay { logical_key: None };
        }
        let rest = &full_upper[own_root.len() + 1..];
        let mut logical = Vec::new();
        if logical
            .try_reserve_exact(REGISTRY_ROOT_UPPER.len() + rest.len())
            .is_ok()
        {
            for &b in REGISTRY_ROOT_UPPER {
                logical.push(b as u16);
            }
            logical.extend_from_slice(rest);
            return RegOverlayMatch::OwnBoxOverlay {
                logical_key: Some(logical),
            };
        }
        return RegOverlayMatch::OwnBoxOverlay { logical_key: None };
    }
    RegOverlayMatch::OtherBoxOverlay
}

pub const REG_KEY_READ: u32 = 0x0002_0019;
pub const REG_KEY_WRITE: u32 = 0x0002_0006;
pub const REG_KEY_EXECUTE: u32 = 0x0002_0019;
pub const REG_KEY_ALL_ACCESS: u32 = 0x000F_003F;
const REG_SYNCHRONIZE: u32 = 0x0010_0000;
const REG_MAXIMUM_ALLOWED: u32 = 0x0200_0000;
const REG_GENERIC_ALL: u32 = 0x1000_0000;
const REG_GENERIC_EXECUTE: u32 = 0x2000_0000;
const REG_GENERIC_WRITE: u32 = 0x4000_0000;
const REG_GENERIC_READ: u32 = 0x8000_0000;

/// Translates `DesiredAccess` (including `GENERIC_*` and `MAXIMUM_ALLOWED`) into
/// concrete registry `GrantedAccess` bits suitable for `STATUS_CALLBACK_BYPASS`.
pub const fn normalize_reg_granted_access(desired_access: u32, read_only: bool) -> u32 {
    let valid_mask = REG_KEY_ALL_ACCESS | REG_SYNCHRONIZE;
    let mut mapped = desired_access & valid_mask;
    if (desired_access & REG_MAXIMUM_ALLOWED) != 0 {
        mapped |= if read_only {
            REG_KEY_READ
        } else {
            REG_KEY_ALL_ACCESS
        };
    }
    if (desired_access & REG_GENERIC_ALL) != 0 {
        mapped |= REG_KEY_ALL_ACCESS;
    }
    if (desired_access & REG_GENERIC_READ) != 0 {
        mapped |= REG_KEY_READ;
    }
    if (desired_access & REG_GENERIC_WRITE) != 0 {
        mapped |= REG_KEY_WRITE;
    }
    if (desired_access & REG_GENERIC_EXECUTE) != 0 {
        mapped |= REG_KEY_EXECUTE;
    }
    if read_only {
        mapped &= REG_KEY_READ | REG_SYNCHRONIZE;
        if mapped == 0 {
            mapped = REG_KEY_READ;
        }
    } else if mapped == 0 {
        mapped = REG_KEY_ALL_ACCESS;
    }
    mapped
}

/// Evaluates policy for a normalized host registry path (`\REGISTRY\...`).
pub fn classify_registry_path(full_upper: &[u16]) -> RegDecision {
    for denied in DENIED_MACHINE_PREFIXES {
        if path_matches_prefix(full_upper, denied) {
            return RegDecision::DenyHostSecret;
        }
    }

    if starts_with_ascii(full_upper, USER_PREFIX_UPPER) {
        // Locate `<SID>` segment end: `\REGISTRY\USER\<SID>\...`.
        let after_user = &full_upper[USER_PREFIX_UPPER.len()..];
        if let Some(slash) = after_user.iter().position(|&c| c == b'\\' as u16) {
            let subkey = &after_user[slash..];
            for denied_sub in DENIED_USER_SUBKEYS {
                if path_matches_prefix(subkey, denied_sub) {
                    return RegDecision::DenyHostSecret;
                }
            }
        }
        return RegDecision::OverlayCoW;
    }

    if path_matches_prefix(full_upper, SOFTWARE_PREFIX_UPPER) {
        return RegDecision::OverlayCoW;
    }

    if starts_with_ascii(full_upper, MACHINE_PREFIX_UPPER) {
        return RegDecision::ReadOnlySystem;
    }

    RegDecision::ReadOnlySystem
}

/// Maps `\REGISTRY\<tail>` into `\REGISTRY\A\HOLT_<box_hex>\<tail>`.
pub fn map_reg_to_overlay(box_id: &[u8; 16], full_upper: &[u16]) -> Option<Vec<u16>> {
    if !starts_with_ascii(full_upper, REGISTRY_ROOT_UPPER) {
        return None;
    }
    let tail = &full_upper[REGISTRY_ROOT_UPPER.len()..];
    if tail.is_empty() {
        return None;
    }
    let mut out = box_reg_root_upper(box_id)?;
    out.try_reserve(1 + tail.len()).ok()?;
    out.push(b'\\' as u16);
    out.extend_from_slice(tail);
    Some(out)
}

/// Returns ordered intermediate overlay keys between `\REGISTRY\A\HOLT_<hex>`
/// and `overlay_key` (excluding `overlay_key` itself) so parent skeleton keys can be created.
pub fn reg_ancestor_keys(box_id: &[u8; 16], overlay_key: &[u16]) -> Option<Vec<Vec<u16>>> {
    let root = box_reg_root_upper(box_id)?;
    if overlay_key.len() <= root.len() + 1 || !overlay_key.starts_with(&root) {
        return Some(Vec::new());
    }
    let tail = &overlay_key[root.len() + 1..];
    let mut ancestors = Vec::new();
    let mut cur = root;
    let mut start = 0usize;
    for (idx, &cu) in tail.iter().enumerate() {
        if cu == b'\\' as u16 {
            let seg = &tail[start..idx];
            if !seg.is_empty() {
                cur.try_reserve(1 + seg.len()).ok()?;
                cur.push(b'\\' as u16);
                cur.extend_from_slice(seg);
                let mut snap = Vec::new();
                snap.try_reserve_exact(cur.len()).ok()?;
                snap.extend_from_slice(&cur);
                ancestors.try_reserve(1).ok()?;
                ancestors.push(snap);
            }
            start = idx + 1;
        }
    }
    Some(ancestors)
}

fn push_folded_clean(out: &mut Vec<u16>, src: &[u16]) {
    for &cu in src {
        let u = nt_upcase_unit(cu);
        if u == b'\\' as u16 && *out.last().unwrap_or(&0) == b'\\' as u16 {
            continue;
        }
        out.push(u);
    }
}

fn path_matches_prefix(path: &[u16], prefix_ascii: &[u8]) -> bool {
    path.len() >= prefix_ascii.len()
        && starts_with_ascii(path, prefix_ascii)
        && (path.len() == prefix_ascii.len() || path[prefix_ascii.len()] == b'\\' as u16)
}

fn starts_with_ascii(units: &[u16], ascii: &[u8]) -> bool {
    units.len() >= ascii.len()
        && units
            .iter()
            .zip(ascii.iter())
            .all(|(&cu, &b)| cu == b as u16)
}

fn starts_with_ci_ascii(units: &[u16], upper_ascii: &[u8]) -> bool {
    units.len() >= upper_ascii.len()
        && units
            .iter()
            .zip(upper_ascii.iter())
            .all(|(&cu, &b)| nt_upcase_unit(cu) == b as u16)
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::string::String;

    fn u16s(s: &str) -> Vec<u16> {
        s.encode_utf16().collect()
    }

    #[test]
    fn blocks_host_secrets_and_persistence_vectors() {
        let denied = [
            r"\Registry\Machine\SAM\SAM\Domains",
            r"\Registry\Machine\SECURITY\Policy",
            r"\Registry\Machine\Software\Microsoft\Windows\CurrentVersion\Run",
            r"\Registry\User\S-1-5-21-123\Software\Microsoft\Windows\CurrentVersion\RunOnce",
            r"\Registry\User\S-1-5-21-123\Software\SimonTatham\PuTTY\Sessions\prod",
            r"\Registry\User\S-1-5-21-123\Software\Valve\Steam",
            r"\Registry\User\S-1-5-21-123\Software\Google\Chrome\BLBeacon",
        ];
        for raw in denied {
            let norm = normalize_reg_path(None, Some(&u16s(raw))).unwrap();
            assert_eq!(
                classify_registry_path(&norm),
                RegDecision::DenyHostSecret,
                "expected deny for {raw}"
            );
        }
    }

    #[test]
    fn maps_software_and_user_keys_to_overlay_and_isolates_boxes() {
        let box_a = [0x11u8; 16];
        let box_b = [0x22u8; 16];

        let root = u16s(r"\Registry\User\S-1-5-21-999");
        let rel = u16s(r"Software\HoltTest\Config");
        let full = normalize_reg_path(Some(&root), Some(&rel)).unwrap();
        assert_eq!(classify_registry_path(&full), RegDecision::OverlayCoW);

        let overlay = map_reg_to_overlay(&box_a, &full).unwrap();
        assert!(String::from_utf16_lossy(&overlay).starts_with(r"\REGISTRY\A\HOLT_"));
        assert_eq!(
            classify_reg_overlay(&overlay, &box_a),
            RegOverlayMatch::OwnBoxOverlay {
                logical_key: Some(full.clone()),
            }
        );
        assert_eq!(
            classify_reg_overlay(&overlay, &box_b),
            RegOverlayMatch::OtherBoxOverlay
        );
        assert_eq!(
            classify_reg_overlay(
                &u16s(r"\REGISTRY\MACHINE\HOLTBOX_11111111111111111111111111111111"),
                &box_a
            ),
            RegOverlayMatch::HostKey
        );

        let ancestors = reg_ancestor_keys(&box_a, &overlay).unwrap();
        assert_eq!(ancestors.len(), 4);
        assert!(String::from_utf16_lossy(&ancestors[0]).ends_with(r"\USER"));
        assert!(String::from_utf16_lossy(&ancestors[3]).ends_with(r"\HOLTTEST"));
    }

    #[test]
    fn normalizes_generic_and_maximum_allowed_access_masks() {
        assert_eq!(
            normalize_reg_granted_access(0x0200_0000, false),
            REG_KEY_ALL_ACCESS
        );
        assert_eq!(
            normalize_reg_granted_access(0x0200_0000, true),
            REG_KEY_READ
        );
        assert_eq!(
            normalize_reg_granted_access(0x8000_0000 | 0x4000_0000, false),
            REG_KEY_READ | REG_KEY_WRITE
        );
        assert_eq!(
            normalize_reg_granted_access(0x1000_0000, true),
            REG_KEY_READ
        );
        assert_eq!(normalize_reg_granted_access(0, false), REG_KEY_ALL_ACCESS);
    }
}
