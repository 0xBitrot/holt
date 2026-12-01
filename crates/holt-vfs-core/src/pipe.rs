//! Named Pipe (`\Device\NamedPipe\*`) firewall and per-box namespace rewriter.
//!
//! Blocks sandboxed processes from opening host credential agents, browser/chat
//! IPC pipes, container daemon pipes, Windows administrative RPC pipes, and
//! Holt's own control broker pipe, while isolating application-private pipes
//! into per-sandbox namespaces (`\Device\NamedPipe\holt.<box_id>.<name>`).

use alloc::vec::Vec;

use crate::path::CanonicalNtPath;
use crate::upcase::nt_upcase_unit;

const NAMEDPIPE_UPPER: [u16; 9] = [
    b'N' as u16,
    b'A' as u16,
    b'M' as u16,
    b'E' as u16,
    b'D' as u16,
    b'P' as u16,
    b'I' as u16,
    b'P' as u16,
    b'E' as u16,
];

const NPFS_DEVICE_PREFIX: &[u8] = br"\Device\NamedPipe\";
const MSFS_DEVICE_PREFIX: &[u8] = br"\Device\Mailslot\";
const MAILSLOT_PREFIX_UPPER: &[u8] = br"\DEVICE\MAILSLOT";
const HEX_UPPER: &[u8; 16] = b"0123456789ABCDEF";

/// Exact uppercase pipe names blocked unconditionally for sandboxed callers.
const BLOCKED_EXACT_ASCII: &[&[u8]] = &[
    b"HOLT-BROKER",
    b"OPENSSH-SSH-AGENT",
    b"SRVSVC",
    b"SAMR",
    b"LSARPC",
    b"WINREG",
    b"SVCCTL",
    b"ATSVC",
    b"NETLOGON",
    b"WKSSVC",
    b"EVENTLOG",
    b"NTSVCS",
    b"EPMAPPER",
];

/// Uppercase pipe name prefixes blocked unconditionally for sandboxed callers.
const BLOCKED_PREFIX_ASCII: &[&[u8]] = &[
    b"HOLT-BROKER",
    b"DISCORD-IPC-",
    b"1PASSWORD",
    b"BITWARDEN",
    b"KEEPASS",
    b"PAGEANT",
    b"GPG-AGENT",
    b"DOCKER_ENGINE",
    b"PODMAN",
    b"MOJO.",
    b"CHROME.",
    b"MSEDGE.",
    b"BRAVE.",
    b"CRASHPAD_",
];

/// Decision returned by [`classify_named_pipe`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PipeDecision {
    NotANamedPipe,
    Allow,
    DenyHostAgent,
}

/// Enforcement action returned by [`classify_named_pipe_for_box`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PipeAction {
    NotANamedPipe,
    /// Pipe is already namespaced to the calling box; allow without reparse.
    PassThrough,
    /// Pipe targets a host agent, admin RPC endpoint, root enum, or another box's namespace.
    DenyHostAgent,
    /// Reparse the open/create to this per-box `\Device\NamedPipe\HOLT.<box_hex>.<name>` UTF-16 path.
    Reparse(Vec<u16>),
}

/// Evaluates a canonical NT path targeting `\Device\NamedPipe\*`.
pub fn classify_named_pipe(path: &CanonicalNtPath) -> PipeDecision {
    if path.device_name() != NAMEDPIPE_UPPER {
        return PipeDecision::NotANamedPipe;
    }
    let Some(pipe_seg) = path.relative_segments().first() else {
        // Opening `\Device\NamedPipe` root itself (directory enumeration of host pipes).
        return PipeDecision::DenyHostAgent;
    };

    for exact in BLOCKED_EXACT_ASCII {
        if eq_ascii_u16(pipe_seg, exact) {
            return PipeDecision::DenyHostAgent;
        }
    }
    for prefix in BLOCKED_PREFIX_ASCII {
        if starts_with_ascii_u16(pipe_seg, prefix) {
            return PipeDecision::DenyHostAgent;
        }
    }

    PipeDecision::Allow
}

/// Evaluates a `\Device\NamedPipe\*` path in the context of `box_id`, blocking
/// host agents and cross-box spoofing while reparsing allowed application pipes
/// into `\Device\NamedPipe\HOLT.<box_hex>.<relative_path>`.
pub fn classify_named_pipe_for_box(path: &CanonicalNtPath, box_id: &[u8; 16]) -> PipeAction {
    match classify_named_pipe(path) {
        PipeDecision::NotANamedPipe => return PipeAction::NotANamedPipe,
        PipeDecision::DenyHostAgent => return PipeAction::DenyHostAgent,
        PipeDecision::Allow => {}
    }

    let rel = path.relative_segments();
    let Some(first_seg) = rel.first() else {
        return PipeAction::DenyHostAgent;
    };

    let own_prefix = box_pipe_prefix_ascii(box_id);
    if starts_with_ascii_u16(first_seg, b"HOLT.") {
        // Only permit already-namespaced opens matching the caller's own box ID
        // with a non-empty pipe suffix. Cross-box `HOLT.<other>.*` opens fail closed.
        if first_seg.len() > own_prefix.len() && starts_with_ascii_u16(first_seg, &own_prefix) {
            return PipeAction::PassThrough;
        }
        return PipeAction::DenyHostAgent;
    }

    // Build `\Device\NamedPipe\HOLT.<32-hex>.<seg0>\<seg1>...`.
    let rel_units: usize = rel.iter().map(|s| s.len()).sum::<usize>() + rel.len().saturating_sub(1);
    let total_units = NPFS_DEVICE_PREFIX.len() + own_prefix.len() + rel_units;
    let mut out = Vec::new();
    if out.try_reserve_exact(total_units).is_err() {
        return PipeAction::DenyHostAgent;
    }
    for &b in NPFS_DEVICE_PREFIX {
        out.push(b as u16);
    }
    for &b in &own_prefix {
        out.push(b as u16);
    }
    for (idx, seg) in rel.iter().enumerate() {
        if idx > 0 {
            out.push(b'\\' as u16);
        }
        out.extend_from_slice(seg);
    }
    PipeAction::Reparse(out)
}

/// Evaluates a canonical uppercase `\Device\Mailslot\*` path in the context of
/// `box_id`, blocking root enumeration and cross-box mailslot access while
/// reparsing allowed intra-box mailslots to `\Device\Mailslot\HOLT.<box_hex>.<name>`.
pub fn classify_mailslot_path(canonical_upper: &[u16], box_id: [u8; 16]) -> PipeAction {
    let prefix_len = MAILSLOT_PREFIX_UPPER.len();
    if canonical_upper.len() < prefix_len
        || !starts_with_ascii_u16_folded(canonical_upper, MAILSLOT_PREFIX_UPPER)
    {
        return PipeAction::NotANamedPipe;
    }
    if canonical_upper.len() == prefix_len {
        return PipeAction::DenyHostAgent;
    }
    if canonical_upper[prefix_len] != b'\\' as u16 {
        return PipeAction::NotANamedPipe;
    }

    let mut rest = &canonical_upper[prefix_len + 1..];
    while let Some(&first) = rest.first()
        && first == b'\\' as u16
    {
        rest = &rest[1..];
    }
    if rest.is_empty() {
        return PipeAction::DenyHostAgent;
    }

    let first_seg = match rest.iter().position(|&c| c == b'\\' as u16) {
        Some(pos) => &rest[..pos],
        None => rest,
    };
    let own_prefix = box_pipe_prefix_ascii(&box_id);
    if starts_with_ascii_u16_folded(first_seg, b"HOLT.") {
        if first_seg.len() > own_prefix.len()
            && starts_with_ascii_u16_folded(first_seg, &own_prefix)
        {
            return PipeAction::PassThrough;
        }
        return PipeAction::DenyHostAgent;
    }

    let total_units = MSFS_DEVICE_PREFIX.len() + own_prefix.len() + rest.len();
    let mut out = Vec::new();
    if out.try_reserve_exact(total_units).is_err() {
        return PipeAction::DenyHostAgent;
    }
    for &b in MSFS_DEVICE_PREFIX {
        out.push(b as u16);
    }
    for &b in &own_prefix {
        out.push(b as u16);
    }
    out.extend_from_slice(rest);
    PipeAction::Reparse(out)
}

/// Formats `HOLT.<32-UPPER-HEX>.` (38 ASCII bytes).
fn box_pipe_prefix_ascii(box_id: &[u8; 16]) -> [u8; 38] {
    let mut out = [0u8; 38];
    out[0..5].copy_from_slice(b"HOLT.");
    let mut off = 5;
    for &b in box_id {
        out[off] = HEX_UPPER[(b >> 4) as usize];
        out[off + 1] = HEX_UPPER[(b & 0x0F) as usize];
        off += 2;
    }
    out[37] = b'.';
    out
}

fn eq_ascii_u16(units: &[u16], ascii: &[u8]) -> bool {
    units.len() == ascii.len()
        && units
            .iter()
            .zip(ascii.iter())
            .all(|(&cu, &b)| cu == b as u16)
}

fn starts_with_ascii_u16(units: &[u16], ascii: &[u8]) -> bool {
    units.len() >= ascii.len()
        && units
            .iter()
            .zip(ascii.iter())
            .all(|(&cu, &b)| cu == b as u16)
}

fn starts_with_ascii_u16_folded(units: &[u16], ascii: &[u8]) -> bool {
    units.len() >= ascii.len()
        && units
            .iter()
            .zip(ascii.iter())
            .all(|(&cu, &b)| nt_upcase_unit(cu) == b as u16)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blocks_host_agents_broker_and_root_enum() {
        let blocked = [
            r"\Device\NamedPipe",
            r"\Device\NamedPipe\openssh-ssh-agent",
            r"\Device\NamedPipe\OpenSSH-SSH-Agent:ads",
            r"\Device\NamedPipe\discord-ipc-0",
            r"\Device\NamedPipe\holt-broker",
            r"\Device\NamedPipe\docker_engine",
            r"\Device\NamedPipe\mojo.1234.5678.abc",
            r"\Device\NamedPipe\1Password-BrowserSupport",
            r"\Device\NamedPipe\lsarpc",
        ];
        for raw in blocked {
            let p = CanonicalNtPath::parse_str(raw).unwrap();
            assert_eq!(
                classify_named_pipe(&p),
                PipeDecision::DenyHostAgent,
                "expected deny for {raw}"
            );
        }
    }

    #[test]
    fn allows_app_private_pipe_and_ignores_ntfs_paths() {
        let app_pipe = CanonicalNtPath::parse_str(r"\Device\NamedPipe\mygame-audio").unwrap();
        assert_eq!(classify_named_pipe(&app_pipe), PipeDecision::Allow);

        let fs_path = CanonicalNtPath::parse_str(r"\Device\HarddiskVolume3\Windows").unwrap();
        assert_eq!(classify_named_pipe(&fs_path), PipeDecision::NotANamedPipe);
    }

    #[test]
    fn namespaces_app_pipes_idempotently_and_blocks_cross_box_spoofing() {
        let box_a = [0xAAu8; 16];
        let box_b = [0xBBu8; 16];

        let raw = CanonicalNtPath::parse_str(r"\Device\NamedPipe\mygame-ipc\chan1").unwrap();
        let PipeAction::Reparse(reparsed) = classify_named_pipe_for_box(&raw, &box_a) else {
            panic!("expected reparse for app pipe");
        };
        let reparsed_path = CanonicalNtPath::parse_utf16(&reparsed).unwrap();

        // Re-entering PreCreate with the reparsed path for Box A passes straight through.
        assert_eq!(
            classify_named_pipe_for_box(&reparsed_path, &box_a),
            PipeAction::PassThrough
        );

        // Box B attempting to open Box A's namespaced pipe is denied.
        assert_eq!(
            classify_named_pipe_for_box(&reparsed_path, &box_b),
            PipeAction::DenyHostAgent
        );

        // Malformed or empty `HOLT.<own_box>.` prefix is also denied.
        let empty_suffix =
            CanonicalNtPath::parse_str(r"\Device\NamedPipe\holt.aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.")
                .unwrap();
        assert_eq!(
            classify_named_pipe_for_box(&empty_suffix, &box_a),
            PipeAction::DenyHostAgent
        );
    }

    #[test]
    fn isolates_mailslots_and_blocks_root_or_cross_box() {
        let box_a = [0xAAu8; 16];
        let box_b = [0xBBu8; 16];
        let u16s = |s: &str| -> Vec<u16> { s.encode_utf16().collect() };

        assert_eq!(
            classify_mailslot_path(&u16s(r"\DEVICE\NAMEDPIPE\FOO"), box_a),
            PipeAction::NotANamedPipe
        );
        assert_eq!(
            classify_mailslot_path(&u16s(r"\DEVICE\MAILSLOT2\FOO"), box_a),
            PipeAction::NotANamedPipe
        );
        assert_eq!(
            classify_mailslot_path(&u16s(r"\DEVICE\MAILSLOT"), box_a),
            PipeAction::DenyHostAgent
        );

        let PipeAction::Reparse(reparsed) =
            classify_mailslot_path(&u16s(r"\DEVICE\MAILSLOT\NET\NETLOGON"), box_a)
        else {
            panic!("expected reparse for app mailslot");
        };
        assert_eq!(
            classify_mailslot_path(&reparsed, box_a),
            PipeAction::PassThrough
        );
        assert_eq!(
            classify_mailslot_path(&reparsed, box_b),
            PipeAction::DenyHostAgent
        );
        assert_eq!(
            classify_mailslot_path(
                &u16s(r"\DEVICE\MAILSLOT\HOLT.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA."),
                box_a
            ),
            PipeAction::DenyHostAgent
        );
    }
}
