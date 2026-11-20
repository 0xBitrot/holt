//! Named Pipe (`\Device\NamedPipe\*`) firewall classifier.
//!
//! Blocks sandboxed processes from opening host credential agents, browser/chat
//! IPC pipes, container daemon pipes, Windows administrative RPC pipes, and
//! Holt's own control broker pipe.

use crate::path::CanonicalNtPath;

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
}
