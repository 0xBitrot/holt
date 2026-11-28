//! Length-prefixed JSON RPC messages exchanged between `holt-cli` and `holt-svc`
//! over `\\.\pipe\holt-broker`.

use std::io::{self, Read, Write};

use serde::{Deserialize, Serialize};

/// Named pipe path hosted by `holt-svc` (blocked for sandboxed processes by `holt.sys`).
pub const BROKER_PIPE_NAME: &str = r"\\.\pipe\holt-broker";

/// Maximum broker RPC frame size (1 MiB).
pub const MAX_RPC_FRAME_BYTES: usize = 1024 * 1024;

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
    pub active: bool,
    pub fs_file_count: u64,
    pub fs_total_bytes: u64,
    pub has_reg_hive: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DiffFsEntry {
    pub logical_path: String,
    pub size_bytes: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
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
    Diff {
        box_id_hex: String,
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
    Diff {
        box_id_hex: String,
        fs_entries: Vec<DiffFsEntry>,
        reg_entries: Vec<DiffRegEntry>,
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

pub fn write_frame<W: Write, T: Serialize>(w: &mut W, msg: &T) -> io::Result<()> {
    let payload = serde_json::to_vec(msg)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
    if payload.len() > MAX_RPC_FRAME_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "RPC payload exceeds maximum frame size",
        ));
    }
    let len = payload.len() as u32;
    w.write_all(&len.to_le_bytes())?;
    w.write_all(&payload)?;
    w.flush()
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
}
