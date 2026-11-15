//! Shared ABI constants, discriminants, error types, and byte-slice helpers.

use core::cmp::Ordering;

/// Four-byte control message magic (`"HOLT"` in little-endian).
pub const HOLT_ABI_MAGIC: u32 = u32::from_le_bytes(*b"HOLT");
/// Current control protocol version.
pub const HOLT_ABI_VERSION: u32 = 1;

/// Four-byte compiled mount policy magic (`"HOLP"` in little-endian).
pub const HOLT_POLICY_MAGIC: u32 = u32::from_le_bytes(*b"HOLP");
/// Current compiled mount policy binary format version.
pub const HOLT_POLICY_VERSION: u32 = 1;

/// Maximum accepted wire message length in bytes (4 MiB).
pub const MAX_MESSAGE_BYTES: usize = 4 * 1024 * 1024;
/// Maximum number of trie nodes permitted in a compiled mount policy blob.
pub const MAX_POLICY_NODES: u32 = 65_536;
/// Maximum number of UTF-16 code units in a policy segment pool (1 MiB).
pub const MAX_POLICY_SEGMENTS_U16: u32 = 512 * 1024;
/// Maximum number of path entries in a single HID allowlist update message.
pub const MAX_HID_ALLOWLIST_ENTRIES: u32 = 256;
/// Maximum length of a single UTF-16 NT path in code units.
pub const MAX_UTF16_PATH_UNITS: u32 = 4096;

/// Sentinel stored in [`crate::PolicyNode::mode`] when a node inherits its parent's mode.
pub const NODE_MODE_INHERIT: u8 = 0xFF;

/// Policy node flag requiring non-symlink / reparse-point rejection on open.
pub const POLICY_NODE_FLAG_NO_SYMLINK: u32 = 1 << 0;
/// Policy node flag marking an explicit mount boundary root.
pub const POLICY_NODE_FLAG_MOUNT_ROOT: u32 = 1 << 1;
/// Mask of all recognized [`crate::PolicyNode::flags`] bits.
pub const POLICY_NODE_FLAGS_MASK: u32 = POLICY_NODE_FLAG_NO_SYMLINK | POLICY_NODE_FLAG_MOUNT_ROOT;

/// Filesystem enforcement mode attached to a mount policy node.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum MountMode {
    Deny = 0,
    ReadOnly = 1,
    OverlayCoW = 2,
    DirectRw = 3,
}

impl MountMode {
    pub const fn from_u8(raw: u8) -> Result<Self, AbiError> {
        match raw {
            0 => Ok(Self::Deny),
            1 => Ok(Self::ReadOnly),
            2 => Ok(Self::OverlayCoW),
            3 => Ok(Self::DirectRw),
            _ => Err(AbiError::InvalidMountMode(raw)),
        }
    }
}

/// Network enforcement policy for a sandbox.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum NetworkMode {
    Offline = 0,
    WanOnly = 1,
    Tunnel = 2,
}

impl NetworkMode {
    pub const fn from_u8(raw: u8) -> Result<Self, AbiError> {
        match raw {
            0 => Ok(Self::Offline),
            1 => Ok(Self::WanOnly),
            2 => Ok(Self::Tunnel),
            _ => Err(AbiError::InvalidNetworkMode(raw)),
        }
    }
}

/// Isolation tier selected for a sandbox.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TierMode {
    Native = 0,
    SecureDesktop = 1,
    MicroVm = 2,
}

impl TierMode {
    pub const fn from_u8(raw: u8) -> Result<Self, AbiError> {
        match raw {
            0 => Ok(Self::Native),
            1 => Ok(Self::SecureDesktop),
            2 => Ok(Self::MicroVm),
            _ => Err(AbiError::InvalidTierMode(raw)),
        }
    }
}

/// Control message discriminant carried in [`crate::MessageHeader::kind`].
#[repr(u32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum MessageKind {
    Ping = 1,
    RegisterBox = 2,
    UnregisterBox = 3,
    UpdateHidAllowlist = 4,
    QueryStats = 5,
    ReplyStatus = 0x8000_0001,
    ReplyStats = 0x8000_0002,
}

impl MessageKind {
    pub const fn from_u32(raw: u32) -> Result<Self, AbiError> {
        match raw {
            1 => Ok(Self::Ping),
            2 => Ok(Self::RegisterBox),
            3 => Ok(Self::UnregisterBox),
            4 => Ok(Self::UpdateHidAllowlist),
            5 => Ok(Self::QueryStats),
            0x8000_0001 => Ok(Self::ReplyStatus),
            0x8000_0002 => Ok(Self::ReplyStats),
            _ => Err(AbiError::InvalidMessageKind(raw)),
        }
    }
}

/// Errors returned while decoding or validating ABI wire buffers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AbiError {
    BufferTooShort,
    BufferTooLarge,
    TrailingBytes,
    InvalidMagic(u32),
    UnsupportedVersion(u32),
    InvalidMessageKind(u32),
    InvalidMountMode(u8),
    InvalidNetworkMode(u8),
    InvalidTierMode(u8),
    NonZeroReserved,
    UnknownFlags(u32),
    PayloadLengthMismatch,
    ArithmeticOverflow,
    InvalidPathLength,
    InvalidPathCharacter(u16),
    NonZeroPadding,
    TooManyEntries,
    InvalidPolicyNodeCount,
    InvalidPolicyEdgeCount,
    InvalidPolicyEdgeRange,
    InvalidPolicySegment,
    UnsortedPolicyEdges,
    InvalidPolicyTopology,
    OutputBufferTooSmall,
}

/// Rounds `len` up to the next 4-byte boundary.
pub const fn align4(len: usize) -> Option<usize> {
    match len.checked_add(3) {
        Some(v) => Some(v & !3usize),
        None => None,
    }
}

/// Reads a UTF-16LE code unit from `bytes` at `unit_index`.
pub fn read_utf16le_unit(bytes: &[u8], unit_index: usize) -> Option<u16> {
    let off = unit_index.checked_mul(2)?;
    let pair = bytes.get(off..off + 2)?;
    Some(u16::from_le_bytes([pair[0], pair[1]]))
}

pub(crate) fn validate_nt_path_utf16le(bytes: &[u8]) -> Result<(), AbiError> {
    if bytes.is_empty() || (bytes.len() & 1) != 0 {
        return Err(AbiError::InvalidPathLength);
    }
    for &chunk in bytes.as_chunks::<2>().0 {
        let cu = u16::from_le_bytes(chunk);
        if cu == 0 {
            return Err(AbiError::InvalidPathCharacter(cu));
        }
    }
    Ok(())
}

pub(crate) fn validate_segment_utf16le(bytes: &[u8]) -> Result<(), AbiError> {
    if bytes.is_empty() || (bytes.len() & 1) != 0 {
        return Err(AbiError::InvalidPolicySegment);
    }
    for &chunk in bytes.as_chunks::<2>().0 {
        let cu = u16::from_le_bytes(chunk);
        if matches!(cu, 0x0000 | 0x002F | 0x003A | 0x005C) {
            return Err(AbiError::InvalidPathCharacter(cu));
        }
    }
    Ok(())
}

pub(crate) fn compare_utf16le(a: &[u8], b: &[u8]) -> Ordering {
    let mut ai = a.as_chunks::<2>().0.iter();
    let mut bi = b.as_chunks::<2>().0.iter();
    loop {
        match (ai.next(), bi.next()) {
            (Some(&ac), Some(&bc)) => {
                let au = u16::from_le_bytes(ac);
                let bu = u16::from_le_bytes(bc);
                match au.cmp(&bu) {
                    Ordering::Equal => continue,
                    ord => return ord,
                }
            }
            (Some(_), None) => return Ordering::Greater,
            (None, Some(_)) => return Ordering::Less,
            (None, None) => return Ordering::Equal,
        }
    }
}

pub(crate) fn compare_utf16le_with_slice(a_le: &[u8], b: &[u16]) -> Ordering {
    let mut ai = a_le.as_chunks::<2>().0.iter();
    let mut bi = b.iter().copied();
    loop {
        match (ai.next(), bi.next()) {
            (Some(&ac), Some(bu)) => {
                let au = u16::from_le_bytes(ac);
                match au.cmp(&bu) {
                    Ordering::Equal => continue,
                    ord => return ord,
                }
            }
            (Some(_), None) => return Ordering::Greater,
            (None, Some(_)) => return Ordering::Less,
            (None, None) => return Ordering::Equal,
        }
    }
}

pub(crate) fn get_u32(buf: &[u8], offset: usize) -> Result<u32, AbiError> {
    let end = offset.checked_add(4).ok_or(AbiError::ArithmeticOverflow)?;
    let slice = buf.get(offset..end).ok_or(AbiError::BufferTooShort)?;
    Ok(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

pub(crate) fn get_u64(buf: &[u8], offset: usize) -> Result<u64, AbiError> {
    let end = offset.checked_add(8).ok_or(AbiError::ArithmeticOverflow)?;
    let slice = buf.get(offset..end).ok_or(AbiError::BufferTooShort)?;
    Ok(u64::from_le_bytes([
        slice[0], slice[1], slice[2], slice[3], slice[4], slice[5], slice[6], slice[7],
    ]))
}

pub(crate) fn put_u32(out: &mut [u8], offset: usize, val: u32) {
    out[offset..offset + 4].copy_from_slice(&val.to_le_bytes());
}

pub(crate) fn put_u64(out: &mut [u8], offset: usize, val: u64) {
    out[offset..offset + 8].copy_from_slice(&val.to_le_bytes());
}
