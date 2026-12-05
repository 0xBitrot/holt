//! Control port message headers, payloads, and framed decoder.

use core::mem::size_of;

use crate::policy::PolicyBlobView;
use crate::types::{
    AbiError, HOLT_ABI_MAGIC, HOLT_ABI_VERSION, MAX_HID_ALLOWLIST_ENTRIES, MAX_MESSAGE_BYTES,
    MAX_UTF16_PATH_UNITS, MessageKind, NetworkMode, TierMode, align4, get_u32, get_u64, put_u32,
    put_u64, validate_nt_path_utf16le,
};

/// Fixed header prefixing every control port message.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MessageHeader {
    pub magic: u32,
    pub version: u32,
    pub kind: u32,
    pub flags: u32,
    pub payload_len: u32,
    pub reserved: u32,
    pub seq_id: u64,
}

impl MessageHeader {
    pub const SIZE: usize = size_of::<Self>();

    pub const fn new(kind: MessageKind, seq_id: u64, payload_len: u32) -> Self {
        Self {
            magic: HOLT_ABI_MAGIC,
            version: HOLT_ABI_VERSION,
            kind: kind as u32,
            flags: 0,
            payload_len,
            reserved: 0,
            seq_id,
        }
    }

    pub fn encode(&self, out: &mut [u8]) -> Result<usize, AbiError> {
        if out.len() < Self::SIZE {
            return Err(AbiError::OutputBufferTooSmall);
        }
        put_u32(out, 0, self.magic);
        put_u32(out, 4, self.version);
        put_u32(out, 8, self.kind);
        put_u32(out, 12, self.flags);
        put_u32(out, 16, self.payload_len);
        put_u32(out, 20, self.reserved);
        put_u64(out, 24, self.seq_id);
        Ok(Self::SIZE)
    }

    pub fn decode(buf: &[u8]) -> Result<Self, AbiError> {
        if buf.len() < Self::SIZE {
            return Err(AbiError::BufferTooShort);
        }
        let magic = get_u32(buf, 0)?;
        if magic != HOLT_ABI_MAGIC {
            return Err(AbiError::InvalidMagic(magic));
        }
        let version = get_u32(buf, 4)?;
        if version != HOLT_ABI_VERSION {
            return Err(AbiError::UnsupportedVersion(version));
        }
        let kind = get_u32(buf, 8)?;
        let _ = MessageKind::from_u32(kind)?;
        let flags = get_u32(buf, 12)?;
        if flags != 0 {
            return Err(AbiError::UnknownFlags(flags));
        }
        let payload_len = get_u32(buf, 16)?;
        let reserved = get_u32(buf, 20)?;
        if reserved != 0 {
            return Err(AbiError::NonZeroReserved);
        }
        let seq_id = get_u64(buf, 24)?;
        Ok(Self {
            magic,
            version,
            kind,
            flags,
            payload_len,
            reserved,
            seq_id,
        })
    }
}

/// Payload header for [`MessageKind::RegisterBox`].
///
/// Followed by `box_root_utf16_len * 2` bytes of UTF-16LE NT path, 0 or 2 zero
/// padding bytes to align to 4 bytes, and `policy_blob_len` bytes of compiled
/// policy trie.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RegisterBoxHeader {
    pub box_id: [u8; 16],
    pub creation_time: u64,
    pub hive_root_handle: u64,
    pub root_pid: u32,
    pub root_tid: u32,
    pub box_root_utf16_len: u32,
    pub policy_blob_len: u32,
    pub flags: u32,
    pub network_mode: u8,
    pub tier_mode: u8,
    pub reserved: [u8; 2],
}

impl RegisterBoxHeader {
    pub const SIZE: usize = size_of::<Self>();

    pub fn encode(&self, out: &mut [u8]) -> Result<usize, AbiError> {
        if out.len() < Self::SIZE {
            return Err(AbiError::OutputBufferTooSmall);
        }
        out[0..16].copy_from_slice(&self.box_id);
        put_u64(out, 16, self.creation_time);
        put_u64(out, 24, self.hive_root_handle);
        put_u32(out, 32, self.root_pid);
        put_u32(out, 36, self.root_tid);
        put_u32(out, 40, self.box_root_utf16_len);
        put_u32(out, 44, self.policy_blob_len);
        put_u32(out, 48, self.flags);
        out[52] = self.network_mode;
        out[53] = self.tier_mode;
        out[54..56].copy_from_slice(&self.reserved);
        Ok(Self::SIZE)
    }

    pub fn decode(buf: &[u8]) -> Result<Self, AbiError> {
        if buf.len() < Self::SIZE {
            return Err(AbiError::BufferTooShort);
        }
        let mut box_id = [0u8; 16];
        box_id.copy_from_slice(&buf[0..16]);
        let creation_time = get_u64(buf, 16)?;
        let hive_root_handle = get_u64(buf, 24)?;
        let root_pid = get_u32(buf, 32)?;
        let root_tid = get_u32(buf, 36)?;
        let box_root_utf16_len = get_u32(buf, 40)?;
        let policy_blob_len = get_u32(buf, 44)?;
        let flags = get_u32(buf, 48)?;
        if flags != 0 {
            return Err(AbiError::UnknownFlags(flags));
        }
        let network_mode = buf[52];
        let _ = NetworkMode::from_u8(network_mode)?;
        let tier_mode = buf[53];
        let _ = TierMode::from_u8(tier_mode)?;
        let reserved = [buf[54], buf[55]];
        if reserved != [0, 0] {
            return Err(AbiError::NonZeroReserved);
        }
        Ok(Self {
            box_id,
            creation_time,
            hive_root_handle,
            root_pid,
            root_tid,
            box_root_utf16_len,
            policy_blob_len,
            flags,
            network_mode,
            tier_mode,
            reserved,
        })
    }
}

/// Payload for [`MessageKind::UnregisterBox`].
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UnregisterBoxPayload {
    pub box_id: [u8; 16],
    pub flags: u32,
    pub reserved: u32,
}

impl UnregisterBoxPayload {
    pub const SIZE: usize = size_of::<Self>();

    pub fn encode(&self, out: &mut [u8]) -> Result<usize, AbiError> {
        if out.len() < Self::SIZE {
            return Err(AbiError::OutputBufferTooSmall);
        }
        out[0..16].copy_from_slice(&self.box_id);
        put_u32(out, 16, self.flags);
        put_u32(out, 20, self.reserved);
        Ok(Self::SIZE)
    }

    pub fn decode(buf: &[u8]) -> Result<Self, AbiError> {
        if buf.len() != Self::SIZE {
            return Err(if buf.len() < Self::SIZE {
                AbiError::BufferTooShort
            } else {
                AbiError::TrailingBytes
            });
        }
        let mut box_id = [0u8; 16];
        box_id.copy_from_slice(&buf[0..16]);
        let flags = get_u32(buf, 16)?;
        if flags != 0 {
            return Err(AbiError::UnknownFlags(flags));
        }
        let reserved = get_u32(buf, 20)?;
        if reserved != 0 {
            return Err(AbiError::NonZeroReserved);
        }
        Ok(Self {
            box_id,
            flags,
            reserved,
        })
    }
}

/// Header for [`MessageKind::UpdateHidAllowlist`].
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HidAllowlistHeader {
    pub box_id: [u8; 16],
    pub entry_count: u32,
    pub reserved: u32,
}

impl HidAllowlistHeader {
    pub const SIZE: usize = size_of::<Self>();

    pub fn encode(&self, out: &mut [u8]) -> Result<usize, AbiError> {
        if out.len() < Self::SIZE {
            return Err(AbiError::OutputBufferTooSmall);
        }
        out[0..16].copy_from_slice(&self.box_id);
        put_u32(out, 16, self.entry_count);
        put_u32(out, 20, self.reserved);
        Ok(Self::SIZE)
    }

    pub fn decode(buf: &[u8]) -> Result<Self, AbiError> {
        if buf.len() < Self::SIZE {
            return Err(AbiError::BufferTooShort);
        }
        let mut box_id = [0u8; 16];
        box_id.copy_from_slice(&buf[0..16]);
        let entry_count = get_u32(buf, 16)?;
        let reserved = get_u32(buf, 20)?;
        if reserved != 0 {
            return Err(AbiError::NonZeroReserved);
        }
        if entry_count > MAX_HID_ALLOWLIST_ENTRIES {
            return Err(AbiError::TooManyEntries);
        }
        Ok(Self {
            box_id,
            entry_count,
            reserved,
        })
    }
}

/// Payload for [`MessageKind::QueryStats`].
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QueryStatsPayload {
    pub box_id: [u8; 16],
    pub flags: u32,
    pub reserved: u32,
}

impl QueryStatsPayload {
    pub const SIZE: usize = size_of::<Self>();

    pub fn encode(&self, out: &mut [u8]) -> Result<usize, AbiError> {
        if out.len() < Self::SIZE {
            return Err(AbiError::OutputBufferTooSmall);
        }
        out[0..16].copy_from_slice(&self.box_id);
        put_u32(out, 16, self.flags);
        put_u32(out, 20, self.reserved);
        Ok(Self::SIZE)
    }

    pub fn decode(buf: &[u8]) -> Result<Self, AbiError> {
        if buf.len() != Self::SIZE {
            return Err(if buf.len() < Self::SIZE {
                AbiError::BufferTooShort
            } else {
                AbiError::TrailingBytes
            });
        }
        let mut box_id = [0u8; 16];
        box_id.copy_from_slice(&buf[0..16]);
        let flags = get_u32(buf, 16)?;
        if flags != 0 {
            return Err(AbiError::UnknownFlags(flags));
        }
        let reserved = get_u32(buf, 20)?;
        if reserved != 0 {
            return Err(AbiError::NonZeroReserved);
        }
        Ok(Self {
            box_id,
            flags,
            reserved,
        })
    }
}

/// Payload for [`MessageKind::ReplyStatus`].
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReplyStatusPayload {
    pub nt_status: i32,
    pub detail_code: u32,
}

impl ReplyStatusPayload {
    pub const SIZE: usize = size_of::<Self>();

    pub fn encode(&self, out: &mut [u8]) -> Result<usize, AbiError> {
        if out.len() < Self::SIZE {
            return Err(AbiError::OutputBufferTooSmall);
        }
        put_u32(out, 0, self.nt_status as u32);
        put_u32(out, 4, self.detail_code);
        Ok(Self::SIZE)
    }

    pub fn decode(buf: &[u8]) -> Result<Self, AbiError> {
        if buf.len() != Self::SIZE {
            return Err(if buf.len() < Self::SIZE {
                AbiError::BufferTooShort
            } else {
                AbiError::TrailingBytes
            });
        }
        Ok(Self {
            nt_status: get_u32(buf, 0)? as i32,
            detail_code: get_u32(buf, 4)?,
        })
    }
}

/// Payload for [`MessageKind::ReplyStats`].
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReplyStatsPayload {
    pub active_processes: u32,
    pub denied_opens: u32,
    pub cow_promotions: u64,
    pub tombstone_count: u64,
    pub blocked_hid_opens: u64,
    pub blocked_net_flows: u64,
}

impl ReplyStatsPayload {
    pub const SIZE: usize = size_of::<Self>();

    pub fn encode(&self, out: &mut [u8]) -> Result<usize, AbiError> {
        if out.len() < Self::SIZE {
            return Err(AbiError::OutputBufferTooSmall);
        }
        put_u32(out, 0, self.active_processes);
        put_u32(out, 4, self.denied_opens);
        put_u64(out, 8, self.cow_promotions);
        put_u64(out, 16, self.tombstone_count);
        put_u64(out, 24, self.blocked_hid_opens);
        put_u64(out, 32, self.blocked_net_flows);
        Ok(Self::SIZE)
    }

    pub fn decode(buf: &[u8]) -> Result<Self, AbiError> {
        if buf.len() != Self::SIZE {
            return Err(if buf.len() < Self::SIZE {
                AbiError::BufferTooShort
            } else {
                AbiError::TrailingBytes
            });
        }
        Ok(Self {
            active_processes: get_u32(buf, 0)?,
            denied_opens: get_u32(buf, 4)?,
            cow_promotions: get_u64(buf, 8)?,
            tombstone_count: get_u64(buf, 16)?,
            blocked_hid_opens: get_u64(buf, 24)?,
            blocked_net_flows: get_u64(buf, 32)?,
        })
    }
}

/// Zero-copy view of a validated [`MessageKind::RegisterBox`] payload.
#[derive(Debug, Clone, Copy)]
pub struct RegisterBoxView<'a> {
    pub header: RegisterBoxHeader,
    pub box_root_utf16le: &'a [u8],
    pub policy_blob: PolicyBlobView<'a>,
}

/// Iterator over validated UTF-16LE NT device paths inside a [`HidAllowlistView`].
#[derive(Debug, Clone, Copy)]
pub struct HidAllowlistIter<'a> {
    rest: &'a [u8],
    remaining: u32,
}

impl<'a> Iterator for HidAllowlistIter<'a> {
    type Item = &'a [u8];

    fn next(&mut self) -> Option<Self::Item> {
        if self.remaining == 0 {
            return None;
        }
        let units = get_u32(self.rest, 0).ok()? as usize;
        let byte_len = units.checked_mul(2)?;
        let padded = align4(byte_len)?;
        let entry = self.rest.get(4..4 + byte_len)?;
        self.rest = self.rest.get(4 + padded..)?;
        self.remaining -= 1;
        Some(entry)
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        let rem = self.remaining as usize;
        (rem, Some(rem))
    }
}

/// Zero-copy view of a validated [`MessageKind::UpdateHidAllowlist`] payload.
#[derive(Debug, Clone, Copy)]
pub struct HidAllowlistView<'a> {
    pub header: HidAllowlistHeader,
    entries_bytes: &'a [u8],
}

impl<'a> HidAllowlistView<'a> {
    pub fn entries(&self) -> HidAllowlistIter<'a> {
        HidAllowlistIter {
            rest: self.entries_bytes,
            remaining: self.header.entry_count,
        }
    }
}

/// Decoded control message envelope and validated payload.
#[derive(Debug, Clone, Copy)]
pub enum DecodedMessage<'a> {
    Ping {
        header: MessageHeader,
    },
    RegisterBox {
        header: MessageHeader,
        payload: RegisterBoxView<'a>,
    },
    UnregisterBox {
        header: MessageHeader,
        payload: UnregisterBoxPayload,
    },
    UpdateHidAllowlist {
        header: MessageHeader,
        payload: HidAllowlistView<'a>,
    },
    QueryStats {
        header: MessageHeader,
        payload: QueryStatsPayload,
    },
    ReplyStatus {
        header: MessageHeader,
        payload: ReplyStatusPayload,
    },
    ReplyStats {
        header: MessageHeader,
        payload: ReplyStatsPayload,
    },
}

/// Decodes and validates a complete framed control message from `buf`.
pub fn decode_message(buf: &[u8]) -> Result<DecodedMessage<'_>, AbiError> {
    if buf.len() > MAX_MESSAGE_BYTES {
        return Err(AbiError::BufferTooLarge);
    }
    let header = MessageHeader::decode(buf)?;
    let expected_len = MessageHeader::SIZE
        .checked_add(header.payload_len as usize)
        .ok_or(AbiError::ArithmeticOverflow)?;
    if buf.len() != expected_len {
        return Err(AbiError::PayloadLengthMismatch);
    }
    let payload_bytes = &buf[MessageHeader::SIZE..];
    let kind = MessageKind::from_u32(header.kind)?;

    match kind {
        MessageKind::Ping => {
            if !payload_bytes.is_empty() {
                return Err(AbiError::TrailingBytes);
            }
            Ok(DecodedMessage::Ping { header })
        }
        MessageKind::RegisterBox => decode_register_box(header, payload_bytes),
        MessageKind::UnregisterBox => Ok(DecodedMessage::UnregisterBox {
            header,
            payload: UnregisterBoxPayload::decode(payload_bytes)?,
        }),
        MessageKind::UpdateHidAllowlist => decode_hid_allowlist(header, payload_bytes),
        MessageKind::QueryStats => Ok(DecodedMessage::QueryStats {
            header,
            payload: QueryStatsPayload::decode(payload_bytes)?,
        }),
        MessageKind::ReplyStatus => Ok(DecodedMessage::ReplyStatus {
            header,
            payload: ReplyStatusPayload::decode(payload_bytes)?,
        }),
        MessageKind::ReplyStats => Ok(DecodedMessage::ReplyStats {
            header,
            payload: ReplyStatsPayload::decode(payload_bytes)?,
        }),
    }
}

fn decode_register_box<'a>(
    header: MessageHeader,
    payload_bytes: &'a [u8],
) -> Result<DecodedMessage<'a>, AbiError> {
    let reg_hdr = RegisterBoxHeader::decode(payload_bytes)?;
    if reg_hdr.box_root_utf16_len == 0 || reg_hdr.box_root_utf16_len > MAX_UTF16_PATH_UNITS {
        return Err(AbiError::InvalidPathLength);
    }
    let root_bytes_len = (reg_hdr.box_root_utf16_len as usize)
        .checked_mul(2)
        .ok_or(AbiError::ArithmeticOverflow)?;
    let root_padded_len = align4(root_bytes_len).ok_or(AbiError::ArithmeticOverflow)?;
    let root_start = RegisterBoxHeader::SIZE;
    let root_end = root_start
        .checked_add(root_bytes_len)
        .ok_or(AbiError::ArithmeticOverflow)?;
    let policy_start = root_start
        .checked_add(root_padded_len)
        .ok_or(AbiError::ArithmeticOverflow)?;
    let policy_end = policy_start
        .checked_add(reg_hdr.policy_blob_len as usize)
        .ok_or(AbiError::ArithmeticOverflow)?;

    if payload_bytes.len() < policy_end {
        return Err(AbiError::BufferTooShort);
    }
    if payload_bytes.len() > policy_end {
        return Err(AbiError::TrailingBytes);
    }

    let box_root_utf16le = &payload_bytes[root_start..root_end];
    validate_nt_path_utf16le(box_root_utf16le)?;
    for &pad in &payload_bytes[root_end..policy_start] {
        if pad != 0 {
            return Err(AbiError::NonZeroPadding);
        }
    }
    let policy_blob = PolicyBlobView::parse(&payload_bytes[policy_start..policy_end])?;
    Ok(DecodedMessage::RegisterBox {
        header,
        payload: RegisterBoxView {
            header: reg_hdr,
            box_root_utf16le,
            policy_blob,
        },
    })
}

fn decode_hid_allowlist<'a>(
    header: MessageHeader,
    payload_bytes: &'a [u8],
) -> Result<DecodedMessage<'a>, AbiError> {
    let hid_hdr = HidAllowlistHeader::decode(payload_bytes)?;
    let entries_bytes = &payload_bytes[HidAllowlistHeader::SIZE..];
    let mut cursor = 0usize;
    for _ in 0..hid_hdr.entry_count {
        let units = get_u32(entries_bytes, cursor)?;
        if units == 0 || units > MAX_UTF16_PATH_UNITS {
            return Err(AbiError::InvalidPathLength);
        }
        let byte_len = (units as usize)
            .checked_mul(2)
            .ok_or(AbiError::ArithmeticOverflow)?;
        let padded_len = align4(byte_len).ok_or(AbiError::ArithmeticOverflow)?;
        let entry_start = cursor.checked_add(4).ok_or(AbiError::ArithmeticOverflow)?;
        let entry_end = entry_start
            .checked_add(byte_len)
            .ok_or(AbiError::ArithmeticOverflow)?;
        let next_cursor = entry_start
            .checked_add(padded_len)
            .ok_or(AbiError::ArithmeticOverflow)?;
        if next_cursor > entries_bytes.len() {
            return Err(AbiError::BufferTooShort);
        }
        validate_nt_path_utf16le(&entries_bytes[entry_start..entry_end])?;
        for &pad in &entries_bytes[entry_end..next_cursor] {
            if pad != 0 {
                return Err(AbiError::NonZeroPadding);
            }
        }
        cursor = next_cursor;
    }
    if cursor != entries_bytes.len() {
        return Err(AbiError::TrailingBytes);
    }
    Ok(DecodedMessage::UpdateHidAllowlist {
        header,
        payload: HidAllowlistView {
            header: hid_hdr,
            entries_bytes,
        },
    })
}
