//! `FltMgr` control port client talking to `holt.sys` (`\HoltControlPort`).

use std::ffi::c_void;
use std::ptr::{null, null_mut};
use std::sync::atomic::{AtomicU64, Ordering};

use holt_abi::{
    DecodedMessage, HidAllowlistHeader, MessageHeader, MessageKind, NetworkMode, QueryStatsPayload,
    RegisterBoxHeader, ReplyStatsPayload, TierMode, UnregisterBoxPayload, align4, decode_message,
};
use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
use windows_sys::Win32::Storage::InstallableFileSystems::{
    FilterConnectCommunicationPort, FilterSendMessage,
};

const CONTROL_PORT_NAME: &str = r"\HoltControlPort";

pub struct DriverPort {
    handle: HANDLE,
    seq: AtomicU64,
}

// SAFETY: `HANDLE` for a `FltMgr` client communication port is safe to send
// across threads and invoke `FilterSendMessage` concurrently on.
unsafe impl Send for DriverPort {}
// SAFETY: `FilterSendMessage` is thread-safe per Windows FltMgr documentation.
unsafe impl Sync for DriverPort {}

impl DriverPort {
    /// Connects to `holt.sys`'s `SYSTEM`-only `\HoltControlPort`.
    pub fn connect() -> Result<Self, String> {
        let wide = to_wide_nul(CONTROL_PORT_NAME);
        let mut handle: HANDLE = null_mut();
        // SAFETY: Valid NUL-terminated UTF-16 port name and stack output handle.
        let hr = unsafe {
            FilterConnectCommunicationPort(wide.as_ptr(), 0, null(), 0, null(), &mut handle)
        };
        if hr < 0 || handle.is_null() {
            return Err(format!(
                "FilterConnectCommunicationPort({CONTROL_PORT_NAME}) failed: HRESULT 0x{:08X}",
                hr as u32
            ));
        }
        Ok(Self {
            handle,
            seq: AtomicU64::new(1),
        })
    }

    fn next_seq(&self) -> u64 {
        self.seq.fetch_add(1, Ordering::Relaxed)
    }

    fn send_raw(&self, req: &[u8], max_reply: usize) -> Result<Vec<u8>, String> {
        let mut reply = vec![0u8; max_reply];
        let mut returned: u32 = 0;
        // SAFETY: `self.handle` is an open FltMgr port handle and `req`/`reply`
        // buffers are valid for their exact lengths during the synchronous call.
        let hr = unsafe {
            FilterSendMessage(
                self.handle,
                req.as_ptr().cast::<c_void>(),
                req.len() as u32,
                reply.as_mut_ptr().cast::<c_void>(),
                reply.len() as u32,
                &mut returned,
            )
        };
        if hr < 0 {
            return Err(format!(
                "FilterSendMessage failed: HRESULT 0x{:08X}",
                hr as u32
            ));
        }
        reply.truncate(returned as usize);
        Ok(reply)
    }

    pub fn ping(&self) -> Result<u32, String> {
        let mut buf = [0u8; MessageHeader::SIZE];
        MessageHeader::new(MessageKind::Ping, self.next_seq(), 0)
            .encode(&mut buf)
            .map_err(|e| format!("encode ping failed: {e:?}"))?;
        let reply = self.send_raw(&buf, 128)?;
        match decode_message(&reply).map_err(|e| format!("decode ping reply failed: {e:?}"))? {
            DecodedMessage::ReplyStatus { payload, .. } => {
                if payload.nt_status < 0 {
                    return Err(format!(
                        "driver ping returned NTSTATUS 0x{:08X}",
                        payload.nt_status as u32
                    ));
                }
                Ok(payload.detail_code)
            }
            other => Err(format!("unexpected ping reply: {other:?}")),
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn register_box(
        &self,
        box_id: [u8; 16],
        root_pid: u32,
        root_tid: u32,
        creation_time: u64,
        network_mode: NetworkMode,
        tier_mode: TierMode,
        box_root_nt: &str,
        policy_blob: &[u8],
    ) -> Result<(), String> {
        let root_u16: Vec<u16> = box_root_nt.encode_utf16().collect();
        let root_bytes_len = root_u16.len() * 2;
        let root_padded = align4(root_bytes_len).ok_or("box root path overflow")?;
        let payload_len = RegisterBoxHeader::SIZE + root_padded + policy_blob.len();

        let mut buf = vec![0u8; MessageHeader::SIZE + payload_len];
        MessageHeader::new(
            MessageKind::RegisterBox,
            self.next_seq(),
            payload_len as u32,
        )
        .encode(&mut buf[..MessageHeader::SIZE])
        .map_err(|e| format!("encode header failed: {e:?}"))?;

        let reg = RegisterBoxHeader {
            box_id,
            creation_time,
            root_pid,
            root_tid,
            box_root_utf16_len: root_u16.len() as u32,
            policy_blob_len: policy_blob.len() as u32,
            flags: 0,
            network_mode: network_mode as u8,
            tier_mode: tier_mode as u8,
            reserved: [0; 2],
        };
        let mut off = MessageHeader::SIZE;
        off += reg
            .encode(&mut buf[off..])
            .map_err(|e| format!("encode RegisterBoxHeader failed: {e:?}"))?;
        for &cu in &root_u16 {
            buf[off..off + 2].copy_from_slice(&cu.to_le_bytes());
            off += 2;
        }
        off = MessageHeader::SIZE + RegisterBoxHeader::SIZE + root_padded;
        buf[off..off + policy_blob.len()].copy_from_slice(policy_blob);

        let reply = self.send_raw(&buf, 128)?;
        match decode_message(&reply).map_err(|e| format!("decode register reply failed: {e:?}"))? {
            DecodedMessage::ReplyStatus { payload, .. } => {
                if payload.nt_status < 0 {
                    return Err(format!(
                        "RegisterBox rejected by driver: NTSTATUS 0x{:08X} (detail {})",
                        payload.nt_status as u32, payload.detail_code
                    ));
                }
                Ok(())
            }
            other => Err(format!("unexpected register reply: {other:?}")),
        }
    }

    pub fn unregister_box(&self, box_id: [u8; 16]) -> Result<(), String> {
        let mut buf = [0u8; MessageHeader::SIZE + UnregisterBoxPayload::SIZE];
        MessageHeader::new(
            MessageKind::UnregisterBox,
            self.next_seq(),
            UnregisterBoxPayload::SIZE as u32,
        )
        .encode(&mut buf)
        .map_err(|e| format!("encode header failed: {e:?}"))?;
        UnregisterBoxPayload {
            box_id,
            flags: 0,
            reserved: 0,
        }
        .encode(&mut buf[MessageHeader::SIZE..])
        .map_err(|e| format!("encode UnregisterBox failed: {e:?}"))?;

        let reply = self.send_raw(&buf, 128)?;
        match decode_message(&reply)
            .map_err(|e| format!("decode unregister reply failed: {e:?}"))?
        {
            DecodedMessage::ReplyStatus { payload, .. } => {
                if payload.nt_status < 0 {
                    return Err(format!(
                        "UnregisterBox returned NTSTATUS 0x{:08X}",
                        payload.nt_status as u32
                    ));
                }
                Ok(())
            }
            other => Err(format!("unexpected unregister reply: {other:?}")),
        }
    }

    pub fn update_hid_allowlist(
        &self,
        box_id: [u8; 16],
        nt_paths: &[String],
    ) -> Result<(), String> {
        let mut encoded_entries: Vec<Vec<u8>> = Vec::with_capacity(nt_paths.len());
        let mut entries_bytes = 0usize;
        for path in nt_paths {
            let units: Vec<u16> = path.encode_utf16().collect();
            let raw_bytes = units.len() * 2;
            let padded = align4(raw_bytes).ok_or("HID entry length overflow")?;
            let mut entry = vec![0u8; 4 + padded];
            entry[0..4].copy_from_slice(&(units.len() as u32).to_le_bytes());
            for (i, &cu) in units.iter().enumerate() {
                entry[4 + i * 2..6 + i * 2].copy_from_slice(&cu.to_le_bytes());
            }
            entries_bytes += entry.len();
            encoded_entries.push(entry);
        }

        let payload_len = HidAllowlistHeader::SIZE + entries_bytes;
        let mut buf = vec![0u8; MessageHeader::SIZE + payload_len];
        MessageHeader::new(
            MessageKind::UpdateHidAllowlist,
            self.next_seq(),
            payload_len as u32,
        )
        .encode(&mut buf[..MessageHeader::SIZE])
        .map_err(|e| format!("encode HID header failed: {e:?}"))?;

        let mut off = MessageHeader::SIZE;
        off += HidAllowlistHeader {
            box_id,
            entry_count: encoded_entries.len() as u32,
            reserved: 0,
        }
        .encode(&mut buf[off..])
        .map_err(|e| format!("encode HidAllowlistHeader failed: {e:?}"))?;
        for entry in encoded_entries {
            buf[off..off + entry.len()].copy_from_slice(&entry);
            off += entry.len();
        }

        let reply = self.send_raw(&buf, 128)?;
        match decode_message(&reply)
            .map_err(|e| format!("decode HID allowlist reply failed: {e:?}"))?
        {
            DecodedMessage::ReplyStatus { payload, .. } => {
                if payload.nt_status < 0 {
                    return Err(format!(
                        "UpdateHidAllowlist returned NTSTATUS 0x{:08X}",
                        payload.nt_status as u32
                    ));
                }
                Ok(())
            }
            other => Err(format!("unexpected HID allowlist reply: {other:?}")),
        }
    }

    pub fn query_stats(&self, box_id: [u8; 16]) -> Result<ReplyStatsPayload, String> {
        let mut buf = [0u8; MessageHeader::SIZE + QueryStatsPayload::SIZE];
        MessageHeader::new(
            MessageKind::QueryStats,
            self.next_seq(),
            QueryStatsPayload::SIZE as u32,
        )
        .encode(&mut buf)
        .map_err(|e| format!("encode header failed: {e:?}"))?;
        QueryStatsPayload {
            box_id,
            flags: 0,
            reserved: 0,
        }
        .encode(&mut buf[MessageHeader::SIZE..])
        .map_err(|e| format!("encode QueryStats failed: {e:?}"))?;

        let reply = self.send_raw(&buf, 256)?;
        match decode_message(&reply).map_err(|e| format!("decode stats reply failed: {e:?}"))? {
            DecodedMessage::ReplyStats { payload, .. } => Ok(payload),
            DecodedMessage::ReplyStatus { payload, .. } => Err(format!(
                "QueryStats failed: NTSTATUS 0x{:08X}",
                payload.nt_status as u32
            )),
            other => Err(format!("unexpected stats reply: {other:?}")),
        }
    }
}

impl Drop for DriverPort {
    fn drop(&mut self) {
        if !self.handle.is_null() {
            // SAFETY: `self.handle` is an owned open FltMgr port handle.
            unsafe { CloseHandle(self.handle) };
        }
    }
}

pub fn to_wide_nul(s: &str) -> Vec<u16> {
    let mut out: Vec<u16> = s.encode_utf16().collect();
    out.push(0);
    out
}
