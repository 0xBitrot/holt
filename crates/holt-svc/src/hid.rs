//! Host HID device enumeration and gamepad allowlist builder backed by `holt-hid`.

use std::mem::{size_of, zeroed};
use std::ptr::{null, null_mut};

use holt_hid::{Classification, DeviceId, classify_descriptor};
use windows_sys::Win32::Devices::DeviceAndDriverInstallation::{
    DIGCF_DEVICEINTERFACE, DIGCF_PRESENT, SP_DEVICE_INTERFACE_DATA,
    SP_DEVICE_INTERFACE_DETAIL_DATA_W, SetupDiDestroyDeviceInfoList, SetupDiEnumDeviceInterfaces,
    SetupDiGetClassDevsW, SetupDiGetDeviceInterfaceDetailW,
};
use windows_sys::Win32::Devices::HumanInterfaceDevice::{
    HIDD_ATTRIBUTES, HIDP_CAPS, HidD_FreePreparsedData, HidD_GetAttributes, HidD_GetHidGuid,
    HidD_GetPreparsedData, HidP_GetCaps,
};
use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING, QueryDosDeviceW,
};

use crate::driver::to_wide_nul;

/// Enumerates active Windows HID interfaces, classifies each top-level collection
/// through `holt-hid`, and returns canonical `\Device\...` NT paths for verified
/// gamepads/joysticks (excluding keyboards, mice, and FIDO2 tokens).
pub fn enumerate_allowed_gamepads() -> Vec<String> {
    let mut hid_guid = unsafe { zeroed() };
    // SAFETY: Standard Win32 HID class GUID query.
    unsafe { HidD_GetHidGuid(&mut hid_guid) };

    // SAFETY: Enumerates present HID device interfaces; freed by `SetupDiDestroyDeviceInfoList`.
    let dev_info = unsafe {
        SetupDiGetClassDevsW(
            &hid_guid,
            null(),
            null_mut(),
            DIGCF_PRESENT | DIGCF_DEVICEINTERFACE,
        )
    };
    if dev_info == INVALID_HANDLE_VALUE as isize || dev_info == 0 {
        return Vec::new();
    }

    let mut allowed = Vec::new();
    let mut index: u32 = 0;
    loop {
        let mut iface: SP_DEVICE_INTERFACE_DATA = unsafe { zeroed() };
        iface.cbSize = size_of::<SP_DEVICE_INTERFACE_DATA>() as u32;
        // SAFETY: Valid `dev_info` and initialized `SP_DEVICE_INTERFACE_DATA`.
        if unsafe { SetupDiEnumDeviceInterfaces(dev_info, null(), &hid_guid, index, &mut iface) }
            == 0
        {
            break;
        }
        index += 1;

        let mut required: u32 = 0;
        // SAFETY: First call queries required buffer byte length.
        unsafe {
            SetupDiGetDeviceInterfaceDetailW(
                dev_info,
                &iface,
                null_mut(),
                0,
                &mut required,
                null_mut(),
            );
        }
        if required < size_of::<SP_DEVICE_INTERFACE_DETAIL_DATA_W>() as u32 || required > 4096 {
            continue;
        }

        let mut buf = vec![0u8; required as usize];
        let detail = buf.as_mut_ptr().cast::<SP_DEVICE_INTERFACE_DETAIL_DATA_W>();
        // SAFETY: `buf` is sized to `required` bytes; `cbSize` must be the fixed struct size
        // (8 bytes on x64 Windows: 4-byte `cbSize` + 2-byte `DevicePath[1]` + 2-byte struct pad).
        unsafe { (*detail).cbSize = size_of::<SP_DEVICE_INTERFACE_DETAIL_DATA_W>() as u32 };
        // SAFETY: Populates `detail` with the NUL-terminated UTF-16 device interface path.
        if unsafe {
            SetupDiGetDeviceInterfaceDetailW(
                dev_info,
                &iface,
                detail,
                required,
                null_mut(),
                null_mut(),
            )
        } == 0
        {
            continue;
        }

        // SAFETY: `DevicePath` is a NUL-terminated UTF-16 string within `buf`.
        let path_wide = unsafe {
            let start = core::ptr::addr_of!((*detail).DevicePath).cast::<u16>();
            let max_units = (required as usize - 4) / 2;
            let slice = core::slice::from_raw_parts(start, max_units);
            let len = slice.iter().position(|&c| c == 0).unwrap_or(slice.len());
            &slice[..len]
        };

        if let Some(nt_path) = inspect_hid_interface(path_wide)
            && !allowed.contains(&nt_path)
        {
            allowed.push(nt_path);
        }
    }

    // SAFETY: Releases `HDEVINFO` acquired from `SetupDiGetClassDevsW`.
    unsafe { SetupDiDestroyDeviceInfoList(dev_info) };
    allowed
}

fn inspect_hid_interface(path_wide: &[u16]) -> Option<String> {
    let mut nul_path = Vec::with_capacity(path_wide.len() + 1);
    nul_path.extend_from_slice(path_wide);
    nul_path.push(0);

    // Query-only open (`dwDesiredAccess = 0`) works even on devices locked for exclusive access.
    // SAFETY: NUL-terminated UTF-16 HID interface path.
    let handle = unsafe {
        CreateFileW(
            nul_path.as_ptr(),
            0,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            null(),
            OPEN_EXISTING,
            0,
            null_mut(),
        )
    };
    if handle == INVALID_HANDLE_VALUE || handle.is_null() {
        return None;
    }

    let mut attrs: HIDD_ATTRIBUTES = unsafe { zeroed() };
    attrs.Size = size_of::<HIDD_ATTRIBUTES>() as u32;
    // SAFETY: Valid HID handle and initialized `HIDD_ATTRIBUTES`.
    let has_attrs = unsafe { HidD_GetAttributes(handle, &mut attrs) } != 0;

    let mut preparsed = 0isize;
    // SAFETY: Valid HID handle; freed via `HidD_FreePreparsedData` if non-zero.
    let has_preparsed = unsafe { HidD_GetPreparsedData(handle, &mut preparsed) } != 0;
    let mut caps: HIDP_CAPS = unsafe { zeroed() };
    let has_caps = if has_preparsed && preparsed != 0 {
        // SAFETY: Valid preparsed data handle from `HidD_GetPreparsedData`.
        let st = unsafe { HidP_GetCaps(preparsed, &mut caps) };
        // SAFETY: Frees preparsed data allocated by `HidD_GetPreparsedData`.
        unsafe { HidD_FreePreparsedData(preparsed) };
        st >= 0
    } else {
        false
    };

    // SAFETY: Closes owned HID query handle.
    unsafe { CloseHandle(handle) };

    if !has_attrs || !has_caps {
        return None;
    }

    // Synthesize a minimal canonical HID top-level collection descriptor from the
    // kernel-parsed `HIDP_CAPS` so all allow/deny policy runs through `holt-hid`.
    let desc = encode_collection_descriptor(caps.UsagePage, caps.Usage);
    let ids = DeviceId {
        vid: attrs.VendorID,
        pid: attrs.ProductID,
    };
    if !matches!(
        classify_descriptor(&desc, Some(ids)),
        Classification::Allow(_)
    ) {
        return None;
    }

    resolve_interface_to_nt_path(path_wide)
}

/// Encodes a canonical HID descriptor fragment for `(usage_page, usage)` with
/// `Collection (Application)` and `End Collection`.
fn encode_collection_descriptor(usage_page: u16, usage: u16) -> Vec<u8> {
    let mut out = Vec::with_capacity(12);
    if usage_page <= 0xFF {
        out.extend_from_slice(&[0x05, usage_page as u8]);
    } else {
        out.push(0x06);
        out.extend_from_slice(&usage_page.to_le_bytes());
    }
    if usage <= 0xFF {
        out.extend_from_slice(&[0x09, usage as u8]);
    } else {
        out.push(0x0A);
        out.extend_from_slice(&usage.to_le_bytes());
    }
    out.extend_from_slice(&[0xA1, 0x01, 0xC0]);
    out
}

fn resolve_interface_to_nt_path(path_wide: &[u16]) -> Option<String> {
    let s = String::from_utf16_lossy(path_wide);
    let dos_name = s.strip_prefix(r"\\?\")?;
    let dos_wide = to_wide_nul(dos_name);
    let mut target = [0u16; 512];
    // SAFETY: Valid NUL-terminated DOS device link name and output buffer.
    let len =
        unsafe { QueryDosDeviceW(dos_wide.as_ptr(), target.as_mut_ptr(), target.len() as u32) };
    if len == 0 {
        return None;
    }
    let end = target.iter().position(|&c| c == 0).unwrap_or(len as usize);
    let nt = String::from_utf16_lossy(&target[..end]);
    nt.starts_with(r"\Device\").then_some(nt)
}
