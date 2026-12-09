//! Host HID device enumeration and gamepad allowlist builder backed by `holt-hid`.

use std::ffi::c_void;
use std::mem::{size_of, zeroed};
use std::ptr::{null, null_mut};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::JoinHandle;
use std::time::Duration;

use holt_hid::{Classification, DeviceId, ParsedUsageEntry, classify_parsed_collections};
use windows_sys::Win32::Devices::DeviceAndDriverInstallation::{
    CM_NOTIFY_ACTION, CM_NOTIFY_ACTION_DEVICEINTERFACEARRIVAL,
    CM_NOTIFY_ACTION_DEVICEINTERFACEREMOVAL, CM_NOTIFY_EVENT_DATA, CM_NOTIFY_FILTER,
    CM_NOTIFY_FILTER_TYPE_DEVICEINTERFACE, CM_Register_Notification, CM_Unregister_Notification,
    DIGCF_DEVICEINTERFACE, DIGCF_PRESENT, HCMNOTIFICATION, SP_DEVICE_INTERFACE_DATA,
    SP_DEVICE_INTERFACE_DETAIL_DATA_W, SetupDiDestroyDeviceInfoList, SetupDiEnumDeviceInterfaces,
    SetupDiGetClassDevsW, SetupDiGetDeviceInterfaceDetailW,
};
use windows_sys::Win32::Devices::HumanInterfaceDevice::{
    GUID_DEVINTERFACE_HID, HIDD_ATTRIBUTES, HIDP_BUTTON_CAPS, HIDP_CAPS, HIDP_LINK_COLLECTION_NODE,
    HIDP_REPORT_TYPE, HIDP_VALUE_CAPS, HidD_FreePreparsedData, HidD_GetAttributes, HidD_GetHidGuid,
    HidD_GetPreparsedData, HidP_Feature, HidP_GetButtonCaps, HidP_GetCaps,
    HidP_GetLinkCollectionNodes, HidP_GetValueCaps, HidP_Input, HidP_Output,
};
use windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE;
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING, QueryDosDeviceW,
};

use crate::box_registry::BoxRegistry;
use crate::driver::{DriverPort, to_wide_nul};
use crate::security::HandleGuard;

const HOTPLUG_DEBOUNCE: Duration = Duration::from_millis(100);

#[derive(Default)]
struct HotplugSignal {
    dirty: bool,
    stop: bool,
}

/// Watches `GUID_DEVINTERFACE_HID` arrival/removal notifications via
/// `CM_Register_Notification` and pushes refreshed gamepad allowlists on a
/// debounced worker thread to all active boxes with `allow_gamepads = true`.
pub struct HidHotplugWatcher {
    notify_handle: HCMNOTIFICATION,
    ctx_ptr: *const (Mutex<HotplugSignal>, Condvar),
    signal: Arc<(Mutex<HotplugSignal>, Condvar)>,
    worker: Option<JoinHandle<()>>,
}

// SAFETY: `notify_handle` and `ctx_ptr` are synchronized via `CM_Unregister_Notification` on drop.
unsafe impl Send for HidHotplugWatcher {}
// SAFETY: Watcher state is immutable until `Drop`.
unsafe impl Sync for HidHotplugWatcher {}

impl HidHotplugWatcher {
    pub fn start(driver: Arc<DriverPort>, boxes: Arc<BoxRegistry>) -> Result<Self, String> {
        let signal = Arc::new((Mutex::new(HotplugSignal::default()), Condvar::new()));
        let worker_signal = Arc::clone(&signal);
        let worker = std::thread::spawn(move || {
            run_hotplug_worker(&worker_signal, &driver, &boxes);
        });

        let mut filter: CM_NOTIFY_FILTER = unsafe { zeroed() };
        filter.cbSize = size_of::<CM_NOTIFY_FILTER>() as u32;
        filter.FilterType = CM_NOTIFY_FILTER_TYPE_DEVICEINTERFACE;
        filter.u.DeviceInterface.ClassGuid = GUID_DEVINTERFACE_HID;

        let ctx_ptr = Arc::into_raw(Arc::clone(&signal));
        let mut notify_handle: HCMNOTIFICATION = null_mut();
        // SAFETY: Registers process-wide HID device interface PnP callback;
        // `ctx_ptr` stays valid until `CM_Unregister_Notification` returns in `Drop`.
        let cr = unsafe {
            CM_Register_Notification(
                &filter,
                ctx_ptr.cast(),
                Some(on_hid_pnp_event),
                &mut notify_handle,
            )
        };
        if cr != 0 || notify_handle.is_null() {
            // SAFETY: Registration failed; reclaim `ctx_ptr` and stop worker thread.
            unsafe { drop(Arc::from_raw(ctx_ptr)) };
            if let Ok(mut guard) = signal.0.lock() {
                guard.stop = true;
                signal.1.notify_one();
            }
            let _ = worker.join();
            return Err(format!(
                "CM_Register_Notification(HID) failed: CONFIGRET {cr}"
            ));
        }

        Ok(Self {
            notify_handle,
            ctx_ptr,
            signal,
            worker: Some(worker),
        })
    }
}

impl Drop for HidHotplugWatcher {
    fn drop(&mut self) {
        if !self.notify_handle.is_null() {
            // SAFETY: Waits for any running callback before freeing `ctx_ptr`.
            unsafe { CM_Unregister_Notification(self.notify_handle) };
            self.notify_handle = null_mut();
        }
        if !self.ctx_ptr.is_null() {
            // SAFETY: Paired with `Arc::into_raw` in `start` after unregistration completed.
            unsafe { drop(Arc::from_raw(self.ctx_ptr)) };
            self.ctx_ptr = null();
        }
        if let Ok(mut guard) = self.signal.0.lock() {
            guard.stop = true;
            self.signal.1.notify_one();
        }
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

unsafe extern "system" fn on_hid_pnp_event(
    _hnotify: HCMNOTIFICATION,
    context: *const c_void,
    action: CM_NOTIFY_ACTION,
    _event_data: *const CM_NOTIFY_EVENT_DATA,
    _event_data_size: u32,
) -> u32 {
    if (action == CM_NOTIFY_ACTION_DEVICEINTERFACEARRIVAL
        || action == CM_NOTIFY_ACTION_DEVICEINTERFACEREMOVAL)
        && !context.is_null()
    {
        // SAFETY: `context` points to a live `Arc` until `CM_Unregister_Notification` finishes.
        let signal = unsafe { &*(context.cast::<(Mutex<HotplugSignal>, Condvar)>()) };
        if let Ok(mut guard) = signal.0.lock() {
            guard.dirty = true;
            signal.1.notify_one();
        }
    }
    0
}

fn run_hotplug_worker(
    signal: &(Mutex<HotplugSignal>, Condvar),
    driver: &DriverPort,
    boxes: &BoxRegistry,
) {
    loop {
        {
            let Ok(mut guard) = signal.0.lock() else {
                return;
            };
            while !guard.dirty && !guard.stop {
                let Ok(next) = signal.1.wait(guard) else {
                    return;
                };
                guard = next;
            }
            if guard.stop {
                return;
            }
        }

        // Collapse rapid arrival/removal bursts before re-enumerating devices.
        std::thread::sleep(HOTPLUG_DEBOUNCE);

        {
            let Ok(mut guard) = signal.0.lock() else {
                return;
            };
            if guard.stop {
                return;
            }
            guard.dirty = false;
        }

        let target_boxes = boxes.active_gamepad_box_ids();
        if target_boxes.is_empty() {
            continue;
        }
        let allowed = enumerate_allowed_gamepads();
        for box_id in target_boxes {
            if let Err(e) = driver.update_hid_allowlist(box_id, &allowed) {
                eprintln!("[holt-svc] HID hot-plug allowlist refresh failed: {e}");
            }
        }
    }
}

struct PreparsedGuard(isize);

impl Drop for PreparsedGuard {
    fn drop(&mut self) {
        if self.0 != 0 {
            // SAFETY: Frees preparsed data allocated by `HidD_GetPreparsedData`.
            unsafe { HidD_FreePreparsedData(self.0) };
        }
    }
}

/// Enumerates active Windows HID interfaces, validates every collection and
/// Input/Output/Feature capability through `holt-hid`, and returns canonical
/// `\Device\...` NT paths for verified gamepads/joysticks (excluding keyboards,
/// mice, system control devices, and FIDO2 tokens).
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
    let _handle_guard = HandleGuard(handle);

    let mut attrs: HIDD_ATTRIBUTES = unsafe { zeroed() };
    attrs.Size = size_of::<HIDD_ATTRIBUTES>() as u32;
    // SAFETY: Valid HID handle and initialized `HIDD_ATTRIBUTES`.
    if unsafe { HidD_GetAttributes(handle, &mut attrs) } == 0 {
        return None;
    }

    let mut preparsed = 0isize;
    // SAFETY: Valid HID handle; freed on drop by `PreparsedGuard`.
    if unsafe { HidD_GetPreparsedData(handle, &mut preparsed) } == 0 || preparsed == 0 {
        return None;
    }
    let _preparsed_guard = PreparsedGuard(preparsed);

    let mut caps: HIDP_CAPS = unsafe { zeroed() };
    // SAFETY: Valid preparsed data handle from `HidD_GetPreparsedData`.
    if unsafe { HidP_GetCaps(preparsed, &mut caps) } < 0 {
        return None;
    }

    let link_nodes = collect_link_nodes(preparsed, caps.NumberLinkCollectionNodes)?;
    let mut entries = Vec::new();
    for (rtype, count) in [
        (HidP_Input, caps.NumberInputButtonCaps),
        (HidP_Output, caps.NumberOutputButtonCaps),
        (HidP_Feature, caps.NumberFeatureButtonCaps),
    ] {
        collect_button_caps(preparsed, rtype, count, &mut entries)?;
    }
    for (rtype, count) in [
        (HidP_Input, caps.NumberInputValueCaps),
        (HidP_Output, caps.NumberOutputValueCaps),
        (HidP_Feature, caps.NumberFeatureValueCaps),
    ] {
        collect_value_caps(preparsed, rtype, count, &mut entries)?;
    }

    let ids = DeviceId {
        vid: attrs.VendorID,
        pid: attrs.ProductID,
    };
    if !matches!(
        classify_parsed_collections(caps.UsagePage, caps.Usage, &link_nodes, &entries, Some(ids)),
        Classification::Allow(_)
    ) {
        return None;
    }

    resolve_interface_to_nt_path(path_wide)
}

fn collect_link_nodes(preparsed: isize, count: u16) -> Option<Vec<(u16, u16)>> {
    if count == 0 {
        return None;
    }
    let mut nodes: Vec<HIDP_LINK_COLLECTION_NODE> = vec![unsafe { zeroed() }; count as usize];
    let mut len = count as u32;
    // SAFETY: `nodes` is sized to `count` entries matching `len`.
    if unsafe { HidP_GetLinkCollectionNodes(nodes.as_mut_ptr(), &mut len, preparsed) } < 0 {
        return None;
    }
    let actual = (len as usize).min(nodes.len());
    let mut out = Vec::with_capacity(actual);
    for node in &nodes[..actual] {
        out.push((node.LinkUsagePage, node.LinkUsage));
    }
    Some(out)
}

fn collect_button_caps(
    preparsed: isize,
    report_type: HIDP_REPORT_TYPE,
    count: u16,
    out: &mut Vec<ParsedUsageEntry>,
) -> Option<()> {
    if count == 0 {
        return Some(());
    }
    let mut caps: Vec<HIDP_BUTTON_CAPS> = vec![unsafe { zeroed() }; count as usize];
    let mut len = count;
    // SAFETY: `caps` is sized to `count` entries matching `len`.
    if unsafe { HidP_GetButtonCaps(report_type, caps.as_mut_ptr(), &mut len, preparsed) } < 0 {
        return None;
    }
    let actual = (len as usize).min(caps.len());
    for cap in &caps[..actual] {
        // SAFETY: `IsRange != 0` selects `Range`, otherwise `NotRange`.
        let (usage_min, usage_max) = unsafe {
            if cap.IsRange != 0 {
                (cap.Anonymous.Range.UsageMin, cap.Anonymous.Range.UsageMax)
            } else {
                (cap.Anonymous.NotRange.Usage, cap.Anonymous.NotRange.Usage)
            }
        };
        out.push(ParsedUsageEntry {
            usage_page: cap.UsagePage,
            link_usage_page: cap.LinkUsagePage,
            link_usage: cap.LinkUsage,
            usage_min,
            usage_max,
        });
    }
    Some(())
}

fn collect_value_caps(
    preparsed: isize,
    report_type: HIDP_REPORT_TYPE,
    count: u16,
    out: &mut Vec<ParsedUsageEntry>,
) -> Option<()> {
    if count == 0 {
        return Some(());
    }
    let mut caps: Vec<HIDP_VALUE_CAPS> = vec![unsafe { zeroed() }; count as usize];
    let mut len = count;
    // SAFETY: `caps` is sized to `count` entries matching `len`.
    if unsafe { HidP_GetValueCaps(report_type, caps.as_mut_ptr(), &mut len, preparsed) } < 0 {
        return None;
    }
    let actual = (len as usize).min(caps.len());
    for cap in &caps[..actual] {
        // SAFETY: `IsRange != 0` selects `Range`, otherwise `NotRange`.
        let (usage_min, usage_max) = unsafe {
            if cap.IsRange != 0 {
                (cap.Anonymous.Range.UsageMin, cap.Anonymous.Range.UsageMax)
            } else {
                (cap.Anonymous.NotRange.Usage, cap.Anonymous.NotRange.Usage)
            }
        };
        out.push(ParsedUsageEntry {
            usage_page: cap.UsagePage,
            link_usage_page: cap.LinkUsagePage,
            link_usage: cap.LinkUsage,
            usage_min,
            usage_max,
        });
    }
    Some(())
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
