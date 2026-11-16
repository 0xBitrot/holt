#![no_main]

use holt_hid::{Classification, DenyReason, DeviceId, classify_descriptor};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if data.len() < 4 {
        let res = classify_descriptor(data, None);
        if data.is_empty() {
            assert_eq!(res, Classification::Deny(DenyReason::EmptyDescriptor));
        }
        return;
    }

    let vid = u16::from_le_bytes([data[0], data[1]]);
    let pid = u16::from_le_bytes([data[2], data[3]]);
    let desc = &data[4..];

    let without_id = classify_descriptor(desc, None);
    let with_id = classify_descriptor(desc, Some(DeviceId { vid, pid }));

    // A known VID:PID must never override a forbidden usage or malformed descriptor.
    if let Classification::Deny(
        DenyReason::ContainsKeyboard
        | DenyReason::ContainsMouse
        | DenyReason::ContainsFido2
        | DenyReason::MalformedDescriptor
        | DenyReason::EmptyDescriptor
        | DenyReason::DescriptorTooLarge,
    ) = without_id
    {
        assert_eq!(with_id, without_id);
    }
});
