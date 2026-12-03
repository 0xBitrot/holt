#![no_std]
#![deny(unsafe_op_in_unsafe_fn)]
#![forbid(unsafe_code)]

//! Raw USB/Bluetooth HID report descriptor parser and firewall classifier.
//!
//! Permits gamepads and joysticks (Generic Desktop `0x01` usages `0x04`/`0x05`
//! and known vendor controller VID:PIDs) while unconditionally rejecting any
//! descriptor that is malformed or exposes Keyboard (`0x01:0x06`, `0x07:*`),
//! Keypad (`0x01:0x07`), Mouse (`0x01:0x02`), or FIDO2/U2F (`0xF1D0:*`) usages.

/// Maximum accepted raw HID report descriptor length in bytes.
pub const MAX_DESCRIPTOR_BYTES: usize = 4096;
/// Maximum Global-state `Push` nesting depth.
const MAX_GLOBAL_STACK: usize = 16;
/// Maximum `Collection` nesting depth.
const MAX_COLLECTION_DEPTH: usize = 32;

/// HID Usage Page: Generic Desktop Controls.
pub const PAGE_GENERIC_DESKTOP: u16 = 0x0001;
/// HID Usage Page: Keyboard / Keypad.
pub const PAGE_KEYBOARD_KEYPAD: u16 = 0x0007;
/// HID Usage Page: FIDO Alliance (U2F / FIDO2 / CTAP).
pub const PAGE_FIDO_ALLIANCE: u16 = 0xF1D0;

/// Generic Desktop usage: Mouse.
pub const USAGE_GD_MOUSE: u16 = 0x0002;
/// Generic Desktop usage: Joystick.
pub const USAGE_GD_JOYSTICK: u16 = 0x0004;
/// Generic Desktop usage: Game Pad.
pub const USAGE_GD_GAMEPAD: u16 = 0x0005;
/// Generic Desktop usage: Keyboard.
pub const USAGE_GD_KEYBOARD: u16 = 0x0006;
/// Generic Desktop usage: Keypad.
pub const USAGE_GD_KEYPAD: u16 = 0x0007;
/// Generic Desktop usage range: System Control / Power / Sleep / Wake (`0x0080..=0x008E`).
pub const USAGE_GD_SYSTEM_CONTROL_START: u16 = 0x0080;
pub const USAGE_GD_SYSTEM_CONTROL_END: u16 = 0x008E;

/// USB or Bluetooth Vendor/Product identifier pair.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct DeviceId {
    pub vid: u16,
    pub pid: u16,
}

/// Known vendor game controllers whose raw vendor-page HID interfaces may not
/// declare Generic Desktop `0x04`/`0x05` collections.
///
/// A VID:PID match never overrides a blocked usage (keyboard, mouse, FIDO2) or
/// a malformed descriptor.
pub const KNOWN_CONTROLLER_IDS: &[DeviceId] = &[
    // Valve Steam Controller & Steam Deck
    DeviceId {
        vid: 0x28DE,
        pid: 0x1102,
    },
    DeviceId {
        vid: 0x28DE,
        pid: 0x1106,
    },
    DeviceId {
        vid: 0x28DE,
        pid: 0x1142,
    },
    DeviceId {
        vid: 0x28DE,
        pid: 0x1205,
    },
    // Sony DualShock 4 & DualSense
    DeviceId {
        vid: 0x054C,
        pid: 0x05C4,
    },
    DeviceId {
        vid: 0x054C,
        pid: 0x09CC,
    },
    DeviceId {
        vid: 0x054C,
        pid: 0x0CE6,
    },
    DeviceId {
        vid: 0x054C,
        pid: 0x0DF2,
    },
    // Microsoft Xbox controllers
    DeviceId {
        vid: 0x045E,
        pid: 0x028E,
    },
    DeviceId {
        vid: 0x045E,
        pid: 0x02D1,
    },
    DeviceId {
        vid: 0x045E,
        pid: 0x02DD,
    },
    DeviceId {
        vid: 0x045E,
        pid: 0x02E3,
    },
    DeviceId {
        vid: 0x045E,
        pid: 0x02EA,
    },
    DeviceId {
        vid: 0x045E,
        pid: 0x02FD,
    },
    DeviceId {
        vid: 0x045E,
        pid: 0x0B00,
    },
    DeviceId {
        vid: 0x045E,
        pid: 0x0B05,
    },
    DeviceId {
        vid: 0x045E,
        pid: 0x0B12,
    },
    DeviceId {
        vid: 0x045E,
        pid: 0x0B13,
    },
    // Nintendo Switch Pro & Joy-Con
    DeviceId {
        vid: 0x057E,
        pid: 0x2006,
    },
    DeviceId {
        vid: 0x057E,
        pid: 0x2007,
    },
    DeviceId {
        vid: 0x057E,
        pid: 0x2009,
    },
    DeviceId {
        vid: 0x057E,
        pid: 0x200E,
    },
    // 8BitDo controllers
    DeviceId {
        vid: 0x2DC8,
        pid: 0x3106,
    },
    DeviceId {
        vid: 0x2DC8,
        pid: 0x3107,
    },
    DeviceId {
        vid: 0x2DC8,
        pid: 0x6003,
    },
    DeviceId {
        vid: 0x2DC8,
        pid: 0x6006,
    },
];

/// Returns `true` if `device_id` is on the known game controller allowlist.
pub fn is_known_controller(device_id: DeviceId) -> bool {
    KNOWN_CONTROLLER_IDS.contains(&device_id)
}

/// Reason a HID device was allowed by [`classify_descriptor`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AllowReason {
    GenericDesktopJoystick,
    GenericDesktopGamepad,
    KnownControllerVidPid,
}

/// Reason a HID device was denied by [`classify_descriptor`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DenyReason {
    EmptyDescriptor,
    DescriptorTooLarge,
    MalformedDescriptor,
    ContainsKeyboard,
    ContainsMouse,
    ContainsFido2,
    ContainsSystemControl,
    NotAGameController,
}

/// Classification decision for a HID report descriptor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Classification {
    Allow(AllowReason),
    Deny(DenyReason),
}

impl Classification {
    pub const fn is_allowed(self) -> bool {
        matches!(self, Self::Allow(_))
    }
}

#[derive(Debug, Clone, Copy, Default)]
struct GlobalState {
    usage_page: u16,
}

#[derive(Debug, Clone, Copy, Default)]
struct LocalState {
    saw_joystick_usage: bool,
    saw_gamepad_usage: bool,
    usage_min: Option<(u16, u16)>,
    usage_max: Option<(u16, u16)>,
}

impl LocalState {
    fn clear(&mut self) {
        *self = Self::default();
    }
}

/// Classifies a raw USB/Bluetooth HID report descriptor with an optional
/// hardware `device_id`.
///
/// Fails closed on any parsing error, unbalanced `Push`/`Pop` or `Collection`,
/// or presence of Keyboard, Keypad, Mouse, or FIDO2 usages anywhere in the
/// descriptor.
pub fn classify_descriptor(descriptor: &[u8], device_id: Option<DeviceId>) -> Classification {
    if descriptor.is_empty() {
        return Classification::Deny(DenyReason::EmptyDescriptor);
    }
    if descriptor.len() > MAX_DESCRIPTOR_BYTES {
        return Classification::Deny(DenyReason::DescriptorTooLarge);
    }

    let mut global = GlobalState::default();
    let mut global_stack = [GlobalState::default(); MAX_GLOBAL_STACK];
    let mut global_sp = 0usize;
    let mut local = LocalState::default();
    let mut collection_depth = 0usize;
    let mut saw_any_collection = false;

    let mut saw_joystick = false;
    let mut saw_gamepad = false;
    let mut blocked: Option<DenyReason> = None;

    let mut pos = 0usize;
    while pos < descriptor.len() {
        let prefix = descriptor[pos];
        pos += 1;

        // Long item (HID 1.11 §6.2.2.3): 0xFE, bDataSize, bLongItemTag, data...
        if prefix == 0xFE {
            if pos + 2 > descriptor.len() {
                return Classification::Deny(DenyReason::MalformedDescriptor);
            }
            let data_size = descriptor[pos] as usize;
            pos += 2; // bDataSize + bLongItemTag
            if pos
                .checked_add(data_size)
                .is_none_or(|end| end > descriptor.len())
            {
                return Classification::Deny(DenyReason::MalformedDescriptor);
            }
            pos += data_size;
            continue;
        }

        let size_code = prefix & 0x03;
        let data_len: usize = match size_code {
            0 => 0,
            1 => 1,
            2 => 2,
            3 => 4,
            _ => unreachable!(),
        };
        let item_type = (prefix >> 2) & 0x03;
        let item_tag = (prefix >> 4) & 0x0F;

        if pos
            .checked_add(data_len)
            .is_none_or(|end| end > descriptor.len())
        {
            return Classification::Deny(DenyReason::MalformedDescriptor);
        }
        let raw_data = &descriptor[pos..pos + data_len];
        pos += data_len;

        let value: u32 = match data_len {
            0 => 0,
            1 => raw_data[0] as u32,
            2 => u16::from_le_bytes([raw_data[0], raw_data[1]]) as u32,
            4 => u32::from_le_bytes([raw_data[0], raw_data[1], raw_data[2], raw_data[3]]),
            _ => unreachable!(),
        };

        match item_type {
            // Main item
            0 => {
                // Validate and classify any local usage range attached to this Main item.
                if let Err(err) = classify_local_range(&mut local, &mut blocked) {
                    return Classification::Deny(err);
                }

                match item_tag {
                    // Input (0x8), Output (0x9), Feature (0xB)
                    0x8 | 0x9 | 0xB => {
                        record_page_block(global.usage_page, &mut blocked);
                    }
                    // Collection (0xA)
                    0xA => {
                        if collection_depth >= MAX_COLLECTION_DEPTH {
                            return Classification::Deny(DenyReason::MalformedDescriptor);
                        }
                        collection_depth += 1;
                        saw_any_collection = true;
                        record_page_block(global.usage_page, &mut blocked);
                        if local.saw_joystick_usage {
                            saw_joystick = true;
                        }
                        if local.saw_gamepad_usage {
                            saw_gamepad = true;
                        }
                    }
                    // End Collection (0xC)
                    0xC => {
                        if data_len != 0 || collection_depth == 0 {
                            return Classification::Deny(DenyReason::MalformedDescriptor);
                        }
                        collection_depth -= 1;
                    }
                    _ => return Classification::Deny(DenyReason::MalformedDescriptor),
                }

                // HID 1.11 §6.2.2.8: Local items apply only to the next Main item.
                local.clear();
            }

            // Global item
            1 => match item_tag {
                // Usage Page (0x0)
                0x0 => {
                    if data_len == 0 || value > 0xFFFF {
                        return Classification::Deny(DenyReason::MalformedDescriptor);
                    }
                    global.usage_page = value as u16;
                    record_page_block(global.usage_page, &mut blocked);
                }
                // Push (0xA)
                0xA => {
                    if data_len != 0 || global_sp >= MAX_GLOBAL_STACK {
                        return Classification::Deny(DenyReason::MalformedDescriptor);
                    }
                    global_stack[global_sp] = global;
                    global_sp += 1;
                }
                // Pop (0xB)
                0xB => {
                    if data_len != 0 || global_sp == 0 {
                        return Classification::Deny(DenyReason::MalformedDescriptor);
                    }
                    global_sp -= 1;
                    global = global_stack[global_sp];
                }
                // Other standard Global items (Logical/Physical Min/Max, Unit, Report Size/ID/Count)
                0x1..=0x9 => {}
                _ => return Classification::Deny(DenyReason::MalformedDescriptor),
            },

            // Local item
            2 => match item_tag {
                // Usage (0x0)
                0x0 => {
                    if data_len == 0 {
                        return Classification::Deny(DenyReason::MalformedDescriptor);
                    }
                    let (page, usage) = unpack_usage(global.usage_page, data_len, value);
                    classify_single_usage(page, usage, &mut local, &mut blocked);
                }
                // Usage Minimum (0x1)
                0x1 => {
                    if data_len == 0 {
                        return Classification::Deny(DenyReason::MalformedDescriptor);
                    }
                    let (page, usage) = unpack_usage(global.usage_page, data_len, value);
                    local.usage_min = Some((page, usage));
                }
                // Usage Maximum (0x2)
                0x2 => {
                    if data_len == 0 {
                        return Classification::Deny(DenyReason::MalformedDescriptor);
                    }
                    let (page, usage) = unpack_usage(global.usage_page, data_len, value);
                    local.usage_max = Some((page, usage));
                }
                // Other standard Local items (Designator, String, Delimiter)
                0x3..=0xA => {}
                _ => return Classification::Deny(DenyReason::MalformedDescriptor),
            },

            // Reserved item type (3)
            _ => return Classification::Deny(DenyReason::MalformedDescriptor),
        }
    }

    if collection_depth != 0 || global_sp != 0 || !saw_any_collection {
        return Classification::Deny(DenyReason::MalformedDescriptor);
    }
    if local.usage_min.is_some() || local.usage_max.is_some() {
        return Classification::Deny(DenyReason::MalformedDescriptor);
    }

    if let Some(decision) = finalize_classification(blocked, saw_gamepad, saw_joystick, device_id) {
        return decision;
    }

    Classification::Deny(DenyReason::NotAGameController)
}

fn finalize_classification(
    blocked: Option<DenyReason>,
    saw_gamepad: bool,
    saw_joystick: bool,
    device_id: Option<DeviceId>,
) -> Option<Classification> {
    // Reject unconditionally if any forbidden usage appeared anywhere.
    if let Some(reason) = blocked {
        return Some(Classification::Deny(reason));
    }
    if saw_gamepad {
        return Some(Classification::Allow(AllowReason::GenericDesktopGamepad));
    }
    if saw_joystick {
        return Some(Classification::Allow(AllowReason::GenericDesktopJoystick));
    }
    if let Some(id) = device_id
        && is_known_controller(id)
    {
        return Some(Classification::Allow(AllowReason::KnownControllerVidPid));
    }
    None
}

fn unpack_usage(current_page: u16, data_len: usize, value: u32) -> (u16, u16) {
    if data_len == 4 {
        (((value >> 16) & 0xFFFF) as u16, (value & 0xFFFF) as u16)
    } else {
        (current_page, (value & 0xFFFF) as u16)
    }
}

fn record_page_block(page: u16, blocked: &mut Option<DenyReason>) {
    let reason = match page {
        PAGE_FIDO_ALLIANCE => Some(DenyReason::ContainsFido2),
        PAGE_KEYBOARD_KEYPAD => Some(DenyReason::ContainsKeyboard),
        _ => None,
    };
    if let Some(r) = reason
        && blocked.is_none()
    {
        *blocked = Some(r);
    }
}

/// Parsed capability usage entry extracted from Windows `HidP_*` metadata.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ParsedUsageEntry {
    pub usage_page: u16,
    pub link_usage_page: u16,
    pub link_usage: u16,
    pub usage_min: u16,
    pub usage_max: u16,
}

/// Classifies a HID device from kernel-parsed top-level caps, link collection
/// nodes `(usage_page, usage)`, and Input/Output/Feature capability entries.
///
/// Rejects any device exposing Keyboard, Keypad, Mouse, System Control, or
/// FIDO2 usages in any top-level or nested collection.
pub fn classify_parsed_collections(
    top_usage_page: u16,
    top_usage: u16,
    link_nodes: &[(u16, u16)],
    entries: &[ParsedUsageEntry],
    device_id: Option<DeviceId>,
) -> Classification {
    let mut blocked: Option<DenyReason> = None;
    let mut saw_joystick = false;
    let mut saw_gamepad = false;

    fn check_pair(
        page: u16,
        usage: u16,
        saw_joystick: &mut bool,
        saw_gamepad: &mut bool,
        blocked: &mut Option<DenyReason>,
    ) {
        let mut local = LocalState::default();
        classify_single_usage(page, usage, &mut local, blocked);
        *saw_joystick |= local.saw_joystick_usage;
        *saw_gamepad |= local.saw_gamepad_usage;
    }

    check_pair(
        top_usage_page,
        top_usage,
        &mut saw_joystick,
        &mut saw_gamepad,
        &mut blocked,
    );
    for &(page, usage) in link_nodes {
        check_pair(
            page,
            usage,
            &mut saw_joystick,
            &mut saw_gamepad,
            &mut blocked,
        );
    }
    for entry in entries {
        check_pair(
            entry.link_usage_page,
            entry.link_usage,
            &mut saw_joystick,
            &mut saw_gamepad,
            &mut blocked,
        );
        if entry.usage_min <= entry.usage_max {
            let mut local = LocalState {
                usage_min: Some((entry.usage_page, entry.usage_min)),
                usage_max: Some((entry.usage_page, entry.usage_max)),
                ..LocalState::default()
            };
            if let Err(err) = classify_local_range(&mut local, &mut blocked) {
                return Classification::Deny(err);
            }
            saw_joystick |= local.saw_joystick_usage;
            saw_gamepad |= local.saw_gamepad_usage;
        } else {
            return Classification::Deny(DenyReason::MalformedDescriptor);
        }
    }

    finalize_classification(blocked, saw_gamepad, saw_joystick, device_id)
        .unwrap_or(Classification::Deny(DenyReason::NotAGameController))
}

fn classify_usage_range(
    page: u16,
    min_u: u16,
    max_u: u16,
    local: &mut LocalState,
    blocked: &mut Option<DenyReason>,
) {
    record_page_block(page, blocked);
    if page != PAGE_GENERIC_DESKTOP {
        return;
    }
    if min_u <= USAGE_GD_MOUSE && USAGE_GD_MOUSE <= max_u && blocked.is_none() {
        *blocked = Some(DenyReason::ContainsMouse);
    }
    if ((min_u <= USAGE_GD_KEYBOARD && USAGE_GD_KEYBOARD <= max_u)
        || (min_u <= USAGE_GD_KEYPAD && USAGE_GD_KEYPAD <= max_u))
        && blocked.is_none()
    {
        *blocked = Some(DenyReason::ContainsKeyboard);
    }
    if min_u <= USAGE_GD_SYSTEM_CONTROL_END
        && max_u >= USAGE_GD_SYSTEM_CONTROL_START
        && blocked.is_none()
    {
        *blocked = Some(DenyReason::ContainsSystemControl);
    }
    if min_u <= USAGE_GD_JOYSTICK && USAGE_GD_JOYSTICK <= max_u {
        local.saw_joystick_usage = true;
    }
    if min_u <= USAGE_GD_GAMEPAD && USAGE_GD_GAMEPAD <= max_u {
        local.saw_gamepad_usage = true;
    }
}

fn classify_single_usage(
    page: u16,
    usage: u16,
    local: &mut LocalState,
    blocked: &mut Option<DenyReason>,
) {
    classify_usage_range(page, usage, usage, local, blocked);
}

fn classify_local_range(
    local: &mut LocalState,
    blocked: &mut Option<DenyReason>,
) -> Result<(), DenyReason> {
    match (local.usage_min, local.usage_max) {
        (None, None) => Ok(()),
        (Some((min_page, min_u)), Some((max_page, max_u))) => {
            if min_page != max_page || min_u > max_u {
                return Err(DenyReason::MalformedDescriptor);
            }
            classify_usage_range(min_page, min_u, max_u, local, blocked);
            Ok(())
        }
        _ => Err(DenyReason::MalformedDescriptor),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Minimal standard HID Gamepad descriptor (Generic Desktop: Gamepad).
    const GAMEPAD_DESC: &[u8] = &[
        0x05, 0x01, // Usage Page (Generic Desktop)
        0x09, 0x05, // Usage (Game Pad)
        0xA1, 0x01, // Collection (Application)
        0x05, 0x09, //   Usage Page (Button)
        0x19, 0x01, //   Usage Minimum (1)
        0x29, 0x10, //   Usage Maximum (16)
        0x15, 0x00, //   Logical Minimum (0)
        0x25, 0x01, //   Logical Maximum (1)
        0x75, 0x01, //   Report Size (1)
        0x95, 0x10, //   Report Count (16)
        0x81, 0x02, //   Input (Data,Var,Abs)
        0xC0, //       End Collection
    ];

    /// Minimal standard HID Joystick descriptor.
    const JOYSTICK_DESC: &[u8] = &[
        0x05, 0x01, // Usage Page (Generic Desktop)
        0x09, 0x04, // Usage (Joystick)
        0xA1, 0x01, // Collection (Application)
        0x09, 0x30, //   Usage (X)
        0x75, 0x08, //   Report Size (8)
        0x95, 0x01, //   Report Count (1)
        0x81, 0x02, //   Input
        0xC0, //       End Collection
    ];

    /// Minimal FIDO2 / U2F CTAP HID descriptor (Usage Page 0xF1D0).
    const FIDO2_DESC: &[u8] = &[
        0x06, 0xD0, 0xF1, // Usage Page (FIDO Alliance 0xF1D0)
        0x09, 0x01, //       Usage (U2F Authenticator Device)
        0xA1, 0x01, //       Collection (Application)
        0x09, 0x20, //         Usage (Input Report Data)
        0x75, 0x08, //         Report Size (8)
        0x95, 0x40, //         Report Count (64)
        0x81, 0x02, //         Input
        0xC0, //             End Collection
    ];

    /// Vendor-page controller descriptor (no Generic Desktop 0x04/0x05).
    const VENDOR_CONTROLLER_DESC: &[u8] = &[
        0x06, 0xFF, 0xFF, // Usage Page (Vendor Defined 0xFFFF)
        0x09, 0x01, //       Usage (1)
        0xA1, 0x01, //       Collection (Application)
        0x09, 0x02, //         Usage (2)
        0x75, 0x08, //         Report Size (8)
        0x95, 0x40, //         Report Count (64)
        0x81, 0x02, //         Input
        0xC0, //             End Collection
    ];

    #[test]
    fn allows_clean_gamepad_joystick_and_known_vendor_controller() {
        assert_eq!(
            classify_descriptor(GAMEPAD_DESC, None),
            Classification::Allow(AllowReason::GenericDesktopGamepad)
        );
        assert_eq!(
            classify_descriptor(JOYSTICK_DESC, None),
            Classification::Allow(AllowReason::GenericDesktopJoystick)
        );
        assert_eq!(
            classify_descriptor(VENDOR_CONTROLLER_DESC, None),
            Classification::Deny(DenyReason::NotAGameController)
        );
        assert_eq!(
            classify_descriptor(
                VENDOR_CONTROLLER_DESC,
                Some(DeviceId {
                    vid: 0x28DE,
                    pid: 0x1205,
                })
            ),
            Classification::Allow(AllowReason::KnownControllerVidPid)
        );
    }

    #[test]
    fn blocks_fido2_keyboard_mouse_and_composite_spoof() {
        assert_eq!(
            classify_descriptor(FIDO2_DESC, None),
            Classification::Deny(DenyReason::ContainsFido2)
        );

        // Composite gamepad that sneaks in a Keyboard usage page (0x07) input.
        let spoof_kbd: &[u8] = &[
            0x05, 0x01, 0x09, 0x05, 0xA1, 0x01, // Gamepad collection
            0x05, 0x07, 0x19, 0x00, 0x29, 0x65, 0x81, 0x00, // Keyboard page inputs!
            0xC0,
        ];
        assert_eq!(
            classify_descriptor(
                spoof_kbd,
                Some(DeviceId {
                    vid: 0x28DE,
                    pid: 0x1205,
                })
            ),
            Classification::Deny(DenyReason::ContainsKeyboard)
        );

        // Steam Deck lizard-mode mouse interface must still be blocked despite known VID:PID.
        let mouse_desc: &[u8] = &[0x05, 0x01, 0x09, 0x02, 0xA1, 0x01, 0x81, 0x02, 0xC0];
        assert_eq!(
            classify_descriptor(
                mouse_desc,
                Some(DeviceId {
                    vid: 0x28DE,
                    pid: 0x1205,
                })
            ),
            Classification::Deny(DenyReason::ContainsMouse)
        );

        // Extended 32-bit FIDO2 usage hidden inside a Gamepad collection.
        let extended_fido: &[u8] = &[
            0x05, 0x01, 0x09, 0x05, 0xA1, 0x01, 0x0B, 0x01, 0x00, 0xD0,
            0xF1, // 4-byte Usage (0xF1D0:0x0001)
            0x81, 0x02, 0xC0,
        ];
        assert_eq!(
            classify_descriptor(extended_fido, None),
            Classification::Deny(DenyReason::ContainsFido2)
        );
    }

    #[test]
    fn rejects_malformed_and_unbalanced_descriptors() {
        assert_eq!(
            classify_descriptor(&[], None),
            Classification::Deny(DenyReason::EmptyDescriptor)
        );
        // Unclosed collection.
        assert_eq!(
            classify_descriptor(&[0x05, 0x01, 0x09, 0x05, 0xA1, 0x01], None),
            Classification::Deny(DenyReason::MalformedDescriptor)
        );
        // Pop on empty stack.
        assert_eq!(
            classify_descriptor(&[0xB4], None),
            Classification::Deny(DenyReason::MalformedDescriptor)
        );
        // Usage range covering Generic Desktop 0x01..=0x05 includes Mouse (0x02).
        let range_mouse: &[u8] = &[0x05, 0x01, 0x19, 0x01, 0x29, 0x05, 0xA1, 0x01, 0xC0];
        assert_eq!(
            classify_descriptor(range_mouse, None),
            Classification::Deny(DenyReason::ContainsMouse)
        );
    }

    #[test]
    fn parsed_collections_block_hidden_subcollection_spoofs() {
        let clean = [ParsedUsageEntry {
            usage_page: 0x0009,
            link_usage_page: PAGE_GENERIC_DESKTOP,
            link_usage: USAGE_GD_GAMEPAD,
            usage_min: 1,
            usage_max: 16,
        }];
        assert_eq!(
            classify_parsed_collections(
                PAGE_GENERIC_DESKTOP,
                USAGE_GD_GAMEPAD,
                &[(PAGE_GENERIC_DESKTOP, USAGE_GD_GAMEPAD)],
                &clean,
                None,
            ),
            Classification::Allow(AllowReason::GenericDesktopGamepad)
        );

        let sys_ctrl = [ParsedUsageEntry {
            usage_page: PAGE_GENERIC_DESKTOP,
            link_usage_page: PAGE_GENERIC_DESKTOP,
            link_usage: USAGE_GD_GAMEPAD,
            usage_min: 0x0081,
            usage_max: 0x0081,
        }];
        assert_eq!(
            classify_parsed_collections(
                PAGE_GENERIC_DESKTOP,
                USAGE_GD_GAMEPAD,
                &[(PAGE_GENERIC_DESKTOP, USAGE_GD_GAMEPAD)],
                &sys_ctrl,
                None,
            ),
            Classification::Deny(DenyReason::ContainsSystemControl)
        );

        assert_eq!(
            classify_parsed_collections(
                PAGE_GENERIC_DESKTOP,
                USAGE_GD_GAMEPAD,
                &[
                    (PAGE_GENERIC_DESKTOP, USAGE_GD_GAMEPAD),
                    (PAGE_FIDO_ALLIANCE, 0x0001),
                ],
                &clean,
                Some(DeviceId {
                    vid: 0x045E,
                    pid: 0x02EA,
                }),
            ),
            Classification::Deny(DenyReason::ContainsFido2)
        );
    }
}
