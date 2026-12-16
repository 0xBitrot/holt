#![deny(unsafe_op_in_unsafe_fn)]

//! Installer-only Win32 compatibility shim (`holt_shim.dll` / `holt_shim32.dll`).
//!
//! Loaded exclusively during `holt install` into suspended installer processes
//! (never injected during `holt run`). Provides:
//! - In-process Fake-Admin query responses (`CheckTokenMembership`,
//!   `GetTokenInformation`) and `ShellExecuteEx("runas")` -> `"open"` downgrade
//!   so admin-manifest installers complete inside Holt's Low-IL Ring 0 sandbox
//!   without ever receiving real administrator privileges.
//! - Automatic child-process shim propagation (`CreateProcessInternalW`) for
//!   multi-stage bootstrappers (e.g., Inno Setup `SetupLdr` -> `setup.tmp`).
//! - Opt-in Service Control Manager IAT stubbing (`--shim` / `HOLT_SHIM_SCM=1`),
//!   unconditionally denying kernel and filesystem driver service registrations.

#[cfg(windows)]
mod detour;
#[cfg(windows)]
mod hooks;

#[cfg(target_pointer_width = "64")]
const SYNTHETIC_SCM_HANDLE: usize = 0x484F_4C54_0000_0001;
#[cfg(target_pointer_width = "64")]
const SYNTHETIC_SVC_HANDLE: usize = 0x484F_4C54_0000_0002;
#[cfg(target_pointer_width = "32")]
const SYNTHETIC_SCM_HANDLE: usize = 0x484F_0001;
#[cfg(target_pointer_width = "32")]
const SYNTHETIC_SVC_HANDLE: usize = 0x484F_0002;

const SERVICE_KERNEL_DRIVER: u32 = 0x0000_0001;
const SERVICE_FILE_SYSTEM_DRIVER: u32 = 0x0000_0002;
const SERVICE_RECOGNIZER_DRIVER: u32 = 0x0000_0008;
const DRIVER_SERVICE_MASK: u32 =
    SERVICE_KERNEL_DRIVER | SERVICE_FILE_SYSTEM_DRIVER | SERVICE_RECOGNIZER_DRIVER;

/// Canonical 16-byte binary representation of `BUILTIN\Administrators` (`S-1-5-32-544`).
const ADMINISTRATORS_SID_BYTES: [u8; 16] = [
    1, // Revision
    2, // SubAuthorityCount
    0, 0, 0, 0, 0, 5, // SECURITY_NT_AUTHORITY (5)
    32, 0, 0, 0, // SECURITY_BUILTIN_DOMAIN_RID (32)
    0x20, 0x02, 0, 0, // DOMAIN_ALIAS_RID_ADMINS (544)
];

/// Returns `true` if `service_type` attempts to register a Ring 0 driver.
pub const fn is_driver_service_type(service_type: u32) -> bool {
    (service_type & DRIVER_SERVICE_MASK) != 0
}

/// Returns `true` if `handle` is one of our synthetic SCM/service handles.
pub const fn is_synthetic_handle(handle: usize) -> bool {
    handle == SYNTHETIC_SCM_HANDLE || handle == SYNTHETIC_SVC_HANDLE
}

/// Returns `true` if an imported DLL name hosts Windows SCM entrypoints.
pub fn is_scm_import_dll(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower == "advapi32.dll"
        || lower == "sechost.dll"
        || lower.starts_with("api-ms-win-service-management-")
        || lower.starts_with("api-ms-win-service-winsvc-")
}

/// Returns `true` if `bytes` equals the binary SID for `BUILTIN\Administrators` (`S-1-5-32-544`).
pub fn is_administrators_sid_bytes(bytes: &[u8]) -> bool {
    bytes == ADMINISTRATORS_SID_BYTES
}

/// Returns `true` if a UTF-16 `ShellExecuteExW` verb equals `"runas"` (ASCII case-insensitive).
pub fn is_runas_verb_wide(verb: &[u16]) -> bool {
    const RUNAS: [u8; 5] = *b"runas";
    verb.len() == RUNAS.len()
        && verb
            .iter()
            .zip(RUNAS.iter())
            .all(|(&u, &b)| u <= 0x7F && (u as u8).eq_ignore_ascii_case(&b))
}

/// Returns `true` if an ANSI `ShellExecuteExA` verb equals `"runas"` (ASCII case-insensitive).
pub fn is_runas_verb_ansi(verb: &[u8]) -> bool {
    verb.eq_ignore_ascii_case(b"runas")
}

/// If `name` starts with the Win32 `Global\` object namespace prefix (ASCII
/// case-insensitive), returns a new NUL-terminated UTF-16 buffer with `Local\`
/// substituted so Low-IL installer processes without `SeCreateGlobalPrivilege`
/// (e.g. FreeArc `cls-magic2` / `cls-srep` / `cls-lolz`) share named sections
/// and events inside the interactive session namespace instead of failing with
/// `ERROR_ACCESS_DENIED`.
pub fn rewrite_global_to_local_wide(name: &[u16]) -> Option<Vec<u16>> {
    const GLOBAL_PREFIX: [u8; 7] = *b"global\\";
    const LOCAL_PREFIX: [u16; 6] = [
        b'L' as u16,
        b'o' as u16,
        b'c' as u16,
        b'a' as u16,
        b'l' as u16,
        b'\\' as u16,
    ];
    if name.len() <= GLOBAL_PREFIX.len() {
        return None;
    }
    let matches = name[..GLOBAL_PREFIX.len()]
        .iter()
        .zip(GLOBAL_PREFIX.iter())
        .all(|(&u, &b)| u <= 0x7F && (u as u8).eq_ignore_ascii_case(&b));
    if !matches {
        return None;
    }
    let rest = &name[GLOBAL_PREFIX.len()..];
    let mut out = Vec::with_capacity(LOCAL_PREFIX.len() + rest.len() + 1);
    out.extend_from_slice(&LOCAL_PREFIX);
    out.extend_from_slice(rest);
    out.push(0);
    Some(out)
}

/// Parses two ASCII whitespace-separated positive decimal handle values from
/// the `rundll32.exe` `InjectChildW` command line (e.g. `"412 416"`).
pub fn parse_two_decimal_handles_wide(cmdline: &[u16]) -> Option<(usize, usize)> {
    let mut i = 0usize;
    let skip_ws = |idx: &mut usize| {
        while *idx < cmdline.len() && matches!(cmdline[*idx], 0x20 | 0x09 | 0x0D | 0x0A) {
            *idx += 1;
        }
    };
    let parse_num = |idx: &mut usize| -> Option<usize> {
        let start = *idx;
        let mut val = 0usize;
        while *idx < cmdline.len() {
            let c = cmdline[*idx];
            if (b'0' as u16..=b'9' as u16).contains(&c) {
                val = val
                    .checked_mul(10)?
                    .checked_add((c - b'0' as u16) as usize)?;
                *idx += 1;
            } else {
                break;
            }
        }
        if *idx == start || val == 0 {
            None
        } else {
            Some(val)
        }
    };
    skip_ws(&mut i);
    let h1 = parse_num(&mut i)?;
    skip_ws(&mut i);
    let h2 = parse_num(&mut i)?;
    skip_ws(&mut i);
    if i != cmdline.len() {
        return None;
    }
    Some((h1, h2))
}

/// Decodes a prefix of position-independent x86/x64 function prologue
/// instructions covering at least `min_bytes`. Returns `None` if an unknown,
/// branch, or RIP-relative instruction is encountered before `min_bytes`.
pub fn decode_prologue_len(code: &[u8], min_bytes: usize, is_x64: bool) -> Option<usize> {
    let mut pos = 0usize;
    while pos < min_bytes {
        let len = decode_one_prologue_insn(&code[pos..], is_x64)?;
        pos += len;
    }
    Some(pos)
}

fn decode_modrm_len(bytes: &[u8], is_x64: bool) -> Option<usize> {
    let modrm = *bytes.first()?;
    let modu = modrm >> 6;
    let rm = modrm & 0x07;
    if modu == 3 {
        return Some(1);
    }
    // Reject RIP-relative addressing (`mod == 0, rm == 5`) on x64 because copying it
    // to a trampoline would point to the wrong target without displacement fixup.
    if modu == 0 && rm == 5 {
        return if is_x64 { None } else { Some(5) };
    }
    let mut len = 1usize;
    let mut has_disp32_base = false;
    if rm == 4 {
        let sib = *bytes.get(1)?;
        len += 1;
        if modu == 0 && (sib & 0x07) == 5 {
            has_disp32_base = true;
        }
    }
    match modu {
        0 => {
            if has_disp32_base {
                len += 4;
            }
        }
        1 => len += 1,
        2 => len += 4,
        _ => {}
    }
    (bytes.len() >= len).then_some(len)
}

fn decode_one_prologue_insn(bytes: &[u8], is_x64: bool) -> Option<usize> {
    let mut i = 0usize;
    let mut rex_w = false;
    let mut op_size_override = false;

    while i < bytes.len() {
        let b = bytes[i];
        if b == 0x66 {
            op_size_override = true;
            i += 1;
        } else if is_x64 && (0x40..=0x4F).contains(&b) {
            rex_w = (b & 0x08) != 0;
            i += 1;
        } else {
            break;
        }
    }
    let op = *bytes.get(i)?;
    i += 1;

    match op {
        // `push r`, `pop r`, `nop`
        0x50..=0x5F | 0x90 => Some(i),
        // `push imm8`
        0x6A => (bytes.len() > i).then_some(i + 1),
        // `push imm32`
        0x68 => (bytes.len() >= i + 4).then_some(i + 4),
        // `mov r32/r64, imm32/imm64`
        0xB8..=0xBF => {
            let imm = if rex_w {
                8
            } else if op_size_override {
                2
            } else {
                4
            };
            (bytes.len() >= i + imm).then_some(i + imm)
        }
        // `mov`, `xor`, `sub`, `add`, `cmp`, `test`, `lea`, `and`, `or` (ModRM, no imm)
        0x00..=0x03
        | 0x08..=0x0B
        | 0x20..=0x23
        | 0x28..=0x2B
        | 0x30..=0x33
        | 0x38..=0x3B
        | 0x84..=0x8B
        | 0x8D => {
            let m = decode_modrm_len(&bytes[i..], is_x64)?;
            Some(i + m)
        }
        // Group 1 `80 / 83` (`sub rsp, imm8`, `cmp r/m, imm8`, etc.) and `C6` (`mov r/m8, imm8`)
        0x80 | 0x83 | 0xC6 => {
            let m = decode_modrm_len(&bytes[i..], is_x64)?;
            (bytes.len() > i + m).then_some(i + m + 1)
        }
        // Group 1 `81` (`sub rsp, imm32`) and `C7` (`mov r/m32, imm32`)
        0x81 | 0xC7 => {
            let m = decode_modrm_len(&bytes[i..], is_x64)?;
            let imm = if op_size_override { 2 } else { 4 };
            (bytes.len() >= i + m + imm).then_some(i + m + imm)
        }
        // `FF /6` (`push r/m`) — explicitly reject `FF /4` jmp and `FF /2` call
        0xFF => {
            let modrm = *bytes.get(i)?;
            let reg = (modrm >> 3) & 0x07;
            if reg != 6 {
                return None;
            }
            let m = decode_modrm_len(&bytes[i..], is_x64)?;
            Some(i + m)
        }
        // Two-byte opcodes: `0F 1F` multi-byte NOP, `0F B6`/`0F B7` movzx
        0x0F => {
            let op2 = *bytes.get(i)?;
            i += 1;
            match op2 {
                0x1F | 0xB6 | 0xB7 | 0xBE | 0xBF => {
                    let m = decode_modrm_len(&bytes[i..], is_x64)?;
                    Some(i + m)
                }
                _ => None,
            }
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_driver_service_types_and_allows_user_services() {
        assert!(is_driver_service_type(0x01));
        assert!(is_driver_service_type(0x02));
        assert!(is_driver_service_type(0x08));
        assert!(!is_driver_service_type(0x10)); // SERVICE_WIN32_OWN_PROCESS
        assert!(!is_driver_service_type(0x20)); // SERVICE_WIN32_SHARE_PROCESS
    }

    #[test]
    fn recognizes_scm_import_dlls_and_synthetic_handles() {
        assert!(is_scm_import_dll("ADVAPI32.dll"));
        assert!(is_scm_import_dll(
            "api-ms-win-service-management-l1-1-0.dll"
        ));
        assert!(!is_scm_import_dll("ntdll.dll"));
        assert!(!is_scm_import_dll("kernel32.dll"));
        assert!(is_synthetic_handle(SYNTHETIC_SCM_HANDLE));
        assert!(is_synthetic_handle(SYNTHETIC_SVC_HANDLE));
        assert!(!is_synthetic_handle(0));
    }

    #[test]
    fn matches_administrators_sid_and_runas_verb() {
        assert!(is_administrators_sid_bytes(&ADMINISTRATORS_SID_BYTES));
        let mut users_sid = ADMINISTRATORS_SID_BYTES;
        users_sid[12] = 0x21; // S-1-5-32-545 (Users)
        assert!(!is_administrators_sid_bytes(&users_sid));

        assert!(is_runas_verb_ansi(b"runas"));
        assert!(is_runas_verb_ansi(b"RunAs"));
        assert!(!is_runas_verb_ansi(b"open"));
        assert!(!is_runas_verb_ansi(b"runasuser"));

        let runas_w: Vec<u16> = "RuNaS".encode_utf16().collect();
        let open_w: Vec<u16> = "open".encode_utf16().collect();
        assert!(is_runas_verb_wide(&runas_w));
        assert!(!is_runas_verb_wide(&open_w));

        let g: Vec<u16> = r"Global\cls-magic2-read".encode_utf16().collect();
        let rewritten = rewrite_global_to_local_wide(&g).unwrap();
        assert_eq!(
            String::from_utf16_lossy(&rewritten[..rewritten.len() - 1]),
            r"Local\cls-magic2-read"
        );
        let g_lower: Vec<u16> = r"GLOBAL\ev1".encode_utf16().collect();
        let rewritten2 = rewrite_global_to_local_wide(&g_lower).unwrap();
        assert_eq!(
            String::from_utf16_lossy(&rewritten2[..rewritten2.len() - 1]),
            r"Local\ev1"
        );
        let local: Vec<u16> = r"Local\foo".encode_utf16().collect();
        assert!(rewrite_global_to_local_wide(&local).is_none());
        let bare: Vec<u16> = r"Global\".encode_utf16().collect();
        assert!(rewrite_global_to_local_wide(&bare).is_none());

        let cmd_ok: Vec<u16> = "  412   416  ".encode_utf16().collect();
        assert_eq!(parse_two_decimal_handles_wide(&cmd_ok), Some((412, 416)));
        let cmd_zero: Vec<u16> = "0 416".encode_utf16().collect();
        assert_eq!(parse_two_decimal_handles_wide(&cmd_zero), None);
        let cmd_extra: Vec<u16> = "412 416 999".encode_utf16().collect();
        assert_eq!(parse_two_decimal_handles_wide(&cmd_extra), None);
        let cmd_bad: Vec<u16> = "abc 416".encode_utf16().collect();
        assert_eq!(parse_two_decimal_handles_wide(&cmd_bad), None);
    }

    #[test]
    fn decodes_real_windows_11_x64_and_x86_prologues() {
        // Real Windows 11 x64 kernelbase!CheckTokenMembership:
        // `40 53` (push rbx), `48 83 EC 20` (sub rsp, 20h) -> 6 bytes
        assert_eq!(
            decode_prologue_len(&[0x40, 0x53, 0x48, 0x83, 0xEC, 0x20, 0xC6], 5, true),
            Some(6)
        );
        // Real Windows 11 x64 kernelbase!GetTokenInformation:
        // `48 83 EC 38` (4), `4C 8B 54 24 60` (5) -> 9 bytes
        assert_eq!(
            decode_prologue_len(
                &[0x48, 0x83, 0xEC, 0x38, 0x4C, 0x8B, 0x54, 0x24, 0x60],
                5,
                true
            ),
            Some(9)
        );
        // Real Windows 11 x64 kernelbase!CreateProcessInternalW:
        // `40 53` (2), `56` (1), `57` (1), `41 54` (2) -> 6 bytes
        assert_eq!(
            decode_prologue_len(&[0x40, 0x53, 0x56, 0x57, 0x41, 0x54, 0x41, 0x55], 5, true),
            Some(6)
        );
        // Real Windows 11 x64 kernelbase!CreateProcessW:
        // `4C 8B DC` (3), `48 83 EC 68` (4) -> 7 bytes
        assert_eq!(
            decode_prologue_len(&[0x4C, 0x8B, 0xDC, 0x48, 0x83, 0xEC, 0x68], 5, true),
            Some(7)
        );
        // Rejects RIP-relative `mov rax, [rip+disp32]` (`48 8B 05 ...`) on x64.
        assert_eq!(
            decode_prologue_len(&[0x48, 0x8B, 0x05, 0x11, 0x22, 0x33, 0x44], 5, true),
            None
        );
        // Real Windows 11 x86 windows.storage!ShellExecuteExW:
        // `68 D0 00 00 00` (push 0xD0 -> 5 bytes)
        assert_eq!(
            decode_prologue_len(&[0x68, 0xD0, 0x00, 0x00, 0x00, 0xB8], 5, false),
            Some(5)
        );
        // Real Windows 11 x64 kernelbase named-object exports:
        // CreateFileMappingNumaW / CreateEventExW / CreateMutexExW / CreateSemaphoreExW:
        // `48 89 5C 24 08` (mov [rsp+8], rbx -> 5 bytes)
        assert_eq!(
            decode_prologue_len(&[0x48, 0x89, 0x5C, 0x24, 0x08, 0x57], 5, true),
            Some(5)
        );
        // OpenFileMappingW / OpenEventW / OpenMutexW:
        // `48 8B C4` (3), `55` (1), `53` (1) -> 5 bytes
        assert_eq!(
            decode_prologue_len(&[0x48, 0x8B, 0xC4, 0x55, 0x53, 0x56], 5, true),
            Some(5)
        );
        // OpenSemaphoreW:
        // `4C 8B DC` (3), `49 89 5B 08` (4) -> 7 bytes
        assert_eq!(
            decode_prologue_len(&[0x4C, 0x8B, 0xDC, 0x49, 0x89, 0x5B, 0x08, 0x57], 5, true),
            Some(7)
        );
    }
}
