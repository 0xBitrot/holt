//! Minimal, dependency-free x86 / x64 inline detour engine for `holt-shim`.
//!
//! Supports three safe Windows system-DLL patching strategies:
//! 1. 32-bit `/hotpatch` (`CC/90` × 5 + `8B FF` `mov edi, edi`): atomic 2-byte
//!    short jump (`EB F9`) to a 5-byte `E9 rel32` placed immediately before entry.
//! 2. Indirect-jump thunks (`FF 25 disp32` / `48 FF 25 disp32`, used by
//!    `shell32!ShellExecuteExW/A` and delay-load / API-set forwarders).
//! 3. Standard x86/x64 prologues copied whole-instruction-by-instruction into an
//!    executable trampoline page (allocated within ±2 GiB on x64 so the patch
//!    site only ever needs 5 bytes).

use core::ffi::c_void;
#[cfg(target_arch = "x86_64")]
use core::mem::size_of;
use core::ptr::copy_nonoverlapping;
#[cfg(target_arch = "x86")]
use core::ptr::null_mut;

use windows_sys::Win32::System::Diagnostics::Debug::FlushInstructionCache;
use windows_sys::Win32::System::Memory::{
    MEM_COMMIT, MEM_RESERVE, PAGE_EXECUTE_READWRITE, VirtualAlloc, VirtualProtect,
};
#[cfg(target_arch = "x86_64")]
use windows_sys::Win32::System::Memory::{MEM_FREE, MEMORY_BASIC_INFORMATION, VirtualQuery};
use windows_sys::Win32::System::Threading::GetCurrentProcess;

use crate::decode_prologue_len;

const TRAMPOLINE_SLOT_SIZE: usize = 64;

/// Installs an inline detour on `target`, redirecting execution to `hook` and
/// returning an executable trampoline address that invokes the original function.
///
/// # Safety
/// `target` must point to the valid entry point of an executable function matching
/// `hook`'s calling convention and signature.
pub unsafe fn install_detour(target: *mut u8, hook: usize) -> Option<usize> {
    if target.is_null() || hook == 0 {
        return None;
    }

    // 1. 32-bit Microsoft `/hotpatch` fast path: 5 padding bytes + `8B FF`.
    #[cfg(target_arch = "x86")]
    {
        // SAFETY: Reading 7 bytes around a valid Win32 function entry in a DLL image.
        let (has_mov_edi_edi, has_pad) = unsafe {
            let entry = core::slice::from_raw_parts(target, 2);
            let pre = core::slice::from_raw_parts(target.sub(5), 5);
            (
                entry == [0x8B, 0xFF],
                pre.iter().all(|&b| b == 0xCC || b == 0x90),
            )
        };
        if has_mov_edi_edi && has_pad {
            let patch_start = unsafe { target.sub(5) };
            let rel = (hook as isize).wrapping_sub(target as isize) as i32;
            let mut patch = [0u8; 7];
            patch[0] = 0xE9;
            patch[1..5].copy_from_slice(&rel.to_le_bytes());
            patch[5] = 0xEB;
            patch[6] = 0xF9;
            if unsafe { write_code_bytes(patch_start, &patch) } {
                return Some(unsafe { target.add(2) } as usize);
            }
            return None;
        }
    }

    // Read first 24 bytes of the target function entry.
    // SAFETY: Valid Win32 function entry inside mapped DLL `.text` section.
    let entry = unsafe { core::slice::from_raw_parts(target, 24) };

    // 2. Indirect JMP thunk (`FF 25 ...` on x86/x64 or `48 FF 25 ...` on x64).
    if let Some(tramp) = unsafe { try_hook_indirect_jmp(target, entry, hook) } {
        return Some(tramp);
    }

    // 3. Standard prologue copy (`>= 5` complete, position-independent instructions).
    let is_x64 = cfg!(target_arch = "x86_64");
    let copy_len = decode_prologue_len(entry, 5, is_x64)?;
    if copy_len > 32 {
        return None;
    }

    let slot = alloc_trampoline_slot(target as usize)?;
    // SAFETY: `slot` is freshly allocated RWX memory of `TRAMPOLINE_SLOT_SIZE` bytes.
    unsafe {
        copy_nonoverlapping(target, slot, copy_len);
        let resume_addr = (target as usize) + copy_len;
        write_abs_jump(slot.add(copy_len), resume_addr);

        // Relay at `slot + 48` so a 5-byte `E9 rel32` reaches `hook` even on x64.
        let relay = slot.add(48);
        write_abs_jump(relay, hook);

        let mut detour = [0x90u8; 32];
        let rel = (relay as isize).wrapping_sub((target as isize) + 5);
        let rel32 = i32::try_from(rel).ok()?;
        detour[0] = 0xE9;
        detour[1..5].copy_from_slice(&rel32.to_le_bytes());

        if !write_code_bytes(target, &detour[..copy_len]) {
            return None;
        }
        FlushInstructionCache(GetCurrentProcess(), slot.cast(), TRAMPOLINE_SLOT_SIZE);
    }
    Some(slot as usize)
}

unsafe fn try_hook_indirect_jmp(target: *mut u8, entry: &[u8], hook: usize) -> Option<usize> {
    #[cfg(target_arch = "x86")]
    {
        if entry.len() >= 6 && entry[0] == 0xFF && entry[1] == 0x25 {
            let slot = alloc_trampoline_slot(target as usize)?;
            // SAFETY: `FF 25 <abs32>` is position-independent on x86.
            unsafe {
                copy_nonoverlapping(entry.as_ptr(), slot, 6);
                let rel = (hook as isize).wrapping_sub((target as isize) + 5) as i32;
                let mut patch = [0x90u8; 6];
                patch[0] = 0xE9;
                patch[1..5].copy_from_slice(&rel.to_le_bytes());
                if !write_code_bytes(target, &patch) {
                    return None;
                }
                FlushInstructionCache(GetCurrentProcess(), slot.cast(), TRAMPOLINE_SLOT_SIZE);
            }
            Some(slot as usize)
        } else {
            None
        }
    }

    #[cfg(target_arch = "x86_64")]
    {
        let (inst_len, disp_off) = if entry.len() >= 6 && entry[0] == 0xFF && entry[1] == 0x25 {
            (6usize, 2usize)
        } else if entry.len() >= 7 && entry[0] == 0x48 && entry[1] == 0xFF && entry[2] == 0x25 {
            (7usize, 3usize)
        } else {
            return None;
        };
        let disp = i32::from_le_bytes([
            entry[disp_off],
            entry[disp_off + 1],
            entry[disp_off + 2],
            entry[disp_off + 3],
        ]);
        let ptr_slot = ((target as isize) + (inst_len as isize) + (disp as isize)) as u64;

        let slot = alloc_trampoline_slot(target as usize)?;
        // SAFETY: `slot` is RWX memory within ±2 GiB of `target`.
        unsafe {
            // Trampoline: `mov rax, <ptr_slot>; jmp qword ptr [rax]` (preserves delay-load).
            let mut orig = [0u8; 12];
            orig[0] = 0x48;
            orig[1] = 0xB8;
            orig[2..10].copy_from_slice(&ptr_slot.to_le_bytes());
            orig[10] = 0xFF;
            orig[11] = 0x20;
            copy_nonoverlapping(orig.as_ptr(), slot, orig.len());

            // Relay at `slot + 48`: `jmp qword ptr [rip+0]; <hook: u64>`.
            let relay = slot.add(48);
            write_abs_jump(relay, hook);

            let rel = (relay as isize).wrapping_sub((target as isize) + 5);
            let rel32 = i32::try_from(rel).ok()?;
            let mut patch = [0x90u8; 7];
            patch[0] = 0xE9;
            patch[1..5].copy_from_slice(&rel32.to_le_bytes());
            if !write_code_bytes(target, &patch[..inst_len]) {
                return None;
            }
            FlushInstructionCache(GetCurrentProcess(), slot.cast(), TRAMPOLINE_SLOT_SIZE);
        }
        Some(slot as usize)
    }

    #[cfg(not(any(target_arch = "x86", target_arch = "x86_64")))]
    {
        let _ = (target, entry, hook);
        None
    }
}

unsafe fn write_abs_jump(dst: *mut u8, target: usize) {
    #[cfg(target_arch = "x86_64")]
    {
        // `FF 25 00 00 00 00` (`jmp qword ptr [rip+0]`) + 8-byte target address.
        let mut jmp = [0u8; 14];
        jmp[0] = 0xFF;
        jmp[1] = 0x25;
        jmp[6..14].copy_from_slice(&(target as u64).to_le_bytes());
        // SAFETY: Caller reserves at least 14 bytes at `dst`.
        unsafe { copy_nonoverlapping(jmp.as_ptr(), dst, jmp.len()) };
    }
    #[cfg(target_arch = "x86")]
    {
        // `E9 rel32` (always reaches full 32-bit address space).
        let rel = (target as isize).wrapping_sub((dst as isize) + 5) as i32;
        let mut jmp = [0u8; 5];
        jmp[0] = 0xE9;
        jmp[1..5].copy_from_slice(&rel.to_le_bytes());
        // SAFETY: Caller reserves at least 5 bytes at `dst`.
        unsafe { copy_nonoverlapping(jmp.as_ptr(), dst, jmp.len()) };
    }
}

unsafe fn write_code_bytes(dst: *mut u8, bytes: &[u8]) -> bool {
    let mut old_prot = 0u32;
    // SAFETY: Temporarily marks code bytes RWX, patches, flushes icache, restores protection.
    if unsafe {
        VirtualProtect(
            dst.cast::<c_void>(),
            bytes.len(),
            PAGE_EXECUTE_READWRITE,
            &mut old_prot,
        )
    } == 0
    {
        return false;
    }
    unsafe {
        copy_nonoverlapping(bytes.as_ptr(), dst, bytes.len());
        let mut ignored = 0u32;
        let _ = VirtualProtect(dst.cast::<c_void>(), bytes.len(), old_prot, &mut ignored);
        FlushInstructionCache(GetCurrentProcess(), dst.cast::<c_void>(), bytes.len());
    }
    true
}

/// Allocates a small RWX trampoline buffer within ±2 GiB of `near_addr` on x64
/// (or anywhere on x86). Kept intentionally simple: one 4 KiB page per hook
/// (<= 8 hooks per installer process) avoids shared mutable allocator locks
/// inside `DllMain` / `LdrRegisterDllNotification`.
fn alloc_trampoline_slot(near_addr: usize) -> Option<*mut u8> {
    #[cfg(target_arch = "x86")]
    {
        let _ = near_addr;
        // SAFETY: Allocates one RWX page in the current process.
        let p = unsafe {
            VirtualAlloc(
                null_mut(),
                4096,
                MEM_COMMIT | MEM_RESERVE,
                PAGE_EXECUTE_READWRITE,
            )
        };
        (!p.is_null()).then_some(p.cast::<u8>())
    }
    #[cfg(target_arch = "x86_64")]
    {
        const GRANULARITY: usize = 0x10000; // 64 KiB Windows allocation granularity
        const MAX_DIST: usize = 0x7000_0000; // Stay comfortably inside ±2 GiB
        let aligned = near_addr & !(GRANULARITY - 1);

        // Search upward, then downward from `near_addr` using `VirtualQuery`.
        for dir in [true, false] {
            let mut cursor = aligned;
            let mut steps = 0usize;
            while steps < 4096 {
                steps += 1;
                let mut mbi: MEMORY_BASIC_INFORMATION = unsafe { core::mem::zeroed() };
                // SAFETY: Queries virtual memory region around `cursor`.
                let got = unsafe {
                    VirtualQuery(
                        cursor as *const c_void,
                        &mut mbi,
                        size_of::<MEMORY_BASIC_INFORMATION>(),
                    )
                };
                if got == 0 {
                    break;
                }
                if mbi.State == MEM_FREE {
                    let base = (mbi.BaseAddress as usize).next_multiple_of(GRANULARITY);
                    let region_end = (mbi.BaseAddress as usize).saturating_add(mbi.RegionSize);
                    if base + 4096 <= region_end && base.abs_diff(near_addr) < MAX_DIST {
                        // SAFETY: Attempts to reserve+commit a single RWX page at `base`.
                        let p = unsafe {
                            VirtualAlloc(
                                base as *const c_void,
                                4096,
                                MEM_COMMIT | MEM_RESERVE,
                                PAGE_EXECUTE_READWRITE,
                            )
                        };
                        if !p.is_null() {
                            return Some(p.cast::<u8>());
                        }
                    }
                }
                if dir {
                    let next = (mbi.BaseAddress as usize).saturating_add(mbi.RegionSize);
                    if next <= cursor || next.saturating_sub(near_addr) >= MAX_DIST {
                        break;
                    }
                    cursor = next;
                } else {
                    let base = mbi.BaseAddress as usize;
                    if base < GRANULARITY || near_addr.saturating_sub(base) >= MAX_DIST {
                        break;
                    }
                    cursor = base - GRANULARITY;
                }
            }
        }
        None
    }
}
