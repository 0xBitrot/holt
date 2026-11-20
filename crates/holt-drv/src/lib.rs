#![no_std]
#![deny(unsafe_op_in_unsafe_fn)]

//! Windows kernel minifilter driver crate (`holt.sys`).
//!
//! Platform-independent wire decoding, path normalization, policy evaluation,
//! directory merging, and HID descriptor classification live in `holt-abi`,
//! `holt-vfs-core`, and `holt-hid`. Windows kernel FFI and `FltMgr` callbacks
//! compile only when targeting Windows.

#[cfg(target_os = "windows")]
extern crate alloc;

pub use holt_abi as abi;
pub use holt_hid as hid;
pub use holt_vfs_core as vfs;

pub mod policy_net;

#[cfg(target_os = "windows")]
pub mod windows;

#[cfg(not(target_os = "windows"))]
pub mod stub {
    //! Host-side placeholder compiled on non-Windows targets so the workspace
    //! dependency graph and `#![no_std]` invariants stay checked natively.

    /// Returns the expected ABI version compiled into the driver crate.
    pub const fn expected_abi_version() -> u32 {
        holt_abi::HOLT_ABI_VERSION
    }
}
