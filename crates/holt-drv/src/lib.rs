#![no_std]
#![deny(unsafe_op_in_unsafe_fn)]

//! Windows kernel minifilter driver crate (`holt.sys`).
//!
//! Platform-independent wire decoding, path normalization, policy evaluation,
//! directory merging, and HID descriptor classification live in `holt-abi`,
//! `holt-vfs-core`, and `holt-hid`. Windows kernel bindings and `FltMgr`
//! callbacks are compiled only when targeting Windows.

pub use holt_abi as abi;
pub use holt_hid as hid;
pub use holt_vfs_core as vfs;

#[cfg(target_os = "windows")]
pub mod windows {
    //! Kernel entrypoints and WDK integration hooks.
    //!
    //! Populated with `wdk-sys` / `FltMgr` bindings when building `holt.sys`
    //! against the Enterprise WDK.

    /// Default test minifilter altitude inside the `FSFilter Virtualization`
    /// load order group (`130000`..=`139999`).
    pub const DEFAULT_ALTITUDE: &str = "135420";

    /// Four-byte pool allocation tag (`'tloH'` in little-endian memory order).
    pub const POOL_TAG: u32 = u32::from_le_bytes(*b"Holt");

    /// Placeholder status constant for the Windows driver skeleton.
    pub const STATUS_SUCCESS: i32 = 0;

    /// Returns the expected ABI version compiled into the driver.
    pub const fn expected_abi_version() -> u32 {
        holt_abi::HOLT_ABI_VERSION
    }
}

#[cfg(not(target_os = "windows"))]
pub mod stub {
    //! Host-side placeholder compiled on non-Windows targets so the workspace
    //! dependency graph and `#![no_std]` invariants stay checked natively.

    /// Returns the expected ABI version compiled into the driver crate.
    pub const fn expected_abi_version() -> u32 {
        holt_abi::HOLT_ABI_VERSION
    }
}
