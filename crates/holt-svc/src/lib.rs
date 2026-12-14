#![deny(unsafe_op_in_unsafe_fn)]

//! `holt-svc` LocalSystem broker service library.

pub mod anticheat;
pub mod box_store;
pub mod cmdline;
pub mod env_block;
pub mod installer;
pub mod portal;
pub mod rpc;

#[cfg(windows)]
pub mod box_registry;
#[cfg(windows)]
pub mod desktop;
#[cfg(windows)]
pub mod driver;
#[cfg(windows)]
pub mod hid;
#[cfg(windows)]
pub mod launcher;
#[cfg(windows)]
pub mod reg_hive;
#[cfg(windows)]
pub mod security;
#[cfg(windows)]
pub mod service;
#[cfg(windows)]
pub mod token;
