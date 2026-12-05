//! Minimal audited WDK FFI types, constants, and imports for `x86_64` Windows 11.

mod consts;
mod imports;
mod types;

pub use consts::*;
pub use imports::*;
pub use types::*;

pub type NtStatus = i32;
pub type Kirql = u8;
pub type Boolean = u8;
