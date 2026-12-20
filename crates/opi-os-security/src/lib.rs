//! OS security calls for owners, access lists and relative opens
//!
//! Used by opi-crash and the opi-hub GDB door and tests
//! Never holds rules and keeps unsafe in its Windows module

#[cfg(windows)]
mod windows;
#[cfg(windows)]
pub use windows::*;
