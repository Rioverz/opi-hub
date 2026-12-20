//! Unix with access lists this crate cannot check: fails closed
//!
//! The POSIX answers, but no facts and no owner-only step

use std::fs::File;
use std::io;

use super::Facts;
#[cfg_attr(
    target_os = "linux",
    expect(unused_imports, reason = "Linux builds it for its test only")
)]
pub(crate) use super::posix::*;

const NOT_CHECKED: &str = "cannot check access lists on this system";

pub(crate) fn facts(_: &File) -> io::Result<Option<Facts>> {
    not_checked()
}

pub(crate) fn make_owner_only(_: &File) -> io::Result<()> {
    not_checked()
}

fn not_checked<T>() -> io::Result<T> {
    Err(io::Error::other(NOT_CHECKED))
}
