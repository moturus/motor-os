pub mod archive;
pub mod crypto;
pub mod format;
pub mod git_refs;
pub mod git_tree;
pub mod inputs;
#[cfg(target_os = "motor")]
pub mod motor;
pub mod package;
pub mod spec;
pub mod temp;

use std::io::{self, ErrorKind};

pub(crate) fn invalid(message: impl Into<String>) -> io::Error {
    io::Error::new(ErrorKind::InvalidData, message.into())
}
