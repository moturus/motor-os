pub mod archive;
mod crypto;
pub mod format;
#[cfg(feature = "git")]
mod git_refs;
#[cfg(feature = "git")]
mod git_tree;
#[cfg(target_os = "motor")]
mod hook;
mod inputs;
pub mod installation;
#[cfg(target_os = "motor")]
mod motor;
pub mod package;
#[cfg(target_os = "motor")]
mod place;
mod spec;
pub mod temp;
#[cfg(test)]
mod tests;

use std::io::{self, ErrorKind};

pub(crate) fn invalid(message: impl Into<String>) -> io::Error {
    io::Error::new(ErrorKind::InvalidData, message.into())
}
