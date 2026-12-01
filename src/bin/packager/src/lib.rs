pub mod archive;
pub mod crypto;
pub mod format;

use std::io::{self, ErrorKind};

pub(crate) fn invalid(message: impl Into<String>) -> io::Error {
    io::Error::new(ErrorKind::InvalidData, message.into())
}
