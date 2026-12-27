//! Wire helpers for terminal in-band resize notifications (private mode 2048),
//! and for the one-shot window query a client falls back to when it cannot
//! subscribe.

use alloc::{format, vec::Vec};

pub const ENABLE: &[u8] = b"\x1b[?2048h";
pub const DISABLE: &[u8] = b"\x1b[?2048l";
pub const DECRQM: &[u8] = b"\x1b[?2048$p";
pub const DECRPM_ENABLED: &[u8] = b"\x1b[?2048;1$y";
pub const DECRPM_DISABLED: &[u8] = b"\x1b[?2048;2$y";
/// `CSI 18 t`: how big is the text area? Cursor-free, and answered once.
pub const TEXT_AREA_QUERY: &[u8] = b"\x1b[18t";

/// A canonical size control emitted by a terminal application.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Command {
    Enable,
    Disable,
    Query,
    TextArea,
}

pub fn decrpm(enabled: bool) -> &'static [u8] {
    if enabled {
        DECRPM_ENABLED
    } else {
        DECRPM_DISABLED
    }
}

/// Build `CSI 48 ; rows ; cols ; height_px ; width_px t`.
pub fn report(rows: u16, cols: u16, height_px: u32, width_px: u32) -> Vec<u8> {
    format!("\x1b[48;{rows};{cols};{height_px};{width_px}t").into_bytes()
}

/// Build `CSI 8 ; rows ; cols t`, the answer to [`TEXT_AREA_QUERY`].
pub fn text_area(rows: u16, cols: u16) -> Vec<u8> {
    format!("\x1b[8;{rows};{cols}t").into_bytes()
}

/// Incrementally recognizes the canonical controls above.
///
/// Other bytes are copied exactly. A possible prefix is held until it either
/// completes or stops matching; [`Scanner::finish`] returns an incomplete final
/// prefix to the caller rather than losing it.
pub struct Scanner {
    swallow: bool,
    pending: [u8; DECRQM.len()],
    pending_len: usize,
}

impl Scanner {
    pub const fn new(swallow: bool) -> Self {
        Self {
            swallow,
            pending: [0; DECRQM.len()],
            pending_len: 0,
        }
    }

    /// Scan one stream fragment, appending pass-through bytes and commands.
    pub fn feed(&mut self, bytes: &[u8], output: &mut Vec<u8>, commands: &mut Vec<Command>) {
        for byte in bytes {
            self.pending[self.pending_len] = *byte;
            self.pending_len += 1;
            self.resolve(output, commands);
        }
    }

    /// Flush bytes held as a possible but incomplete command prefix.
    pub fn finish(&mut self, output: &mut Vec<u8>) {
        output.extend_from_slice(&self.pending[..self.pending_len]);
        self.pending_len = 0;
    }

    fn resolve(&mut self, output: &mut Vec<u8>, commands: &mut Vec<Command>) {
        loop {
            let pending = &self.pending[..self.pending_len];
            if let Some(command) = command(pending) {
                commands.push(command);
                if !self.swallow {
                    output.extend_from_slice(pending);
                }
                self.pending_len = 0;
                return;
            }
            if is_prefix(pending) {
                return;
            }

            output.push(self.pending[0]);
            self.pending.copy_within(1..self.pending_len, 0);
            self.pending_len -= 1;
            if self.pending_len == 0 {
                return;
            }
        }
    }
}

fn command(bytes: &[u8]) -> Option<Command> {
    match bytes {
        ENABLE => Some(Command::Enable),
        DISABLE => Some(Command::Disable),
        DECRQM => Some(Command::Query),
        TEXT_AREA_QUERY => Some(Command::TextArea),
        _ => None,
    }
}

fn is_prefix(bytes: &[u8]) -> bool {
    ENABLE.starts_with(bytes)
        || DISABLE.starts_with(bytes)
        || DECRQM.starts_with(bytes)
        || TEXT_AREA_QUERY.starts_with(bytes)
}
