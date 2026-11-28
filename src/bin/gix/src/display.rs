use std::io::{self, Write};

/// Color and terminal quoting are independent: forced color can go to a pipe,
/// and a monochrome terminal still needs control bytes quoted.
#[derive(Clone, Copy, Default)]
pub struct Display {
    pub color: bool,
    pub terminal: bool,
}

#[derive(Clone, Copy)]
pub enum Style {
    Plain,
    Header,
    Hunk,
    Added,
    Removed,
    Commit,
}

impl Display {
    pub fn span(self, out: &mut impl Write, style: Style, parts: &[&[u8]]) -> io::Result<()> {
        let sgr: &[u8] = match style {
            Style::Plain => b"",
            Style::Header => b"\x1b[1m",
            Style::Hunk => b"\x1b[36m",
            Style::Added => b"\x1b[32m",
            Style::Removed => b"\x1b[31m",
            Style::Commit => b"\x1b[33m",
        };
        let styled = self.color && !sgr.is_empty();
        if styled {
            out.write_all(sgr)?;
        }
        for &part in parts {
            if self.terminal {
                terminal_text(out, part)?;
            } else {
                out.write_all(part)?;
            }
        }
        if styled {
            out.write_all(b"\x1b[m")?;
        }
        Ok(())
    }
}

fn terminal_text(out: &mut impl Write, bytes: &[u8]) -> io::Result<()> {
    for chunk in bytes.utf8_chunks() {
        let text = chunk.valid();
        let mut start = 0;
        for (offset, ch) in text.char_indices() {
            if !ch.is_control() || matches!(ch, '\t' | '\n') {
                continue;
            }
            out.write_all(&text.as_bytes()[start..offset])?;
            if ch.is_ascii() {
                out.write_all(&[b'^', (ch as u8) ^ 0x40])?;
            } else {
                write!(out, "{}", ch.escape_unicode())?;
            }
            start = offset + ch.len_utf8();
        }
        out.write_all(&text.as_bytes()[start..])?;
        for byte in chunk.invalid() {
            write!(out, "\\x{byte:02x}")?;
        }
    }
    Ok(())
}
