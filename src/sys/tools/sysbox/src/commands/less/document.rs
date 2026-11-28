use std::io::{self, Write};

use super::super::wc::char_width;

pub(super) struct Row {
    pub line: usize,
    pub width: usize,
    text: String,
    ends_styled: bool,
}

impl Row {
    pub fn paint(&self, out: &mut impl Write) -> io::Result<()> {
        out.write_all(self.text.as_bytes())?;
        if self.ends_styled {
            out.write_all(b"\x1b[m")?;
        }
        Ok(())
    }
}

/// Keep the source for resize and parse new input only once, including a line
/// that stretches across many reads without a newline.
pub(super) struct Document {
    source: Vec<u8>,
    parsed: usize,
    color: bool,
    layout: Layout,
}

impl Document {
    pub fn new(cols: u16, color: bool) -> Self {
        Self {
            source: Vec::new(),
            parsed: 0,
            color,
            layout: Layout::new(cols),
        }
    }

    pub fn rows(&self) -> &[Row] {
        &self.layout.rows
    }

    pub fn append(&mut self, bytes: &[u8], eof: bool) -> io::Result<()> {
        self.source.extend_from_slice(bytes);
        let tail = &self.source[self.parsed..];
        let text = match std::str::from_utf8(tail) {
            Ok(text) => text,
            Err(e) if !eof && e.error_len().is_none() => {
                std::str::from_utf8(&tail[..e.valid_up_to()]).unwrap()
            }
            Err(_) => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "can't display a binary file",
                ))
            }
        };
        self.parsed += self.layout.append(text, self.color, eof);
        Ok(())
    }

    pub fn resize(&mut self, cols: u16, eof: bool) -> io::Result<()> {
        self.layout = Layout::new(cols);
        self.parsed = 0;
        self.append(&[], eof)
    }

    pub fn print(&self, out: &mut impl Write) -> io::Result<()> {
        for (index, row) in self.rows().iter().enumerate() {
            if index > 0 && self.rows()[index - 1].line != row.line {
                writeln!(out)?;
            }
            row.paint(out)?;
        }
        if self.source.ends_with(b"\n") {
            writeln!(out)?;
        }
        out.flush()
    }
}

struct Layout {
    rows: Vec<Row>,
    cols: usize,
    line: usize,
    line_width: usize,
    bold: bool,
    foreground: &'static str,
}

impl Layout {
    fn new(cols: u16) -> Self {
        Self {
            rows: Vec::new(),
            cols: usize::from(cols.max(1)),
            line: 0,
            line_width: 0,
            bold: false,
            foreground: "",
        }
    }

    fn row(&mut self, width: usize) -> &mut Row {
        if self.rows.last().is_none_or(|row| {
            row.line != self.line || (width != 0 && row.width != 0 && row.width + width > self.cols)
        }) {
            let mut text = String::new();
            if self.bold {
                text.push_str("\x1b[1m");
            }
            text.push_str(self.foreground);
            self.rows.push(Row {
                line: self.line,
                width: 0,
                text,
                ends_styled: self.bold || !self.foreground.is_empty(),
            });
        }
        self.rows.last_mut().unwrap()
    }

    fn put(&mut self, ch: char) {
        let width = if ch.is_ascii() {
            1
        } else {
            char_width(ch) as usize
        };
        let row = self.row(width);
        row.text.push(ch);
        row.width += width;
        self.line_width += width;
    }

    fn append(&mut self, text: &str, color: bool, eof: bool) -> usize {
        // Only these complete SGR sequences may reach the terminal. In particular,
        // an incomplete sequence at a pipe boundary needs the next read to decide.
        const SGR: &[&str] = &[
            "\x1b[m", "\x1b[0m", "\x1b[1m", "\x1b[31m", "\x1b[32m", "\x1b[33m", "\x1b[36m",
        ];
        let mut rest = text;
        while !rest.is_empty() {
            if color && rest.starts_with('\x1b') {
                if let Some(&sgr) = SGR.iter().find(|sgr| rest.starts_with(**sgr)) {
                    let (bold, foreground) = match sgr {
                        "\x1b[m" | "\x1b[0m" => (false, ""),
                        "\x1b[1m" => (true, self.foreground),
                        _ => (self.bold, sgr),
                    };
                    let row = self.row(0);
                    row.text.push_str(sgr);
                    row.ends_styled = bold || !foreground.is_empty();
                    self.bold = bold;
                    self.foreground = foreground;
                    rest = &rest[sgr.len()..];
                    continue;
                }
                if !eof && SGR.iter().any(|sgr| sgr.starts_with(rest)) {
                    break;
                }
            }
            if !eof && rest == "\r" {
                break;
            }
            let ch = rest.chars().next().unwrap();
            rest = &rest[ch.len_utf8()..];
            match ch {
                '\r' if rest.starts_with('\n') => (),
                '\n' => {
                    self.row(0);
                    self.line += 1;
                    self.line_width = 0;
                }
                '\t' => {
                    for _ in 0..(8 - self.line_width % 8) {
                        self.put(' ');
                    }
                }
                ch if ch.is_ascii_control() => {
                    self.put('^');
                    self.put(char::from((ch as u8) ^ 0x40));
                }
                ch if ch.is_control() => {
                    for visible in ch.escape_unicode() {
                        self.put(visible);
                    }
                }
                ch => self.put(ch),
            }
        }
        text.len() - rest.len()
    }
}
