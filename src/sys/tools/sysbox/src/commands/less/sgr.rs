use std::fmt::Write as _;

#[derive(Clone, Copy, Default, Eq, PartialEq)]
pub(super) struct Style {
    attributes: u16,
    foreground: Option<Color>,
    background: Option<Color>,
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum Color {
    Basic(u8),
    Indexed(u8),
    Rgb(u8, u8, u8),
}

pub(super) enum Escape<'a> {
    Style(&'a str, Style),
    Incomplete,
    Literal,
}

impl Style {
    /// Read only complete SGR sequences. Other terminal controls stay visible
    /// as text, including a partial escape at end of input.
    pub(super) fn read(self, text: &str) -> Escape<'_> {
        if text == "\x1b" {
            return Escape::Incomplete;
        }
        let Some(body) = text.strip_prefix("\x1b[") else {
            return Escape::Literal;
        };
        // Bound lookahead when an unterminated sequence spans many pipe reads.
        const MAX_PARAMS_BYTES: usize = 128;
        let end = body
            .bytes()
            .take(MAX_PARAMS_BYTES + 1)
            .position(|byte| !(byte.is_ascii_digit() || byte == b';'));
        let Some(end) = end else {
            return if body.len() <= MAX_PARAMS_BYTES {
                Escape::Incomplete
            } else {
                Escape::Literal
            };
        };
        if body.as_bytes()[end] == b'm' {
            if let Some(style) = self.apply(&body[..end]) {
                return Escape::Style(&text[..end + 3], style);
            }
        }
        Escape::Literal
    }

    fn apply(mut self, parameters: &str) -> Option<Self> {
        let mut params = parameters.split(';').map(|s| {
            if s.is_empty() {
                Some(0)
            } else {
                s.parse::<u8>().ok()
            }
        });
        while let Some(code) = params.next() {
            let code = code?;
            match code {
                0 => self = Self::default(),
                1..=9 => self.attributes |= 1 << code,
                22 => self.attributes &= !((1 << 1) | (1 << 2)),
                23..=25 | 27..=29 => {
                    self.attributes &= !(1 << (code - 20));
                    if code == 25 {
                        self.attributes &= !(1 << 6);
                    }
                }
                30..=37 | 90..=97 => self.foreground = Some(Color::Basic(code)),
                40..=47 | 100..=107 => self.background = Some(Color::Basic(code)),
                39 => self.foreground = None,
                49 => self.background = None,
                38 | 48 => {
                    let color = match params.next()?? {
                        5 => Color::Indexed(params.next()??),
                        2 => Color::Rgb(params.next()??, params.next()??, params.next()??),
                        _ => return None,
                    };
                    if code == 38 {
                        self.foreground = Some(color);
                    } else {
                        self.background = Some(color);
                    }
                }
                _ => return None,
            }
        }
        Some(self)
    }

    /// Reapply the style when a viewport starts midway through a styled line.
    pub(super) fn prefix(self) -> String {
        let mut out = String::new();
        for code in 1..=9 {
            if self.attributes & (1 << code) != 0 {
                write!(out, "\x1b[{code}m").unwrap();
            }
        }
        for (selector, color) in [(38, self.foreground), (48, self.background)] {
            match color {
                Some(Color::Basic(n)) => write!(out, "\x1b[{n}m").unwrap(),
                Some(Color::Indexed(n)) => write!(out, "\x1b[{selector};5;{n}m").unwrap(),
                Some(Color::Rgb(r, g, b)) => write!(out, "\x1b[{selector};2;{r};{g};{b}m").unwrap(),
                None => {}
            }
        }
        out
    }
}
