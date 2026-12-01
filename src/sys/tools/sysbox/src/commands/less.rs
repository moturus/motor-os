//! `less`: a pager for a file or for standard input.
//!
//! The terminal is crossterm's, as it is for red and rmux: Motor OS has no
//! termios, no ioctl and no signals, so a console is always raw and a terminal
//! that changes shape says so in band, among the keys (docs/tui.md). What is
//! left here is what a pager does with them.
//!
//! Paging needs two terminal streams: stdout to paint on, and either terminal
//! stdin or Motor's synthesized fd 3 to read keys from. The latter keeps the
//! session terminal available when a pipeline or redirect supplies the data on
//! stdin.

mod document;
mod sgr;
mod stream;

use std::io::{self, IsTerminal, Read, Write};

use document::Document;
use stream::{Stream, Update};

use crossterm::event::{self, Event, KeyCode, KeyEvent, KeyEventKind, KeyModifiers};
use crossterm::style::{Attribute, Print, SetAttribute};
use crossterm::terminal::{
    disable_raw_mode, enable_raw_mode, Clear, ClearType, EnterAlternateScreen, LeaveAlternateScreen,
};
use crossterm::{cursor, execute, queue};

/// VT100's geometry, and what crossterm answers with when nothing has said
/// otherwise: no report yet, and no `$COLUMNS`/`$LINES` from a terminal owner.
const FALLBACK_SIZE: (u16, u16) = (80, 24);

const KEY_HINT: &str = "  [space/b: page, j/k: line, g/G: top/end, q: quit]";

fn print_usage_and_exit(exit_code: i32) -> ! {
    eprintln!("usage: less [-FR] [--] [FILENAME]");
    std::process::exit(exit_code);
}

pub fn do_command(args: &[String]) {
    let (mut fit, mut color, mut options) = (false, false, true);
    let mut file = None;
    for arg in &args[1..] {
        if options && arg == "--help" {
            print_usage_and_exit(0);
        }
        if options && arg == "--" {
            options = false;
            continue;
        }
        if options && arg.starts_with('-') && arg.len() > 1 {
            for flag in arg[1..].chars() {
                match flag {
                    'F' => fit = true,
                    'R' => color = true,
                    _ => print_usage_and_exit(1),
                }
            }
        } else if file.replace(arg.as_str()).is_some() {
            print_usage_and_exit(1);
        }
    }

    // Probe fd 3 before opening a file that could reuse its descriptor.
    let stdin_terminal = io::stdin().is_terminal();
    let interactive = io::stdout().is_terminal()
        && (stdin_terminal || moto_rt::fs::is_terminal(moto_rt::FD_TERMINAL));
    if file.is_none() && stdin_terminal {
        eprintln!("less: missing filename.");
        print_usage_and_exit(1);
    }
    if let Err(err) = display(file, interactive, fit, color) {
        eprintln!("less: {}: {err}", file.unwrap_or("(stdin)"));
        std::process::exit(1);
    }
}

fn display(file: Option<&str>, interactive: bool, fit: bool, color: bool) -> io::Result<()> {
    if !interactive {
        let bytes = match file {
            Some(path) => std::fs::read(path)?,
            None => {
                let mut bytes = Vec::new();
                io::stdin().read_to_end(&mut bytes)?;
                bytes
            }
        };
        std::str::from_utf8(&bytes).map_err(|_| {
            io::Error::new(io::ErrorKind::InvalidData, "can't display a binary file")
        })?;
        let mut out = io::stdout().lock();
        out.write_all(&bytes)?;
        return out.flush();
    }

    let (cols, rows) = terminal_size();
    let mut pager = Pager {
        name: file.unwrap_or("(stdin)"),
        document: Document::new(cols, color),
        cols,
        height: usize::from(rows.max(2)) - 1,
        top: 0,
        eof: file.is_some(),
    };
    if let Some(path) = file {
        pager.document.append(&std::fs::read(path)?, true)?;
    } else {
        // One row beyond the first page distinguishes a longer document from
        // one that fits exactly, even if its last line has no newline.
        let first_page = pager.height + usize::from(fit);
        while !pager.eof && pager.document.rows().len() < first_page {
            let chunk = stream::read_chunk()?;
            pager.eof = chunk.is_empty();
            pager.document.append(&chunk, pager.eof)?;
        }
    }
    if fit && pager.eof && pager.document.rows().len() <= pager.height {
        return pager.document.print(&mut io::stdout().lock());
    }
    pager.page()
}

/// The terminal's size as columns and rows.
///
/// `window_size` rather than `size`, as red does: on Motor OS this is the last
/// size the terminal reported in band, failing that `$COLUMNS`/`$LINES`, which
/// a pane's or a session's owner sets before the program exists, and failing
/// both 80x24. It asks the terminal nothing and cannot block.
fn terminal_size() -> (u16, u16) {
    match crossterm::terminal::window_size() {
        Ok(size) if size.columns > 0 && size.rows > 0 => (size.columns, size.rows),
        _ => FALLBACK_SIZE,
    }
}

struct Pager<'a> {
    name: &'a str,
    document: Document,
    cols: u16,
    height: usize,
    top: usize,
    eof: bool,
}

impl Pager<'_> {
    fn page(&mut self) -> io::Result<()> {
        event::enable_ctrl_c_events()?;
        let _guard = TerminalGuard::new();
        let mut stream = if self.eof {
            None
        } else {
            Some(Stream::start()?)
        };
        let mut requested_top = 0usize;
        loop {
            let bottom = requested_top.saturating_add(self.height);
            let available = self.document.rows().len();
            let need_more = !self.eof && bottom >= available;
            // Paint a complete page before looking for the next row or EOF.
            if self.eof || bottom <= available {
                self.top = requested_top.min(self.max_top());
                requested_top = self.top;
                self.render(&mut io::stdout().lock())?;
            }
            let event = match &mut stream {
                Some(stream) => match stream.next(need_more)? {
                    Update::Input(chunk) => {
                        let chunk = chunk?;
                        self.eof = chunk.is_empty();
                        self.document.append(&chunk, self.eof)?;
                        continue;
                    }
                    Update::Terminal(event) => event,
                },
                None => event::read(),
            };
            match event {
                Ok(Event::Key(key)) if key.kind == KeyEventKind::Press => match command_of(key) {
                    Some(Command::Quit) => return Ok(()),
                    Some(Command::Scroll(scroll)) => requested_top = self.scroll(scroll),
                    None => (),
                },
                Ok(Event::Resize(cols, rows)) if cols > 0 && rows > 0 => {
                    self.resize(cols, rows)?;
                    requested_top = self.top;
                }
                Ok(_) => (),
                Err(_) => return Ok(()),
            }
        }
    }

    fn max_top(&self) -> usize {
        self.document.rows().len().saturating_sub(self.height)
    }

    fn resize(&mut self, cols: u16, rows: u16) -> io::Result<()> {
        let anchor = self.document.rows().get(self.top).map_or(0, |row| row.line);

        self.height = usize::from(rows.max(2)) - 1;
        if cols != self.cols {
            self.cols = cols;
            self.document.resize(cols, self.eof)?;
        }

        self.top = self
            .document
            .rows()
            .iter()
            .position(|row| row.line == anchor)
            .unwrap_or(0)
            .min(self.max_top());
        Ok(())
    }

    fn scroll(&self, scroll: Scroll) -> usize {
        let half = (self.height / 2).max(1);
        match scroll {
            Scroll::PageDown => self.top + self.height,
            Scroll::PageUp => self.top.saturating_sub(self.height),
            Scroll::HalfPageDown => self.top + half,
            Scroll::HalfPageUp => self.top.saturating_sub(half),
            Scroll::LineDown => self.top + 1,
            Scroll::LineUp => self.top.saturating_sub(1),
            Scroll::Top => 0,
            Scroll::Bottom => usize::MAX,
        }
    }

    fn status(&self) -> String {
        let total = self.document.rows().len();
        let last = (self.top + self.height).min(total);
        let percent = (last * 100).checked_div(total).unwrap_or(100);

        let mut status = if !self.eof {
            format!("{} {last} lines", self.name)
        } else if last >= total {
            format!("{} (END) {total} lines", self.name)
        } else {
            format!("{} {last}/{total} lines ({percent}%)", self.name)
        };
        status.push_str(KEY_HINT);

        status.chars().take(usize::from(self.cols)).collect()
    }

    fn render(&self, out: &mut impl Write) -> std::io::Result<()> {
        for idx in 0..self.height {
            queue!(out, cursor::MoveTo(0, idx as u16))?;
            let mut width = 0;
            if let Some(row) = self.document.rows().get(self.top + idx) {
                row.paint(out)?;
                width = row.width;
            }
            self.clear_tail(out, width)?;
        }

        queue!(out, cursor::MoveTo(0, self.height as u16))?;
        queue!(out, SetAttribute(Attribute::Reverse))?;
        let status = self.status();
        queue!(out, Print(&status))?;
        self.clear_tail(out, status.chars().count())?;
        queue!(out, SetAttribute(Attribute::Reset))?;

        out.flush()
    }

    /// Clears what a shorter previous row left behind — and only then: erasing
    /// from the last column of a full-width row takes the character that was
    /// just written there, because the cursor is still standing on it.
    fn clear_tail(&self, out: &mut impl Write, width: usize) -> std::io::Result<()> {
        if width < usize::from(self.cols) {
            queue!(out, Clear(ClearType::UntilNewLine))?;
        }
        Ok(())
    }
}

enum Command {
    Quit,
    Scroll(Scroll),
}

enum Scroll {
    PageDown,
    PageUp,
    HalfPageDown,
    HalfPageUp,
    LineDown,
    LineUp,
    Top,
    Bottom,
}

/// What the pager makes of one key, or `None` for one it has no use for.
fn command_of(key: KeyEvent) -> Option<Command> {
    let ctrl = key.modifiers.contains(KeyModifiers::CONTROL);
    Some(match key.code {
        KeyCode::Char('c') if ctrl => Command::Quit,
        KeyCode::Char('q' | 'Q') | KeyCode::Esc => Command::Quit,
        KeyCode::Char(' ' | 'f') | KeyCode::PageDown => Command::Scroll(Scroll::PageDown),
        KeyCode::Char('b') | KeyCode::PageUp => Command::Scroll(Scroll::PageUp),
        KeyCode::Char('d') => Command::Scroll(Scroll::HalfPageDown),
        KeyCode::Char('u') => Command::Scroll(Scroll::HalfPageUp),
        KeyCode::Char('j') | KeyCode::Down | KeyCode::Enter => Command::Scroll(Scroll::LineDown),
        KeyCode::Char('k') | KeyCode::Up => Command::Scroll(Scroll::LineUp),
        KeyCode::Char('g') | KeyCode::Home => Command::Scroll(Scroll::Top),
        KeyCode::Char('G') | KeyCode::End => Command::Scroll(Scroll::Bottom),
        _ => return None,
    })
}

struct TerminalGuard;

impl TerminalGuard {
    fn new() -> Self {
        enter();

        // `panic = "abort"` means `Drop` does not run on a panic, so the hook
        // is what gives the terminal back — before the message, or the user
        // reads it on the alternate screen and loses it with the screen.
        let default_hook = std::panic::take_hook();
        std::panic::set_hook(Box::new(move |info| {
            leave();
            default_hook(info);
        }));

        TerminalGuard
    }
}

impl Drop for TerminalGuard {
    fn drop(&mut self) {
        leave();
    }
}

/// The alternate screen, so that quitting gives back whatever the reader was
/// looking at, and no cursor, which a pager has no use for.
fn enter() {
    let _ = enable_raw_mode();
    let _ = execute!(std::io::stdout(), EnterAlternateScreen, cursor::Hide);
}

/// Put back everything [`enter`] took. Safe to call twice — the panic hook and
/// the guard both run on the ordinary path out.
fn leave() {
    let _ = execute!(std::io::stdout(), cursor::Show, LeaveAlternateScreen);
    let _ = disable_raw_mode();
    let _ = std::io::stdout().flush();
}
