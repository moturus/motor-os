use std::io::{self, Write};

use gix::bstr::ByteSlice;
use motor_gix::{
    cancellation::Cancellation,
    display::{Display, Style},
};

pub fn show(
    repo: &gix::Repository,
    cancellation: &Cancellation,
    display: Display,
    out: impl Write,
) -> motor_gix::Result {
    let mut output = io::BufWriter::new(out);
    for info in repo.head_commit()?.ancestors().all()? {
        cancellation.check()?;
        let commit = info?.object()?;
        let message = commit.message()?;
        let title = message.title.trim_end();
        display.span(
            &mut output,
            Style::Commit,
            &[commit.short_id()?.to_string().as_bytes()],
        )?;
        if display.terminal {
            output.write_all(b" ")?;
            for chunk in title.utf8_chunks() {
                write!(output, "{}", chunk.valid().escape_debug())?;
                for byte in chunk.invalid() {
                    write!(output, "\\x{byte:02x}")?;
                }
            }
            writeln!(output)?;
            output.flush()?;
        } else {
            writeln!(output, " {}", title.to_str_lossy().escape_debug())?;
        }
    }
    cancellation.check()?;
    output.flush()?;
    cancellation.check()
}
