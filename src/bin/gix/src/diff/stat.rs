use crate::display::{Display, Style};
use std::io::{self, Write};

use super::{
    BStr, ByteSlice, Cancellation, Pair, Resolver, content, diff_render, mode, patch_name,
    path_policy,
};

pub(super) struct FileStat {
    name: Vec<u8>,
    change: Change,
}

#[derive(Clone, Copy)]
enum Change {
    Lines { added: usize, removed: usize },
    Binary { before: usize, after: usize },
}

impl FileStat {
    pub(super) fn new(
        path: &BStr,
        pair: &Pair,
        same_object: bool,
        resolver: &mut Resolver<'_>,
        cancellation: &Cancellation,
    ) -> crate::Result<Self> {
        let (before, after) = (content(&pair.old), content(&pair.new));
        let policy = path_policy(
            path,
            mode(&pair.old),
            mode(&pair.new),
            resolver,
            cancellation,
        )?;
        let change = if policy.binary.is_binary(&before, &after) {
            // Git shows just "Bin" for a staged mode change of the same object.
            let (before, after) = if same_object {
                (0, 0)
            } else {
                (before.len(), after.len())
            };
            Change::Binary { before, after }
        } else {
            let (added, removed) = if before == after {
                (0, 0)
            } else {
                diff_render::prepare_text(path, &before, &after, policy.algorithm, cancellation)?
                    .line_counts()
            };
            Change::Lines {
                added: added as usize,
                removed: removed as usize,
            }
        };
        Ok(Self {
            name: patch_name("", path, resolver.quote_path()),
            change,
        })
    }
}

pub(super) fn write(
    files: &[FileStat],
    cancellation: &Cancellation,
    display: Display,
    out: &mut impl Write,
) -> crate::Result {
    if files.is_empty() {
        return Ok(());
    }
    let (mut longest_name, mut max_lines, mut binary_width) = (0, 0, 0);
    let (mut insertions, mut deletions) = (0_u64, 0_u64);
    for file in files {
        cancellation.check()?;
        longest_name = longest_name.max(file.name.chars().count());
        match file.change {
            Change::Lines { added, removed } => {
                max_lines = max_lines.max(added + removed);
                insertions += added as u64;
                deletions += removed as u64;
            }
            Change::Binary { before, after } => {
                binary_width =
                    binary_width.max(digits(before) + " ->  bytes".len() + digits(after));
            }
        }
    }
    let number_width = digits(max_lines).max(if binary_width > 0 { 3 } else { 1 });
    // Git's default 80-column layout shares the space between the path and the graph.
    // Long paths can use five eighths of the width, or more when the graph is short.
    let available = 80 - 6 - number_width;
    let graph = max_lines.max(binary_width).min(available - 50);
    let name_width = longest_name.min(available - graph);
    let graph_width = available - name_width;
    for file in files {
        cancellation.check()?;
        write_name(&file.name, name_width, display, out)?;
        match file.change {
            Change::Lines { added, removed } => {
                write!(out, "{:>number_width$}", added + removed)?;
                if added + removed != 0 {
                    let (plus, minus) = bars(added, removed, graph_width, max_lines);
                    out.write_all(b" ")?;
                    if plus != 0 {
                        display.span(out, Style::Added, &["+".repeat(plus).as_bytes()])?;
                    }
                    if minus != 0 {
                        display.span(out, Style::Removed, &["-".repeat(minus).as_bytes()])?;
                    }
                }
            }
            Change::Binary { before, after } => {
                write!(out, "{:>number_width$}", "Bin")?;
                if before != 0 || after != 0 {
                    write!(out, " {before} -> {after} bytes")?;
                }
            }
        }
        writeln!(out)?;
    }
    let plural = |count: u64| if count == 1 { "" } else { "s" };
    write!(
        out,
        " {} file{} changed",
        files.len(),
        plural(files.len() as u64)
    )?;
    if insertions > 0 || deletions == 0 {
        write!(out, ", {insertions} insertion{}(+)", plural(insertions))?;
    }
    if deletions > 0 || insertions == 0 {
        write!(out, ", {deletions} deletion{}(-)", plural(deletions))?;
    }
    writeln!(out)?;
    Ok(())
}

fn digits(n: usize) -> usize {
    n.checked_ilog10().unwrap_or(0) as usize + 1
}

fn write_name(
    mut name: &[u8],
    width: usize,
    display: Display,
    out: &mut impl Write,
) -> io::Result<()> {
    out.write_all(b" ")?;
    let mut len = name.chars().count();
    if len > width {
        out.write_all(b"...")?;
        let start = name
            .char_indices()
            .nth(len - (width - 3))
            .expect("suffix fits")
            .0;
        name = &name[start..];
        // Prefer a whole path component when the suffix contains one.
        if let Some(slash) = name.find_byte(b'/') {
            name = &name[slash..];
        }
        len = 3 + name.chars().count();
    }
    display.span(out, Style::Plain, &[name])?;
    write!(out, "{:padding$} | ", "", padding = width - len)
}

fn bars(added: usize, removed: usize, width: usize, max_lines: usize) -> (usize, usize) {
    if max_lines <= width {
        return (added, removed);
    }
    // Scale the total and the smaller side. Every nonzero side gets a visible mark.
    let scale = |lines| {
        if lines == 0 {
            0
        } else {
            1 + lines * (width - 1) / max_lines
        }
    };
    let total = scale(added + removed);
    if added < removed {
        let plus = scale(added);
        (plus, (total - plus).max(1))
    } else {
        let minus = scale(removed);
        ((total - minus).max(1), minus)
    }
}
