use std::{
    io::{self, IsTerminal, Write},
    process::{ChildStdin, Command, Stdio},
};

use clap::{Arg, ArgAction, ArgMatches};
use motor_gix::{Result, display::Display};

pub fn color_args(command: clap::Command) -> clap::Command {
    command
        .arg(
            Arg::new("color")
                .long("color")
                .num_args(0..=1)
                .require_equals(true)
                .default_missing_value("always")
                .value_parser(["auto", "always", "never"])
                .overrides_with("no-color")
                .help("Color output [default: auto]"),
        )
        .arg(
            Arg::new("no-color")
                .long("no-color")
                .action(ArgAction::SetTrue)
                .overrides_with("color")
                .help("Disable color"),
        )
}

pub fn show(
    command: &ArgMatches,
    no_pager: bool,
    render: impl FnOnce(Display, &mut dyn Write) -> Result,
) -> Result {
    let terminal = io::stdout().is_terminal();
    let capable = terminal && std::env::var_os("TERM").as_deref() != Some("dumb".as_ref());
    let color = match command.get_one::<String>("color").map(String::as_str) {
        Some("always") => true,
        Some("never") => false,
        _ => capable && !command.get_flag("no-color"),
    };
    let display = Display { terminal, color };
    if no_pager || !capable || !has_keyboard() {
        return render(display, &mut io::stdout().lock());
    }

    #[cfg(target_os = "motor")]
    let (program, args) = ("/user/bin/sysbox", &["less", "-FR"][..]);
    #[cfg(not(target_os = "motor"))]
    let (program, args) = ("/usr/bin/less", &["-FRX"][..]);
    let mut child = Command::new(program)
        .args(args)
        .stdin(Stdio::piped())
        // The viewer only needs to display the repository's text.
        .env("LESSSECURE", "1")
        .spawn()
        .map_err(|e| io::Error::new(e.kind(), format!("cannot start {program}: {e}")))?;
    let mut pipe = PagerPipe {
        input: child.stdin.take().expect("piped stdin"),
        closed: false,
    };
    let result = render(display, &mut pipe);
    let closed = pipe.closed;
    drop(pipe);
    let status = child.wait();
    if let Err(e) = result
        && !(closed && e.downcast_ref::<io::Error>().is_some_and(closed_pipe))
    {
        return Err(e);
    }
    let status = status?;
    if !status.success() {
        return Err(io::Error::other(format!("{program} exited with {status}")).into());
    }
    Ok(())
}

fn has_keyboard() -> bool {
    #[cfg(target_os = "motor")]
    {
        io::stdin().is_terminal() || moto_rt::fs::is_terminal(moto_rt::FD_TERMINAL)
    }
    #[cfg(not(target_os = "motor"))]
    {
        std::fs::File::open("/dev/tty").is_ok()
    }
}

// Only a broken pipe from our own pager means the reader deliberately quit.
struct PagerPipe {
    input: ChildStdin,
    closed: bool,
}

fn closed_pipe(error: &io::Error) -> bool {
    // Motor's pipe reports NotConnected after observing reader closure, or
    // BadHandle if the reader exits while the writer is waiting on its handle.
    #[cfg(target_os = "motor")]
    if error.raw_os_error() == Some(moto_rt::E_NOT_CONNECTED.into())
        || error.raw_os_error() == Some(moto_rt::E_BAD_HANDLE.into())
    {
        return true;
    }
    error.kind() == io::ErrorKind::BrokenPipe
}

impl Write for PagerPipe {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.input
            .write(bytes)
            .inspect_err(|e| self.closed |= closed_pipe(e))
    }

    fn flush(&mut self) -> io::Result<()> {
        self.input
            .flush()
            .inspect_err(|e| self.closed |= closed_pipe(e))
    }
}
