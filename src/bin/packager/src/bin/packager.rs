use packager::package;
use std::io;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

const USAGE: &str = "packager SPEC.toml [--signing-key KEY] --output PACKAGE\n\
packager sign PACKAGE --signing-key KEY --output PACKAGE\n\
packager unsign PACKAGE --output PACKAGE";

fn run() -> io::Result<()> {
    let usage = || io::Error::new(io::ErrorKind::InvalidInput, USAGE);
    let mut args = std::env::args_os().skip(1);
    let first = args.next().ok_or_else(usage)?;
    if first == "--help" || first == "-h" {
        println!("{USAGE}");
        return Ok(());
    }
    let change = first == "sign" || first == "unsign";
    let input = if change {
        args.next().ok_or_else(usage)?
    } else {
        first.clone()
    };
    let mut out = None;
    let mut key = None;
    while let Some(flag) = args.next() {
        let slot = match flag.to_str() {
            Some("--signing-key") if first != "unsign" => &mut key,
            Some("--output") => &mut out,
            _ => return Err(usage()),
        };
        if slot.is_some() {
            return Err(usage());
        }
        *slot = Some(PathBuf::from(args.next().ok_or_else(usage)?));
    }
    let out = out.ok_or_else(usage)?;
    if first == "sign" && key.is_none() {
        return Err(usage());
    }
    if change {
        package::change_signature(Path::new(&input), key.as_deref(), &out)
    } else {
        package::build(Path::new(&input), key.as_deref(), &out)
    }
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("packager: {e}");
            ExitCode::FAILURE
        }
    }
}
