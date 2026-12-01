use std::path::Path;
use std::process::ExitCode;

fn main() -> ExitCode {
    let mut args = std::env::args_os().skip(1);
    match (args.next(), args.next()) {
        (Some(arg), None) if arg == "--help" || arg == "-h" => println!("installer PACKAGE"),
        (Some(path), None) => {
            if let Err(e) = packager::installation::install(Path::new(&path)) {
                eprintln!("installer: {e}");
                return ExitCode::FAILURE;
            }
        }
        _ => {
            eprintln!("usage: installer PACKAGE");
            return ExitCode::FAILURE;
        }
    }
    ExitCode::SUCCESS
}
