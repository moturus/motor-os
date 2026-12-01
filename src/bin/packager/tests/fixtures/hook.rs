//! A System install hook exercises the actual capability received from installer.
use std::{env, fs, io};

fn main() -> io::Result<()> {
    let cwd = env::current_dir()?;
    assert_eq!(cwd.parent(), Some(std::path::Path::new("/system/tmp")));
    assert!(cwd.join("install").is_file());
    assert_eq!(fs::read("/system/tmp/pkg-system-data")?, b"local\n");
    let marker = cwd.join("system-hook");
    fs::write(&marker, "System\n")?;
    fs::write("/none/tmp/pkg-test/system-hook", fs::read(marker)?)?;
    Ok(())
}
