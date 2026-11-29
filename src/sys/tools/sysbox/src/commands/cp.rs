use std::{
    io::{Error, ErrorKind, Result},
    path::{Path, PathBuf},
};

fn print_usage_and_exit(exit_code: i32) -> ! {
    eprintln!("usage:\n\tcp [-r] SOURCE DEST\n\tcp [-r] SOURCE... DIRECTORY");
    std::process::exit(exit_code);
}

fn invalid_input(message: impl Into<String>) -> Error {
    Error::new(ErrorKind::InvalidInput, message.into())
}

pub fn do_command(args: &[String]) {
    assert_eq!(args[0], "cp");

    let [_, sources @ .., destination] = args else {
        print_usage_and_exit(1);
    };
    let (recursive, sources) = match sources {
        [option, rest @ ..] if option == "-r" => (true, rest),
        _ => (false, sources),
    };
    if sources.is_empty() {
        print_usage_and_exit(1);
    }

    let (destination, into_directory) = resolve_destination(destination.trim(), sources.len() > 1)
        .unwrap_or_else(|err| {
            eprintln!("cp failed: {err}");
            std::process::exit(1);
        });
    let mut failed = false;
    for source in sources {
        if let Err(err) = copy(source, &destination, into_directory, recursive) {
            eprintln!("cp failed: '{source}': {err}");
            failed = true;
        }
    }
    if failed {
        std::process::exit(1);
    }
}

fn resolve_destination(new: &str, multiple: bool) -> Result<(PathBuf, bool)> {
    let require_directory = multiple || new.ends_with('/');
    let path = match std::fs::canonicalize(new) {
        Ok(path) => path,
        Err(err) if err.kind() == ErrorKind::NotFound && !require_directory => {
            return Ok((PathBuf::from(new), false));
        }
        Err(err) => return Err(Error::new(err.kind(), format!("'{new}': {err}"))),
    };
    let is_dir = path.is_dir();
    if require_directory && !is_dir {
        return Err(invalid_input(format!(
            "destination '{new}' is not a directory"
        )));
    }
    Ok((path, is_dir))
}

fn copy(old: &str, destination: &Path, into_directory: bool, recursive: bool) -> Result<()> {
    let old = std::fs::canonicalize(old.trim())?;
    let name = old
        .file_name()
        .ok_or_else(|| invalid_input("operations on the root directory are not supported"))?;
    let new = if into_directory {
        destination.join(name)
    } else {
        destination.to_owned()
    };
    if new == old {
        return Err(invalid_input("source and destination are the same"));
    }
    let old_meta = std::fs::metadata(&old)?;

    if old_meta.is_dir() {
        if !recursive {
            return Err(invalid_input(format!(
                "'{}' is a directory (use -r to copy it)",
                old.display()
            )));
        }

        ensure_not_copying_into_itself(&old, &new)?;
        copy_directory(&old, &new)
    } else {
        copy_file(&old, &new)
    }
}

fn ensure_not_copying_into_itself(old: &Path, new: &Path) -> Result<()> {
    let new = if new.exists() {
        std::fs::canonicalize(new)?
    } else {
        let parent = new
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        let file_name = new
            .file_name()
            .ok_or_else(|| invalid_input("the destination has no file name"))?;
        std::fs::canonicalize(parent)?.join(file_name)
    };

    if new.starts_with(old) {
        return Err(invalid_input(format!(
            "cannot copy '{}' into itself at '{}'",
            old.display(),
            new.display()
        )));
    }

    Ok(())
}

fn copy_directory(old: &Path, new: &Path) -> Result<()> {
    if new.exists() {
        if !new.is_dir() {
            return Err(invalid_input(format!(
                "cannot overwrite non-directory '{}' with directory '{}'",
                new.display(),
                old.display()
            )));
        }
    } else {
        std::fs::create_dir(new)?;
    }

    for entry in std::fs::read_dir(old)? {
        let entry = entry?;
        let old_child = entry.path();
        let new_child = new.join(entry.file_name());

        if entry.file_type()?.is_dir() {
            copy_directory(&old_child, &new_child)?;
        } else {
            copy_file(&old_child, &new_child)?;
        }
    }

    Ok(())
}

fn copy_file(old: &Path, new: &Path) -> Result<()> {
    if new.is_dir() {
        return Err(invalid_input(format!(
            "cannot overwrite directory '{}' with file '{}'",
            new.display(),
            old.display()
        )));
    }

    std::fs::copy(old, new)?;
    Ok(())
}
