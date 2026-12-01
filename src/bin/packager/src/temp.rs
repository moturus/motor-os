use crate::invalid;
use std::fs::{self, File};
use std::io;
#[cfg(unix)]
use std::io::Read;
use std::path::{Path, PathBuf};

pub fn unique_name() -> io::Result<String> {
    let mut bytes = [0; 16];
    #[cfg(unix)]
    File::open("/dev/urandom")?.read_exact(&mut bytes)?;
    #[cfg(target_os = "motor")]
    moto_sdk::rt::fill_random_bytes(&mut bytes);
    Ok(format!(".packager-{:032x}", u128::from_ne_bytes(bytes)))
}

/// Staging names passed to this type are internal names, never archive paths.
pub struct Scratch(PathBuf);

impl Scratch {
    pub fn new() -> io::Result<Self> {
        #[cfg(unix)]
        let path = {
            use std::os::unix::fs::DirBuilderExt;
            let path = fs::canonicalize(std::env::temp_dir())?.join(unique_name()?);
            fs::DirBuilder::new().mode(0o700).create(&path)?;
            path
        };
        #[cfg(target_os = "motor")]
        let path = crate::motor::private_directory(&unique_name()?)?;
        Ok(Self(path))
    }

    pub fn path(&self) -> &Path {
        &self.0
    }

    pub fn create(&self, name: &str) -> io::Result<File> {
        create_private_file(&self.0.join(name))
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        if let Err(e) = fs::remove_dir_all(&self.0) {
            eprintln!("cannot remove staging directory {}: {e}", self.0.display());
        }
    }
}

pub fn create_private_file(path: &Path) -> io::Result<File> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        File::options()
            .write(true)
            .read(true)
            .create_new(true)
            .mode(0o600)
            .open(path)
    }
    #[cfg(target_os = "motor")]
    {
        crate::motor::private_file(path)
    }
}

pub fn output_path(path: &Path) -> io::Result<PathBuf> {
    let name = path
        .file_name()
        .ok_or_else(|| invalid("expected output filename"))?;
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    Ok(fs::canonicalize(parent)?.join(name))
}

/// Write to the destination filesystem and publish only a completed archive.
pub fn publish(path: &Path, write: impl FnOnce(&mut File) -> io::Result<()>) -> io::Result<()> {
    let dest = output_path(path)?;
    let tmp = dest.with_file_name(unique_name()?);
    let mut file = create_private_file(&tmp)?;
    let result = (|| {
        write(&mut file)?;
        file.sync_all()?;
        #[cfg(unix)]
        {
            fs::rename(&tmp, &dest)
        }
        #[cfg(target_os = "motor")]
        {
            crate::motor::rename_file(&file, &dest)
        }
    })();
    if result.is_err() {
        #[cfg(unix)]
        let cleanup = fs::remove_file(&tmp);
        #[cfg(target_os = "motor")]
        let cleanup = crate::motor::remove_file(&file);
        if let Err(e) = cleanup {
            eprintln!("cannot clean up {}: {e}", tmp.display());
        }
    }
    result
}
