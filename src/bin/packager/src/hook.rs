use crate::format::{HOOK, check_path};
use crate::invalid;
use crate::motor::error;
use crate::temp::Scratch;
use moto_sdk::io::fs::{FsClient, Role};
use moto_sdk::sys::{ProcessStaticPage, caps};
use std::fs::File;
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::rc::Rc;

pub(crate) enum Program {
    Elf,
    Script(PathBuf),
}

pub(crate) fn prepare(file: &mut File) -> io::Result<Program> {
    // Match the 256-byte shebang buffer used by the Motor spawn runtime.
    let mut head = Vec::new();
    file.take(256).read_to_end(&mut head)?;
    if head.starts_with(b"\x7fELF") {
        return Ok(Program::Elf);
    }
    if !head.starts_with(b"#!/") {
        return Err(invalid("hook needs an ELF or an absolute ELF interpreter"));
    }
    let end = head.iter().position(|b| *b == b'\n').unwrap_or(head.len());
    if end == 256 {
        return Err(invalid("hook interpreter path too long"));
    }
    let path = std::str::from_utf8(&head[2..end])
        .map_err(io::Error::other)?
        .trim_end();
    check_path(&path[1..])?;
    Ok(Program::Script(path.into()))
}

async fn trusted_path(fs: &Rc<FsClient>, path: &Path) -> io::Result<()> {
    // Protect the program itself and every name through which it is reached.
    for part in path.ancestors() {
        let (id, _) = fs.stat(part.to_str().unwrap()).await.map_err(error)?;
        if fs
            .metadata(id)
            .await
            .map_err(error)?
            .access(Role::None)?
            .can_write()
        {
            return Err(invalid(format!("None can modify {:?}", part)));
        }
    }
    Ok(())
}

pub(crate) async fn launch(fs: &Rc<FsClient>, stage: &Scratch, program: Program) -> io::Result<()> {
    if let Program::Script(interpreter) = program {
        trusted_path(fs, &interpreter).await?;
        let mut magic = [0; 4];
        File::open(&interpreter)?.read_exact(&mut magic)?;
        if magic != *b"\x7fELF" {
            return Err(invalid("hook interpreter must be an ELF"));
        }
    }
    let path = "/user/bin";
    trusted_path(fs, Path::new(path)).await?;
    let parent = ProcessStaticPage::get().capabilities;
    let child =
        parent & (caps::default_child_capabilities(parent) | caps::CAP_SYS | caps::CAP_INTERACTIVE);
    let status = Command::new(stage.path().join(HOOK))
        .current_dir(stage.path())
        .env("PATH", path)
        .env_remove(caps::MOTOR_OS_DETACHED_ENV_KEY)
        .env(caps::MOTOR_OS_CAPS_ENV_KEY, format!("{child:#x}"))
        .status()?;
    if !status.success() {
        return Err(io::Error::other(format!(
            "install hook exited with {status}"
        )));
    }
    Ok(())
}
