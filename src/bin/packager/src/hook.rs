use crate::archive;
use crate::format::{HOOK, Manifest, check_path, permissions};
use crate::invalid;
use crate::motor::{error, file_id};
use crate::temp::Scratch;
use moto_sdk::io::fs::{FsClient, Role};
use moto_sdk::sys::{ProcessStaticPage, caps};
use std::fs::File;
use std::io::{self, Read, Seek};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::rc::Rc;

pub(crate) enum Program {
    Elf,
    Script(PathBuf),
}

const COMMAND_PATH: &str = "/user/bin";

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

async fn trusted_path(fs: &Rc<FsClient>, path: &Path, allow_missing: bool) -> io::Result<()> {
    // Protect the program itself and every name through which it is reached.
    for part in path.ancestors() {
        let id = match fs.stat(part.to_str().unwrap()).await {
            Ok((id, _)) => id,
            Err(moto_sdk::rt::Error::NotFound) if allow_missing => continue,
            Err(e) => return Err(error(e)),
        };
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

fn require_elf(reader: &mut dyn Read) -> io::Result<()> {
    let mut magic = [0; 4];
    reader.read_exact(&mut magic)?;
    if magic != *b"\x7fELF" {
        return Err(invalid("hook interpreter must be an ELF"));
    }
    Ok(())
}

async fn installed_interpreter(fs: &Rc<FsClient>, path: &Path, role: Role) -> io::Result<()> {
    trusted_path(fs, path, false).await?;
    let mut file = File::open(path)?;
    if !fs
        .metadata(file_id(&file)?)
        .await
        .map_err(error)?
        .access(role)?
        .can_execute()
    {
        return Err(invalid("hook interpreter lacks execute permission"));
    }
    require_elf(&mut file)
}

pub(crate) async fn preflight(
    fs: &Rc<FsClient>,
    program: &Program,
    role: Role,
    manifest: &Manifest,
    payload: &mut File,
) -> io::Result<()> {
    trusted_path(fs, Path::new(COMMAND_PATH), false).await?;
    let Program::Script(path) = program else {
        return Ok(());
    };
    let Some(item) = manifest
        .files
        .iter()
        .find(|f| Path::new(&f.destination) == path)
    else {
        return installed_interpreter(fs, path, role).await;
    };
    // An interpreter delivered by this package will acquire its declared mode.
    // Any missing parent directories inherit their closest existing parent's mode.
    trusted_path(fs, path.parent().unwrap(), true).await?;
    let mode = permissions(&item.mode)?;
    if mode.none.can_write() || !mode.get(role).can_execute() {
        return Err(invalid("unsafe package-supplied hook interpreter mode"));
    }
    payload.rewind()?;
    archive::read_payload(payload, |member, bytes| {
        if member.is_some_and(|f| f.destination == item.destination) {
            require_elf(bytes)?;
        }
        Ok(())
    })?;
    Ok(())
}

pub(crate) async fn launch(
    fs: &Rc<FsClient>,
    stage: &Scratch,
    program: Program,
    role: Role,
) -> io::Result<()> {
    if let Program::Script(interpreter) = program {
        installed_interpreter(fs, &interpreter, role).await?;
    }
    trusted_path(fs, Path::new(COMMAND_PATH), false).await?;
    let parent = ProcessStaticPage::get().capabilities;
    let child =
        parent & (caps::default_child_capabilities(parent) | caps::CAP_SYS | caps::CAP_INTERACTIVE);
    let status = Command::new(stage.path().join(HOOK))
        .current_dir(stage.path())
        .env("PATH", COMMAND_PATH)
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
