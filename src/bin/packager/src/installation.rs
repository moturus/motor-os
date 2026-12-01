use crate::archive;
use crate::{crypto, invalid};
use std::fs::File;
use std::io::{self, BufRead, Seek, Write};
use std::path::Path;

/// Only a fully parsed envelope with no signature can reach the consent path.
pub fn accept(
    package: &Path,
    payload: &mut File,
    trusted_key: &Path,
    input: impl BufRead,
    mut prompt: impl Write,
) -> io::Result<()> {
    let signature = archive::unpack_outer(File::open(package)?, payload)?;
    payload.rewind()?;
    if let Some(signature) = signature {
        crypto::verify(trusted_key, payload, &signature)?;
        payload.rewind()?;
    } else {
        write!(
            prompt,
            "{} is unsigned. Install it? [y/N] ",
            package.display().to_string().escape_default()
        )?;
        prompt.flush()?;
        let mut line = String::new();
        input.take(32).read_line(&mut line)?;
        if !line.ends_with('\n')
            || !matches!(line.trim().to_ascii_lowercase().as_str(), "yes" | "y")
        {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "unsigned installation declined",
            ));
        }
    }
    Ok(())
}

#[cfg(target_os = "motor")]
pub fn install(path: &Path) -> io::Result<()> {
    use crate::format::{HOOK, permissions};
    use crate::motor::{self, error};
    use crate::{hook, place, temp::Scratch};
    use moto_sdk::async_runtime::LocalRuntime;
    use moto_sdk::io::fs::{AccessPermissions, FsClient, Role};
    use moto_sdk::sys::caps::ProcessRole;

    let role = match motor::role() {
        ProcessRole::System => Role::System,
        ProcessRole::Interactive => Role::Interactive,
        ProcessRole::None => {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "installer requires System or Interactive",
            ));
        }
    };
    let stage = Scratch::new()?;
    let mut payload = stage.create(archive::PAYLOAD)?;
    accept(
        path,
        &mut payload,
        Path::new(crypto::TRUSTED_KEY),
        io::stdin().lock(),
        io::stderr().lock(),
    )?;
    let mut rt = LocalRuntime::new();
    let fs = rt
        .block_on(FsClient::connect_with_backoff())
        .map_err(error)?;
    let mut program = None;
    let manifest = archive::read_payload(&mut payload, |item, bytes| {
        if let Some(item) = item {
            if role == Role::Interactive
                && permissions(&item.mode)?.system != AccessPermissions::Rwx
            {
                return Err(invalid(format!(
                    "Interactive must retain rwx for System on {:?}",
                    item.destination
                )));
            }
        } else {
            let mut file = stage.create(HOOK)?;
            io::copy(bytes, &mut file)?;
            file.rewind()?;
            program = Some(hook::prepare(&mut file)?);
            rt.block_on(fs.set_permissions(motor::file_id(&file)?, AccessPermissions::Rx))
                .map_err(error)?;
        }
        Ok(())
    })?;
    if let Some(program) = &program {
        rt.block_on(hook::preflight(&fs, program, role, &manifest, &mut payload))?;
    }
    drop(manifest);
    payload.rewind()?;
    let mut published = Vec::new();
    let result = archive::read_payload(&mut payload, |item, bytes| {
        if let Some(item) = item {
            rt.block_on(place::install(&fs, item, bytes, role, &mut published))
                .map_err(|e| io::Error::new(e.kind(), format!("{:?}: {e}", item.destination)))?;
        }
        Ok(())
    });
    if let Err(e) = result {
        eprintln!(
            "installer: {} files installed before failure",
            published.len()
        );
        for path in published {
            eprintln!("  {path:?}");
        }
        return Err(e);
    }
    if let Some(program) = program {
        rt.block_on(hook::launch(&fs, &stage, program, role))?;
    }
    Ok(())
}

#[cfg(not(target_os = "motor"))]
pub fn install(_: &Path) -> io::Result<()> {
    Err(invalid("installer requires Motor OS"))
}
