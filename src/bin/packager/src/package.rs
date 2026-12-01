use crate::archive::{self, PAYLOAD};
use crate::format::{self, HOOK, InstalledFile, MANIFEST, MAX_FILES, MAX_MANIFEST, Manifest};
use crate::inputs::Inputs;
use crate::temp::{self, Scratch};
use crate::{crypto, invalid, spec};
use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::{self, Seek};
use std::path::Path;

pub fn build(path: &Path, key: Option<&Path>, out: &Path) -> io::Result<()> {
    let path = fs::canonicalize(path)?;
    let spec = spec::read(&path)?;
    let scratch = Scratch::new()?;
    let mut sources = Inputs::new(path.parent().unwrap(), &scratch, out, key)?;
    let mut files = BTreeMap::new();
    for item in spec.files {
        let relative = item
            .destination
            .strip_prefix('/')
            .ok_or_else(|| invalid("expected absolute destination"))?;
        if !relative.is_empty() {
            format::check_path(relative)?;
        }
        format::permissions(&item.mode)?;
        for (suffix, input) in sources.expand(&item.source)? {
            let dest = if suffix.is_empty() {
                item.destination.clone()
            } else {
                format!("{}/{suffix}", item.destination.trim_end_matches('/'))
            };
            if files.len() >= MAX_FILES || files.insert(dest, (item.mode.clone(), input)).is_some()
            {
                return Err(invalid("duplicate destination or too many package files"));
            }
        }
    }
    let hook = if let Some(hook) = spec.install {
        let mut selected = sources.expand(&hook)?.into_iter();
        match (selected.next(), selected.next()) {
            (Some((name, input)), None) if name.is_empty() => Some(input),
            _ => return Err(invalid("install hook must select one regular file")),
        }
    } else {
        None
    };
    let manifest = Manifest {
        version: spec.version,
        install: hook.is_some(),
        files: files
            .iter()
            .map(|(dest, (mode, _))| InstalledFile {
                destination: dest.clone(),
                mode: mode.clone(),
            })
            .collect(),
    };
    manifest.validate()?;
    let text = toml::to_string(&manifest).map_err(io::Error::other)?;
    if text.len() > MAX_MANIFEST {
        return Err(invalid("expanded package.toml is too large"));
    }
    let mut payload = scratch.create(PAYLOAD)?;
    archive::write_tar(&mut payload, |tar| {
        tar.append_file(MANIFEST, false, text.len() as u64, text.as_bytes())?;
        for (dest, (_, input)) in files {
            input.append(tar, &dest[1..])?;
        }
        if let Some(input) = hook {
            input.append(tar, HOOK)?;
        }
        Ok(())
    })?;
    publish(payload, key, out)
}

/// An absent new key means remove the current signature. Both operations
/// preserve the staged compressed bytes even when replacing the input path.
pub fn change_signature(input: &Path, key: Option<&Path>, out: &Path) -> io::Result<()> {
    let scratch = Scratch::new()?;
    if let Some(key) = key {
        crate::inputs::check_key_output(key, out)?;
    }
    let mut payload = scratch.create(PAYLOAD)?;
    let prev = archive::unpack_outer(File::open(input)?, &mut payload)?;
    if key.is_none() && prev.is_none() {
        return Err(invalid("package is already unsigned"));
    }
    payload.rewind()?;
    archive::read_payload(&mut payload, |_, _| Ok(()))?;
    publish(payload, key, out)
}

fn publish(mut payload: File, key: Option<&Path>, out: &Path) -> io::Result<()> {
    payload.rewind()?;
    let signature = key.map(|path| crypto::sign(path, &payload)).transpose()?;
    payload.rewind()?;
    temp::publish(out, |file| {
        archive::write_outer(file, payload, signature.as_deref())
    })
}
