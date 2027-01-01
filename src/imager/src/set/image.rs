use super::bare_toml;
use super::credentials::{
    Credentials, Login, UserSecret, KEYS_DIR, MAX_ARTIFACT_SIZE, SSH_CONFIG, TLS_CERT, TLS_KEY,
    USERS_FILE,
};
use super::invalid;
use crate::chmod;
use crate::disk::DiskImage;
use crate::image::{staged_update, with_fs, Fs};
use moto_sdk::async_fs::{
    AccessPermissions, EntryId, EntryKind, FileSystem, Role, RolePermissions, BLOCK_SIZE,
};
use std::io;
use std::path::Path;

/// Where the path checks for a credential file stop, as in russhd.
const TRUST_ROOT: &str = "/user";

/// The mode of key files and the user registry: what SFTP gives a new file, so
/// that shipped and installed credentials match.
const CREDENTIAL_PERMISSIONS: RolePermissions = RolePermissions::new(
    AccessPermissions::Rwx,
    AccessPermissions::Rw,
    AccessPermissions::None,
);

/// Applies all `credentials` in one staged update; each file is rewritten once.
pub(crate) fn update(image: &Path, credentials: &[Credentials]) -> io::Result<()> {
    update_with(image, credentials, async |_| Ok(()), async |_| Ok(()))
}

/// Like `update`, with extra `write` and `verify` steps on the same staged image.
pub(crate) fn update_with(
    image: &Path,
    credentials: &[Credentials],
    write: impl AsyncFnOnce(&mut Fs) -> io::Result<()>,
    verify: impl AsyncFnOnce(&Fs) -> io::Result<()>,
) -> io::Result<()> {
    staged_update(image, |staged, disk| {
        let replacements = with_fs(disk, async |fs| {
            let mut stage = Stage::default();
            for credential in credentials {
                stage.add(fs, credential).await?;
            }
            for replacement in stage.replacements.iter().filter(|r| r.changed) {
                replacement.write(fs).await?;
            }
            write(fs).await?;
            fs.flush().await?;
            Ok(stage.replacements)
        })?;
        let disk = DiskImage::from_file(staged.try_clone()?, true)?;
        with_fs(disk, async |fs| {
            for expected in replacements
                .iter()
                .filter(|replacement| replacement.changed)
            {
                let (actual, permissions) = read_back(fs, &expected.path).await?;
                if actual != expected.bytes || permissions != expected.permissions {
                    return Err(io::Error::other("image credential verification failed"));
                }
            }
            if replacements
                .iter()
                .any(|replacement| replacement.path == SSH_CONFIG)
            {
                bare_toml::check_service(utf8(&read_back(fs, SSH_CONFIG).await?.0)?)?;
            }
            verify(fs).await
        })
    })
}

fn utf8(bytes: &[u8]) -> io::Result<&str> {
    std::str::from_utf8(bytes).map_err(|_| invalid("SSH configuration must be UTF-8"))
}

/// What a destination holds, which decides how far its permissions may reach.
#[derive(Clone, Copy, PartialEq)]
enum Destination {
    Public,
    /// Limited to `rw-r-----`.
    Secret,
    /// Interactive-owned SSH configuration, limited to `rwxrw----`.
    ServiceConfig,
    /// May not grant None any access.
    UserRegistry,
    /// May be read by None, and does not have to exist yet.
    KeyList,
}

enum Target {
    Existing {
        id: EntryId,
        installed: RolePermissions,
    },
    New {
        parent: EntryId,
        name: String,
    },
}

struct Replacement {
    path: String,
    target: Target,
    permissions: RolePermissions,
    bytes: Vec<u8>,
    changed: bool,
}

/// The files an update changes, loaded once and edited in memory.
#[derive(Default)]
struct Stage {
    replacements: Vec<Replacement>,
}

impl Stage {
    async fn entry(
        &mut self,
        fs: &Fs,
        path: &str,
        destination: Destination,
    ) -> io::Result<&mut Replacement> {
        let index = match self.replacements.iter().position(|r| r.path == path) {
            Some(index) => index,
            None => {
                self.replacements
                    .push(Replacement::load(fs, path, destination).await?);
                self.replacements.len() - 1
            }
        };
        Ok(&mut self.replacements[index])
    }

    /// Every SSH credential needs a service configuration it can stand behind.
    async fn service(&mut self, fs: &Fs) -> io::Result<&mut Replacement> {
        let config = self
            .entry(fs, SSH_CONFIG, Destination::ServiceConfig)
            .await?;
        bare_toml::check_service(utf8(&config.bytes)?)?;
        Ok(config)
    }

    async fn add(&mut self, fs: &Fs, credential: &Credentials) -> io::Result<()> {
        match credential {
            Credentials::Tls { cert, key } => {
                self.entry(fs, TLS_CERT, Destination::Public)
                    .await?
                    .replace(cert.clone());
                self.entry(fs, TLS_KEY, Destination::Secret)
                    .await?
                    .replace(key.clone());
            }
            Credentials::HostKey(key) => {
                let config = self.service(fs).await?;
                let bytes = bare_toml::set_host_key(utf8(&config.bytes)?, key)?;
                config.replace(bytes);
            }
            Credentials::User { login, secret } => {
                self.service(fs).await?;
                let users = self
                    .entry(fs, USERS_FILE, Destination::UserRegistry)
                    .await?;
                if let Some(registry) = bare_toml::update_user(utf8(&users.bytes)?, login, secret)?
                {
                    users.replace(registry);
                }

                let new = matches!(login, Login::New(_));
                if new || matches!(secret, UserSecret::PublicKey(_)) {
                    let path = format!("{KEYS_DIR}/authorized_keys.{}", login.name());
                    let keys = self.entry(fs, &path, Destination::KeyList).await?;
                    if new && matches!(keys.target, Target::Existing { .. }) {
                        return Err(invalid("a new SSH user's key file already exists"));
                    }
                    if let UserSecret::PublicKey(line) = secret {
                        keys.replace(format!("{line}\n").into_bytes());
                    }
                }
            }
        }
        Ok(())
    }
}

/// Applies the credential path rules of docs/ssh-client.md to the directories
/// above a credential file, and returns the file's parent.
async fn check_ancestors(fs: &Fs, path: &Path) -> io::Result<EntryId> {
    let parent = path
        .parent()
        .ok_or_else(|| invalid("credential destination has no parent"))?;
    for ancestor in parent.ancestors() {
        let id = chmod::resolve_path(fs, ancestor).await?;
        let metadata = fs.metadata(Role::System, id).await?;
        if metadata.try_kind()? != EntryKind::Directory || metadata.permissions()?.none.can_write()
        {
            return Err(invalid(
                "a credential directory is not a directory, or None can write it",
            ));
        }
        if ancestor == Path::new(TRUST_ROOT) {
            break;
        }
    }
    chmod::resolve_path(fs, parent).await
}

async fn read_entry(fs: &Fs, id: EntryId) -> io::Result<(Vec<u8>, RolePermissions)> {
    let metadata = fs.metadata(Role::System, id).await?;
    if metadata.try_kind()? != EntryKind::File || metadata.size > MAX_ARTIFACT_SIZE as u64 {
        return Err(invalid(
            "credential destination must be a regular file of at most 1 MiB",
        ));
    }
    let mut bytes = vec![0; metadata.size as usize];
    let mut offset = 0;
    while offset < bytes.len() {
        let end = bytes.len().min(offset + BLOCK_SIZE - offset % BLOCK_SIZE);
        let size = fs
            .read(Role::System, id, offset as u64, &mut bytes[offset..end])
            .await?;
        if size == 0 {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        offset += size;
    }
    Ok((bytes, metadata.permissions()?))
}

async fn read_back(fs: &Fs, path: &str) -> io::Result<(Vec<u8>, RolePermissions)> {
    read_entry(fs, chmod::resolve_path(fs, Path::new(path)).await?).await
}

impl Replacement {
    async fn load(fs: &Fs, path: &str, destination: Destination) -> io::Result<Self> {
        let path_buf = Path::new(path);
        let credential = matches!(
            destination,
            Destination::UserRegistry | Destination::KeyList
        );
        let parent = if credential || destination == Destination::ServiceConfig {
            Some(check_ancestors(fs, path_buf).await?)
        } else {
            None
        };
        let id = match chmod::resolve_path(fs, path_buf).await {
            Ok(id) => id,
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                let (Destination::KeyList, Some(parent), Some(name)) = (
                    destination,
                    parent,
                    path_buf.file_name().and_then(|name| name.to_str()),
                ) else {
                    return Err(error);
                };
                return Ok(Self {
                    path: path.to_owned(),
                    target: Target::New {
                        parent,
                        name: name.to_owned(),
                    },
                    permissions: CREDENTIAL_PERMISSIONS,
                    bytes: Vec::new(),
                    changed: false,
                });
            }
            Err(error) => return Err(error),
        };
        let (bytes, installed) = read_entry(fs, id).await?;
        match destination {
            Destination::Public => {}
            Destination::Secret | Destination::ServiceConfig => {
                let ceiling = if destination == Destination::ServiceConfig {
                    CREDENTIAL_PERMISSIONS
                } else {
                    RolePermissions::new(
                        AccessPermissions::Rw,
                        AccessPermissions::R,
                        AccessPermissions::None,
                    )
                };
                if !ceiling.system.can_narrow_to(installed.system)
                    || !ceiling.interactive.can_narrow_to(installed.interactive)
                    || installed.none != AccessPermissions::None
                {
                    return Err(invalid(if destination == Destination::ServiceConfig {
                        "SSH configuration permissions exceed rwxrw----"
                    } else {
                        "secret destination permissions exceed rw-r-----"
                    }));
                }
            }
            Destination::UserRegistry | Destination::KeyList => {
                if installed.none.can_write()
                    || (destination == Destination::UserRegistry && installed.none.can_read())
                {
                    return Err(invalid("None has too much access to a credential file"));
                }
            }
        }
        Ok(Self {
            path: path.to_owned(),
            target: Target::Existing { id, installed },
            permissions: if credential {
                CREDENTIAL_PERMISSIONS
            } else {
                installed
            },
            bytes,
            changed: false,
        })
    }

    /// Selects this file for update: to hold `bytes`, with `self.permissions`.
    fn replace(&mut self, bytes: Vec<u8>) {
        let mode_differs = match self.target {
            Target::Existing { installed, .. } => installed != self.permissions,
            Target::New { .. } => true,
        };
        self.changed |= mode_differs || self.bytes != bytes;
        self.bytes = bytes;
    }

    async fn write(&self, fs: &mut Fs) -> io::Result<()> {
        if self.bytes.len() > MAX_ARTIFACT_SIZE {
            return Err(invalid("replacement exceeds 1 MiB"));
        }
        let (id, installed) = match &self.target {
            Target::Existing { id, installed } => (*id, *installed),
            Target::New { parent, name } => {
                let id = fs
                    .create_entry(
                        Role::System,
                        *parent,
                        EntryKind::File,
                        name,
                        self.permissions,
                    )
                    .await?;
                (id, self.permissions)
            }
        };
        if !installed.system.can_write() {
            let mut writable = installed;
            writable.system = if installed.system.can_execute() {
                AccessPermissions::Rwx
            } else {
                AccessPermissions::Rw
            };
            fs.set_all_permissions_image_admin(Role::System, id, writable)
                .await?;
        }
        fs.resize(Role::System, id, 0).await?;
        let mut offset = 0;
        while offset < self.bytes.len() {
            let end = self
                .bytes
                .len()
                .min(offset + BLOCK_SIZE - offset % BLOCK_SIZE);
            let size = fs
                .write(Role::System, id, offset as u64, &self.bytes[offset..end])
                .await?;
            if size == 0 {
                return Err(io::ErrorKind::WriteZero.into());
            }
            offset += size;
        }
        if !installed.system.can_write() || installed != self.permissions {
            fs.set_all_permissions_image_admin(Role::System, id, self.permissions)
                .await?;
        }
        Ok(())
    }
}
