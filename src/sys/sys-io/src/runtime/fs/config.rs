//! Bounded boot configuration; a mount entry that fails is reported and skipped.
use super::{FS, devices::Devices, memory, mounts};
use moto_sdk::async_fs::{
    AccessPermissions, EntryKind, FileSystem, ROOT_ID, Role, RolePermissions,
};
use moto_sdk::sys_io::api_fs::MountBlockSource;
use serde::Deserialize;
use std::cell::RefCell;
use std::io::{ErrorKind, Result};
use std::rc::Rc;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {
    // Tables first, so that errors in an entry can name it.
    #[serde(default)]
    mount: Vec<toml::Table>,
    #[serde(default)]
    root: RootConfig,
}

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct RootConfig {
    #[serde(default)]
    read_only: bool,
}

#[derive(Deserialize)]
#[serde(tag = "type", deny_unknown_fields)]
enum MountConfig {
    #[serde(rename = "memfs")]
    MemFs {
        path: String,
        max_size: Option<Size>,
        mode: Option<String>,
    },
    #[serde(rename = "motor-fs")]
    MotorFs {
        path: String,
        device: u32,
        partition: Option<u8>,
        cache_mb: Option<u64>,
        #[serde(default)]
        read_only: bool,
    },
}

#[derive(Deserialize)]
#[serde(untagged)]
pub(crate) enum Size {
    Bytes(u64),
    Text(String),
}

pub(crate) struct ValidatedMount {
    pub(crate) path: String,
    pub(crate) backend: Backend,
}

#[derive(Clone, Copy)]
pub(crate) enum Backend {
    MemFs {
        max_size: Option<u64>,
        mode: Option<RolePermissions>,
    },
    MotorFs {
        source: MountBlockSource,
        cache_blocks: usize,
        read_only: bool,
    },
}

pub(crate) struct ValidatedConfig {
    pub(crate) root_read_only: bool,
    pub(crate) mounts: Vec<Result<ValidatedMount>>,
}

fn invalid(message: impl Into<Box<dyn std::error::Error + Send + Sync>>) -> std::io::Error {
    std::io::Error::new(ErrorKind::InvalidInput, message)
}

fn source_name(source: MountBlockSource) -> String {
    match source.partition {
        Some(slot) => format!("virtio{}p{slot}", source.device),
        None => format!("virtio{}", source.device),
    }
}

pub(crate) fn size(size: Size) -> Result<u64> {
    match size {
        Size::Bytes(bytes) => Ok(bytes),
        Size::Text(text) => {
            let (number, scale) = match text.as_bytes().last() {
                Some(b'K') => (&text[..text.len() - 1], 1u64 << 10),
                Some(b'M') => (&text[..text.len() - 1], 1u64 << 20),
                Some(b'G') => (&text[..text.len() - 1], 1u64 << 30),
                _ => (text.as_str(), 1),
            };
            if number.is_empty() || !number.bytes().all(|ch| ch.is_ascii_digit()) {
                return Err(invalid(
                    "max_size must be bytes or an integer with K/M/G suffix",
                ));
            }
            number
                .parse::<u64>()
                .ok()
                .and_then(|value| value.checked_mul(scale))
                .ok_or_else(|| invalid("max_size overflow"))
        }
    }
}

fn mode(text: &str) -> Result<RolePermissions> {
    let triplet = |bytes: &[u8]| match bytes {
        b"rwx" => Ok(AccessPermissions::Rwx),
        b"r-x" => Ok(AccessPermissions::Rx),
        b"rw-" => Ok(AccessPermissions::Rw),
        b"r--" => Ok(AccessPermissions::R),
        b"---" => Ok(AccessPermissions::None),
        _ => Err(invalid("invalid permission triplet")),
    };
    let bytes = text.as_bytes();
    if bytes.len() != 9 {
        return Err(invalid("mode must contain nine permission characters"));
    }
    let permissions = RolePermissions::new(
        triplet(&bytes[..3])?,
        triplet(&bytes[3..6])?,
        triplet(&bytes[6..])?,
    );
    if !moto_sdk::async_fs::perms_monotonic(permissions) {
        return Err(invalid("non-monotonic mode"));
    }
    Ok(permissions)
}

fn ancestor(parent: &str, child: &str) -> bool {
    child
        .strip_prefix(parent)
        .is_some_and(|suffix| suffix.starts_with('/'))
}

pub(crate) fn parse(
    text: &str,
    root_source: Option<MountBlockSource>,
    budget: usize,
) -> Result<ValidatedConfig> {
    let config: Config = toml::from_str(text).map_err(|err| invalid(err.to_string()))?;
    if config.mount.len() > 255 {
        return Err(invalid("more than 255 mounts"));
    }
    let mut mounts: Vec<Result<ValidatedMount>> = Vec::with_capacity(config.mount.len());
    let disk_count = config
        .mount
        .iter()
        .filter(|table| table.get("type").and_then(toml::Value::as_str) == Some("motor-fs"))
        .count();
    let default_cache = budget.checked_div(disk_count).unwrap_or(0);
    let mut sources: Vec<_> = root_source.into_iter().collect();
    // An error fails its own entry only. `mounts` holds the entries before it.
    let mut validate = |index: usize, table: toml::Table, mounts: &[Result<ValidatedMount>]| {
        let name = match table.get("path") {
            Some(toml::Value::String(path)) => path.clone(),
            _ => format!("#{}", index + 1),
        };
        let source_name = if table.get("type").and_then(toml::Value::as_str) == Some("motor-fs") {
            format!(
                "device {}, partition {}",
                table
                    .get("device")
                    .map_or_else(|| "missing".into(), ToString::to_string),
                table
                    .get("partition")
                    .map_or_else(|| "whole device".into(), ToString::to_string)
            )
        } else {
            table
                .get("type")
                .and_then(toml::Value::as_str)
                .unwrap_or("unknown filesystem")
                .into()
        };
        let named = |err: &dyn std::fmt::Display| {
            invalid(format!(
                "mount {name}: entry {}, {source_name}: {err}",
                index + 1
            ))
        };
        let mount: MountConfig = toml::Value::Table(table)
            .try_into()
            .map_err(|err| named(&err))?;
        let (path, backend) = match mount {
            MountConfig::MemFs {
                path,
                max_size,
                mode: root_mode,
            } => (
                path,
                Backend::MemFs {
                    max_size: max_size.map(size).transpose().map_err(|err| named(&err))?,
                    mode: root_mode
                        .as_deref()
                        .map(mode)
                        .transpose()
                        .map_err(|err| named(&err))?,
                },
            ),
            MountConfig::MotorFs {
                path,
                device,
                partition,
                cache_mb,
                read_only,
            } => {
                let cache_blocks = match cache_mb {
                    Some(mb) => usize::try_from(mb)
                        .ok()
                        .and_then(|mb| mb.checked_mul(256))
                        .ok_or_else(|| named(&"cache_mb overflow"))?,
                    None => default_cache,
                };
                (
                    path,
                    Backend::MotorFs {
                        source: MountBlockSource { device, partition },
                        cache_blocks,
                        read_only,
                    },
                )
            }
        };
        if let Backend::MotorFs {
            source,
            cache_blocks,
            ..
        } = &backend
        {
            let error = if source
                .partition
                .is_some_and(|slot| !(1..=4).contains(&slot))
            {
                Some("partition must be an MBR slot from 1 through 4")
            } else if *cache_blocks < 256 {
                Some("cache must contain at least 1 MiB")
            } else if sources.iter().any(|earlier| {
                earlier.device == source.device
                    && (earlier.partition == source.partition
                        || earlier.partition.is_none()
                        || source.partition.is_none())
            }) {
                Some("repeated source or whole-device/partition conflict")
            } else {
                None
            };
            if let Some(error) = error {
                return Err(named(&error));
            }
        }
        if !path.starts_with('/')
            || path.len() > moto_rt::fs::MAX_PATH_LEN
            || path[1..]
                .split('/')
                .any(|component| component.is_empty() || component == "." || component == "..")
        {
            return Err(named(&"mount path is not canonical"));
        }
        if path == "/system/cfg" || ancestor("/system/cfg", &path) || ancestor(&path, "/system/cfg")
        {
            return Err(named(&"mount hides system configuration"));
        }
        if let Backend::MemFs {
            mode: Some(mode), ..
        } = backend
            && mounts::is_protected_tree_path(&path)
            && mode.none.can_write()
        {
            return Err(named(
                &"mount under /system or /user must deny None write access",
            ));
        }
        if mounts
            .iter()
            .flatten()
            .any(|earlier| earlier.path == path || ancestor(&path, &earlier.path))
        {
            return Err(named(&"mount hides an earlier mount"));
        }
        if let Backend::MotorFs { source, .. } = backend {
            sources.push(source);
        }
        Ok(ValidatedMount { path, backend })
    };
    for (index, table) in config.mount.into_iter().enumerate() {
        let mount = validate(index, table, &mounts);
        mounts.push(mount);
    }
    if config.root.read_only
        && !mounts.iter().flatten().any(|mount| {
            mount.path == "/system/logs"
                && matches!(
                    mount.backend,
                    Backend::MemFs { .. }
                        | Backend::MotorFs {
                            read_only: false,
                            ..
                        }
                )
        })
    {
        return Err(invalid(
            "read-only root requires a writable mount at exactly /system/logs",
        ));
    }
    Ok(ValidatedConfig {
        root_read_only: config.root.read_only,
        mounts,
    })
}

/// Internal config reads stay on mount zero and use the same quarantine gate.
pub(crate) async fn read_root_file(
    table: &Rc<RefCell<mounts::MountTable>>,
    path: &str,
) -> Result<Option<Vec<u8>>> {
    let root = mounts::Resolved::on_mount(table, 0, ROOT_ID)?;
    let fs = root.read().await?;
    let mut id = ROOT_ID;
    for name in path.split('/').filter(|name| !name.is_empty()) {
        root.healthy()?;
        let Some((next, _)) = fs.stat(Role::System, id, name).await? else {
            return Ok(None);
        };
        id = root.check_local(next)?;
    }
    root.healthy()?;
    let metadata = fs.metadata(Role::System, id).await?;
    if metadata.try_kind()? != EntryKind::File || metadata.size > 64 * 1024 {
        return Err(invalid("configuration must be a file of at most 64 KiB"));
    }
    let mut bytes = vec![0; metadata.size as usize];
    let mut done = 0;
    while done < bytes.len() {
        root.healthy()?;
        let end = (done + moto_sdk::async_fs::BLOCK_SIZE - done % moto_sdk::async_fs::BLOCK_SIZE)
            .min(bytes.len());
        let count = fs
            .read(Role::System, id, done as u64, &mut bytes[done..end])
            .await?;
        if count == 0 {
            return Err(ErrorKind::UnexpectedEof.into());
        }
        done += count;
    }
    Ok(Some(bytes))
}

pub(crate) async fn mount_one(
    table: &Rc<RefCell<mounts::MountTable>>,
    caches: &memory::FreeCaches,
    config: ValidatedMount,
    role: Role,
) -> Result<()> {
    let Backend::MemFs {
        max_size,
        mode: root_mode,
    } = config.backend
    else {
        return Err(ErrorKind::Unsupported.into());
    };
    let (id, kind) = mounts::stat_path(table, role, &config.path).await?;
    if kind != EntryKind::Directory {
        return Err(ErrorKind::NotADirectory.into());
    }
    let point = mounts::Resolved::resolve(table, id)?;
    let (mode, empty) = {
        let fs = point.read().await?;
        let metadata = fs.metadata(role, point.local).await;
        point.healthy()?;
        // Information only. A directory's size is its entry count.
        let empty = match &metadata {
            Ok(metadata) if metadata.size == 0 => "yes",
            Ok(_) => "no",
            Err(_) => "unknown",
        };
        let mode = match root_mode {
            Some(mode) => mode,
            None => metadata?.permissions()?,
        };
        (mode, empty)
    };
    if mounts::is_protected_tree_path(&config.path) && mode.none.can_write() {
        return Err(invalid(
            "mount under /system or /user must deny None write access",
        ));
    }
    let ram = super::super::guest_ram_mib() << 20;
    let memfs = memfs::MemFs::new(memfs::MemFsConfig {
        max_size: max_size.unwrap_or_else(|| memory::default_capacity(ram)),
        free_cache_cap: memory::cache_capacity(ram),
        root_mode: mode,
    })?;
    let cache = memfs.free_block_cache();
    let cap = memfs.max_size();
    let path = config.path;
    let id = table.borrow_mut().insert(
        FS::MemFs(memfs),
        mounts::MountPoint {
            mount: point.mount,
            shadowed: point.local,
            path: path.clone(),
        },
    )?;
    caches.add(cache);
    log::debug!("mounted memfs {id} at {path}, cap {cap} bytes, shadowed directory empty: {empty}");
    Ok(())
}

async fn mount_motor(
    table: &Rc<RefCell<mounts::MountTable>>,
    caches: &memory::FreeCaches,
    devices: &mut Devices,
    path: String,
    source: MountBlockSource,
    cache_blocks: usize,
    read_only: bool,
) -> Result<()> {
    let source = devices.resolve(source).await?;
    if devices.read_only(source.identity)? && !read_only {
        return Err(invalid("writable mount on read-only device"));
    }
    let (id, kind) = mounts::stat_path(table, Role::System, &path).await?;
    if kind != EntryKind::Directory {
        return Err(ErrorKind::NotADirectory.into());
    }
    let point = mounts::Resolved::resolve(table, id)?;
    let fs = devices.open(source, cache_blocks).await?;
    let cache = fs.free_cache();
    let mut mounts = table.borrow_mut();
    let id = mounts.insert(
        fs,
        mounts::MountPoint {
            mount: point.mount,
            shadowed: point.local,
            path: path.clone(),
        },
    )?;
    let mount = mounts.find_mut(id).unwrap();
    mount.source = Some(source.identity);
    mount.read_only = read_only;
    drop(mounts);
    caches.add(cache);
    let state = if read_only { "ro" } else { "rw" };
    log::log!(
        if read_only {
            log::Level::Info
        } else {
            log::Level::Debug
        },
        "mounted motor-fs {id} at {path}, {:?}, {state}, cache {cache_blocks} blocks",
        source.identity
    );
    Ok(())
}

pub(crate) async fn load(
    table: &Rc<RefCell<mounts::MountTable>>,
    caches: &memory::FreeCaches,
    devices: &mut Devices,
) -> Result<()> {
    let bytes = read_root_file(table, "/system/cfg/sys-fs.toml")
        .await?
        .unwrap_or_default();
    let text = std::str::from_utf8(&bytes).map_err(|err| invalid(err.to_string()))?;
    let source = table.borrow().find(0).and_then(|mount| mount.source);
    let config = parse(text, source, super::block_cache_blocks())?;
    if let Some(source) = source
        && devices.read_only(source)?
        && !config.root_read_only
    {
        return Err(invalid(format!(
            "root /, {source:?}: writable mount on read-only device"
        )));
    }
    for (index, mount) in config.mounts.into_iter().enumerate() {
        let Ok(mount) = mount.inspect_err(|error| {
            log::error!("Ignoring mount in /system/cfg/sys-fs.toml: {error}");
        }) else {
            continue;
        };
        let context = format!(
            "entry {}, path {:?}, source {}",
            index + 1,
            mount.path,
            match mount.backend {
                Backend::MotorFs { source, .. } => source_name(source),
                Backend::MemFs { .. } => "memfs".into(),
            }
        );
        let result = match mount.backend {
            Backend::MemFs { .. } => mount_one(table, caches, mount, Role::System).await,
            Backend::MotorFs {
                source,
                cache_blocks,
                read_only,
            } => {
                mount_motor(
                    table,
                    caches,
                    devices,
                    mount.path,
                    source,
                    cache_blocks,
                    read_only,
                )
                .await
            }
        };
        if let Err(error) = result {
            log::error!("Ignoring mount in /system/cfg/sys-fs.toml: {context}: {error}");
        }
    }
    let mut table = table.borrow_mut();
    // A skipped mount must not leave a read-only root without its log storage.
    if config.root_read_only
        && !table
            .iter()
            .any(|mount| mount.path() == "/system/logs" && !mount.read_only && !mount.corrupted)
    {
        return Err(invalid(
            "read-only root requires a writable mount at exactly /system/logs",
        ));
    }
    table.find_mut(0).unwrap().read_only = config.root_read_only;
    log::log!(
        if config.root_read_only {
            log::Level::Info
        } else {
            log::Level::Debug
        },
        "mounted root 0 at /, {}",
        if config.root_read_only { "ro" } else { "rw" }
    );
    Ok(())
}
