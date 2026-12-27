//! Boot-time source selection; each referenced device owns one bounded I/O inbox.
use super::{FS, block_io, mbr::Mbr, stats::FsStats, virtio_partition::VirtioPartition};
use moto_sdk::async_runtime::{LocalRuntime, channel};
use moto_sdk::iobuf::VirtioIoBuf;
use moto_sdk::sys_io::api_fs::MountBlockSource;
use std::io::{ErrorKind, Result};
use std::rc::Rc;

#[derive(Clone, Copy)]
pub(crate) struct Source {
    pub identity: MountBlockSource,
    offset: u64,
    sectors: u64,
}

impl Source {
    pub(crate) fn new(
        identity: MountBlockSource,
        offset: u64,
        sectors: u64,
        capacity: u64,
    ) -> Result<Self> {
        if !sectors.is_multiple_of(8)
            || sectors / 8 < motor_fs::MIN_BLOCKS
            || offset.checked_add(sectors).is_none_or(|end| end > capacity)
        {
            return Err(ErrorKind::InvalidData.into());
        }
        Ok(Self {
            identity,
            offset,
            sectors,
        })
    }
}

pub(crate) struct Owner {
    inbox: channel::Sender<block_io::Message>,
    capacity: u64,
    flush_supported: bool,
    read_only: bool,
    mbr: Option<Mbr>,
    root_header: Option<VirtioIoBuf>,
}

impl Owner {
    async fn first_block(&self) -> Result<VirtioIoBuf> {
        if self.capacity < 8 {
            return Err(ErrorKind::InvalidData.into());
        }
        let block = VirtioIoBuf::new_from_size_align(4096).ok_or(ErrorKind::OutOfMemory)?;
        let pages = vec![block.phys_addr() as u64];
        let reply = block_io::send(&self.inbox, block, |reply| block_io::Message::Read {
            first_sector: 0,
            pages,
            reply,
        })
        .await
        .map_err(|(_, error)| error)?;
        let (block, result) = reply.await;
        result?;
        Ok(block)
    }

    async fn mbr(&mut self) -> Result<&Mbr> {
        if self.mbr.is_none() {
            let block = self.first_block().await?;
            self.mbr = Some(Mbr::parse(
                &AsRef::<[u8]>::as_ref(&block)[..512],
                self.capacity,
            )?);
        }
        Ok(self.mbr.as_ref().unwrap())
    }
}

struct Device {
    parsed: Option<Result<virtio_async::VirtioDevice>>,
    owner: Option<Owner>,
}

pub(crate) struct Devices {
    devices: Vec<Device>,
    stats: Rc<FsStats>,
}

impl Devices {
    pub fn new(devices: Vec<Result<virtio_async::VirtioDevice>>, stats: Rc<FsStats>) -> Self {
        Self {
            devices: devices
                .into_iter()
                .map(|device| Device {
                    parsed: Some(device),
                    owner: None,
                })
                .collect(),
            stats,
        }
    }

    pub(crate) fn owner(&mut self, index: u32) -> Result<&mut Owner> {
        let device = self
            .devices
            .get_mut(index as usize)
            .ok_or(ErrorKind::NotFound)?;
        if device.owner.is_none() {
            let parsed = device.parsed.take().ok_or(ErrorKind::NotConnected)??;
            let block = virtio_async::BlockDevice::from(parsed)?;
            let (sender, receiver) = channel::channel(64);
            device.owner = Some(Owner {
                inbox: sender,
                capacity: block.capacity(),
                flush_supported: block.flush_supported(),
                read_only: block.read_only(),
                mbr: None,
                root_header: None,
            });
            LocalRuntime::spawn(block_io::run(block, receiver, self.stats.clone()));
        }
        Ok(device.owner.as_mut().unwrap())
    }

    pub async fn root(&mut self) -> Result<Source> {
        let owner = self.owner(0)?;
        let block = owner.first_block().await?;
        let partition = if motor_fs::has_superblock_magic(AsRef::<[u8]>::as_ref(&block)) {
            owner.root_header = Some(block);
            None
        } else {
            let mbr = Mbr::parse(&AsRef::<[u8]>::as_ref(&block)[..512], owner.capacity)?;
            let (slot, _) = mbr.first_motor_fs()?;
            owner.mbr = Some(mbr);
            Some(slot)
        };
        self.resolve(MountBlockSource {
            device: 0,
            partition,
        })
        .await
    }

    pub async fn resolve(&mut self, identity: MountBlockSource) -> Result<Source> {
        let owner = self.owner(identity.device)?;
        let (offset, sectors) = if let Some(slot) = identity.partition {
            let entry = owner.mbr().await?.motor_fs(slot)?;
            (u64::from(entry.lba), u64::from(entry.sectors))
        } else {
            (0, owner.capacity)
        };
        Source::new(identity, offset, sectors, owner.capacity)
    }

    pub fn read_only(&mut self, source: MountBlockSource) -> Result<bool> {
        Ok(self.owner(source.device)?.read_only)
    }

    pub async fn open(&mut self, source: Source, cache_blocks: usize) -> Result<FS> {
        let owner = self.owner(source.identity.device)?;
        let mut partition = VirtioPartition::from_virtio_bd(
            owner.inbox.clone(),
            owner.flush_supported,
            source.offset,
            source.sectors,
        )
        .await?;
        if let Some(header) = owner.root_header.take() {
            partition.seed_first_block(header);
        }
        let recovery = if owner.read_only {
            motor_fs::RecoveryPolicy::RequireClean
        } else {
            motor_fs::RecoveryPolicy::Recover
        };
        let fs = motor_fs::MotorFs::open_with_recovery_policy(
            Box::new(partition),
            cache_blocks,
            recovery,
        )
        .await?;
        Ok(FS::MotorFs(fs))
    }
}
