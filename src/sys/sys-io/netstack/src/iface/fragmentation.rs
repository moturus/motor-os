#![allow(unused)]

use core::fmt;

use crate::config::{FRAGMENTATION_BUFFER_SIZE, REASSEMBLY_BUFFER_COUNT, REASSEMBLY_BUFFER_SIZE};
use crate::storage::Assembler;
use crate::time::{Duration, Instant};
use crate::wire::*;

use core::result::Result;

type Buffer = alloc::vec::Vec<u8>;

/// Result of adding information to a packet assembly.
#[derive(Copy, Clone, PartialEq, Eq, Debug)]
pub(crate) enum AssemblerOutcome {
    Incomplete,
    Complete,
    Duplicate,
}

/// Reason a packet assembly was rejected.
#[derive(Copy, Clone, PartialEq, Eq, Debug)]
pub(crate) enum AssemblerError {
    Invalid,
    SizeLimit,
    FinalSize,
    Overlap,
    RangeLimit,
    Allocation,
    Poisoned,
}

impl fmt::Display for AssemblerError {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(f, "{self:?}")
    }
}

impl std::error::Error for AssemblerError {}

/// Packet assembler is full.
#[derive(Copy, Clone, PartialEq, Eq, Debug)]
pub struct AssemblerFullError;

impl fmt::Display for AssemblerFullError {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(f, "AssemblerFullError")
    }
}

impl std::error::Error for AssemblerFullError {}

/// Assemblies reclaimed after reaching their deadline.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ExpirationOutcome {
    pub(crate) incomplete: usize,
    pub(crate) poisoned: usize,
}

#[cfg(feature = "proto-ipv4-fragmentation")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Ipv4ReassemblyContext {
    pub(crate) repr: Ipv4Repr,
    pub(crate) header_len: usize,
}

#[cfg(feature = "proto-ipv6-fragmentation")]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct Ipv6FragKey {
    pub(crate) src_addr: Ipv6Address,
    pub(crate) dst_addr: Ipv6Address,
    pub(crate) ident: u32,
}

#[cfg(feature = "proto-ipv6-fragmentation")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Ipv6ReassemblyContext {
    pub(crate) repr: Option<Ipv6Repr>,
    pub(crate) next_header: IpProtocol,
    pub(crate) unfragmentable_len: usize,
}

/// Holds the bounded state for one fragmented packet.
#[derive(Debug)]
pub struct PacketAssembler<K> {
    key: Option<K>,
    buffer: Buffer,
    assembler: Assembler,
    total_size: Option<usize>,
    expires_at: Instant,
    poisoned: bool,
    #[cfg(feature = "proto-ipv4-fragmentation")]
    ipv4_context: Option<Ipv4ReassemblyContext>,
    #[cfg(feature = "proto-ipv6-fragmentation")]
    ipv6_context: Option<Ipv6ReassemblyContext>,
}

impl<K> PacketAssembler<K> {
    /// Create a new empty fragment buffer.
    pub const fn new() -> Self {
        Self {
            key: None,
            buffer: Buffer::new(),
            assembler: Assembler::new(),
            total_size: None,
            expires_at: Instant::ZERO,
            poisoned: false,
            #[cfg(feature = "proto-ipv4-fragmentation")]
            ipv4_context: None,
            #[cfg(feature = "proto-ipv6-fragmentation")]
            ipv6_context: None,
        }
    }

    pub(crate) fn reset(&mut self) {
        self.key = None;
        self.assembler.clear();
        self.total_size = None;
        self.expires_at = Instant::ZERO;
        self.poisoned = false;
        #[cfg(feature = "proto-ipv4-fragmentation")]
        {
            self.ipv4_context = None;
        }
        #[cfg(feature = "proto-ipv6-fragmentation")]
        {
            self.ipv6_context = None;
        }
    }

    fn outcome(&self) -> AssemblerOutcome {
        if self.is_complete() {
            AssemblerOutcome::Complete
        } else {
            AssemblerOutcome::Incomplete
        }
    }

    fn reject(&mut self, error: AssemblerError) -> AssemblerError {
        if self.assembler.is_empty() {
            self.reset();
        } else {
            self.assembler.clear();
            self.buffer.clear();
            self.total_size = None;
            self.poisoned = true;
            #[cfg(feature = "proto-ipv4-fragmentation")]
            {
                self.ipv4_context = None;
            }
            #[cfg(feature = "proto-ipv6-fragmentation")]
            {
                self.ipv6_context = None;
            }
        }
        error
    }

    fn reject_existing(&mut self, error: AssemblerError) -> AssemblerError {
        if self.poisoned {
            AssemblerError::Poisoned
        } else {
            self.reject(error)
        }
    }

    #[cfg(feature = "proto-ipv4-fragmentation")]
    pub(crate) fn set_ipv4_context(&mut self, context: Ipv4ReassemblyContext) {
        if self.ipv4_context.is_none() {
            self.ipv4_context = Some(context);
        }
    }

    #[cfg(feature = "proto-ipv4-fragmentation")]
    pub(crate) fn ipv4_context(&self) -> Option<Ipv4ReassemblyContext> {
        self.ipv4_context
    }

    #[cfg(feature = "proto-ipv6-fragmentation")]
    pub(crate) fn observe_ipv6_context(
        &mut self,
        repr: Ipv6Repr,
        next_header: IpProtocol,
        unfragmentable_len: usize,
        is_first: bool,
    ) -> Result<(), AssemblerError> {
        if self.poisoned {
            return Err(AssemblerError::Poisoned);
        }

        if self.ipv6_context.is_some_and(|context| {
            context.next_header != next_header || context.unfragmentable_len != unfragmentable_len
        }) {
            return Err(self.reject(AssemblerError::Invalid));
        }

        let context = self.ipv6_context.get_or_insert(Ipv6ReassemblyContext {
            repr: None,
            next_header,
            unfragmentable_len,
        });
        if is_first && context.repr.is_none() {
            context.repr = Some(repr);
        }
        Ok(())
    }

    #[cfg(feature = "proto-ipv6-fragmentation")]
    pub(crate) fn ipv6_context(&self) -> Option<Ipv6ReassemblyContext> {
        self.ipv6_context
    }

    pub(crate) fn enforce_max_size(
        &mut self,
        max_size: usize,
        incoming_end: usize,
    ) -> Result<(), AssemblerError> {
        if self.poisoned {
            return Err(AssemblerError::Poisoned);
        }
        if incoming_end > max_size
            || self.total_size.is_some_and(|size| size > max_size)
            || self.assembler.iter_data().any(|(_, end)| end > max_size)
        {
            return Err(self.reject(AssemblerError::SizeLimit));
        }
        Ok(())
    }

    fn ensure_len(&mut self, len: usize) -> Result<(), AssemblerError> {
        if len > REASSEMBLY_BUFFER_SIZE {
            return Err(self.reject(AssemblerError::SizeLimit));
        }
        if self.buffer.len() < len {
            if self
                .buffer
                .try_reserve_exact(len - self.buffer.len())
                .is_err()
            {
                return Err(self.reject(AssemblerError::Allocation));
            }
            self.buffer.resize(len, 0);
        }
        Ok(())
    }

    /// Set the final size claimed by the last fragment.
    pub(crate) fn set_total_size(
        &mut self,
        size: usize,
    ) -> Result<AssemblerOutcome, AssemblerError> {
        if self.poisoned {
            return Err(AssemblerError::Poisoned);
        }
        if let Some(old_size) = self.total_size
            && old_size != size
        {
            return Err(self.reject(AssemblerError::FinalSize));
        }
        if self.assembler.iter_data().any(|(_, end)| end > size) {
            return Err(self.reject(AssemblerError::FinalSize));
        }

        self.ensure_len(size)?;
        self.total_size = Some(size);
        Ok(self.outcome())
    }

    /// Return the instant when the assembler expires.
    pub(crate) fn expires_at(&self) -> Instant {
        self.expires_at
    }

    /// Add a fragment while preserving bytes from the first arrival.
    pub(crate) fn add(
        &mut self,
        data: &[u8],
        offset: usize,
    ) -> Result<AssemblerOutcome, AssemblerError> {
        if self.poisoned {
            return Err(AssemblerError::Poisoned);
        }
        let Some(end) = offset.checked_add(data.len()) else {
            return Err(self.reject(AssemblerError::SizeLimit));
        };
        if self.total_size.is_some_and(|size| end > size) {
            return Err(self.reject(AssemblerError::FinalSize));
        }

        match self.range_relation(offset, end) {
            RangeRelation::Duplicate => return Ok(AssemblerOutcome::Duplicate),
            RangeRelation::Overlap => return Err(self.reject(AssemblerError::Overlap)),
            RangeRelation::Disjoint => {}
        }

        self.ensure_len(end)?;
        if self.assembler.add(offset, data.len()).is_err() {
            return Err(self.reject(AssemblerError::RangeLimit));
        }
        self.buffer[offset..end].copy_from_slice(data);

        net_debug!(
            "frag assembler: receiving {} octets at offset {}",
            data.len(),
            offset
        );
        Ok(self.outcome())
    }

    fn range_relation(&self, offset: usize, end: usize) -> RangeRelation {
        for (received_start, received_end) in self.assembler.iter_data() {
            if received_start <= offset && end <= received_end {
                return RangeRelation::Duplicate;
            }
            if offset < received_end && received_start < end {
                return RangeRelation::Overlap;
            }
        }
        RangeRelation::Disjoint
    }

    /// Get the packet data if reassembly is complete, freeing its slot.
    pub(crate) fn assemble(&mut self) -> Option<&'_ [u8]> {
        if !self.is_complete() {
            return None;
        }

        let total_size = self.total_size.unwrap();
        self.reset();
        Some(&self.buffer[..total_size])
    }

    /// Return whether every byte through the agreed final size is present.
    pub(crate) fn is_complete(&self) -> bool {
        !self.poisoned && self.total_size == Some(self.assembler.peek_front())
    }

    /// Return whether the packet assembler is free to use.
    fn is_free(&self) -> bool {
        self.key.is_none()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RangeRelation {
    Disjoint,
    Duplicate,
    Overlap,
}

/// Set holding multiple [`PacketAssembler`].
#[derive(Debug)]
pub struct PacketAssemblerSet<K: Eq + Copy> {
    assemblers: [PacketAssembler<K>; REASSEMBLY_BUFFER_COUNT],
    has_active: bool,
}

impl<K: Eq + Copy> PacketAssemblerSet<K> {
    const NEW_PA: PacketAssembler<K> = PacketAssembler::new();

    /// Create a new set of packet assemblers.
    pub fn new() -> Self {
        Self {
            assemblers: [Self::NEW_PA; REASSEMBLY_BUFFER_COUNT],
            has_active: false,
        }
    }

    /// Get a [`PacketAssembler`] for a specific key.
    ///
    /// If it doesn't exist, it is created, with the `expires_at` timestamp.
    ///
    /// If the assembler set is full, in which case an error is returned.
    pub(crate) fn get(
        &mut self,
        key: &K,
        expires_at: Instant,
    ) -> Result<&mut PacketAssembler<K>, AssemblerFullError> {
        let mut empty_slot = None;
        for slot in &mut self.assemblers {
            if slot.key.as_ref() == Some(key) {
                self.has_active = true;
                return Ok(slot);
            }
            if slot.is_free() && empty_slot.is_none() {
                empty_slot = Some(slot)
            }
        }

        let slot = empty_slot.ok_or(AssemblerFullError)?;
        slot.key = Some(*key);
        slot.expires_at = expires_at;
        self.has_active = true;
        Ok(slot)
    }

    /// Reject a fragment without allocating state for a new key.
    pub(crate) fn reject_existing(&mut self, key: &K, error: AssemblerError) -> AssemblerError {
        self.assemblers
            .iter_mut()
            .find(|slot| slot.key.as_ref() == Some(key))
            .map_or(error, |slot| slot.reject_existing(error))
    }

    /// Earliest expiry timestamp among active reassembly slots, if any.
    pub fn next_expiry(&self) -> Option<Instant> {
        if !self.has_active {
            return None;
        }
        self.assemblers
            .iter()
            .filter(|frag| !frag.is_free())
            .map(|frag| frag.expires_at)
            .min()
    }

    /// Remove expired assemblers and classify the reclaimed state.
    pub fn remove_expired(&mut self, timestamp: Instant) -> ExpirationOutcome {
        if !self.has_active {
            return ExpirationOutcome::default();
        }
        let mut outcome = ExpirationOutcome::default();
        let mut any_active = false;
        for frag in &mut self.assemblers {
            if !frag.is_free() {
                if frag.expires_at <= timestamp {
                    if frag.poisoned {
                        outcome.poisoned += 1;
                    } else {
                        outcome.incomplete += 1;
                    }
                    frag.reset();
                } else {
                    any_active = true;
                }
            }
        }
        self.has_active = any_active;
        outcome
    }
}

#[cfg(feature = "_proto-fragmentation")]
#[derive(Debug, Eq, PartialEq, Ord, PartialOrd, Clone, Copy)]
pub(crate) enum FragKey {
    #[cfg(feature = "proto-ipv4-fragmentation")]
    Ipv4(Ipv4FragKey),
    #[cfg(feature = "proto-ipv6-fragmentation")]
    Ipv6(Ipv6FragKey),
}

pub(crate) struct FragmentsBuffer {
    #[cfg(feature = "_proto-fragmentation")]
    pub assembler: PacketAssemblerSet<FragKey>,

    #[cfg(feature = "_proto-fragmentation")]
    pub reassembly_timeout: Duration,
}

#[cfg(not(feature = "_proto-fragmentation"))]
pub(crate) struct Fragmenter {}

#[cfg(not(feature = "_proto-fragmentation"))]
impl Fragmenter {
    pub(crate) fn try_new() -> Option<Self> {
        Some(Self {})
    }
}

#[cfg(feature = "_proto-fragmentation")]
pub(crate) struct Fragmenter {
    /// The bounded staging buffer storing the fragmentable IP payload.
    pub buffer: alloc::boxed::Box<[u8; FRAGMENTATION_BUFFER_SIZE]>,
    /// The size of the fragmentable payload in `buffer`.
    pub packet_len: usize,
    /// The amount of bytes that already have been transmitted.
    pub sent_bytes: usize,
    #[cfg(any(
        feature = "proto-ipv4-fragmentation",
        feature = "proto-ipv6-fragmentation"
    ))]
    pub ip_version: Option<IpVersion>,

    #[cfg(feature = "proto-ipv4-fragmentation")]
    pub ipv4: Ipv4Fragmenter,
    #[cfg(feature = "proto-ipv6-fragmentation")]
    pub ipv6: Ipv6Fragmenter,
}

#[cfg(feature = "proto-ipv4-fragmentation")]
pub(crate) struct Ipv4Fragmenter {
    /// The IPv4 representation.
    pub repr: Ipv4Repr,
    /// The destination hardware address.
    #[cfg(feature = "medium-ethernet")]
    pub dst_hardware_addr: EthernetAddress,
    /// The offset of the next fragment.
    pub frag_offset: u16,
    /// The identifier of the stream.
    pub ident: u16,
    /// The path MTU used for every fragment of this staged datagram.
    pub path_mtu: usize,
}

#[cfg(feature = "proto-ipv6-fragmentation")]
pub(crate) struct Ipv6Fragmenter {
    pub repr: Ipv6Repr,
    #[cfg(feature = "medium-ethernet")]
    pub dst_hardware_addr: EthernetAddress,
    pub ident: u32,
    /// The path MTU used for every fragment of this staged datagram.
    pub path_mtu: usize,
}

#[cfg(feature = "_proto-fragmentation")]
impl Fragmenter {
    pub(crate) fn try_new() -> Option<Self> {
        // Build the array allocation fallibly from a Vec so its 64 KiB do not
        // exist as a temporary on the caller's stack.
        let mut buf = Buffer::new();
        buf.try_reserve_exact(FRAGMENTATION_BUFFER_SIZE).ok()?;
        buf.resize(FRAGMENTATION_BUFFER_SIZE, 0);
        let buffer = buf.into_boxed_slice().try_into().ok()?;
        Some(Self {
            buffer,
            packet_len: 0,
            sent_bytes: 0,
            #[cfg(any(
                feature = "proto-ipv4-fragmentation",
                feature = "proto-ipv6-fragmentation"
            ))]
            ip_version: None,

            #[cfg(feature = "proto-ipv4-fragmentation")]
            ipv4: Ipv4Fragmenter {
                repr: Ipv4Repr {
                    src_addr: Ipv4Address::new(0, 0, 0, 0),
                    dst_addr: Ipv4Address::new(0, 0, 0, 0),
                    next_header: IpProtocol::Unknown(0),
                    payload_len: 0,
                    hop_limit: 0,
                },
                #[cfg(feature = "medium-ethernet")]
                dst_hardware_addr: EthernetAddress::default(),
                frag_offset: 0,
                ident: 0,
                path_mtu: 0,
            },
            #[cfg(feature = "proto-ipv6-fragmentation")]
            ipv6: Ipv6Fragmenter {
                repr: Ipv6Repr {
                    src_addr: Ipv6Address::UNSPECIFIED,
                    dst_addr: Ipv6Address::UNSPECIFIED,
                    next_header: IpProtocol::Unknown(0),
                    payload_len: 0,
                    hop_limit: 0,
                },
                #[cfg(feature = "medium-ethernet")]
                dst_hardware_addr: EthernetAddress::default(),
                ident: 0,
                path_mtu: 0,
            },
        })
    }

    /// Return `true` when everything is transmitted.
    #[inline]
    pub(crate) fn finished(&self) -> bool {
        self.packet_len == self.sent_bytes
    }

    /// Returns `true` when there is nothing to transmit.
    #[inline]
    pub(crate) fn is_empty(&self) -> bool {
        self.packet_len == 0
    }

    // Reset the buffer.
    pub(crate) fn reset(&mut self) {
        self.packet_len = 0;
        self.sent_bytes = 0;
        #[cfg(any(
            feature = "proto-ipv4-fragmentation",
            feature = "proto-ipv6-fragmentation"
        ))]
        {
            self.ip_version = None;
        }

        #[cfg(feature = "proto-ipv4-fragmentation")]
        {
            self.ipv4.repr = Ipv4Repr {
                src_addr: Ipv4Address::new(0, 0, 0, 0),
                dst_addr: Ipv4Address::new(0, 0, 0, 0),
                next_header: IpProtocol::Unknown(0),
                payload_len: 0,
                hop_limit: 0,
            };
            #[cfg(feature = "medium-ethernet")]
            {
                self.ipv4.dst_hardware_addr = EthernetAddress::default();
            }
        }
    }
}
