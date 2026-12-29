//! Private, fixed-capacity packet storage between the netstack and IPC.
use super::stats::NetStats;
use moto_netstack::phy::{self, Device};
use moto_sdk::async_runtime::LocalNotify;
use std::cell::RefCell;
use std::collections::VecDeque;
use std::rc::Rc;

pub(crate) const QUEUE_SIZE: usize = 64;

struct Pool {
    free: Vec<Vec<u8>>,
    queued: VecDeque<(Vec<u8>, usize)>,
    ready: Rc<LocalNotify>,
    released: Option<Rc<LocalNotify>>,
    exhausted: bool,
    egress_waiting: bool,
    high_water: usize,
    allocated_bytes: u64,
    stats: Rc<NetStats>,
}

impl Pool {
    fn new(
        mtu: usize,
        ready: Rc<LocalNotify>,
        released: Option<Rc<LocalNotify>>,
        stats: Rc<NetStats>,
    ) -> std::io::Result<Self> {
        let reserve_error = |_| std::io::Error::from(std::io::ErrorKind::OutOfMemory);
        let mut free = Vec::new();
        free.try_reserve_exact(QUEUE_SIZE).map_err(reserve_error)?;
        let mut queued = VecDeque::new();
        queued
            .try_reserve_exact(QUEUE_SIZE)
            .map_err(reserve_error)?;
        for _ in 0..QUEUE_SIZE {
            let mut buffer = Vec::new();
            buffer.try_reserve_exact(mtu).map_err(reserve_error)?;
            buffer.resize(mtu, 0);
            free.push(buffer);
        }
        let allocated_bytes = (free.iter().map(Vec::capacity).sum::<usize>()
            + free.capacity() * std::mem::size_of::<Vec<u8>>()
            + queued.capacity() * std::mem::size_of::<(Vec<u8>, usize)>())
            as u64;
        stats
            .packet_buffer_bytes
            .set(stats.packet_buffer_bytes.get() + allocated_bytes);
        Ok(Self {
            free,
            queued,
            ready,
            released,
            exhausted: false,
            egress_waiting: false,
            high_water: 0,
            allocated_bytes,
            stats,
        })
    }
}

impl Drop for Pool {
    fn drop(&mut self) {
        self.stats
            .packet_buffer_bytes
            .set(self.stats.packet_buffer_bytes.get() - self.allocated_bytes);
    }
}

/// Owning a token reserves a queue slot, even before it is filled. The same
/// guard holds an outbound packet while its IPC transfer waits for capacity.
pub(crate) struct Token {
    buffer: Option<Vec<u8>>,
    length: usize,
    pool: Rc<RefCell<Pool>>,
}

impl Token {
    fn reserve(pool: &Rc<RefCell<Pool>>, keep_free: usize) -> Option<Self> {
        let mut state = pool.borrow_mut();
        if state.free.len() <= keep_free {
            return None;
        }
        let buffer = state.free.pop()?;
        state.high_water = state.high_water.max(QUEUE_SIZE - state.free.len());
        let high_water = if state.released.is_some() {
            &state.stats.packet_tx_high_water
        } else {
            &state.stats.packet_rx_high_water
        };
        high_water.set(high_water.get().max(state.high_water as u64));
        Some(Self {
            buffer: Some(buffer),
            length: 0,
            pool: pool.clone(),
        })
    }

    fn pop(pool: &Rc<RefCell<Pool>>) -> Option<Self> {
        let (buffer, length) = pool.borrow_mut().queued.pop_front()?;
        Some(Self {
            buffer: Some(buffer),
            length,
            pool: pool.clone(),
        })
    }

    fn publish(mut self, length: usize) {
        let mut pool = self.pool.borrow_mut();
        pool.queued.push_back((self.buffer.take().unwrap(), length));
        pool.ready.notify_one();
    }

    pub(crate) fn bytes(&self) -> &[u8] {
        &self.buffer.as_ref().unwrap()[..self.length]
    }
}

impl Drop for Token {
    fn drop(&mut self) {
        if let Some(buffer) = self.buffer.take() {
            let mut pool = self.pool.borrow_mut();
            let was_empty = pool.free.is_empty();
            pool.free.push(buffer);
            if was_empty && let Some(notify) = &pool.released {
                notify.notify_one();
            }
        }
    }
}

impl phy::RxToken for Token {
    fn consume<R, F: FnOnce(&[u8]) -> R>(self, f: F) -> R {
        f(self.bytes())
    }
}

impl phy::TxToken for Token {
    fn consume<R, F: FnOnce(&mut [u8]) -> R>(mut self, length: usize, f: F) -> Option<R> {
        let slice = self.buffer.as_mut().unwrap().get_mut(..length)?;
        let result = f(slice);
        self.publish(length);
        Some(result)
    }
}

#[derive(Clone)]
pub(crate) struct PacketDevice {
    mtu: usize,
    rx: Rc<RefCell<Pool>>,
    tx: Rc<RefCell<Pool>>,
    stats: Rc<NetStats>,
    pub(crate) poll_ready: Rc<LocalNotify>,
    pub(crate) tx_ready: Rc<LocalNotify>,
}

impl PacketDevice {
    pub(crate) fn new(mtu: usize, stats: Rc<NetStats>) -> std::io::Result<Self> {
        if !(576..=moto_sdk::ipc::io_channel::PAGE_SIZE).contains(&mtu) {
            return Err(std::io::ErrorKind::InvalidInput.into());
        }
        let poll_ready = Rc::new(LocalNotify::new());
        let tx_ready = Rc::new(LocalNotify::new());
        Ok(Self {
            mtu,
            rx: Rc::new(RefCell::new(Pool::new(
                mtu,
                poll_ready.clone(),
                None,
                stats.clone(),
            )?)),
            tx: Rc::new(RefCell::new(Pool::new(
                mtu,
                tx_ready.clone(),
                Some(poll_ready.clone()),
                stats.clone(),
            )?)),
            stats,
            poll_ready,
            tx_ready,
        })
    }

    pub(crate) fn submit(&self, bytes: &[u8]) {
        if bytes.len() > self.mtu {
            self.stats
                .packet_malformed
                .set(self.stats.packet_malformed.get().wrapping_add(1));
            return;
        }
        let Some(mut token) = Token::reserve(&self.rx, 0) else {
            self.stats
                .packet_rx_dropped
                .set(self.stats.packet_rx_dropped.get().wrapping_add(1));
            return;
        };
        let private = &mut token.buffer.as_mut().unwrap()[..bytes.len()];
        private.copy_from_slice(bytes);
        if !valid_frame(private) {
            self.stats
                .packet_malformed
                .set(self.stats.packet_malformed.get().wrapping_add(1));
            return;
        }
        token.publish(bytes.len());
    }

    pub(crate) fn take_outbound(&self) -> Option<Token> {
        Token::pop(&self.tx)
    }

    pub(crate) fn take_exhausted(&self) -> bool {
        std::mem::take(&mut self.tx.borrow_mut().exhausted)
    }
}

impl Device for PacketDevice {
    type RxToken<'a> = Token;
    type TxToken<'a> = Token;

    fn capabilities(&self) -> phy::DeviceCapabilities {
        let mut caps = phy::DeviceCapabilities::default();
        caps.medium = phy::Medium::Ip;
        caps.max_transmission_unit = self.mtu;
        caps.max_burst_size = Some(QUEUE_SIZE);
        caps // Default software checksums; no offloads.
    }

    fn receive(&mut self, _: moto_netstack::time::Instant) -> Option<(Token, Option<Token>)> {
        let rx = Token::pop(&self.rx)?;
        let keep_free = usize::from(self.tx.borrow().egress_waiting);
        let tx = Token::reserve(&self.tx, keep_free);
        Some((rx, tx))
    }

    fn transmit(&mut self, _: moto_netstack::time::Instant) -> Option<Token> {
        // Only a refused egress attempt has work waiting for a TX wake.
        let tx = Token::reserve(&self.tx, 0);
        let mut state = self.tx.borrow_mut();
        state.egress_waiting = tx.is_none();
        if tx.is_none() {
            state.exhausted = true;
        }
        drop(state);
        tx
    }

    fn reply_slot_reserved(&self) -> bool {
        let tx = self.tx.borrow();
        tx.egress_waiting && tx.free.len() == 1
    }

    fn clear_egress_reservation(&mut self) {
        self.tx.borrow_mut().egress_waiting = false;
    }
}

fn valid_frame(bytes: &[u8]) -> bool {
    match bytes.first().map(|byte| byte >> 4) {
        Some(4) if bytes.len() >= 20 => {
            let header = usize::from(bytes[0] & 15) * 4;
            let total = usize::from(u16::from_be_bytes([bytes[2], bytes[3]]));
            header >= 20 && header <= total && total == bytes.len()
        }
        Some(6) if bytes.len() >= 40 => {
            usize::from(u16::from_be_bytes([bytes[4], bytes[5]])) + 40 == bytes.len()
        }
        _ => false,
    }
}
