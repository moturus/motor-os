//! Bounded raw-IP queues shared by the encrypted and baseline transports.
use moto_netstack::phy::{self, Device, DeviceCapabilities, Medium};
use moto_netstack::time::Instant;
use std::collections::VecDeque;

pub const MTU: usize = 1420;
const QUEUE_LIMIT: usize = 64;

#[derive(Default)]
pub struct Link {
    input: VecDeque<Vec<u8>>,
    output: VecDeque<Vec<u8>>,
    egress_waiting: bool,
}

impl Link {
    /// Transport input is untrusted, including in the unencrypted test mode.
    pub fn receive_packet(&mut self, packet: &[u8]) -> bool {
        if packet.is_empty() || packet.len() > MTU || self.input.len() == QUEUE_LIMIT {
            return false;
        }
        self.input.push_back(packet.to_vec());
        true
    }

    pub fn take_packet(&mut self) -> Option<Vec<u8>> {
        self.output.pop_front()
    }
}

impl Device for Link {
    type RxToken<'a> = Rx;
    type TxToken<'a> = Tx<'a>;

    fn capabilities(&self) -> DeviceCapabilities {
        let mut capabilities = DeviceCapabilities::default();
        capabilities.medium = Medium::Ip;
        capabilities.max_transmission_unit = MTU;
        capabilities
    }

    fn receive(&mut self, _: Instant) -> Option<(Rx, Option<Tx<'_>>)> {
        let packet = self.input.pop_front()?;
        let reserved = usize::from(self.egress_waiting);
        let tx = (self.output.len() + reserved < QUEUE_LIMIT).then_some(Tx(&mut self.output));
        Some((Rx(packet), tx))
    }

    fn transmit(&mut self, _: Instant) -> Option<Tx<'_>> {
        if self.output.len() >= QUEUE_LIMIT {
            self.egress_waiting = true;
            return None;
        }
        self.egress_waiting = false;
        Some(Tx(&mut self.output))
    }

    fn reply_slot_reserved(&self) -> bool {
        self.egress_waiting && self.output.len() + 1 == QUEUE_LIMIT
    }

    fn clear_egress_reservation(&mut self) {
        self.egress_waiting = false;
    }
}

pub struct Rx(Vec<u8>);

impl phy::RxToken for Rx {
    fn consume<R, F: FnOnce(&[u8]) -> R>(self, f: F) -> R {
        f(&self.0)
    }
}

pub struct Tx<'a>(&'a mut VecDeque<Vec<u8>>);

impl phy::TxToken for Tx<'_> {
    fn consume<R, F: FnOnce(&mut [u8]) -> R>(self, len: usize, f: F) -> Option<R> {
        if len > MTU {
            return None;
        }
        self.0.try_reserve(1).ok()?;
        let mut packet = Vec::new();
        packet.try_reserve_exact(len).ok()?;
        packet.resize(len, 0);
        let result = f(&mut packet);
        self.0.push_back(packet);
        Some(result)
    }
}
