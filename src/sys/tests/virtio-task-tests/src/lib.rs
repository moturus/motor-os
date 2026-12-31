extern crate self as virtio_async;
#[path = "../../../sys-io/src/runtime/fs/block_io.rs"]
mod block_io;
#[path = "../../../sys-io/src/runtime/vsock/connection.rs"]
mod connection;
#[path = "../../../sys-io/src/runtime/vsock/control.rs"]
mod control;
#[path = "../../../sys-io/src/runtime/vsock/credit.rs"]
mod credit;
mod device;
#[path = "../../../sys-io/src/runtime/vsock/listener.rs"]
mod listener;
#[path = "../../../sys-io/src/runtime/vsock/rx_buffer.rs"]
mod rx_buffer;
mod stats;
#[path = "../../../sys-io/src/runtime/virtio_capacity.rs"]
mod virtio_capacity;
#[path = "../../../sys-io/src/runtime/vsock/admission.rs"]
mod vsock_admission;
pub(crate) use device::{BlockDevice, RawCompletion};
pub(crate) use real_virtio_async::vsock as vsock_wire;

use std::cell::Cell;
use std::io::ErrorKind;
use std::pin::{Pin, pin};
use std::rc::Rc;
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};
use std::task::{Context, Poll, Wake, Waker};

struct Signal(AtomicBool);
impl Wake for Signal {
    fn wake(self: Arc<Self>) {
        self.0.store(true, Ordering::Relaxed);
    }
    fn wake_by_ref(self: &Arc<Self>) {
        self.0.store(true, Ordering::Relaxed);
    }
}

fn drive<F: Future<Output = ()>>(mut task: Pin<&mut F>) -> bool {
    let signal = Arc::new(Signal(AtomicBool::new(true)));
    let waker = Waker::from(signal.clone());
    let mut cx = Context::from_waker(&waker);
    for _ in 0..128 {
        signal.0.store(false, Ordering::Relaxed);
        if task.as_mut().poll(&mut cx).is_ready() {
            return true;
        }
        if !signal.0.load(Ordering::Relaxed) {
            return false;
        }
    }
    panic!("task did not quiesce in its bounded model step");
}

struct Buffer(Rc<Cell<usize>>);
impl Drop for Buffer {
    fn drop(&mut self) {
        self.0.set(self.0.get() + 1);
    }
}

fn message(
    operation: u8,
    pages: Vec<u64>,
    reply: moto_sdk::async_runtime::oneshot::Sender<std::io::Result<()>>,
) -> block_io::Message {
    match operation {
        0 => block_io::Message::Read {
            first_sector: 80,
            pages,
            reply,
        },
        1 => block_io::Message::Write {
            first_sector: 80,
            pages,
            reply,
        },
        2 => block_io::Message::Flush { reply },
        _ => unreachable!(),
    }
}

fn scenario(operation: u8, pages: usize, seg_max: usize, capacity: usize, errors: bool) {
    let device = Rc::new(BlockDevice::new(capacity, seg_max));
    let stats = Rc::new(stats::FsStats::default());
    let (sender, receiver) = moto_sdk::async_runtime::channel(2);
    let mut task = pin!(block_io::run(device.clone(), receiver, stats.clone()));
    let drops = Rc::new(Cell::new(0));
    let addresses: Vec<_> = (0..pages).map(|n| 4096 * (n as u64 + 1)).collect();
    let mut send = Box::pin(block_io::send(&sender, Buffer(drops.clone()), |reply| {
        message(operation, addresses.clone(), reply)
    }));
    let mut cx = Context::from_waker(Waker::noop());
    let Poll::Ready(Ok(mut reply)) = send.as_mut().poll(&mut cx) else {
        panic!("empty inbox did not admit request");
    };
    drop(send);
    let chunks = if operation == 2 {
        1
    } else {
        pages.div_ceil(seg_max)
    };
    assert!(!drive(task.as_mut()));
    assert_eq!(device.submissions.borrow().len(), chunks.min(capacity));
    // Closing the inbox must still drain every admitted chunk.
    drop(sender);
    for finished in 0..chunks {
        assert!(Pin::new(&mut reply).poll(&mut cx).is_pending());
        assert_eq!(drops.get(), 0);
        let (id, complete) = {
            let mut submissions = device.submissions.borrow_mut();
            let id = submissions.iter().rposition(|s| s.done.is_some()).unwrap();
            (id, submissions[id].done.take().unwrap())
        };
        let result = if errors && id == 0 {
            Err(ErrorKind::PermissionDenied.into())
        } else if errors && id == chunks - 1 {
            Err(ErrorKind::InvalidData.into())
        } else {
            Ok(())
        };
        complete.send(result).unwrap();
        assert_eq!(drive(task.as_mut()), finished + 1 == chunks);
        assert!(device.live() <= capacity);
    }
    if chunks == 0 {
        assert!(drive(task.as_mut()));
    }
    let Poll::Ready((buffer, result)) = Pin::new(&mut reply).poll(&mut cx) else {
        panic!("reply did not resolve after all chunks completed");
    };
    if errors {
        assert_eq!(result.unwrap_err().kind(), ErrorKind::PermissionDenied);
    } else {
        result.unwrap();
    }
    assert_eq!(drops.get(), 0);
    drop(buffer);
    assert_eq!(drops.get(), 1);
    assert_eq!(device.live(), 0);
    let submissions = device.submissions.borrow();
    assert_eq!(submissions.len(), chunks);
    for (id, submitted) in submissions.iter().enumerate() {
        assert_eq!(submitted.operation, operation);
        assert_eq!(
            submitted.sector,
            if operation == 2 {
                0
            } else {
                80 + (id * seg_max * 8) as u64
            }
        );
        let start = id * seg_max;
        assert_eq!(
            submitted.pages,
            addresses[start..(start + seg_max).min(pages)]
        );
    }
    assert_eq!(
        stats.device_reads.get(),
        if operation == 0 { chunks as u64 } else { 0 }
    );
    assert_eq!(
        stats.device_writes.get(),
        if operation == 1 { chunks as u64 } else { 0 }
    );
}

fn admission_and_drop() {
    let (sender, receiver) = moto_sdk::async_runtime::channel(1);
    let drops = Rc::new(Cell::new(0));
    let mut cx = Context::from_waker(Waker::noop());
    // A closed inbox returns the buffer without arming a reply guard.
    drop(receiver);
    let send = pin!(block_io::send(&sender, Buffer(drops.clone()), |reply| {
        message(1, vec![4096], reply)
    }));
    let Poll::Ready(Err((buffer, error))) = send.poll(&mut cx) else {
        panic!("closed inbox admitted data")
    };
    assert_eq!(error.kind(), ErrorKind::NotConnected);
    assert_eq!(drops.get(), 0);
    drop(buffer);
    assert_eq!(drops.get(), 1);
}

fn concurrent_requests() {
    let configs = [(0, 1_usize), (1, 17), (0, 3), (1, 0), (1, 8), (2, 0)];
    let device = Rc::new(BlockDevice::new(3, 2));
    let (sender, receiver) = moto_sdk::async_runtime::channel(2);
    let mut task = pin!(block_io::run(
        device.clone(),
        receiver,
        Rc::new(stats::FsStats::default()),
    ));
    let drops: Vec<_> = configs.iter().map(|_| Rc::new(Cell::new(0))).collect();
    let mut sends: Vec<_> = configs
        .iter()
        .enumerate()
        .map(|(id, &(operation, pages))| {
            let addresses = (0..pages)
                .map(|page| ((id + 1) * 0x100000 + page * 4096) as u64)
                .collect();
            Some(Box::pin(block_io::send(
                &sender,
                Buffer(drops[id].clone()),
                move |reply| message(operation, addresses, reply),
            )))
        })
        .collect();
    let mut replies: Vec<_> = configs.iter().map(|_| None).collect();
    let mut completed = [0_usize; 6];
    let mut delivered = [false; 6];
    let mut cx = Context::from_waker(Waker::noop());
    for step in 0..100 {
        for (id, send) in sends.iter_mut().enumerate() {
            if let Some(future) = send
                && let Poll::Ready(result) = future.as_mut().poll(&mut cx)
            {
                replies[id] = Some(result.unwrap_or_else(|_| panic!("inbox closed")));
                *send = None;
            }
        }
        assert!(!drive(task.as_mut()));
        assert!(device.live() <= 3);
        for (id, reply) in replies.iter_mut().enumerate() {
            if let Some(future) = reply
                && let Poll::Ready((buffer, result)) = Pin::new(future).poll(&mut cx)
            {
                let chunks = if configs[id].0 == 2 {
                    1
                } else {
                    configs[id].1.div_ceil(2)
                };
                assert_eq!(completed[id], chunks, "reply before all chunks completed");
                if id == 1 {
                    assert_eq!(result.unwrap_err().kind(), ErrorKind::InvalidData);
                } else {
                    result.unwrap();
                }
                assert_eq!(drops[id].get(), 0);
                drop(buffer);
                assert_eq!(drops[id].get(), 1);
                *reply = None;
                delivered[id] = true;
            }
        }
        if delivered.iter().all(|done| *done) {
            drop(sends);
            drop(sender);
            assert!(drive(task.as_mut()));
            assert_eq!(device.live(), 0);
            assert_eq!(completed, [1, 9, 2, 0, 4, 1]);
            return;
        }
        let mut submissions = device.submissions.borrow_mut();
        let pending = if step % 2 == 0 {
            submissions.iter().position(|s| s.done.is_some())
        } else {
            submissions.iter().rposition(|s| s.done.is_some())
        };
        if let Some(index) = pending {
            let submission = &mut submissions[index];
            let id = submission
                .pages
                .first()
                .map_or(5, |address| (*address / 0x100000 - 1) as usize);
            assert_eq!(submission.operation, configs[id].0);
            completed[id] += 1;
            let result = if id == 1 {
                Err(ErrorKind::InvalidData.into())
            } else {
                Ok(())
            };
            submission.done.take().unwrap().send(result).unwrap();
        }
    }
    panic!("concurrent requests did not drain in 100 model steps");
}

fn runtime_wakeups() {
    use futures::{StreamExt, stream::FuturesUnordered};

    moto_sdk::async_runtime::LocalRuntime::new().block_on(async {
        let device = Rc::new(BlockDevice::new(3, 2));
        let (sender, receiver) = moto_sdk::async_runtime::channel(2);
        let (task_done, task_result) = moto_sdk::async_runtime::oneshot();
        let task_device = device.clone();
        moto_sdk::async_runtime::LocalRuntime::spawn(async move {
            block_io::run(task_device, receiver, Rc::new(stats::FsStats::default())).await;
            task_done.send(()).unwrap();
        });
        let (device_done, device_result) = moto_sdk::async_runtime::oneshot();
        let completing = device.clone();
        moto_sdk::async_runtime::LocalRuntime::spawn(async move {
            for index in 0..17 {
                let done = loop {
                    let next = {
                        let mut submissions = completing.submissions.borrow_mut();
                        let next = if index % 2 == 0 {
                            submissions.iter().position(|s| s.done.is_some())
                        } else {
                            submissions.iter().rposition(|s| s.done.is_some())
                        };
                        next.map(|id| submissions[id].done.take().unwrap())
                    };
                    if let Some(done) = next {
                        break done;
                    }
                    completing.submitted.notified().await;
                };
                // Completion must resume sleeping tasks through their actual
                // registered wakers, without the manual model's extra polls.
                moto_sdk::async_runtime::sleep(std::time::Duration::from_millis(1)).await;
                done.send(Ok(())).unwrap();
            }
            device_done.send(()).unwrap();
        });
        let drops = Rc::new(Cell::new(0));
        let mut requests = FuturesUnordered::new();
        for (operation, pages) in [(0, 1), (1, 17), (0, 3), (1, 0), (1, 8), (2, 0)] {
            let sender = sender.clone();
            let drops = drops.clone();
            requests.push(async move {
                let pages = (0..pages).map(|page| (page + 1) * 4096).collect();
                let reply = block_io::send(&sender, Buffer(drops), |reply| {
                    message(operation, pages, reply)
                })
                .await
                .unwrap_or_else(|_| panic!("inbox closed"));
                let (buffer, result) = reply.await;
                result.unwrap();
                drop(buffer);
            });
        }
        drop(sender);
        while requests.next().await.is_some() {}
        device_result.await.unwrap();
        task_result.await.unwrap();
        assert_eq!(drops.get(), 6);
        assert_eq!(device.live(), 0);
    });
}

pub fn test_premature_reply_drop() {
    let (sender, _receiver) = moto_sdk::async_runtime::channel(1);
    let send = pin!(block_io::send(&sender, (), |reply| {
        message(1, vec![4096], reply)
    }));
    let Poll::Ready(Ok(reply)) = send.poll(&mut Context::from_waker(Waker::noop())) else {
        panic!("admission failed")
    };
    drop(reply);
    panic!("early drop was accepted");
}

pub fn run_tests() {
    test_virtio_capacity();
    test_vsock_credit();
    test_vsock_stream_buffer();
    test_vsock_connection();
    test_vsock_shutdown_state();
    test_vsock_output_state();
    test_vsock_control_queue();
    test_vsock_admission();
    test_vsock_listener();
    concurrent_requests();
    runtime_wakeups();
    for operation in [0, 1] {
        for seg_max in [1, 2, 16] {
            for capacity in [1, 3] {
                for pages in [0, 1, 2, 17, 63] {
                    scenario(operation, pages, seg_max, capacity, false);
                    if pages != 0 {
                        scenario(operation, pages, seg_max, capacity, true);
                    }
                }
            }
        }
    }
    scenario(2, 0, 1, 1, false);
    admission_and_drop();
    let output = std::process::Command::new(std::env::current_exe().unwrap())
        .arg("test-virtio-reply-drop")
        .output()
        .unwrap();
    assert!(!output.status.success());
    assert!(
        String::from_utf8_lossy(&output.stderr)
            .contains("block I/O reply dropped before resolving")
    );
    println!(
        "I/O task model PASS: split capacity, out-of-order errors, buffer ownership, closed inbox, fatal early drop"
    );
}

fn test_vsock_credit() {
    use credit::{CreditAdvertisement as Ad, CreditError as Error, CreditState};

    let mut credit = CreditState::new(128 * 1024).unwrap();
    assert_eq!(
        credit.local_advertisement(),
        Ad {
            buf_alloc: 128 * 1024,
            fwd_cnt: 0
        }
    );
    assert_eq!(credit.tx_allowance(), 0);
    credit.charge_tx_after_publish(0).unwrap();
    credit
        .update_peer(Ad {
            buf_alloc: 10,
            fwd_cnt: 0,
        })
        .unwrap();
    credit.charge_tx_after_publish(4).unwrap();
    assert_eq!(credit.tx_allowance(), 6);
    assert_eq!(
        credit.charge_tx_after_publish(7),
        Err(Error::TxExceedsPeerCredit)
    );
    assert_eq!(credit.tx_allowance(), 6);
    credit.charge_tx_after_publish(6).unwrap();
    assert_eq!(credit.tx_allowance(), 0);

    let mut changing = CreditState::new(8).unwrap();
    changing
        .update_peer(Ad {
            buf_alloc: 100,
            fwd_cnt: 0,
        })
        .unwrap();
    changing.charge_tx_after_publish(80).unwrap();
    changing
        .update_peer(Ad {
            buf_alloc: 120,
            fwd_cnt: 0,
        })
        .unwrap();
    assert_eq!(changing.tx_allowance(), 40);
    changing
        .update_peer(Ad {
            buf_alloc: 60,
            fwd_cnt: 0,
        })
        .unwrap();
    assert_eq!(changing.tx_allowance(), 0);
    changing
        .update_peer(Ad {
            buf_alloc: 60,
            fwd_cnt: 21,
        })
        .unwrap();
    assert_eq!(changing.tx_allowance(), 1);
    assert_eq!(
        changing.update_peer(Ad {
            buf_alloc: u32::MAX,
            fwd_cnt: 81
        }),
        Err(Error::PeerForwardedBeyondSent)
    );
    assert_eq!(changing.tx_allowance(), 1);
    changing
        .update_peer(Ad {
            buf_alloc: 60,
            fwd_cnt: 22,
        })
        .unwrap();
    assert_eq!(changing.tx_allowance(), 2);

    let mut wrapping = CreditState::new(1).unwrap();
    wrapping
        .update_peer(Ad {
            buf_alloc: u32::MAX,
            fwd_cnt: 0,
        })
        .unwrap();
    wrapping.charge_tx_after_publish(u32::MAX - 2).unwrap();
    assert_eq!(wrapping.tx_allowance(), 2);
    wrapping
        .update_peer(Ad {
            buf_alloc: u32::MAX,
            fwd_cnt: u32::MAX - 3,
        })
        .unwrap();
    assert_eq!(wrapping.tx_allowance(), u32::MAX - 1);
    wrapping.charge_tx_after_publish(3).unwrap();
    assert_eq!(wrapping.tx_allowance(), u32::MAX - 4);
    wrapping
        .update_peer(Ad {
            buf_alloc: u32::MAX,
            fwd_cnt: u32::MAX,
        })
        .unwrap();
    assert_eq!(wrapping.tx_allowance(), u32::MAX - 1);
    wrapping
        .update_peer(Ad {
            buf_alloc: u32::MAX,
            fwd_cnt: 0,
        })
        .unwrap();
    assert_eq!(wrapping.tx_allowance(), u32::MAX);
    assert_eq!(
        wrapping.update_peer(Ad {
            buf_alloc: 17,
            fwd_cnt: 1
        }),
        Err(Error::PeerForwardedBeyondSent)
    );
    assert_eq!(wrapping.tx_allowance(), u32::MAX);

    let mut local = CreditState::new(8).unwrap();
    local.record_received(5).unwrap();
    assert_eq!(local.rx_allowance(), 3);
    assert_eq!(
        local.record_received(4),
        Err(Error::ReceiveCapacityExceeded)
    );
    assert_eq!(
        local.record_received(usize::MAX),
        Err(Error::ReceiveCapacityExceeded)
    );
    assert_eq!(
        local.record_forwarded_to_ipc(6),
        Err(Error::ForwardedBeyondBuffered)
    );
    assert_eq!(local.rx_allowance(), 3);
    local.record_forwarded_to_ipc(3).unwrap();
    assert_eq!(
        local.local_advertisement(),
        Ad {
            buf_alloc: 8,
            fwd_cnt: 3
        }
    );
    assert_eq!(local.rx_allowance(), 6);

    let max = u32::MAX as usize;
    let mut local_wrap = CreditState::new(max).unwrap();
    local_wrap.record_received(max - 1).unwrap();
    local_wrap.record_forwarded_to_ipc(max - 2).unwrap();
    local_wrap.record_received(4).unwrap();
    local_wrap.record_forwarded_to_ipc(4).unwrap();
    assert_eq!(
        local_wrap.local_advertisement(),
        Ad {
            buf_alloc: u32::MAX,
            fwd_cnt: 1
        }
    );
    assert_eq!(
        CreditState::new(max + 1).err(),
        Some(Error::CapacityTooLarge)
    );

    let mut first = CreditState::new(4).unwrap();
    let second = CreditState::new(6).unwrap();
    first.record_received(4).unwrap();
    first.record_forwarded_to_ipc(1).unwrap();
    assert_eq!(first.rx_allowance(), 1);
    assert_eq!(
        second.local_advertisement(),
        Ad {
            buf_alloc: 6,
            fwd_cnt: 0
        }
    );
    assert_eq!((second.rx_allowance(), second.tx_allowance()), (6, 0));
}

fn test_vsock_stream_buffer() {
    use credit::{CreditAdvertisement as Ad, CreditError};
    use rx_buffer::StreamBuffer;

    let mut stream = StreamBuffer::new(8).unwrap();
    assert_eq!(
        stream.credit().local_advertisement(),
        Ad {
            buf_alloc: 8,
            fwd_cnt: 0
        }
    );
    stream.try_append_packet(b"abc").unwrap();
    stream.try_append_packet(b"d").unwrap();
    stream.try_append_packet(b"ef").unwrap();
    assert_eq!(stream.credit().rx_allowance(), 2);

    let before = stream.credit().local_advertisement();
    assert_eq!(
        stream.try_append_packet(b"XYZ"),
        Err(CreditError::ReceiveCapacityExceeded)
    );
    assert_eq!(stream.credit().local_advertisement(), before);
    assert_eq!(stream.credit().rx_allowance(), 2);

    let mut empty = [];
    assert_eq!(stream.copy_into_reserved(&mut empty), 0);
    stream.try_append_packet(b"").unwrap();
    assert_eq!(stream.credit().local_advertisement(), before);

    let mut first = [0; 4];
    assert_eq!(stream.copy_into_reserved(&mut first), 4);
    assert_eq!(&first, b"abcd");
    assert_eq!(
        stream.credit().local_advertisement(),
        Ad {
            buf_alloc: 8,
            fwd_cnt: 4
        }
    );

    for packet in [b"g".as_slice(), b"hi", b"jkl"] {
        stream.try_append_packet(packet).unwrap();
    }
    assert_eq!(stream.credit().rx_allowance(), 0);

    let mut one = [0];
    assert_eq!(stream.copy_into_reserved(&mut one), 1);
    assert_eq!(&one, b"e");
    let mut two = [0; 2];
    assert_eq!(stream.copy_into_reserved(&mut two), 2);
    assert_eq!(&two, b"fg");
    let mut rest = [0; 5];
    assert_eq!(stream.copy_into_reserved(&mut rest), 5);
    assert_eq!(&rest, b"hijkl");
    assert_eq!(stream.credit().rx_allowance(), 8);
    assert_eq!(stream.credit().local_advertisement().fwd_cnt, 12);

    stream
        .update_peer(Ad {
            buf_alloc: 3,
            fwd_cnt: 0,
        })
        .unwrap();
    stream.charge_tx_after_publish(2).unwrap();
    assert_eq!(stream.credit().tx_allowance(), 1);

    let mut independent = StreamBuffer::new(3).unwrap();
    independent.try_append_packet(b"xy").unwrap();
    assert_eq!(independent.credit().rx_allowance(), 1);
    let mut page_prefix = [0xa5; 5];
    assert_eq!(independent.copy_into_reserved(&mut page_prefix), 2);
    assert_eq!(&page_prefix[..2], b"xy");
    assert_eq!(&page_prefix[2..], &[0xa5; 3]);
    assert_eq!(independent.credit().local_advertisement().fwd_cnt, 2);
    assert_eq!(independent.copy_into_reserved(&mut page_prefix), 0);
    assert_eq!(page_prefix, [b'x', b'y', 0xa5, 0xa5, 0xa5]);
    assert_eq!(independent.credit().local_advertisement().fwd_cnt, 2);
    assert_eq!(stream.credit().rx_allowance(), 8);

    let mut zero = StreamBuffer::new(0).unwrap();
    zero.try_append_packet(b"").unwrap();
    assert_eq!(
        zero.try_append_packet(b"z"),
        Err(CreditError::ReceiveCapacityExceeded)
    );
    assert_eq!(zero.copy_into_reserved(&mut one), 0);
    assert_eq!(zero.credit().local_advertisement().fwd_cnt, 0);

    let mut discarded = StreamBuffer::new(8).unwrap();
    discarded.try_append_packet(b"abc").unwrap();
    discarded.clear();
    assert!(discarded.is_empty());
    assert_eq!(discarded.credit().rx_allowance(), 5);
    assert_eq!(discarded.credit().local_advertisement().fwd_cnt, 0);
    discarded.record_discarded_packet(4).unwrap();
    assert!(discarded.is_empty());
    assert_eq!(discarded.credit().rx_allowance(), 1);
    assert_eq!(discarded.credit().local_advertisement().fwd_cnt, 0);
    assert_eq!(
        discarded.record_discarded_packet(2),
        Err(CreditError::ReceiveCapacityExceeded)
    );
    assert_eq!(discarded.credit().rx_allowance(), 1);
    assert_eq!(discarded.copy_into_reserved(&mut page_prefix), 0);

    if usize::BITS > u32::BITS {
        let too_large = usize::try_from(u32::MAX).unwrap().checked_add(1).unwrap();
        let err = match StreamBuffer::new(too_large) {
            Ok(_) => panic!("accepted a capacity larger than the wire field"),
            Err(err) => err,
        };
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
    }
}

fn test_vsock_connection() {
    use connection::{
        Connection, ConnectionPhase as Phase, ReadOutcome, ReceiveOutcome as Rx, TerminalCause,
    };
    use credit::CreditError;
    use vsock_wire::{Operation, PacketHeader, SHUTDOWN_RECEIVE, SHUTDOWN_SEND, SocketType};

    let packet = |operation, len, flags, buf_alloc, fwd_cnt| PacketHeader {
        src_cid: 2,
        dst_cid: 3,
        src_port: 70_000,
        dst_port: 80_000,
        len,
        socket_type: SocketType::Stream,
        operation,
        flags,
        buf_alloc,
        fwd_cnt,
    };
    let request = packet(Operation::Request, 0, 0, 32, 0);
    let reset = packet(Operation::Reset, 0, 0, 0, 0);

    let mut outgoing = Connection::new_outgoing().unwrap();
    assert_eq!(outgoing.phase(), Phase::Connecting);
    let response = packet(Operation::Response, 0, 0, 64, 0);
    assert_eq!(outgoing.receive(&response, b""), Rx::Connected);
    assert_eq!(outgoing.phase(), Phase::Established);
    assert_eq!(outgoing.credit().tx_allowance(), 64);
    assert_eq!(outgoing.receive(&response, b""), Rx::SendReset);
    assert_eq!(
        outgoing.phase(),
        Phase::Terminal(TerminalCause::ConnectionReset)
    );
    assert_eq!(outgoing.receive(&reset, b""), Rx::None);
    assert_eq!(
        outgoing.phase(),
        Phase::Terminal(TerminalCause::ConnectionReset)
    );
    assert_eq!(
        outgoing.receive(&packet(Operation::CreditUpdate, 0, 0, 64, 0), b""),
        Rx::SendReset
    );

    let mut refused = Connection::new_outgoing().unwrap();
    assert_eq!(refused.receive(&reset, b""), Rx::None);
    assert_eq!(refused.phase(), Phase::Terminal(TerminalCause::Refused));
    let mut premature = Connection::new_outgoing().unwrap();
    assert_eq!(
        premature.receive(&packet(Operation::ReadWrite, 1, 0, 32, 0), b"x"),
        Rx::SendReset
    );
    assert_eq!(premature.phase(), Phase::Terminal(TerminalCause::Refused));

    let mut pending_failure = Connection::new_outgoing().unwrap();
    assert!(pending_failure.device_failed());
    assert_eq!(
        pending_failure.phase(),
        Phase::Terminal(TerminalCause::InternalError)
    );
    assert!(!pending_failure.connect_timed_out());
    assert_eq!(pending_failure.receive(&response, b""), Rx::SendReset);
    assert!(!pending_failure.device_failed());
    assert_eq!(
        pending_failure.terminal_cause(),
        Some(TerminalCause::InternalError)
    );

    let zero_credit = packet(Operation::Request, 0, 0, 0, 0);
    let mut blocked_write = Connection::new_incoming(&zero_credit).unwrap();
    assert_eq!(blocked_write.credit().tx_allowance(), 0);
    assert_eq!(
        blocked_write.charge_tx_after_publish(1),
        Err(CreditError::TxExceedsPeerCredit)
    );
    assert!(blocked_write.device_failed());
    assert!(!blocked_write.accepts_new_writes());
    assert_eq!(
        blocked_write.receive(&packet(Operation::CreditUpdate, 0, 0, 64, 0), b""),
        Rx::SendReset
    );
    assert!(!blocked_write.device_failed());
    assert_eq!(
        blocked_write.terminal_cause(),
        Some(TerminalCause::InternalError)
    );

    let mut incoming = Connection::new_incoming(&request).unwrap();
    assert_eq!(incoming.phase(), Phase::Established);
    assert_eq!(
        incoming.receive(&packet(Operation::ReadWrite, 5, 0, 32, 0), b"early"),
        Rx::None
    );
    incoming.charge_tx_after_publish(4).unwrap();
    assert_eq!(
        incoming.receive(&packet(Operation::CreditUpdate, 0, 0, 40, 2), b""),
        Rx::None
    );
    assert_eq!(incoming.credit().tx_allowance(), 38);
    assert_eq!(
        incoming.receive(&packet(Operation::CreditRequest, 0, 0, 40, 2), b""),
        Rx::SendCreditUpdate
    );
    assert_eq!(
        incoming.receive(
            &packet(Operation::Shutdown, 0, SHUTDOWN_RECEIVE, 40, 2),
            b""
        ),
        Rx::None
    );
    assert!(!incoming.accepts_new_writes());
    assert_eq!(
        incoming.receive(&packet(Operation::Shutdown, 0, 0, 40, 2), b""),
        Rx::None
    );
    assert!(!incoming.accepts_new_writes());
    assert_eq!(
        incoming.receive(&packet(Operation::Shutdown, 0, SHUTDOWN_SEND, 40, 2), b""),
        Rx::None
    );
    assert_eq!(
        incoming.receive(&packet(Operation::ReadWrite, 0, 0, 40, 2), b""),
        Rx::None
    );
    let mut bytes = [0; 16];
    assert_eq!(
        incoming.read_into_reserved(&mut bytes),
        ReadOutcome::Copied(5)
    );
    assert_eq!(&bytes[..5], b"early");
    assert_eq!(incoming.read_into_reserved(&mut bytes), ReadOutcome::Eof);
    assert_eq!(
        incoming.receive(&packet(Operation::ReadWrite, 4, 0, 40, 2), b"late"),
        Rx::SendReset
    );
    assert_eq!(
        incoming.read_into_reserved(&mut bytes),
        ReadOutcome::ConnectionReset
    );

    let mut invalid = Connection::new_incoming(&request).unwrap();
    assert_eq!(
        invalid.receive(&packet(Operation::ReadWrite, 5, 0, 32, 0), b"prior"),
        Rx::None
    );
    invalid.charge_tx_after_publish(2).unwrap();
    let local_before = invalid.credit().local_advertisement();
    assert_eq!(invalid.credit().tx_allowance(), 30);
    assert_eq!(
        invalid.receive(&packet(Operation::ReadWrite, 3, 0, 99, 3), b"bad"),
        Rx::SendReset
    );
    assert_eq!(invalid.credit().local_advertisement(), local_before);
    assert_eq!(invalid.credit().tx_allowance(), 30);
    assert_eq!(
        invalid.read_into_reserved(&mut bytes),
        ReadOutcome::Copied(5)
    );
    assert_eq!(&bytes[..5], b"prior");
    assert_eq!(
        invalid.read_into_reserved(&mut bytes),
        ReadOutcome::ConnectionReset
    );

    let mut over_credit = Connection::new_incoming(&request).unwrap();
    assert_eq!(
        over_credit.receive(&packet(Operation::ReadWrite, 2, 0, 32, 0), b"ok"),
        Rx::None
    );
    let local_before = over_credit.credit().local_advertisement();
    let oversized = vec![0xa5; 128 * 1024];
    assert_eq!(
        over_credit.receive(
            &packet(Operation::ReadWrite, oversized.len() as u32, 0, 77, 0),
            &oversized
        ),
        Rx::SendReset
    );
    assert_eq!(over_credit.credit().local_advertisement(), local_before);
    assert_eq!(over_credit.credit().tx_allowance(), 32);
    assert_eq!(
        over_credit.read_into_reserved(&mut bytes),
        ReadOutcome::Copied(2)
    );
    assert_eq!(&bytes[..2], b"ok");
    assert_eq!(
        over_credit.read_into_reserved(&mut bytes),
        ReadOutcome::ConnectionReset
    );

    const CAPACITY: usize = 128 * 1024;
    let mut full = Connection::new_incoming(&request).unwrap();
    let payload = vec![0x5a; CAPACITY];
    assert_eq!(
        full.receive(
            &packet(Operation::ReadWrite, CAPACITY as u32, 0, 23, 0),
            &payload
        ),
        Rx::None
    );
    assert_eq!(full.credit().rx_allowance(), 0);
    assert_eq!(full.credit().tx_allowance(), 23);
    assert_eq!(
        full.receive(&packet(Operation::ReadWrite, 1, 0, 99, 0), b"x"),
        Rx::SendReset
    );
    assert_eq!(full.credit().rx_allowance(), 0);
    assert_eq!(full.credit().tx_allowance(), 23);
    let mut copied = vec![0; CAPACITY];
    assert_eq!(
        full.read_into_reserved(&mut copied),
        ReadOutcome::Copied(CAPACITY)
    );
    assert_eq!(copied, payload);
    assert_eq!(
        full.read_into_reserved(&mut bytes),
        ReadOutcome::ConnectionReset
    );

    let mut independent = Connection::new_incoming(&request).unwrap();
    assert!(independent.accepts_new_writes());
    assert_eq!(
        independent.read_into_reserved(&mut bytes),
        ReadOutcome::Pending
    );
    assert_eq!(
        independent.receive(&packet(Operation::ReadWrite, 4, 0, 32, 0), b"live"),
        Rx::None
    );
    assert_eq!(independent.phase(), Phase::Established);
    assert_eq!(independent.receive(&request, b""), Rx::SendReset);
    assert_eq!(
        independent.read_into_reserved(&mut bytes),
        ReadOutcome::Copied(4)
    );
    assert_eq!(&bytes[..4], b"live");
    assert_eq!(
        independent.read_into_reserved(&mut bytes),
        ReadOutcome::ConnectionReset
    );
}

fn test_vsock_shutdown_state() {
    use connection::{
        Connection, ConnectionPhase as Phase, ReadOutcome, ReceiveOutcome as Rx, TerminalCause,
    };
    use vsock_wire::{Operation, PacketHeader, SHUTDOWN_RECEIVE, SHUTDOWN_SEND, SocketType};

    const BOTH: u32 = SHUTDOWN_RECEIVE | SHUTDOWN_SEND;
    let packet = |operation, len, flags| PacketHeader {
        src_cid: 2,
        dst_cid: 3,
        src_port: 70_000,
        dst_port: 80_000,
        len,
        socket_type: SocketType::Stream,
        operation,
        flags,
        buf_alloc: 32,
        fwd_cnt: 0,
    };
    let request = packet(Operation::Request, 0, 0);
    let reset = packet(Operation::Reset, 0, 0);

    let mut queued = Connection::new_incoming(&request).unwrap();
    queued.request_shutdown(SHUTDOWN_SEND);
    queued.request_shutdown(0);
    queued.request_shutdown(SHUTDOWN_SEND);
    assert!(!queued.accepts_new_writes());
    assert!(queued.can_publish_accepted_tx());
    assert_eq!(queued.shutdown_ready(false), 0);
    assert_eq!(queued.shutdown_ready(true), SHUTDOWN_SEND);
    queued.record_shutdown_queued(SHUTDOWN_SEND);
    assert_eq!(queued.shutdown_ready(true), 0);
    assert!(!queued.shutdown_published(SHUTDOWN_SEND));
    assert_eq!(queued.receive(&reset, b""), Rx::None);
    assert!(!queued.can_publish_accepted_tx());
    assert_eq!(
        queued.phase(),
        Phase::Terminal(TerminalCause::ConnectionReset)
    );
    assert_eq!(queued.shutdown_ready(true), 0);

    let mut one_direction = Connection::new_incoming(&request).unwrap();
    one_direction.request_shutdown(BOTH);
    assert_eq!(one_direction.shutdown_ready(false), 0);
    let ready = one_direction.shutdown_ready(true);
    one_direction.record_shutdown_queued(ready);
    one_direction.record_shutdown_published(SHUTDOWN_RECEIVE);
    assert!(one_direction.shutdown_published(SHUTDOWN_RECEIVE));
    assert!(!one_direction.shutdown_published(SHUTDOWN_SEND));
    assert!(!one_direction.shutdown_published(BOTH));
    assert_eq!(one_direction.receive(&reset, b""), Rx::None);
    assert_eq!(
        one_direction.phase(),
        Phase::Terminal(TerminalCause::ConnectionReset)
    );

    let mut send_only = Connection::new_incoming(&request).unwrap();
    assert_eq!(
        send_only.receive(&packet(Operation::ReadWrite, 4, 0), b"kept"),
        Rx::None
    );
    send_only.request_shutdown(SHUTDOWN_SEND);
    assert!(send_only.has_buffered_rx());
    let mut bytes = [0; 8];
    assert_eq!(
        send_only.read_into_reserved(&mut bytes),
        ReadOutcome::Copied(4)
    );
    assert_eq!(&bytes[..4], b"kept");

    let mut published = Connection::new_incoming(&request).unwrap();
    assert_eq!(
        published.receive(&packet(Operation::ReadWrite, 4, 0), b"drop"),
        Rx::None
    );
    published.request_shutdown(BOTH);
    assert!(!published.has_buffered_rx());
    let ready = published.shutdown_ready(true);
    published.record_shutdown_queued(ready);
    published.record_shutdown_published(BOTH);
    assert!(published.shutdown_published(BOTH));
    assert_eq!(published.receive(&reset, b""), Rx::None);
    assert_eq!(
        published.phase(),
        Phase::Terminal(TerminalCause::OrderlyClosed)
    );
    assert_eq!(published.read_into_reserved(&mut bytes), ReadOutcome::Eof);

    // Local RECEIVE clears buffered RX, discards valid in-flight RX without
    // advancing fwd_cnt or reopening rx_allowance, still updates peer TX
    // credit, rejects credit/protocol violations, and allows immediate orderly
    // reset on peer SHUTDOWN_BOTH.
    let mut rx_shutdown = Connection::new_incoming(&request).unwrap();
    rx_shutdown.charge_tx_after_publish(10).unwrap();
    assert_eq!(rx_shutdown.credit().tx_allowance(), 22);
    assert_eq!(
        rx_shutdown.receive(&packet(Operation::ReadWrite, 4, 0), b"old!"),
        Rx::None
    );
    let capacity = rx_shutdown.credit().local_advertisement().buf_alloc as usize;
    assert_eq!(rx_shutdown.credit().rx_allowance(), capacity - 4);
    rx_shutdown.request_shutdown(SHUTDOWN_RECEIVE);
    assert!(!rx_shutdown.has_buffered_rx());
    assert_eq!(rx_shutdown.read_into_reserved(&mut bytes), ReadOutcome::Eof);
    assert_eq!(rx_shutdown.credit().local_advertisement().fwd_cnt, 0);
    assert_eq!(rx_shutdown.credit().rx_allowance(), capacity - 4);
    let mut in_flight = packet(Operation::ReadWrite, 6, 0);
    in_flight.fwd_cnt = 4;
    assert_eq!(rx_shutdown.receive(&in_flight, b"mid123"), Rx::None);
    assert!(!rx_shutdown.has_buffered_rx());
    assert_eq!(rx_shutdown.credit().local_advertisement().fwd_cnt, 0);
    assert_eq!(rx_shutdown.credit().rx_allowance(), capacity - 10);
    assert_eq!(rx_shutdown.credit().tx_allowance(), 26);
    assert_eq!(
        rx_shutdown.receive(
            &PacketHeader {
                fwd_cnt: 4,
                ..packet(Operation::Shutdown, 0, BOTH)
            },
            b""
        ),
        Rx::None
    );
    assert!(rx_shutdown.take_orderly_reset_if_ready());
    assert_eq!(
        rx_shutdown.phase(),
        Phase::Terminal(TerminalCause::OrderlyClosed)
    );

    // Local RECEIVE after peer SHUTDOWN_BOTH with unread RX also enables
    // immediate orderly reset instead of waiting for cleanup expiry.
    let mut peer_first = Connection::new_incoming(&request).unwrap();
    assert_eq!(
        peer_first.receive(&packet(Operation::ReadWrite, 4, 0), b"wait"),
        Rx::None
    );
    assert_eq!(
        peer_first.receive(&packet(Operation::Shutdown, 0, BOTH), b""),
        Rx::None
    );
    assert!(!peer_first.take_orderly_reset_if_ready());
    peer_first.request_shutdown(SHUTDOWN_RECEIVE);
    assert!(!peer_first.has_buffered_rx());
    assert!(peer_first.take_orderly_reset_if_ready());
    assert_eq!(
        peer_first.phase(),
        Phase::Terminal(TerminalCause::OrderlyClosed)
    );

    // Credit overrun, peer SEND violation, and bad peer fwd_cnt after local
    // RECEIVE reject atomically without mutating accepted credit state.
    let mut overrun = Connection::new_incoming(&request).unwrap();
    assert_eq!(
        overrun.receive(&packet(Operation::ReadWrite, 4, 0), b"init"),
        Rx::None
    );
    overrun.request_shutdown(SHUTDOWN_RECEIVE);
    let oversized = vec![0xaa; capacity - 3];
    let bad = PacketHeader {
        buf_alloc: 99,
        ..packet(Operation::ReadWrite, oversized.len() as u32, 0)
    };
    assert_eq!(overrun.receive(&bad, &oversized), Rx::SendReset);
    assert_eq!(
        overrun.phase(),
        Phase::Terminal(TerminalCause::ConnectionReset)
    );
    assert_eq!(overrun.credit().tx_allowance(), 32);
    assert_eq!(overrun.credit().rx_allowance(), capacity - 4);

    for (pre_shutdown, hdr, data) in [
        (true, packet(Operation::ReadWrite, 1, 0), b"x".as_slice()),
        (
            false,
            PacketHeader {
                fwd_cnt: 1,
                ..packet(Operation::ReadWrite, 2, 0)
            },
            b"ok".as_slice(),
        ),
    ] {
        let mut conn = Connection::new_incoming(&request).unwrap();
        conn.request_shutdown(SHUTDOWN_RECEIVE);
        if pre_shutdown {
            assert_eq!(
                conn.receive(&packet(Operation::Shutdown, 0, SHUTDOWN_SEND), b""),
                Rx::None
            );
        }
        assert_eq!(conn.receive(&hdr, data), Rx::SendReset);
        assert_eq!(
            conn.phase(),
            Phase::Terminal(TerminalCause::ConnectionReset)
        );
        assert_eq!(conn.credit().rx_allowance(), capacity);
    }

    let mut peer = Connection::new_incoming(&request).unwrap();
    assert_eq!(
        peer.receive(&packet(Operation::ReadWrite, 4, 0), b"peer"),
        Rx::None
    );
    assert_eq!(
        peer.receive(&packet(Operation::Shutdown, 0, SHUTDOWN_RECEIVE), b""),
        Rx::None
    );
    assert_eq!(
        peer.receive(&packet(Operation::Shutdown, 0, 0), b""),
        Rx::None
    );
    assert_eq!(
        peer.receive(&packet(Operation::Shutdown, 0, SHUTDOWN_SEND), b""),
        Rx::None
    );
    assert!(!peer.take_orderly_reset_if_ready());
    assert_eq!(peer.read_into_reserved(&mut bytes), ReadOutcome::Copied(4));
    assert_eq!(&bytes[..4], b"peer");
    assert!(peer.take_orderly_reset_if_ready());
    assert!(!peer.take_orderly_reset_if_ready());
    assert_eq!(peer.read_into_reserved(&mut bytes), ReadOutcome::Eof);
    assert_eq!(peer.receive(&reset, b""), Rx::None);
    assert_eq!(peer.phase(), Phase::Terminal(TerminalCause::OrderlyClosed));

    let mut violation = Connection::new_incoming(&request).unwrap();
    assert_eq!(
        violation.receive(&packet(Operation::Shutdown, 0, BOTH), b""),
        Rx::None
    );
    assert_eq!(
        violation.receive(&packet(Operation::ReadWrite, 4, 0), b"late"),
        Rx::SendReset
    );
    assert_eq!(
        violation.phase(),
        Phase::Terminal(TerminalCause::ConnectionReset)
    );
    assert!(!violation.take_orderly_reset_if_ready());

    let mut cleanup = Connection::new_incoming(&request).unwrap();
    assert!(cleanup.begin_cleanup());
    assert!(!cleanup.begin_cleanup());
    assert!(cleanup.expire_cleanup());
    assert!(!cleanup.expire_cleanup());
    assert_eq!(
        cleanup.phase(),
        Phase::Terminal(TerminalCause::ConnectionReset)
    );
    assert_eq!(cleanup.receive(&reset, b""), Rx::None);
    assert_eq!(
        cleanup.phase(),
        Phase::Terminal(TerminalCause::ConnectionReset)
    );

    let mut timed_out = Connection::new_outgoing().unwrap();
    assert!(timed_out.connect_timed_out());
    assert!(!timed_out.connect_timed_out());
    assert_eq!(timed_out.phase(), Phase::Terminal(TerminalCause::TimedOut));
}

fn test_vsock_output_state() {
    use connection::{Connection, ReadOutcome, ReceiveOutcome as Rx, TerminalCause};
    use vsock_wire::{Operation, PacketHeader, SHUTDOWN_RECEIVE, SHUTDOWN_SEND, SocketType};

    let mut packet = PacketHeader {
        src_cid: 2,
        dst_cid: 3,
        src_port: 70_000,
        dst_port: 80_000,
        len: 0,
        socket_type: SocketType::Stream,
        operation: Operation::Request,
        flags: 0,
        buf_alloc: 32,
        fwd_cnt: 0,
    };
    let request = packet;
    let mut pending_read = Connection::new_incoming(&request).unwrap();
    let mut bytes = [0; 4];
    assert_eq!(
        pending_read.read_into_reserved(&mut bytes),
        ReadOutcome::Pending
    );
    assert!(pending_read.device_failed());
    assert_eq!(
        pending_read.read_into_reserved(&mut bytes),
        ReadOutcome::ConnectionReset
    );
    assert_eq!(
        pending_read.terminal_cause(),
        Some(TerminalCause::InternalError)
    );

    let mut reset = Connection::new_incoming(&request).unwrap();
    assert!(!reset.local_read_closed());
    assert!(!reset.local_write_closed());
    assert!(!reset.has_buffered_rx());
    assert_eq!(reset.terminal_cause(), None);

    packet.operation = Operation::ReadWrite;
    packet.len = 4;
    assert_eq!(reset.receive(&packet, b"kept"), Rx::None);
    assert!(reset.device_failed());
    assert_eq!(reset.terminal_cause(), Some(TerminalCause::InternalError));
    assert!(reset.local_write_closed());
    assert!(reset.local_read_closed());
    assert!(!reset.has_buffered_rx());
    assert!(!reset.device_failed());
    assert_eq!(reset.terminal_cause(), Some(TerminalCause::InternalError));
    assert_eq!(
        reset.read_into_reserved(&mut bytes),
        ReadOutcome::ConnectionReset
    );

    let mut peer_reset = Connection::new_incoming(&request).unwrap();
    packet.operation = Operation::ReadWrite;
    packet.len = 4;
    assert_eq!(peer_reset.receive(&packet, b"peer"), Rx::None);
    packet.operation = Operation::Reset;
    packet.len = 0;
    assert_eq!(peer_reset.receive(&packet, b""), Rx::None);
    assert!(peer_reset.has_buffered_rx());
    assert!(!peer_reset.local_receive_shutdown());
    assert_eq!(
        peer_reset.read_into_reserved(&mut []),
        ReadOutcome::Copied(0)
    );
    assert!(peer_reset.has_buffered_rx());
    assert_eq!(
        peer_reset.read_into_reserved(&mut bytes),
        ReadOutcome::Copied(4)
    );
    assert_eq!(&bytes, b"peer");
    assert_eq!(
        peer_reset.read_into_reserved(&mut bytes),
        ReadOutcome::ConnectionReset
    );
    assert_eq!(
        peer_reset.read_into_reserved(&mut []),
        ReadOutcome::Copied(0)
    );

    let mut reset_abandoned = Connection::new_incoming(&request).unwrap();
    packet.operation = Operation::ReadWrite;
    packet.len = 4;
    assert_eq!(reset_abandoned.receive(&packet, b"peer"), Rx::None);
    packet.operation = Operation::Reset;
    packet.len = 0;
    assert_eq!(reset_abandoned.receive(&packet, b""), Rx::None);
    assert!(!reset_abandoned.abandon_unread_rx());
    assert!(reset_abandoned.local_receive_shutdown());
    assert!(!reset_abandoned.has_buffered_rx());
    assert_eq!(
        reset_abandoned.read_into_reserved(&mut bytes),
        ReadOutcome::ConnectionReset
    );

    let mut abandoned = Connection::new_incoming(&request).unwrap();
    packet.operation = Operation::ReadWrite;
    packet.len = 4;
    assert_eq!(abandoned.receive(&packet, b"gone"), Rx::None);
    assert!(abandoned.abandon_unread_rx());
    assert!(!abandoned.has_buffered_rx());
    assert!(abandoned.local_receive_shutdown());
    assert_eq!(
        abandoned.terminal_cause(),
        Some(TerminalCause::ConnectionReset)
    );
    assert_eq!(
        abandoned.read_into_reserved(&mut bytes),
        ReadOutcome::ConnectionReset
    );

    let mut failed = Connection::new_incoming(&request).unwrap();
    assert_eq!(failed.receive(&packet, b"last"), Rx::None);
    assert!(failed.abandon_unread_rx());
    assert_eq!(
        failed.terminal_cause(),
        Some(TerminalCause::ConnectionReset)
    );
    assert!(failed.device_failed());
    assert_eq!(failed.terminal_cause(), Some(TerminalCause::InternalError));
    assert!(failed.local_write_closed());
    assert!(failed.local_read_closed());
    assert!(!failed.has_buffered_rx());
    assert_eq!(
        failed.read_into_reserved(&mut bytes),
        ReadOutcome::ConnectionReset
    );
    assert_eq!(failed.terminal_cause(), Some(TerminalCause::InternalError));

    let mut peer_send = Connection::new_incoming(&request).unwrap();
    assert_eq!(peer_send.receive(&packet, b"last"), Rx::None);
    packet.operation = Operation::Shutdown;
    packet.len = 0;
    packet.flags = SHUTDOWN_SEND;
    assert_eq!(peer_send.receive(&packet, b""), Rx::None);
    assert!(!peer_send.local_read_closed());
    assert_eq!(
        peer_send.read_into_reserved(&mut bytes),
        ReadOutcome::Copied(4)
    );
    assert_eq!(&bytes, b"last");
    assert_eq!(peer_send.read_into_reserved(&mut bytes), ReadOutcome::Eof);
    assert!(peer_send.local_read_closed());
    assert!(!peer_send.local_write_closed());
    assert!(peer_send.can_publish_accepted_tx());
    assert_eq!(peer_send.terminal_cause(), None);

    let mut peer_receive = Connection::new_incoming(&request).unwrap();
    packet.flags = SHUTDOWN_RECEIVE;
    assert_eq!(peer_receive.receive(&packet, b""), Rx::None);
    assert!(!peer_receive.local_read_closed());
    assert!(peer_receive.local_write_closed());
    assert!(!peer_receive.can_publish_accepted_tx());
    assert_eq!(
        peer_receive.read_into_reserved(&mut bytes),
        ReadOutcome::Pending
    );
    packet.operation = Operation::ReadWrite;
    packet.flags = 0;
    packet.len = 4;
    assert_eq!(peer_receive.receive(&packet, b"live"), Rx::None);
    assert_eq!(
        peer_receive.read_into_reserved(&mut bytes),
        ReadOutcome::Copied(4)
    );
    assert_eq!(&bytes, b"live");
    assert_eq!(
        peer_receive.read_into_reserved(&mut bytes),
        ReadOutcome::Pending
    );

    let mut local = Connection::new_incoming(&request).unwrap();
    local.request_shutdown(SHUTDOWN_RECEIVE);
    assert!(local.local_receive_shutdown());
    assert!(local.local_read_closed());
    assert!(!local.local_write_closed());
    assert_eq!(local.read_into_reserved(&mut bytes), ReadOutcome::Eof);
    local.request_shutdown(SHUTDOWN_SEND);
    assert!(local.local_write_closed());
    assert_eq!(local.terminal_cause(), None);
}

fn test_vsock_control_queue() {
    use control::{ControlQueue, ControlQueueError, PendingControl};
    use vsock_wire::{
        Operation, PacketHeader, RawHeader, SHUTDOWN_RECEIVE, SHUTDOWN_SEND, SocketType,
    };

    const MAX_CONTROLS: usize = 64;
    let stream = |socket_id, operation, flags| PendingControl::Stream {
        socket_id,
        operation,
        flags,
    };
    let refusal = PendingControl::Refusal(RawHeader::from(PacketHeader {
        src_cid: 3,
        dst_cid: 2,
        src_port: 80_000,
        dst_port: 70_000,
        len: 0,
        socket_type: SocketType::Stream,
        operation: Operation::Reset,
        flags: 0,
        buf_alloc: 0,
        fwd_cnt: 0,
    }));

    // CreditUpdate coalesces with any stream control; CreditRequest is rejected
    // against Request/Response/Shutdown; Reset upgrades any control in place.
    for (op, flags, credit_req) in [
        (Operation::CreditUpdate, 0, None),
        (Operation::CreditRequest, 0, Some(Ok(false))),
        (
            Operation::Shutdown,
            SHUTDOWN_SEND,
            Some(Err(ControlQueueError::InvalidTransition)),
        ),
        (
            Operation::Request,
            0,
            Some(Err(ControlQueueError::InvalidTransition)),
        ),
        (
            Operation::Response,
            0,
            Some(Err(ControlQueueError::InvalidTransition)),
        ),
    ] {
        let mut queue = ControlQueue::new();
        queue.reserve().unwrap();
        assert_eq!(queue.queue(stream(7, op, flags)), Ok(true));
        assert_eq!(
            queue.queue(stream(7, Operation::CreditUpdate, 0)),
            Ok(false)
        );
        if let Some(expected) = credit_req {
            assert_eq!(
                queue.queue(stream(7, Operation::CreditRequest, 0)),
                expected
            );
        }
        assert_eq!(queue.queue(stream(7, Operation::Reset, 0)), Ok(true));
        assert_eq!(
            queue.queue(stream(7, Operation::CreditUpdate, 0)),
            Ok(false)
        );
        assert_eq!(
            queue.queue(stream(7, Operation::CreditRequest, 0)),
            Ok(false)
        );
        assert_eq!(
            queue.queue(stream(7, Operation::Shutdown, SHUTDOWN_RECEIVE)),
            Err(ControlQueueError::InvalidTransition)
        );
        assert_eq!(queue.pop_front(), Some(stream(7, Operation::Reset, 0)));
        assert_eq!(queue.pop_front(), None);
    }

    // In-place Reset upgrades succeed at full 64-slot capacity and after
    // WouldBlock push_front, while unqueued sockets return Full.
    let mut full = ControlQueue::new();
    full.reserve().unwrap();
    for id in 0..MAX_CONTROLS as u64 {
        let ctrl = if id == 10 {
            stream(id, Operation::Shutdown, SHUTDOWN_RECEIVE | SHUTDOWN_SEND)
        } else {
            stream(id, Operation::CreditUpdate, 0)
        };
        assert_eq!(full.queue(ctrl), Ok(true));
    }
    assert!(!full.has_space());
    assert_eq!(
        full.queue(stream(999, Operation::Reset, 0)),
        Err(ControlQueueError::Full)
    );
    assert_eq!(full.queue(stream(10, Operation::Reset, 0)), Ok(true));
    assert_eq!(full.queue(stream(42, Operation::Reset, 0)), Ok(true));
    let front = full.pop_front().unwrap();
    full.push_front(front);
    assert_eq!(full.queue(stream(0, Operation::Reset, 0)), Ok(true));
    let drained: Vec<_> = std::iter::from_fn(|| full.pop_front()).collect();
    assert_eq!(drained.len(), MAX_CONTROLS);
    assert_eq!(drained[0], stream(0, Operation::Reset, 0));
    assert_eq!(drained[10], stream(10, Operation::Reset, 0));
    assert_eq!(drained[42], stream(42, Operation::Reset, 0));
    assert_eq!(drained[1], stream(1, Operation::CreditUpdate, 0));

    // Coalescing, peer-Reset cleanup, and device-failure clear.
    let mut queue = ControlQueue::new();
    assert_eq!(queue.queue(stream(1, Operation::CreditUpdate, 0)), Ok(true));
    assert_eq!(
        queue.queue(stream(1, Operation::CreditRequest, 0)),
        Ok(true)
    );
    assert_eq!(
        queue.pop_front(),
        Some(stream(1, Operation::CreditRequest, 0))
    );
    assert_eq!(queue.queue(stream(1, Operation::CreditUpdate, 0)), Ok(true));
    assert_eq!(
        queue.queue(stream(1, Operation::Shutdown, SHUTDOWN_SEND)),
        Ok(true)
    );
    assert_eq!(
        queue.queue(stream(1, Operation::Shutdown, SHUTDOWN_RECEIVE)),
        Ok(true)
    );
    assert_eq!(
        queue.pop_front(),
        Some(stream(
            1,
            Operation::Shutdown,
            SHUTDOWN_SEND | SHUTDOWN_RECEIVE
        ))
    );
    assert_eq!(
        queue.queue(stream(1, Operation::Shutdown, SHUTDOWN_SEND)),
        Ok(true)
    );
    assert_eq!(queue.queue(refusal), Ok(true));
    assert_eq!(queue.queue(stream(2, Operation::Reset, 0)), Ok(true));
    assert!(queue.drop_non_reset(1));
    assert!(!queue.drop_non_reset(1));
    assert!(!queue.drop_non_reset(2));
    assert_eq!(queue.pop_front(), Some(refusal));
    assert_eq!(queue.pop_front(), Some(stream(2, Operation::Reset, 0)));
    assert_eq!(queue.pop_front(), None);
    assert_eq!(queue.queue(stream(3, Operation::CreditUpdate, 0)), Ok(true));
    queue.clear();
    assert!(queue.has_space());
    assert_eq!(queue.pop_front(), None);
}

fn test_vsock_admission() {
    use vsock_admission::{AdmissionError, ConnectionTuple, TupleIndex, VsockAddr, find_ephemeral};

    let addr = |cid, port| VsockAddr { cid, port };
    let mut index = TupleIndex::new();
    assert_eq!(index.reserve_listener(1, 3, 70_000), Ok(70_000));
    assert_eq!(index.listener_socket(addr(3, 70_000)), Some(1));
    let unchanged = index.counts();
    assert_eq!(
        index.reserve_listener(2, 3, 70_000),
        Err(AdmissionError::PortInUse)
    );
    assert_eq!(
        index.reserve_listener(1, 3, 70_001),
        Err(AdmissionError::SocketIdInUse)
    );
    assert_eq!(
        index.reserve_listener(2, 3, u32::MAX),
        Err(AdmissionError::InvalidPort)
    );
    assert_eq!(index.counts(), unchanged);

    assert_eq!(index.reserve_listener(2, 3, 49_152), Ok(49_152));
    assert_eq!(
        index.reserve_listener(1, 3, 0),
        Err(AdmissionError::SocketIdInUse)
    );
    assert_eq!(index.reserve_listener(7, 3, 0), Ok(49_153));
    let peer = addr(5, 80_000);
    let outgoing = index.reserve_outgoing(3, 3, peer).unwrap();
    assert!(index.stream_ids().eq([3]));
    assert!(index.listener_ids().eq([1, 2, 7]));
    assert_eq!(outgoing.local, addr(3, 49_154));
    assert_eq!(index.stream_socket(outgoing), Some(3));
    let tuple = |local_cid, local_port, peer_cid, peer_port| ConnectionTuple {
        local: addr(local_cid, local_port),
        peer: addr(peer_cid, peer_port),
    };
    for different in [
        tuple(4, outgoing.local.port, peer.cid, peer.port),
        tuple(3, outgoing.local.port, 6, peer.port),
        tuple(3, outgoing.local.port, peer.cid, peer.port + 1),
    ] {
        assert_eq!(index.stream_socket(different), None);
    }
    let unchanged = index.counts();
    assert_eq!(
        index.reserve_outgoing(4, 3, addr(5, 0)),
        Err(AdmissionError::InvalidPort)
    );
    assert_eq!(
        index.reserve_outgoing(4, 3, addr(5, u32::MAX)),
        Err(AdmissionError::InvalidPort)
    );
    assert_eq!(index.counts(), unchanged);

    assert_eq!(index.stream_socket(outgoing), Some(3));

    let child = index.reserve_accepted(1, 4, addr(8, 90_000)).unwrap();
    let sibling = index.reserve_accepted(1, 5, addr(9, 90_000)).unwrap();
    assert_eq!(child.local, addr(3, 70_000));
    for port in [0, u32::MAX] {
        let incoming = index.reserve_accepted(1, 8, addr(2, port)).unwrap();
        assert_eq!(incoming, tuple(3, 70_000, 2, port));
        assert_eq!(index.stream_socket(incoming), Some(8));
        assert_eq!(index.remove_stream(8), Some(incoming));
    }
    let unchanged = index.counts();
    assert_eq!(
        index.reserve_accepted(1, 6, child.peer),
        Err(AdmissionError::TupleInUse)
    );
    assert_eq!(index.counts(), unchanged);
    assert_eq!(index.remove_listener(1), Some(addr(3, 70_000)));
    assert!(index.listener_ids().eq([7, 2]));
    assert_eq!(
        index.reserve_listener(6, 3, 70_000),
        Err(AdmissionError::PortInUse)
    );
    assert_eq!(index.remove_stream(4), Some(child));
    assert_eq!(index.remove_stream(5), Some(sibling));
    assert_eq!(index.reserve_listener(6, 3, 70_000), Ok(70_000));

    assert_eq!(
        find_ephemeral(u32::MAX - 1, |port| {
            port == u32::MAX - 1 || port == 49_152
        }),
        Some((49_153, 49_154))
    );

    let mut listeners = TupleIndex::new();
    for id in 0..32 {
        listeners
            .reserve_listener(id, 3, 100_000 + id as u32)
            .unwrap();
    }
    assert_eq!(
        listeners.reserve_listener(32, 3, 200_000),
        Err(AdmissionError::ListenerLimit)
    );
    assert_eq!(listeners.counts(), (0, 32));
    listeners.remove_listener(0).unwrap();
    assert_eq!(listeners.reserve_listener(32, 3, 200_000), Ok(200_000));

    let mut streams = TupleIndex::new();
    streams.reserve_listener(1, 3, 70_000).unwrap();
    for id in 0..64 {
        streams
            .reserve_accepted(1, id + 2, addr(id as u32 + 4, 100_000))
            .unwrap();
    }
    assert_eq!(
        streams.reserve_accepted(1, 66, addr(100, 100_000)),
        Err(AdmissionError::StreamLimit)
    );
    assert_eq!(streams.counts(), (64, 1));
    streams.remove_stream(2).unwrap();
    streams.reserve_accepted(1, 66, addr(4, 100_000)).unwrap();
    assert_eq!(streams.counts(), (64, 1));
}

fn test_vsock_listener() {
    let mut listener = listener::ListenerState::<u64>::new().unwrap();
    for socket_id in 1..=listener::BACKLOG as u64 {
        assert!(listener.has_capacity());
        assert_eq!(listener.push(socket_id), None);
    }
    assert!(!listener.has_capacity());
    assert!(listener.remove(4));
    assert!(!listener.remove(4));
    assert!(listener.has_capacity());
    assert_eq!(listener.push(9), None);
    assert_eq!(
        std::iter::from_fn(|| listener.pop()).collect::<Vec<_>>(),
        [1, 2, 3, 5, 6, 7, 8, 9]
    );
    assert!(listener.has_capacity());

    for request in 100..100 + listener::MAX_PENDING_ACCEPTS as u64 {
        assert_eq!(listener.enqueue_accept(request), Ok(()));
    }
    assert_eq!(listener.enqueue_accept(200), Err(()));
    assert_eq!(listener.remove_accept(|request| *request == 103), Some(103));
    assert_eq!(listener.remove_accept(|request| *request == 103), None);
    assert_eq!(listener.push(10), Some(100));
    assert!(listener.has_capacity());
    assert_eq!(
        listener.take_accepts().into_iter().collect::<Vec<_>>(),
        [101, 102, 104, 105, 106, 107]
    );

    for index in 0..64 {
        assert_eq!(listener.enqueue_accept(1_000 + index), Ok(()));
        assert_eq!(listener.push(10_000 + index), Some(1_000 + index));
    }

    let mut waiting = listener::ListenerState::new().unwrap();
    let mut receivers = Vec::new();
    for _ in 0..listener::MAX_PENDING_ACCEPTS {
        let (ready, mut receiver) =
            moto_sdk::async_runtime::oneshot::<Result<u64, moto_rt::Error>>();
        assert!(waiting.enqueue_accept(ready).is_ok());
        let signal = Arc::new(Signal(AtomicBool::new(false)));
        let waker = Waker::from(signal.clone());
        let mut cx = Context::from_waker(&waker);
        assert!(Pin::new(&mut receiver).poll(&mut cx).is_pending());
        receivers.push((receiver, signal));
    }
    let mut accepts = waiting.take_accepts();
    while let Some(ready) = accepts.pop_front() {
        assert!(ready.send(Err(moto_rt::Error::InternalError)).is_ok());
    }
    for (_, signal) in &receivers {
        assert!(signal.0.load(Ordering::Relaxed));
    }
    let mut cx = Context::from_waker(Waker::noop());
    for (mut receiver, _) in receivers {
        assert!(matches!(
            Pin::new(&mut receiver).poll(&mut cx),
            Poll::Ready(Ok(Err(moto_rt::Error::InternalError)))
        ));
    }
}

fn test_virtio_capacity() {
    use std::sync::atomic::{AtomicU8, Ordering};

    let irqs = AtomicU8::new(virtio_capacity::IRQ_START);
    for expected in 64..80 {
        assert_eq!(virtio_capacity::reserve_irq(&irqs).unwrap(), expected);
    }
    assert_eq!(irqs.load(Ordering::Relaxed), 80);
    assert_eq!(
        virtio_capacity::reserve_irq(&irqs).unwrap_err().kind(),
        ErrorKind::OutOfMemory
    );
    assert_eq!(irqs.load(Ordering::Relaxed), 80);
    for rejected in [63, u8::MAX] {
        let irqs = AtomicU8::new(rejected);
        assert_eq!(
            virtio_capacity::reserve_irq(&irqs).unwrap_err().kind(),
            ErrorKind::OutOfMemory
        );
        assert_eq!(irqs.load(Ordering::Relaxed), rejected);
    }
}
