use moto_netstack::phy::{Device, RxToken, TxToken};
use moto_netstack::time::Instant;
use wg_peer::link::{Link, MTU};

#[test]
fn bounded_queues_resume_after_output_drains() {
    const QUEUE_DEPTH: usize = 64;

    let mut link = Link::default();
    let now = Instant::from_millis(0);
    assert!(!link.receive_packet(&[]));
    assert!(!link.receive_packet(&[0; MTU + 1]));
    let mut oversized_called = false;
    assert_eq!(
        link.transmit(now).unwrap().consume(MTU + 1, |_| {
            oversized_called = true;
        }),
        None
    );
    assert!(!oversized_called);
    assert!(link.take_packet().is_none());

    for value in 0..QUEUE_DEPTH {
        assert!(link.receive_packet(&[value as u8]));
        assert_eq!(
            link.transmit(now)
                .unwrap()
                .consume(1, |bytes| bytes[0] = value as u8),
            Some(())
        );
    }
    assert!(!link.receive_packet(&[0]));
    assert!(link.transmit(now).is_none());
    // RX delivery continues without a reply token while output is full.
    let (rx, tx) = link.receive(now).unwrap();
    assert!(tx.is_none());
    rx.consume(|bytes| assert_eq!(bytes, [0]));
    assert!(!link.reply_slot_reserved());
    assert_eq!(link.take_packet().unwrap(), [0]);
    assert!(link.reply_slot_reserved());
    // First reopened slot is protected for the refused egress sender until
    // either surplus capacity opens or the reservation is cleared.
    let (rx, tx) = link.receive(now).unwrap();
    assert!(tx.is_none());
    rx.consume(|bytes| assert_eq!(bytes, [1]));
    link.clear_egress_reservation();
    assert!(!link.reply_slot_reserved());
    for value in 2..QUEUE_DEPTH {
        assert_eq!(link.take_packet().unwrap(), [(value - 1) as u8]);
        let (rx, tx) = link.receive(now).unwrap();
        assert!(tx.is_some());
        rx.consume(|bytes| assert_eq!(bytes, [value as u8]));
    }
    assert_eq!(link.take_packet().unwrap(), [(QUEUE_DEPTH - 1) as u8]);
    assert!(link.take_packet().is_none());
    assert!(link.receive(now).is_none());
    assert!(link.receive_packet(&[7; MTU]));
    let (rx, tx) = link.receive(now).unwrap();
    rx.consume(|bytes| assert_eq!(bytes, [7; MTU]));
    assert_eq!(tx.unwrap().consume(MTU, |bytes| bytes.fill(9)), Some(()));
    assert_eq!(link.take_packet().unwrap(), [9; MTU]);
}
