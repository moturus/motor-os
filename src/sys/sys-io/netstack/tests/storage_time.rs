use moto_netstack::storage::{Assembler, Empty, Full, PacketBuffer, PacketMetadata, RingBuffer};
use moto_netstack::time::{Duration, Instant};

#[test]
fn instant_and_duration_arithmetic_display_and_conversions() {
    let t = Instant::from_millis(5674);
    assert_eq!(t.secs(), 5);
    assert_eq!(t.millis(), 674);
    assert_eq!(t.total_millis(), 5674);
    assert_eq!(format!("{t}"), "5.674s");
    assert_eq!(format!("{}", Instant::from_millis(74)), "0.074s");

    assert_eq!(
        Instant::from_millis(4) + Duration::from_millis(6),
        Instant::from_millis(10)
    );
    assert_eq!(
        Instant::from_millis(7) - Duration::from_millis(5),
        Instant::from_millis(2)
    );
    assert_eq!(
        Instant::from_millis(10) - Instant::from_millis(3),
        Duration::from_millis(7)
    );

    let mut d = Duration::from_millis(4934);
    assert_eq!(d.secs(), 4);
    assert_eq!(d.millis(), 934);
    assert_eq!(d.total_millis(), 4934);
    d += Duration::from_millis(66);
    assert_eq!(d, Duration::from_secs(5));
    d -= Duration::from_millis(500);
    assert_eq!(d, Duration::from_millis(4500));
    assert_eq!(d * 2, Duration::from_secs(9));
    assert_eq!(d / 3, Duration::from_millis(1500));

    let std_dur = core::time::Duration::from_millis(1234);
    assert_eq!(core::time::Duration::from(Duration::from(std_dur)), std_dur);
}

#[test]
#[should_panic(expected = "overflow when subtracting durations")]
fn duration_sub_underflow_panics() {
    let _ = Duration::ZERO - Duration::from_millis(1);
}

#[test]
#[should_panic(expected = "attempt to divide by zero")]
fn duration_div_by_zero_panics() {
    let _ = Duration::from_millis(4) / 0;
}

#[test]
fn ring_buffer_wraparound_slice_and_indexed_ops() {
    let mut ring = RingBuffer::new(vec![0u8; 8]);
    assert!(ring.is_empty());
    assert_eq!(ring.capacity(), 8);
    assert_eq!(ring.dequeue_one(), Err(Empty));

    assert_eq!(ring.enqueue_slice(b"abcdef"), 6);
    assert_eq!(ring.len(), 6);
    assert_eq!(ring.window(), 2);

    let mut out = [0u8; 4];
    assert_eq!(ring.dequeue_slice(&mut out), 4);
    assert_eq!(&out, b"abcd");

    // Wrap around the end of backing storage.
    assert_eq!(ring.enqueue_slice(b"12345678"), 6);
    assert!(ring.is_full());
    assert_eq!(ring.enqueue_one(), Err(Full));

    let mut peek = [0u8; 8];
    assert_eq!(ring.read_allocated(0, &mut peek), 8);
    assert_eq!(&peek, b"ef123456");

    let mut all = [0u8; 8];
    assert_eq!(ring.dequeue_slice(&mut all), 8);
    assert_eq!(&all, b"ef123456");
    assert!(ring.is_empty());

    // Direct write_unallocated + enqueue_unallocated across wrap boundary.
    assert_eq!(ring.enqueue_slice(b"xx"), 2);
    assert_eq!(ring.dequeue_slice(&mut [0u8; 2]), 2);
    assert_eq!(ring.write_unallocated(0, b"wrapped!"), 8);
    ring.enqueue_unallocated(8);
    assert_eq!(ring.dequeue_slice(&mut all), 8);
    assert_eq!(&all, b"wrapped!");
}

#[test]
fn ring_buffer_grow_to_and_release_to() {
    let mut ring = RingBuffer::new(vec![0u8; 4]);
    assert!(ring.grow_to(16));
    assert_eq!(ring.capacity(), 16);

    assert_eq!(ring.enqueue_slice(b"0123456789abcdef"), 16);
    let mut buf = [0u8; 16];
    assert_eq!(ring.dequeue_slice(&mut buf), 16);
    assert_eq!(&buf, b"0123456789abcdef");

    ring.release_to(4);
    assert_eq!(ring.capacity(), 4);
    assert_eq!(ring.enqueue_slice(b"abcd"), 4);
    assert_eq!(ring.dequeue_slice(&mut buf[..4]), 4);
    assert_eq!(&buf[..4], b"abcd");

    // try_append_slice writes in place when room fits and grows across wraparound when full.
    assert_eq!(ring.enqueue_slice(b"123"), 3);
    assert_eq!(ring.dequeue_slice(&mut buf[..2]), 2);
    assert!(ring.try_append_slice(b"45"));
    assert_eq!(ring.capacity(), 4);
    assert!(ring.try_append_slice(b"6789"));
    assert_eq!(ring.capacity(), 7);
    assert_eq!(ring.len(), 7);
    let mut out = [0u8; 7];
    assert_eq!(ring.dequeue_slice(&mut out), 7);
    assert_eq!(&out, b"3456789");

    ring.release_to(0);
    assert_eq!(ring.capacity(), 0);
    assert!(ring.try_append_slice(b""));
    assert!(ring.try_append_slice(b"abc"));
    assert_eq!(ring.capacity(), 3);
    assert_eq!(ring.dequeue_slice(&mut out[..3]), 3);
    assert_eq!(&out[..3], b"abc");

    let empty = RingBuffer::<u8>::try_new(0).unwrap();
    assert_eq!(empty.capacity(), 0);
    let sized = RingBuffer::<u8>::try_new(16).unwrap();
    assert_eq!(sized.capacity(), 16);
}

#[test]
fn ring_buffer_try_append_slices_wraparound_growth_and_overflow() {
    let mut ring = RingBuffer::new(vec![0u8; 8]);
    assert_eq!(ring.enqueue_slice(b"abcde"), 5);
    let mut scratch = [0u8; 16];
    assert_eq!(ring.dequeue_slice(&mut scratch[..3]), 3);
    assert_eq!(&scratch[..3], b"abc");

    // In-place multi-slice fit across wrap boundary (`read_at = 3, len = 2, window = 6`)
    // with empty slices interspersed and zero reallocation.
    assert!(ring.try_append_slices([&b""[..], b"1234", b"", b"56", b""]));
    assert_eq!(ring.capacity(), 8);
    assert_eq!(ring.len(), 8);
    assert!(ring.try_append_slices(core::iter::empty()));
    assert!(ring.try_append_slices([&b""[..], b""]));
    assert_eq!(ring.capacity(), 8);

    // Dequeue 4 bytes so `"3456"` wraps across `7..8` and `0..3` (`len = 4, window = 4`).
    assert_eq!(ring.dequeue_slice(&mut scratch[..4]), 4);
    assert_eq!(&scratch[..4], b"de12");

    // Multi-slice growth across wrapped ring contents reserves `4 + 9 = 13` once.
    assert!(ring.try_append_slices([&b"78"[..], b"", b"9abc", b"def"]));
    assert_eq!(ring.capacity(), 13);
    assert_eq!(ring.len(), 13);
    assert_eq!(ring.dequeue_slice(&mut scratch[..13]), 13);
    assert_eq!(&scratch[..13], b"3456789abcdef");

    // Zero-capacity ring handles empty slices without allocating and grows on data.
    ring.release_to(0);
    assert!(ring.try_append_slices([&b""[..], b""]));
    assert_eq!(ring.capacity(), 0);
    assert!(ring.try_append_slices([&b"xy"[..], b"", b"z"]));
    assert_eq!((ring.len(), ring.capacity()), (3, 3));
    assert_eq!(ring.dequeue_slice(&mut scratch[..3]), 3);
    assert_eq!(&scratch[..3], b"xyz");

    // Overflow refusal (both slice-sum overflow and `len + total` overflow) leaves ring intact.
    let mut zring = RingBuffer::new(vec![(); 4]);
    assert_eq!(zring.enqueue_slice(&[(); 2]), 2);
    assert!(!zring.try_append_slices([&[(); usize::MAX][..], &[(); 1][..]]));
    assert_eq!((zring.len(), zring.capacity()), (2, 4));
    assert!(!zring.try_append_slices([&[(); usize::MAX - 1][..]]));
    assert_eq!((zring.len(), zring.capacity()), (2, 4));
}

#[test]
fn packet_buffer_enqueue_dequeue_padding_and_limits() {
    let mut pb = PacketBuffer::new(vec![PacketMetadata::EMPTY; 3], vec![0u8; 12]);
    assert!(pb.is_empty());
    assert_eq!(pb.dequeue(), Err(Empty));

    pb.enqueue(6, 1u32).unwrap().copy_from_slice(b"hello!");
    pb.enqueue(4, 2u32).unwrap().copy_from_slice(b"test");
    assert_eq!(pb.enqueue(4, 3u32), Err(Full));

    let (hdr, data) = pb.dequeue().unwrap();
    assert_eq!(hdr, 1);
    assert_eq!(data, b"hello!");

    // Remaining contiguous tail is 2 bytes; a 5-byte packet must pad and wrap to front.
    pb.enqueue(5, 3u32).unwrap().copy_from_slice(b"wraps");
    let (hdr, data) = pb.peek().unwrap();
    assert_eq!((*hdr, data), (2, &b"test"[..]));

    let (hdr, data) = pb.dequeue().unwrap();
    assert_eq!((hdr, &*data), (2, &b"test"[..]));
    let (hdr, data) = pb.dequeue().unwrap();
    assert_eq!((hdr, &*data), (3, &b"wraps"[..]));
    assert!(pb.is_empty());

    // Metadata slot limit enforced even when payload space remains.
    for i in 0..3u32 {
        pb.enqueue(1, i).unwrap()[0] = i as u8;
    }
    assert!(pb.is_full());
    assert_eq!(pb.enqueue(1, 99), Err(Full));
}

#[test]
fn assembler_out_of_order_overlap_coalesce_and_hole_bound() {
    let mut asm = Assembler::new();
    assert!(asm.is_empty());
    assert_eq!(asm.remove_front(), 0);

    // Out-of-order segments with a gap, then bridge + overlap + coalesce.
    asm.add(10, 5).unwrap();
    assert_eq!(asm.remove_front(), 0);
    asm.add(20, 5).unwrap();
    asm.add(13, 9).unwrap(); // overlaps both [10..15) and [20..25) -> [10..25)
    assert_eq!(asm.remove_front(), 0);

    asm.add(0, 10).unwrap(); // fills leading hole -> [0..25)
    assert_eq!(asm.remove_front(), 25);
    assert!(asm.is_empty());

    // Duplicate & contained writes are idempotent.
    asm.add(4, 6).unwrap();
    asm.add(5, 2).unwrap();
    asm.add(4, 6).unwrap();
    asm.add(0, 4).unwrap();
    assert_eq!(asm.remove_front(), 10);

    // Hole bound enforcement: raising bound allows more disjoint runs, exceeding returns Err.
    let bound = moto_netstack::config::ASSEMBLER_MAX_SEGMENT_COUNT;
    for i in 0..bound {
        asm.add(i * 4 + 2, 2).unwrap();
    }
    assert!(asm.add(bound * 4 + 2, 2).is_err());

    asm.set_bound(bound + 4);
    asm.add(bound * 4 + 2, 2).unwrap();
    asm.clear();
    assert!(asm.is_empty());
}
