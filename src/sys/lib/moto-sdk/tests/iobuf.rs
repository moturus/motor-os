use moto_sdk::iobuf::IoBuf;

#[test]
fn rejects_unrepresentable_layout() {
    assert!(IoBuf::new_from_size_align(1usize << (usize::BITS - 1)).is_none());
}

#[test]
fn alloc_aligns_and_preserves_slice_bounds() {
    for size in [1usize, 16, 64, 2048, 4096, 8192, 16384, 65536, 1 << 20] {
        let mut buf = IoBuf::new_from_size_align(size).unwrap();
        assert_eq!(buf.raw_ptr() as usize & (size - 1), 0);
        assert_eq!(buf.capacity(), size);
        assert_eq!(buf.len(), size);
        assert!(AsRef::<[u8]>::as_ref(&buf).iter().all(|&b| b == 0));

        AsMut::<[u8]>::as_mut(&mut buf).fill(0xa5);
        buf.set_len(size / 2);
        let slice: &[u8] = buf.as_ref();
        assert_eq!(slice.len(), size / 2);
        assert!(slice.iter().all(|&b| b == 0xa5));

        buf.clear();
        assert_eq!(buf.len(), size);
        assert!(AsRef::<[u8]>::as_ref(&buf).iter().all(|&b| b == 0));
    }
}

#[test]
#[should_panic]
fn zero_size_rejected() {
    let _ = IoBuf::new_from_size_align(0);
}

#[test]
#[should_panic]
fn non_power_of_two_rejected() {
    let _ = IoBuf::new_from_size_align(4097);
}

#[cfg(target_os = "motor")]
#[test]
fn virtio_buffers_align_and_zero_memory() {
    use moto_sdk::iobuf::VirtioIoBuf;

    for size in [2048usize, 4096, 8192, 65536] {
        let buf = VirtioIoBuf::new_from_size_align(size).unwrap();
        assert_eq!(buf.raw_ptr() as usize & (size - 1), 0);
        assert_eq!(buf.capacity(), size);

        let dma = VirtioIoBuf::new_for_dma(size).unwrap();
        let dma_align = size.min(4096);
        assert_eq!(dma.raw_ptr() as usize & (dma_align - 1), 0);
        assert_eq!(dma.capacity(), size);
        assert!(AsRef::<[u8]>::as_ref(&dma).iter().all(|&b| b == 0));
    }
}
