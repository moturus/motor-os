use moto_qcow2::{
    CreateOptions, DEFAULT_CLUSTER_BITS, DEFAULT_REFCOUNT_ORDER, MAGIC, MAX_REFCOUNT_ORDER,
    MIN_CLUSTER_BITS, Qcow2File, SECTOR_SIZE, has_magic, is_qcow2,
};
use std::fs::{self, OpenOptions};
use std::io::{ErrorKind, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

struct TempDir(PathBuf);

impl TempDir {
    fn new(label: &str) -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let path = std::env::temp_dir().join(format!(
            "qcow2-test-{label}-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir_all(&path).unwrap();
        Self(path)
    }

    fn path(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn pattern(seed: u64, len: usize) -> Vec<u8> {
    (0..len)
        .map(|i| ((seed.wrapping_mul(31).wrapping_add(i as u64 * 17)) % 251 + 1) as u8)
        .collect()
}

#[test]
fn create_read_write_sparse_and_reopen() {
    let dir = TempDir::new("basic");
    let path = dir.path("disk.qcow2");

    assert_eq!(SECTOR_SIZE, 512);
    // 32 GiB + 512 B (non-cluster-aligned, matching Motor OS image geometry).
    let virtual_size = (32u64 << 30) + SECTOR_SIZE;
    let mut img = Qcow2File::create(&path, virtual_size).unwrap();
    assert_eq!(img.virtual_size(), virtual_size);
    assert_eq!(img.cluster_size(), 65536);
    assert!(img.is_writable());

    // Newly created 32 GiB image is tiny on disk and reads back all zeroes.
    let initial_host_len = fs::metadata(&path).unwrap().len();
    assert!(
        initial_host_len <= 512 * 1024,
        "host len = {initial_host_len}"
    );
    assert_eq!(img.next_allocated_offset(0).unwrap(), None);

    // Writing zeroes to unallocated regions does not allocate clusters
    // (exact 64-byte multiples as well as unaligned `< 64`-byte remainders).
    img.write_at(1 << 20, &vec![0u8; 131072]).unwrap();
    img.write_at((1 << 20) + 17, &[0u8; 3 * 64 + 13]).unwrap();
    img.write_at((1 << 20) + 500, &[0u8; 37]).unwrap();
    img.flush().unwrap();
    assert_eq!(fs::metadata(&path).unwrap().len(), initial_host_len);
    assert_eq!(img.next_allocated_offset(0).unwrap(), None);

    // A write whose only non-zero byte sits in the trailing `< 64`-byte
    // remainder after 64-byte zero chunks must still allocate and persist.
    let mut tail_nz = [0u8; 3 * 64 + 17];
    *tail_nz.last_mut().unwrap() = 0x5a;
    img.write_at(1024, &tail_nz).unwrap();
    assert_eq!(img.next_allocated_offset(0).unwrap(), Some(0));

    // Unaligned writes spanning cluster and L1 boundaries, plus final 512 B tail.
    let a = pattern(1, 512);
    let b = pattern(2, 100_000);
    let c = pattern(3, 512);
    let l1_boundary = 512u64 * 1024 * 1024;
    let b_off = l1_boundary - 30_000;
    let c_off = virtual_size - 512;

    img.write_at(0, &a).unwrap();
    img.write_at(b_off, &b).unwrap();
    img.write_at(c_off, &c).unwrap();
    img.flush().unwrap();
    drop(img);

    assert!(is_qcow2(&path).unwrap());
    assert!(has_magic(&MAGIC.to_be_bytes()));

    // Reopen read-only and verify data, holes, and `next_allocated_offset`.
    let mut ro = Qcow2File::open(&path).unwrap();
    assert!(!ro.is_writable());
    assert_eq!(ro.virtual_size(), virtual_size);

    let mut buf = vec![0u8; 512];
    ro.read_at(0, &mut buf).unwrap();
    assert_eq!(buf, a);

    let mut got_tail_nz = [0u8; 3 * 64 + 17];
    ro.read_at(1024, &mut got_tail_nz).unwrap();
    assert_eq!(got_tail_nz, tail_nz);

    let mut hole = vec![0xffu8; 65536];
    ro.read_at(65536, &mut hole).unwrap();
    assert!(hole.iter().all(|&x| x == 0));

    let mut got_b = vec![0u8; b.len()];
    ro.read_at(b_off, &mut got_b).unwrap();
    assert_eq!(got_b, b);

    let mut got_c = vec![0u8; c.len()];
    ro.read_at(c_off, &mut got_c).unwrap();
    assert_eq!(got_c, c);

    // Sparse scan jumps straight from cluster 0 to the L1-boundary region and tail.
    assert_eq!(ro.next_allocated_offset(0).unwrap(), Some(0));
    assert_eq!(
        ro.next_allocated_offset(65536).unwrap(),
        Some(l1_boundary - 65536)
    );
    assert_eq!(
        ro.next_allocated_offset(b_off + b.len() as u64 + 65536)
            .unwrap(),
        Some(virtual_size - 512)
    );

    // Out-of-bounds read and read-only writes are rejected.
    assert_eq!(
        ro.read_at(virtual_size - 10, &mut [0u8; 11])
            .unwrap_err()
            .kind(),
        ErrorKind::UnexpectedEof
    );
    assert_eq!(
        ro.write_at(0, &[1]).unwrap_err().kind(),
        ErrorKind::PermissionDenied
    );
    assert_eq!(
        ro.resize(4096).unwrap_err().kind(),
        ErrorKind::PermissionDenied
    );
}

#[test]
fn read_write_seek_traits_work() {
    let dir = TempDir::new("io-traits");
    let path = dir.path("stream.qcow2");
    let size = 131_072 + 512;
    let mut img = Qcow2File::create(&path, size).unwrap();

    let payload = pattern(9, 70_000);
    assert_eq!(img.seek(SeekFrom::Start(1234)).unwrap(), 1234);
    img.write_all(&payload).unwrap();
    assert_eq!(img.seek(SeekFrom::End(-50)).unwrap(), size - 50);
    let written = img.write(&[0xab; 100]).unwrap();
    assert_eq!(written, 50); // Clamped to virtual EOF.
    assert_eq!(img.write(&[0xab; 10]).unwrap(), 0);
    img.flush().unwrap();

    assert_eq!(img.seek(SeekFrom::Start(1234)).unwrap(), 1234);
    let mut got = vec![0u8; payload.len()];
    img.read_exact(&mut got).unwrap();
    assert_eq!(got, payload);

    assert_eq!(img.seek(SeekFrom::End(-60)).unwrap(), size - 60);
    let mut tail = [0u8; 100];
    let n = img.read(&mut tail).unwrap();
    assert_eq!(n, 60);
    assert_eq!(&tail[..10], &[0u8; 10]);
    assert_eq!(&tail[10..60], &[0xab; 50]);

    assert_eq!(
        img.seek(SeekFrom::Start(0))
            .and_then(|_| img.seek(SeekFrom::Current(-1)))
            .unwrap_err()
            .kind(),
        ErrorKind::InvalidInput
    );
}

#[test]
fn write_zeroes_frees_whole_clusters_and_reuses_space() {
    let dir = TempDir::new("zeroes");
    let path = dir.path("zero.qcow2");
    let opts = CreateOptions {
        cluster_bits: 12, // 4 KiB
        refcount_order: DEFAULT_REFCOUNT_ORDER,
    };
    let mut img = Qcow2File::create_with_options(&path, 64 * 4096, opts).unwrap();

    let data = pattern(7, 4 * 4096);
    img.write_at(4096, &data).unwrap();
    img.flush().unwrap();
    let len_after_write = fs::metadata(&path).unwrap().len();

    // Zero a middle range covering one partial prefix, two full clusters, one partial suffix.
    img.write_zeroes_at(4096 + 1000, 3 * 4096).unwrap();
    img.flush().unwrap();

    let mut got = vec![0u8; data.len()];
    img.read_at(4096, &mut got).unwrap();
    assert_eq!(&got[..1000], &data[..1000]);
    assert!(got[1000..1000 + 3 * 4096].iter().all(|&b| b == 0));
    assert_eq!(&got[1000 + 3 * 4096..], &data[1000 + 3 * 4096..]);

    // Writing two new clusters elsewhere reuses the two freed clusters without growing the file.
    img.write_at(20 * 4096, &pattern(8, 2 * 4096)).unwrap();
    img.flush().unwrap();
    assert_eq!(fs::metadata(&path).unwrap().len(), len_after_write);
}

#[test]
fn resize_grow_shrink_zero_tail_and_zero_size() {
    let dir = TempDir::new("resize");
    let path = dir.path("resize.qcow2");
    // 1 KiB clusters -> L2 has 128 entries -> 1 L1 entry covers 128 KiB.
    let opts = CreateOptions {
        cluster_bits: 10,
        refcount_order: DEFAULT_REFCOUNT_ORDER,
    };
    let mut img = Qcow2File::create_with_options(&path, 64 * 1024, opts).unwrap();

    let first = pattern(11, 2000);
    img.write_at(0, &first).unwrap();

    // QEMU cannot see a trailing partial sector, so such sizes are rejected
    // without changing the image.
    assert_eq!(img.seek(SeekFrom::Start(4096)).unwrap(), 4096);
    assert_eq!(img.resize(700).unwrap_err().kind(), ErrorKind::InvalidInput);
    assert_eq!(img.virtual_size(), 64 * 1024);
    assert_eq!(img.stream_position().unwrap(), 4096);

    // Grow across several L1 entries (forces L1 relocation).
    img.resize(800 * 1024 + 512).unwrap();
    let far = pattern(12, 4096);
    img.write_at(700 * 1024, &far).unwrap();
    let partial_end = pattern(13, 512);
    img.write_at(800 * 1024, &partial_end).unwrap();
    img.flush().unwrap();
    let grown_host = fs::metadata(&path).unwrap().len();

    // Shrink into the middle of cluster 1 (byte 1536), then regrow: bytes 1536..2000 MUST be zero!
    img.resize(1536).unwrap();
    assert_eq!(img.stream_position().unwrap(), 1536);
    img.flush().unwrap();
    let shrunk_host = fs::metadata(&path).unwrap().len();
    assert!(
        shrunk_host < grown_host,
        "host file did not shrink: {shrunk_host} vs {grown_host}"
    );

    img.resize(4096).unwrap();
    let mut got = vec![0u8; 4096];
    img.read_at(0, &mut got).unwrap();
    assert_eq!(&got[..1536], &first[..1536]);
    assert!(got[1536..].iter().all(|&b| b == 0));

    // Shrink all the way to 0 bytes, then grow again and write fresh data.
    img.resize(0).unwrap();
    assert_eq!(img.virtual_size(), 0);
    img.flush().unwrap();

    img.resize(512 * 1024).unwrap();
    let fresh = pattern(14, 1500);
    img.write_at(256 * 1024, &fresh).unwrap();
    img.flush().unwrap();
    drop(img);

    let mut reopened = Qcow2File::open(&path).unwrap();
    assert_eq!(reopened.virtual_size(), 512 * 1024);
    let mut got_fresh = vec![0u8; fresh.len()];
    reopened.read_at(256 * 1024, &mut got_fresh).unwrap();
    assert_eq!(got_fresh, fresh);
    drop(reopened);

    // Shrinking within the same L1 entry count persists pending dirty L1
    // entries (freshly allocated L2 table without an intervening flush), while
    // an already-clean L1 table is not rewritten on disk.
    let same_l1 = dir.path("same-l1.qcow2");
    let surviving = pattern(15, 1024);
    {
        let mut img = Qcow2File::create_with_options(&same_l1, 64 * 1024, opts).unwrap();
        img.write_at(0, &surviving).unwrap();
        img.write_at(32 * 1024, &pattern(16, 1024)).unwrap();
        img.resize(16 * 1024).unwrap();
    }
    let mut ro = Qcow2File::open(&same_l1).unwrap();
    assert_eq!(ro.virtual_size(), 16 * 1024);
    let mut got = vec![0u8; surviving.len()];
    ro.read_at(0, &mut got).unwrap();
    assert_eq!(got, surviving);
    assert_eq!(ro.next_allocated_offset(1024).unwrap(), None);
    drop(ro);

    let bytes = fs::read(&same_l1).unwrap();
    let l1_size = u32::from_be_bytes(bytes[36..40].try_into().unwrap());
    let l1_off = u64::from_be_bytes(bytes[40..48].try_into().unwrap());
    assert_eq!(l1_size, 1);
    let sentinel = 0x5a5a_5a5a_5a5a_5a5au64;
    patch_be_u64(&same_l1, l1_off + 8, sentinel);
    {
        let mut img = Qcow2File::open_rw(&same_l1).unwrap();
        img.resize(8 * 1024).unwrap();
        img.flush().unwrap();
    }
    let after_clean_shrink = fs::read(&same_l1).unwrap();
    assert_eq!(
        &after_clean_shrink[l1_off as usize + 8..l1_off as usize + 16],
        &sentinel.to_be_bytes()
    );
    let mut ro = Qcow2File::open(&same_l1).unwrap();
    assert_eq!(ro.virtual_size(), 8 * 1024);
    ro.read_at(0, &mut got).unwrap();
    assert_eq!(got, surviving);
    drop(ro);

    // An opened external image with a non-512-byte header.size rejects
    // `resize(old_size)` without modifying the file, while resizing to a valid
    // 512-byte multiple succeeds and clears bytes past the old size.
    patch_be_u64(&same_l1, 24, 100);
    patch_be_u64(&same_l1, 88, 1);
    let before = fs::read(&same_l1).unwrap();
    {
        let mut img = Qcow2File::open_rw(&same_l1).unwrap();
        assert_eq!(img.virtual_size(), 100);
        assert_eq!(img.resize(100).unwrap_err().kind(), ErrorKind::InvalidInput);
    }
    assert_eq!(fs::read(&same_l1).unwrap(), before);
    {
        let mut img = Qcow2File::open_rw(&same_l1).unwrap();
        img.resize(SECTOR_SIZE).unwrap();
        assert_eq!(img.virtual_size(), SECTOR_SIZE);
        img.resize(2 * SECTOR_SIZE).unwrap();
        let mut got = vec![0xffu8; (2 * SECTOR_SIZE) as usize];
        img.read_at(0, &mut got).unwrap();
        assert_eq!(&got[..100], &surviving[..100]);
        assert!(got[100..].iter().all(|&b| b == 0));
        img.flush().unwrap();
    }
}

#[test]
fn create_rejects_bad_arguments_before_touching_the_file() {
    let dir = TempDir::new("create-args");
    let path = dir.path("keep.qcow2");
    let precious = b"an existing file that must survive a rejected create";
    fs::write(&path, precious).unwrap();

    // A partial trailing sector, an oversized disk, and out-of-range options.
    let bad = [
        (1000, CreateOptions::default()),
        (1u64 << 62, CreateOptions::default()),
        (
            1 << 20,
            CreateOptions {
                cluster_bits: MIN_CLUSTER_BITS - 1,
                ..CreateOptions::default()
            },
        ),
        (
            1 << 20,
            CreateOptions {
                refcount_order: MAX_REFCOUNT_ORDER + 1,
                ..CreateOptions::default()
            },
        ),
    ];
    for (size, opts) in bad {
        let err = Qcow2File::create_with_options(&path, size, opts).err();
        assert_eq!(err.unwrap().kind(), ErrorKind::InvalidInput);
        assert_eq!(fs::read(&path).unwrap(), precious);

        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&path)
            .unwrap();
        let err = Qcow2File::format_file(file, size, opts).err();
        assert_eq!(err.unwrap().kind(), ErrorKind::InvalidInput);
        assert_eq!(fs::read(&path).unwrap(), precious);
    }

    // A rejected create must not leave a new empty file behind either.
    let missing = dir.path("missing.qcow2");
    assert!(Qcow2File::create(&missing, 1000).is_err());
    assert!(!missing.exists());
}

#[test]
fn discard_and_shrink_release_trailing_refcount_blocks() {
    let dir = TempDir::new("rb-release");
    let path = dir.path("release.qcow2");
    let kib = 1024u64;
    // 512 B clusters + 64-bit refcounts: one refblock covers 64 clusters.
    let opts = CreateOptions {
        cluster_bits: MIN_CLUSTER_BITS,
        refcount_order: MAX_REFCOUNT_ORDER,
    };
    let size = 256 * kib; // 8 L1 entries -> 1 L1 cluster, 1 RT cluster.
    let fill = pattern(21, (182 * kib) as usize);
    let fresh_host = {
        let mut img = Qcow2File::create_with_options(&path, size, opts).unwrap();
        let fresh = fs::metadata(&path).unwrap().len();
        // Pack all 8 L2 tables into rb0 so middle refblocks hold only data.
        for l1_idx in 0..8u64 {
            img.write_at(l1_idx * 32 * kib, &[1u8; 512]).unwrap();
        }
        img.write_at(0, &fill).unwrap();
        img.write_zeroes_at(32 * kib, 128 * kib).unwrap();
        img.flush().unwrap();
        fresh
    };

    let read_rt = |p: &Path| -> (Vec<u8>, usize, Vec<u64>) {
        let bytes = fs::read(p).unwrap();
        let rt_off = u64::from_be_bytes(bytes[48..56].try_into().unwrap()) as usize;
        let rt_clusters = u32::from_be_bytes(bytes[56..60].try_into().unwrap()) as usize;
        let table = bytes[rt_off..rt_off + rt_clusters * 512]
            .as_chunks::<8>()
            .0
            .iter()
            .map(|&c| u64::from_be_bytes(c) >> MIN_CLUSTER_BITS)
            .collect();
        (bytes, rt_off, table)
    };

    // Clear self-only interior refblocks to create valid refcount-table holes.
    let (bytes, rt_off, init_rt) = read_rt(&path);
    let mut cleared = 0usize;
    for (rt_idx, &rb_cluster) in init_rt.iter().enumerate().skip(1) {
        if rb_cluster == 0 || rb_cluster / 64 != rt_idx as u64 {
            continue;
        }
        let rb_off = (rb_cluster << MIN_CLUSTER_BITS) as usize;
        let self_idx = (rb_cluster % 64) as usize;
        let self_only = bytes[rb_off..rb_off + 512]
            .as_chunks::<8>()
            .0
            .iter()
            .enumerate()
            .all(|(i, &c)| u64::from_be_bytes(c) == u64::from(i == self_idx));
        if self_only {
            patch_be_u64(&path, (rt_off + rt_idx * 8) as u64, 0);
            cleared += 1;
        }
    }
    assert!(cleared >= 3, "expected interior holes, got {cleared}");

    // Refill the discarded band so new hole refblocks cross cluster 384 (6 * 64):
    // one below rb(6), one above rb(6), and one in rb(5) (for mixed table_dirty).
    let refill = pattern(22, (128 * kib) as usize);
    {
        let mut img = Qcow2File::open_rw(&path).unwrap();
        img.write_at(32 * kib, &refill).unwrap();
        img.flush().unwrap();
    }
    let (_, _, table) = read_rt(&path);
    let (c_hole, c_tracker) = table
        .iter()
        .enumerate()
        .find_map(|(rt_idx, &c_hole)| {
            let tracker = (c_hole / 64) as usize;
            let c_tracker = table.get(tracker).copied().unwrap_or(0);
            (c_hole != 0
                && tracker != rt_idx
                && c_tracker / 64 == tracker as u64
                && c_tracker > c_hole)
                .then_some((c_hole, c_tracker))
        })
        .expect("refill must place a non-self hole block below its self-tracking tracker");
    assert!(
        table
            .iter()
            .enumerate()
            .any(|(rt_idx, &c)| c > c_tracker && c / 64 != rt_idx as u64),
        "expected standalone non-self block above tracker"
    );

    // 1. Non-empty hole block below `c_tracker` keeps `c_tracker` pinned once
    //    standalone blocks above `c_tracker` are released.
    let keep_path = dir.path("keep-nonempty-hole.qcow2");
    fs::copy(&path, &keep_path).unwrap();
    let keep_size = 96 * kib;
    {
        let mut img = Qcow2File::open_rw(&keep_path).unwrap();
        img.resize(keep_size).unwrap();
        img.flush().unwrap();
    }
    assert_eq!(
        fs::metadata(&keep_path).unwrap().len(),
        (c_tracker + 1) << MIN_CLUSTER_BITS
    );
    let mut ro = Qcow2File::open(&keep_path).unwrap();
    let mut kept = vec![0u8; (keep_size - 32 * kib) as usize];
    ro.read_at(32 * kib, &mut kept).unwrap();
    assert_eq!(kept, refill[..kept.len()]);
    drop(ro);

    // 2. Crafted rc == 2 on the tracked hole block stops cleanly at `c_tracker`.
    let rc2_path = dir.path("crafted-rc2.qcow2");
    fs::copy(&path, &rc2_path).unwrap();
    {
        let mut img = Qcow2File::open_rw(&rc2_path).unwrap();
        img.write_zeroes_at(0, size).unwrap();
        img.flush().unwrap();
    }
    patch_be_u64(
        &rc2_path,
        (c_tracker << MIN_CLUSTER_BITS) + (c_hole % 64) * 8,
        2,
    );
    {
        let mut img = Qcow2File::open_rw(&rc2_path).unwrap();
        img.resize(16 * kib).unwrap();
        img.flush().unwrap();
    }
    assert_eq!(
        fs::metadata(&rc2_path).unwrap().len(),
        (c_tracker + 1) << MIN_CLUSTER_BITS
    );
    assert!(Qcow2File::open(&rc2_path).is_ok());

    // 3. Full discard + shrink releases both kinds of refblocks; regrow, refill
    //    past a zero head, reopen, and read back.
    {
        let mut img = Qcow2File::open_rw(&path).unwrap();
        img.write_zeroes_at(0, size).unwrap();
        img.resize(16 * kib).unwrap();
        img.flush().unwrap();
        let shrunk_host = fs::metadata(&path).unwrap().len();
        assert!(
            shrunk_host <= 2 * fresh_host,
            "host file still pinned: {shrunk_host} vs fresh {fresh_host}"
        );
        img.resize(size).unwrap();
        img.write_at(4096, &refill).unwrap();
        img.flush().unwrap();
    }
    let mut reopened = Qcow2File::open_rw(&path).unwrap();
    let mut got = vec![0u8; refill.len()];
    reopened.read_at(4096, &mut got).unwrap();
    assert_eq!(got, refill);
    let mut head = vec![0xffu8; 4096];
    reopened.read_at(0, &mut head).unwrap();
    assert!(head.iter().all(|&b| b == 0));
}

#[test]
fn tiny_clusters_with_64bit_refcounts_grow_refcount_table_and_l1() {
    let dir = TempDir::new("rc-grow");
    let path = dir.path("tiny.qcow2");
    // 512 B clusters + 64-bit refcounts:
    // - 1 refblock covers only 64 clusters (32 KiB of host file)
    // - 1 refcount table cluster has only 64 entries (covers 4096 host clusters = 2 MiB)
    // Writing > 4200 clusters forces BOTH multiple refblocks AND refcount-table relocation,
    // plus growing L1 across > 64 contiguous clusters (exceeding rpb = 64!).
    let opts = CreateOptions {
        cluster_bits: MIN_CLUSTER_BITS,
        refcount_order: MAX_REFCOUNT_ORDER,
    };
    let mut img = Qcow2File::create_with_options(&path, 4 * 1024 * 1024, opts).unwrap();

    // Write 4300 distinct non-zero 512 B clusters (~2.15 MiB -> > 64 refblocks -> RT grows).
    for c in 0u64..4300 {
        let mut block = [0u8; 512];
        block[..8].copy_from_slice(&c.to_le_bytes());
        block[504..].copy_from_slice(&(!c).to_le_bytes());
        img.write_at(c * 512, &block).unwrap();
    }

    // Now grow virtual size to 160 MiB: L1 needs 5120 entries = 80 contiguous clusters (> rpb=64!).
    img.resize(160 * 1024 * 1024).unwrap();
    let tail_marker = pattern(99, 512);
    img.write_at(160 * 1024 * 1024 - 512, &tail_marker).unwrap();
    img.flush().unwrap();
    drop(img);

    let mut ro = Qcow2File::open(&path).unwrap();
    assert_eq!(ro.virtual_size(), 160 * 1024 * 1024);
    let mut check = [0u8; 512];
    // Every cluster, so each of the 68 L2 tables (more than the L2 cache holds,
    // hence evicted while dirty) is read back.
    for c in 0u64..4300 {
        ro.read_at(c * 512, &mut check).unwrap();
        assert_eq!(&check[..8], &c.to_le_bytes());
        assert_eq!(&check[504..], &(!c).to_le_bytes());
    }
    ro.read_at(160 * 1024 * 1024 - 512, &mut check).unwrap();
    assert_eq!(check.as_slice(), tail_marker.as_slice());

    // Fresh image whose InitialLayout requires multiple initial refblocks and
    // refcount-table clusters (512 B clusters, 64-bit refcounts, 8 GiB ->
    // 4096 L1 clusters, 66 refblocks, 2 RT clusters): prefill with 0xff to
    // verify prefix-only RT writes + `set_len` zero-padding reopen cleanly.
    let multi_rb = dir.path("multi-initial-rb.qcow2");
    fs::write(&multi_rb, [0xffu8; 4096]).unwrap();
    let multi_size = 8u64 << 30;
    let marker = pattern(101, 512);
    {
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&multi_rb)
            .unwrap();
        drop(Qcow2File::format_file(file, multi_size, opts).unwrap());

        let bytes = fs::read(&multi_rb).unwrap();
        let rt_off = u64::from_be_bytes(bytes[48..56].try_into().unwrap()) as usize;
        let rt_clusters = u32::from_be_bytes(bytes[56..60].try_into().unwrap()) as usize;
        assert_eq!(rt_clusters, 2);
        let rt_entries: Vec<u64> = bytes[rt_off..rt_off + rt_clusters * 512]
            .as_chunks::<8>()
            .0
            .iter()
            .map(|&c| u64::from_be_bytes(c))
            .collect();
        assert_eq!(rt_entries.iter().take_while(|&&e| e != 0).count(), 66);
        assert!(rt_entries[66..].iter().all(|&e| e == 0));

        let _ro = Qcow2File::open(&multi_rb).unwrap();
        let mut rw = Qcow2File::open_rw(&multi_rb).unwrap();
        rw.write_at(multi_size - 512, &marker).unwrap();
        rw.flush().unwrap();
    }
    let mut multi_ro = Qcow2File::open(&multi_rb).unwrap();
    multi_ro.read_at(multi_size - 512, &mut check).unwrap();
    assert_eq!(check.as_slice(), marker.as_slice());
}

#[test]
fn all_refcount_orders_work() {
    let dir = TempDir::new("rc-orders");
    for order in 0..=MAX_REFCOUNT_ORDER {
        let path = dir.path(&format!("order-{order}.qcow2"));
        let opts = CreateOptions {
            cluster_bits: MIN_CLUSTER_BITS,
            refcount_order: order,
        };
        let mut img = Qcow2File::create_with_options(&path, 512 * 1024, opts).unwrap();
        let fresh = fs::metadata(&path).unwrap().len();
        let data = pattern(u64::from(order) + 1, 12_000);
        img.write_at(8192, &data).unwrap();
        img.resize(2 * 1024 * 1024).unwrap();
        img.write_at(1024 * 1024, &data).unwrap();
        img.resize(256 * 1024).unwrap();
        img.flush().unwrap();
        drop(img);

        let mut ro = Qcow2File::open(&path).unwrap();
        let mut got = vec![0u8; data.len()];
        ro.read_at(8192, &mut got).unwrap();
        assert_eq!(got, data);
        drop(ro);

        // Grow L1 across one refblock boundary (`rpb + 1` clusters in one write) so
        // rb(1) sits at an odd non-zero index (`self_idx`), then shrink to 0 to
        // exercise zero-clone refblock release across every bit width.
        let rpb = (512u64 * 8) >> order;
        let mut rw = Qcow2File::open_rw(&path).unwrap();
        rw.resize((rpb * 64 + 1) * 32 * 1024).unwrap();
        rw.flush().unwrap();
        let grown = fs::metadata(&path).unwrap().len();
        assert!(grown > rpb * 512 && ((grown / 512) - 1) % 2 == 1);
        rw.resize(0).unwrap();
        rw.flush().unwrap();
        assert!(
            fs::metadata(&path).unwrap().len() <= fresh,
            "order {order} failed to release trailing refblock"
        );
    }
}

fn patch_be_u32(path: &Path, offset: u64, val: u32) {
    let mut f = OpenOptions::new()
        .read(true)
        .write(true)
        .open(path)
        .unwrap();
    f.seek(SeekFrom::Start(offset)).unwrap();
    f.write_all(&val.to_be_bytes()).unwrap();
}

fn patch_be_u64(path: &Path, offset: u64, val: u64) {
    let mut f = OpenOptions::new()
        .read(true)
        .write(true)
        .open(path)
        .unwrap();
    f.seek(SeekFrom::Start(offset)).unwrap();
    f.write_all(&val.to_be_bytes()).unwrap();
}

#[test]
fn rejects_malformed_and_unsupported_images_and_clears_autoclear() {
    let dir = TempDir::new("reject");

    // Non-QCOW2 / truncated files.
    let raw = dir.path("raw.img");
    fs::write(&raw, [0u8; 4096]).unwrap();
    assert!(!is_qcow2(&raw).unwrap());
    assert_eq!(
        Qcow2File::open(&raw).err().unwrap().kind(),
        ErrorKind::InvalidData
    );

    let short = dir.path("short.qcow2");
    fs::write(&short, MAGIC.to_be_bytes()).unwrap();
    assert_eq!(
        Qcow2File::open(&short).err().unwrap().kind(),
        ErrorKind::InvalidData
    );

    // Base valid image for targeted header mutations.
    let base = dir.path("base.qcow2");
    let mut img = Qcow2File::create(&base, 1 << 20).unwrap();
    img.write_at(0, b"hello").unwrap();
    img.flush().unwrap();
    drop(img);

    // Backing file -> Unsupported; non-zero backing_file_size with offset 0 -> allowed per spec.
    let backing_sz_only = dir.path("backing-sz-only.qcow2");
    fs::copy(&base, &backing_sz_only).unwrap();
    patch_be_u32(&backing_sz_only, 16, 8);
    assert!(Qcow2File::open(&backing_sz_only).is_ok());

    let backing = dir.path("backing.qcow2");
    fs::copy(&base, &backing).unwrap();
    patch_be_u64(&backing, 8, 128);
    patch_be_u32(&backing, 16, 8);
    assert_eq!(
        Qcow2File::open(&backing).err().unwrap().kind(),
        ErrorKind::Unsupported
    );

    // Encryption -> Unsupported.
    let crypt = dir.path("crypt.qcow2");
    fs::copy(&base, &crypt).unwrap();
    patch_be_u32(&crypt, 32, 2);
    assert_eq!(
        Qcow2File::open(&crypt).err().unwrap().kind(),
        ErrorKind::Unsupported
    );

    // Dirty / corrupt incompatible bits -> InvalidData.
    for bit in [1u64 << 0, 1u64 << 1] {
        let bad = dir.path(&format!("incompat-{bit}.qcow2"));
        fs::copy(&base, &bad).unwrap();
        patch_be_u64(&bad, 72, bit);
        assert_eq!(
            Qcow2File::open(&bad).err().unwrap().kind(),
            ErrorKind::InvalidData
        );
    }

    // Unsupported incompatible bits (external data, zstd compression, extended L2) -> Unsupported.
    for bit in [1u64 << 2, 1u64 << 3, 1u64 << 4, 1u64 << 10] {
        let bad = dir.path(&format!("unsup-{bit}.qcow2"));
        fs::copy(&base, &bad).unwrap();
        patch_be_u64(&bad, 72, bit);
        assert_eq!(
            Qcow2File::open(&bad).err().unwrap().kind(),
            ErrorKind::Unsupported
        );
    }

    // Snapshots: invalid snapshots_offset rejected (even when nb_snapshots == 0);
    // valid snapshots allowed read-only and rejected read-write.
    let bad_snap_off = dir.path("bad-snap-off.qcow2");
    fs::copy(&base, &bad_snap_off).unwrap();
    patch_be_u64(&bad_snap_off, 64, 0x1234);
    assert_eq!(
        Qcow2File::open(&bad_snap_off).err().unwrap().kind(),
        ErrorKind::InvalidData
    );

    let zero_snap_off = dir.path("zero-snap-off.qcow2");
    fs::copy(&base, &zero_snap_off).unwrap();
    patch_be_u32(&zero_snap_off, 60, 1);
    assert_eq!(
        Qcow2File::open(&zero_snap_off).err().unwrap().kind(),
        ErrorKind::InvalidData
    );

    let snap = dir.path("snap.qcow2");
    fs::copy(&base, &snap).unwrap();
    patch_be_u32(&snap, 60, 1);
    patch_be_u64(&snap, 64, 65536);
    let mut ro = Qcow2File::open(&snap).unwrap();
    let mut buf = [0u8; 5];
    ro.read_at(0, &mut buf).unwrap();
    assert_eq!(&buf, b"hello");
    assert_eq!(
        Qcow2File::open_rw(&snap).err().unwrap().kind(),
        ErrorKind::Unsupported
    );

    // Autoclear features: untouched by read-only opens and by open_rw calls that
    // change nothing (reads, zeroes written or discarded over unallocated clusters);
    // cleared on first write while preserving v3 header extensions at header_length..
    let ac = dir.path("autoclear.qcow2");
    fs::copy(&base, &ac).unwrap();
    let ext_header = 0x6803_f857_0000_0000u64;
    patch_be_u64(&ac, 88, 1);
    patch_be_u64(&ac, 104, ext_header);
    let _ro = Qcow2File::open(&ac).unwrap();
    {
        let mut rw_no_write = Qcow2File::open_rw(&ac).unwrap();
        let mut check = [0u8; 5];
        rw_no_write.read_at(0, &mut check).unwrap();
        assert_eq!(&check, b"hello");
        rw_no_write.write_at(512 * 1024, &[0u8; 4096]).unwrap();
        rw_no_write.write_zeroes_at(512 * 1024, 128 * 1024).unwrap();
        rw_no_write.flush().unwrap();
    }
    let untouched = fs::read(&ac).unwrap();
    assert_eq!(&untouched[88..96], &1u64.to_be_bytes());
    assert_eq!(&untouched[104..112], &ext_header.to_be_bytes());

    let mut rw = Qcow2File::open_rw(&ac).unwrap();
    rw.write_at(5, b"!").unwrap();
    rw.flush().unwrap();
    drop(rw);
    let bytes = fs::read(&ac).unwrap();
    assert_eq!(&bytes[88..96], &[0u8; 8]);
    assert_eq!(&bytes[104..112], &ext_header.to_be_bytes());

    // Default options sanity.
    assert_eq!(CreateOptions::default().cluster_bits, DEFAULT_CLUSTER_BITS);
}

#[test]
fn rejects_hostile_metadata_overlap_refcount_zero_shared_l2_and_v2_zero_flag() {
    let dir = TempDir::new("hostile");
    let base = dir.path("base.qcow2");
    {
        let mut img = Qcow2File::create(&base, 2 * 65536).unwrap();
        img.write_at(0, b"first").unwrap();
        img.write_at(65536, b"second").unwrap();
        img.flush().unwrap();
    }

    // 1. Overlapping refcount table and L1 table -> InvalidData.
    let overlap = dir.path("overlap.qcow2");
    fs::copy(&base, &overlap).unwrap();
    let rt_off = u64::from_be_bytes(fs::read(&overlap).unwrap()[48..56].try_into().unwrap());
    patch_be_u64(&overlap, 40, rt_off);
    assert_eq!(
        Qcow2File::open(&overlap).err().unwrap().kind(),
        ErrorKind::InvalidData
    );

    // 2. L1 table cluster with refcount 0 -> InvalidData.
    let rc0 = dir.path("l1-rc0.qcow2");
    fs::copy(&base, &rc0).unwrap();
    let bytes = fs::read(&rc0).unwrap();
    let l1_cluster = (u64::from_be_bytes(bytes[40..48].try_into().unwrap()) >> 16) as usize;
    let rb0_off = u64::from_be_bytes(
        bytes[rt_off as usize..rt_off as usize + 8]
            .try_into()
            .unwrap(),
    );
    {
        let mut f = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&rc0)
            .unwrap();
        f.seek(SeekFrom::Start(rb0_off + (l1_cluster * 2) as u64))
            .unwrap();
        f.write_all(&0u16.to_be_bytes()).unwrap();
    }
    assert_eq!(
        Qcow2File::open(&rc0).err().unwrap().kind(),
        ErrorKind::InvalidData
    );

    // 3. Shared L2 table (OFLAG_COPIED cleared on L1[0]) rejects in-place write.
    let shared_l2 = dir.path("shared-l2.qcow2");
    fs::copy(&base, &shared_l2).unwrap();
    let l1_off = u64::from_be_bytes(bytes[40..48].try_into().unwrap());
    let l1_entry = u64::from_be_bytes(
        bytes[l1_off as usize..l1_off as usize + 8]
            .try_into()
            .unwrap(),
    );
    patch_be_u64(&shared_l2, l1_off, l1_entry & !(1u64 << 63));
    patch_be_u64(&shared_l2, 88, 1); // An autoclear feature bit.
    let mut img = Qcow2File::open_rw(&shared_l2).unwrap();
    assert_eq!(
        img.write_at(0, b"nope").unwrap_err().kind(),
        ErrorKind::Unsupported
    );
    assert_eq!(
        img.write_zeroes_at(0, 16).unwrap_err().kind(),
        ErrorKind::Unsupported
    );
    drop(img);
    // Rejected writes changed nothing, so the autoclear bit is still set.
    assert_eq!(&fs::read(&shared_l2).unwrap()[88..96], &1u64.to_be_bytes());

    // 4. Failed shrink_to or write_zeroes_at (hitting a shared cluster) leaves earlier data intact.
    let failed_shrink = dir.path("failed-shrink.qcow2");
    fs::copy(&base, &failed_shrink).unwrap();
    let l2_off = l1_entry & 0x00ff_ffff_ffff_fe00;
    let l2_1 = u64::from_be_bytes(
        bytes[l2_off as usize + 8..l2_off as usize + 16]
            .try_into()
            .unwrap(),
    );
    patch_be_u64(&failed_shrink, l2_off + 8, l2_1 & !(1u64 << 63));
    {
        let mut img = Qcow2File::open_rw(&failed_shrink).unwrap();
        assert_eq!(
            img.write_zeroes_at(0, 2 * 65536).unwrap_err().kind(),
            ErrorKind::Unsupported
        );
        assert_eq!(img.resize(0).unwrap_err().kind(), ErrorKind::Unsupported);
        assert_eq!(img.virtual_size(), 2 * 65536);
    }
    {
        let mut img = Qcow2File::open(&failed_shrink).unwrap();
        let mut check = [0u8; 5];
        img.read_at(0, &mut check).unwrap();
        assert_eq!(&check, b"first");
        let mut check2 = [0u8; 6];
        img.read_at(65536, &mut check2).unwrap();
        assert_eq!(&check2, b"second");
    }

    // 4b. L2 data cluster overlapping metadata (refcount table, L1, or L2) -> InvalidData.
    let l2_meta_overlap = dir.path("l2-meta-overlap.qcow2");
    fs::copy(&base, &l2_meta_overlap).unwrap();
    patch_be_u64(&l2_meta_overlap, l2_off, (1u64 << 63) | rt_off);
    {
        let mut img = Qcow2File::open_rw(&l2_meta_overlap).unwrap();
        assert_eq!(
            img.read_at(0, &mut [0u8; 4]).unwrap_err().kind(),
            ErrorKind::InvalidData
        );
        assert_eq!(
            img.write_at(0, b"nope").unwrap_err().kind(),
            ErrorKind::InvalidData
        );
    }

    // 4c. COPIED data cluster with refcount != 1 or duplicate COPIED L2 entries -> InvalidData.
    let l2_bad_rc = dir.path("l2-bad-rc.qcow2");
    fs::copy(&base, &l2_bad_rc).unwrap();
    let l2_0_orig = u64::from_be_bytes(
        bytes[l2_off as usize..l2_off as usize + 8]
            .try_into()
            .unwrap(),
    );
    let data0_cluster = ((l2_0_orig & 0x00ff_ffff_ffff_fe00) >> 16) as usize;
    {
        let mut f = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&l2_bad_rc)
            .unwrap();
        f.seek(SeekFrom::Start(rb0_off + (data0_cluster * 2) as u64))
            .unwrap();
        f.write_all(&2u16.to_be_bytes()).unwrap();
    }
    {
        let mut img = Qcow2File::open_rw(&l2_bad_rc).unwrap();
        assert_eq!(
            img.write_at(0, b"nope").unwrap_err().kind(),
            ErrorKind::InvalidData
        );
    }

    let dup_l2_data = dir.path("dup-l2-data.qcow2");
    fs::copy(&base, &dup_l2_data).unwrap();
    patch_be_u64(&dup_l2_data, l2_off + 8, l2_0_orig);
    {
        let mut img = Qcow2File::open_rw(&dup_l2_data).unwrap();
        assert_eq!(img.resize(0).unwrap_err().kind(), ErrorKind::InvalidData);
        assert_eq!(
            img.write_zeroes_at(0, 2 * 65536).unwrap_err().kind(),
            ErrorKind::InvalidData
        );
        // Likewise when the first mapping is only partly zeroed and so survives:
        // freeing its cluster through the second mapping would leave it dangling.
        assert_eq!(img.resize(512).unwrap_err().kind(), ErrorKind::InvalidData);
        assert_eq!(
            img.write_zeroes_at(512, 2 * 65536 - 512)
                .unwrap_err()
                .kind(),
            ErrorKind::InvalidData
        );
    }

    // 5. QCOW2 v2 rejects L2_ZERO_FLAG (reserved bit 0 in v2).
    let v2_zero = dir.path("v2-zero.qcow2");
    fs::copy(&base, &v2_zero).unwrap();
    patch_be_u32(&v2_zero, 4, 2); // version = 2
    let l2_0 = u64::from_be_bytes(
        bytes[l2_off as usize..l2_off as usize + 8]
            .try_into()
            .unwrap(),
    );
    patch_be_u64(&v2_zero, l2_off, l2_0 | 1);
    let mut v2 = Qcow2File::open(&v2_zero).unwrap();
    assert_eq!(
        v2.read_at(0, &mut [0u8; 5]).unwrap_err().kind(),
        ErrorKind::InvalidData
    );

    // 6. Refcount table entry covering >= MAX_HOST_OFFSET -> InvalidData (prevents shift wrap).
    let huge_rt = dir.path("huge-rt.qcow2");
    let opts = CreateOptions {
        cluster_bits: 21, // 2 MiB -> max_cluster = 2^35, rpb = 2^24 -> max valid rt_idx = 2047
        refcount_order: 0,
    };
    {
        let mut img = Qcow2File::create_with_options(&huge_rt, 2 << 20, opts).unwrap();
        img.flush().unwrap();
    }
    let hbytes = fs::read(&huge_rt).unwrap();
    let h_rt_off = u64::from_be_bytes(hbytes[48..56].try_into().unwrap());
    // Place a refblock pointer at rt_idx = 2048 (covers cluster 2^35 == MAX_HOST_OFFSET >> 21),
    // extending the file so the block sits within host_len and only the coverage limit fires.
    let fake_rb_off = 4u64 << 21;
    OpenOptions::new()
        .write(true)
        .open(&huge_rt)
        .unwrap()
        .set_len(fake_rb_off + (1u64 << 21))
        .unwrap();
    patch_be_u64(&huge_rt, h_rt_off + 2048 * 8, fake_rb_off);
    assert_eq!(
        Qcow2File::open(&huge_rt).err().unwrap().kind(),
        ErrorKind::InvalidData
    );

    // 7. Every L1 entry needs its own L2 table inside the file: a shared or
    // out-of-file table would let a tiny image demand unbounded scan work.
    let two_l1 = dir.path("two-l1.qcow2");
    let opts = CreateOptions {
        cluster_bits: MIN_CLUSTER_BITS, // 512 B -> one L1 entry covers 32 KiB.
        refcount_order: DEFAULT_REFCOUNT_ORDER,
    };
    {
        let mut img = Qcow2File::create_with_options(&two_l1, 64 * 1024, opts).unwrap();
        img.write_at(0, b"data").unwrap();
        img.flush().unwrap();
    }
    let lbytes = fs::read(&two_l1).unwrap();
    let l1_at = u64::from_be_bytes(lbytes[40..48].try_into().unwrap());
    let l1_0 = u64::from_be_bytes(
        lbytes[l1_at as usize..l1_at as usize + 8]
            .try_into()
            .unwrap(),
    );
    let shared = l1_0 & !(1u64 << 63);
    let past_eof = (1u64 << 63) | (lbytes.len() as u64).next_multiple_of(512);
    for (name, l1_1) in [("shared-table", shared), ("table-past-eof", past_eof)] {
        let bad = dir.path(&format!("{name}.qcow2"));
        fs::copy(&two_l1, &bad).unwrap();
        patch_be_u64(&bad, l1_at + 8, l1_1);
        assert_eq!(
            Qcow2File::open(&bad).err().unwrap().kind(),
            ErrorKind::InvalidData
        );
        assert_eq!(
            Qcow2File::open_rw(&bad).err().unwrap().kind(),
            ErrorKind::InvalidData
        );
    }
}

#[test]
fn format_file_from_file_tail_zero_free_and_grow_over_stale_l2() {
    let dir = TempDir::new("handles-and-tail");
    let path = dir.path("formatted.qcow2");
    fs::write(&path, b"preexisting-non-qcow2-bytes").unwrap();

    // Write-only File::create / write-only OpenOptions must fail before truncating.
    let wo = OpenOptions::new().write(true).open(&path).unwrap();
    assert!(Qcow2File::format_file(wo, 65536, CreateOptions::default()).is_err());
    assert_eq!(fs::read(&path).unwrap(), b"preexisting-non-qcow2-bytes");

    let ro = fs::File::open(&path).unwrap();
    assert!(Qcow2File::format_file(ro, 65536, CreateOptions::default()).is_err());

    // Read-write File formats cleanly, and from_file rejects read-only File when writable=true.
    let rw_file = OpenOptions::new()
        .read(true)
        .write(true)
        .open(&path)
        .unwrap();
    let mut img = Qcow2File::format_file(rw_file, 65536 + 512, CreateOptions::default()).unwrap();
    img.write_at(65536, &[0x7a; 512]).unwrap();
    img.flush().unwrap();
    drop(img);

    let ro_for_rw = fs::File::open(&path).unwrap();
    assert!(Qcow2File::from_file(ro_for_rw, true).is_err());

    // Zeroing the entire 512 B final partial cluster frees that cluster for reuse.
    let rw_file = OpenOptions::new()
        .read(true)
        .write(true)
        .open(&path)
        .unwrap();
    let mut img = Qcow2File::from_file(rw_file, true).unwrap();
    let len_with_tail = fs::metadata(&path).unwrap().len();
    img.write_zeroes_at(65536, 512).unwrap();
    img.flush().unwrap();
    assert_eq!(img.next_allocated_offset(0).unwrap(), None);
    img.write_at(0, &[0x3c; 512]).unwrap();
    img.flush().unwrap();
    assert_eq!(fs::metadata(&path).unwrap().len(), len_with_tail);

    // Growing across a stale L2 entry beyond old_size clears and frees it.
    img.write_at(65536, &[0x9e; 512]).unwrap();
    img.flush().unwrap();
    drop(img);
    patch_be_u64(&path, 24, 65536); // Lower header.size on disk, leaving L2[1] populated.

    let mut regrown = Qcow2File::open_rw(&path).unwrap();
    assert_eq!(regrown.virtual_size(), 65536);
    regrown.resize(2 * 65536).unwrap();
    let mut tail = [0xffu8; 512];
    regrown.read_at(65536, &mut tail).unwrap();
    assert!(tail.iter().all(|&b| b == 0));
    assert_eq!(regrown.next_allocated_offset(65536).unwrap(), None);
}

#[test]
fn rejects_metadata_tables_beyond_host_eof() {
    let dir = TempDir::new("meta-eof");
    let opts = CreateOptions {
        cluster_bits: MIN_CLUSTER_BITS, // 512 B clusters
        refcount_order: 0,              // 1-bit refcounts: rb0 tracks 4,096 clusters
    };
    let assert_invalid = |path: &Path| {
        assert_eq!(
            Qcow2File::open(path).err().unwrap().kind(),
            ErrorKind::InvalidData
        );
        assert_eq!(
            Qcow2File::open_rw(path).err().unwrap().kind(),
            ErrorKind::InvalidData
        );
    };
    let set_file_len = |path: &Path, len: u64| {
        OpenOptions::new()
            .write(true)
            .open(path)
            .unwrap()
            .set_len(len)
            .unwrap();
    };
    let set_rc1 = |path: &Path, rb0: u64, cluster: u64| {
        let mut f = OpenOptions::new()
            .read(true)
            .write(true)
            .open(path)
            .unwrap();
        let byte_off = rb0 + cluster / 8;
        let mut b = [0u8; 1];
        f.seek(SeekFrom::Start(byte_off)).unwrap();
        f.read_exact(&mut b).unwrap();
        b[0] |= 1 << (cluster % 8);
        f.seek(SeekFrom::Start(byte_off)).unwrap();
        f.write_all(&b).unwrap();
    };

    // 1. Refcount table and refcount block bounds (virtual_size = 0 -> no L1 table).
    let zero_base = dir.path("zero.qcow2");
    {
        let mut img = Qcow2File::create_with_options(&zero_base, 0, opts).unwrap();
        img.flush().unwrap();
    }
    let zbytes = fs::read(&zero_base).unwrap();
    let host_len = zbytes.len() as u64;
    let rt_off = u64::from_be_bytes(zbytes[48..56].try_into().unwrap());
    let rb0_off = u64::from_be_bytes(
        zbytes[rt_off as usize..rt_off as usize + 8]
            .try_into()
            .unwrap(),
    );

    // 1a. Refcount table placed at tail: exact cluster span succeeds, 1 byte short,
    // past-EOF offset, and multi-cluster span past EOF (8 MiB raw buffer) all fail.
    let rt_tail = dir.path("rt-tail.qcow2");
    fs::copy(&zero_base, &rt_tail).unwrap();
    {
        let mut f = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&rt_tail)
            .unwrap();
        // Swap rb0 into cluster 1 and RT into cluster 2 so RT is the final cluster.
        f.seek(SeekFrom::Start(rt_off)).unwrap();
        f.write_all(&zbytes[rb0_off as usize..rb0_off as usize + 512])
            .unwrap();
        let mut new_rt = [0u8; 512];
        new_rt[..8].copy_from_slice(&rt_off.to_be_bytes());
        f.seek(SeekFrom::Start(rb0_off)).unwrap();
        f.write_all(&new_rt).unwrap();
    }
    patch_be_u64(&rt_tail, 48, rb0_off);
    assert!(Qcow2File::open(&rt_tail).is_ok());
    assert!(Qcow2File::open_rw(&rt_tail).is_ok());

    let rt_trunc = dir.path("rt-trunc.qcow2");
    fs::copy(&rt_tail, &rt_trunc).unwrap();
    patch_be_u32(&rt_trunc, 56, 16384);
    assert_invalid(&rt_trunc);

    set_file_len(&rt_tail, host_len - 1);
    assert_invalid(&rt_tail);
    patch_be_u64(&rt_tail, 48, host_len);
    assert_invalid(&rt_tail);

    // 1b. Refcount block past EOF whose cluster is marked referenced in rb0 (would otherwise
    // pass require_referenced and drive unbounded zero-padded reads in scan_highest_used).
    let rb_eof = dir.path("rb-eof.qcow2");
    fs::copy(&zero_base, &rb_eof).unwrap();
    patch_be_u64(&rb_eof, rt_off + 8, host_len);
    set_rc1(&rb_eof, rb0_off, host_len >> MIN_CLUSTER_BITS);
    assert_invalid(&rb_eof);
    // Truncated mid-refblock (1 byte short of a full cluster) is still rejected;
    // once the full cluster exists in the file, open succeeds.
    set_file_len(&rb_eof, host_len + 511);
    assert_invalid(&rb_eof);
    set_file_len(&rb_eof, host_len + 512);
    assert!(Qcow2File::open(&rb_eof).is_ok());
    assert!(Qcow2File::open_rw(&rb_eof).is_ok());

    // 2. L1 table bounds: 64 KiB virtual size with 512 B clusters -> l1_size = 2 (16 active bytes).
    let l1_base = dir.path("l1.qcow2");
    {
        let mut img = Qcow2File::create_with_options(&l1_base, 64 * 1024, opts).unwrap();
        img.flush().unwrap();
    }
    let lbytes = fs::read(&l1_base).unwrap();
    let l1_size = u32::from_be_bytes(lbytes[36..40].try_into().unwrap());
    let l1_off = u64::from_be_bytes(lbytes[40..48].try_into().unwrap());
    let l1_end = l1_off + u64::from(l1_size) * 8;
    assert!(l1_end < lbytes.len() as u64);

    // 2a. Valid QEMU-style sparse L1 ending at l1_off + l1_size * 8 (unpadded final cluster).
    let l1_exact = dir.path("l1-exact.qcow2");
    fs::copy(&l1_base, &l1_exact).unwrap();
    set_file_len(&l1_exact, l1_end);
    assert!(Qcow2File::open(&l1_exact).is_ok());
    assert!(Qcow2File::open_rw(&l1_exact).is_ok());

    // 2b. Truncated active L1 table (1 byte short) and completely past-EOF L1 table.
    let l1_short = dir.path("l1-short.qcow2");
    fs::copy(&l1_exact, &l1_short).unwrap();
    set_file_len(&l1_short, l1_end - 1);
    assert_invalid(&l1_short);
    set_file_len(&l1_short, l1_off);
    assert_invalid(&l1_short);

    // 2c. Tiny file claiming a 1 MiB L1 table whose clusters are all marked referenced in rb0
    // (would otherwise succeed after allocating 2 MiB from a 1.5 KiB file).
    let l1_huge = dir.path("l1-huge.qcow2");
    fs::copy(&l1_exact, &l1_huge).unwrap();
    let l1_rt_off = u64::from_be_bytes(lbytes[48..56].try_into().unwrap());
    let l1_rb0_off = u64::from_be_bytes(
        lbytes[l1_rt_off as usize..l1_rt_off as usize + 8]
            .try_into()
            .unwrap(),
    );
    {
        let mut f = OpenOptions::new().write(true).open(&l1_huge).unwrap();
        f.seek(SeekFrom::Start(l1_rb0_off)).unwrap();
        f.write_all(&[0xffu8; 512]).unwrap();
    }
    patch_be_u32(&l1_huge, 36, 128_000);
    assert_invalid(&l1_huge);

    // 3. L2 table truncated mid-cluster (1 byte short of a full cluster) fails;
    // once the full cluster is present in the file, open succeeds.
    let l2_trunc = dir.path("l2-trunc.qcow2");
    fs::copy(&l1_base, &l2_trunc).unwrap();
    let l2_off = lbytes.len() as u64;
    patch_be_u64(&l2_trunc, l1_off, (1u64 << 63) | l2_off);
    set_rc1(&l2_trunc, l1_rb0_off, l2_off >> MIN_CLUSTER_BITS);
    set_file_len(&l2_trunc, l2_off + 511);
    assert_invalid(&l2_trunc);
    set_file_len(&l2_trunc, l2_off + 512);
    assert!(Qcow2File::open(&l2_trunc).is_ok());
    assert!(Qcow2File::open_rw(&l2_trunc).is_ok());
}
