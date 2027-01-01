#![cfg(not(target_os = "motor"))]

use moto_qcow2::{CreateOptions, MAX_REFCOUNT_ORDER, MIN_CLUSTER_BITS, Qcow2File};
use std::fs::{self, OpenOptions};
use std::io::{ErrorKind, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

struct TempDir(PathBuf);

impl TempDir {
    fn new(label: &str) -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let path = std::env::temp_dir().join(format!(
            "qcow2-qemu-interop-{label}-{}-{}",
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

/// Returns whether to skip the calling test because a QEMU tool is not installed:
/// running it fails with `NotFound`. Any other failure to run it fails the test.
fn qemu_missing() -> bool {
    for tool in ["qemu-img", "qemu-io"] {
        if let Err(err) = Command::new(tool).arg("--version").output() {
            assert_eq!(err.kind(), ErrorKind::NotFound, "cannot run {tool}: {err}");
            // Unlike `eprintln!`, this is not captured when the test passes. A
            // single write keeps the line whole among the other tests' output.
            let notice = format!("skipping QEMU interop test: {tool} is not installed\n");
            std::io::stderr().write_all(notice.as_bytes()).unwrap();
            return true;
        }
    }
    false
}

#[track_caller]
fn qemu_img(args: &[&str]) -> String {
    let out = Command::new("qemu-img").args(args).output().unwrap();
    assert!(
        out.status.success(),
        "qemu-img {args:?} failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
    String::from_utf8(out.stdout).unwrap()
}

/// Runs `commands` through QEMU's own qcow2 block driver.
#[track_caller]
fn qemu_io(path: &Path, commands: &[&str]) {
    let mut child = Command::new("qemu-io");
    child.args(["-f", "qcow2"]);
    for command in commands {
        child.args(["-c", command]);
    }
    let out = child.arg("--").arg(path).output().unwrap();
    assert!(
        out.status.success(),
        "qemu-io {commands:?} failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
}

#[track_caller]
fn qemu_check(path: &Path) {
    let stdout = qemu_img(&["check", "--", path.to_str().unwrap()]);
    assert!(
        stdout.contains("No errors were found on the image."),
        "unexpected qemu-img check output for {}:\n{stdout}",
        path.display()
    );
    assert!(
        !stdout.contains("leaked"),
        "leaked clusters reported for {}:\n{stdout}",
        path.display()
    );
}

fn convert_to_raw(qcow2: &Path, raw: &Path) -> Vec<u8> {
    qemu_img(&[
        "convert",
        "-f",
        "qcow2",
        "-O",
        "raw",
        "--",
        qcow2.to_str().unwrap(),
        raw.to_str().unwrap(),
    ]);
    fs::read(raw).unwrap()
}

fn pattern(seed: u64, len: usize) -> Vec<u8> {
    (0..len)
        .map(|i| ((seed.wrapping_mul(29).wrapping_add(i as u64 * 13)) % 251 + 1) as u8)
        .collect()
}

#[test]
fn created_written_zeroed_and_resized_images_pass_qemu_img_check() {
    if qemu_missing() {
        return;
    }
    let dir = TempDir::new("lifecycle");
    let img_path = dir.path("disk.qcow2");
    let raw_path = dir.path("check.raw");

    // Create non-cluster-aligned image, write across cluster boundaries, verify with qemu-img.
    let size1 = 2 * 1024 * 1024 + 1536;
    let mut expected = vec![0u8; size1 as usize];
    let p1 = pattern(1, 512);
    let p2 = pattern(2, 140_000);
    let p3 = pattern(3, 1536);

    {
        let mut img = Qcow2File::create(&img_path, size1).unwrap();
        img.write_at(0, &p1).unwrap();
        expected[..p1.len()].copy_from_slice(&p1);

        let off2 = 65536 - 1000;
        img.write_at(off2, &p2).unwrap();
        expected[off2 as usize..off2 as usize + p2.len()].copy_from_slice(&p2);

        let off3 = size1 - p3.len() as u64;
        img.write_at(off3, &p3).unwrap();
        expected[off3 as usize..].copy_from_slice(&p3);

        img.write_zeroes_at(65536, 65536).unwrap();
        expected[65536..131072].fill(0);
        img.flush().unwrap();
    }
    qemu_check(&img_path);
    assert_eq!(convert_to_raw(&img_path, &raw_path), expected);

    // Grow beyond 512 MiB (forces L1 expansion), then shrink back, checking at each step.
    let grown_size = 520 * 1024 * 1024 + 512;
    {
        let mut img = Qcow2File::open_rw(&img_path).unwrap();
        img.resize(grown_size).unwrap();
        img.write_at(grown_size - 512, &p1).unwrap();
        img.flush().unwrap();
    }
    qemu_check(&img_path);

    let shrunk_size = 100 * 1024 + 512;
    {
        let mut img = Qcow2File::open_rw(&img_path).unwrap();
        img.resize(shrunk_size).unwrap();
        img.flush().unwrap();
    }
    qemu_check(&img_path);
    expected.truncate(shrunk_size as usize);
    assert_eq!(convert_to_raw(&img_path, &raw_path), expected);

    // Shrink to 0 and regrow.
    {
        let mut img = Qcow2File::open_rw(&img_path).unwrap();
        img.resize(0).unwrap();
        img.flush().unwrap();
    }
    qemu_check(&img_path);

    {
        let mut img = Qcow2File::open_rw(&img_path).unwrap();
        img.resize(262_144).unwrap();
        img.write_at(131_072, &p1).unwrap();
        img.flush().unwrap();
    }
    qemu_check(&img_path);
    let mut after_regrow = vec![0u8; 262_144];
    after_regrow[131_072..131_072 + p1.len()].copy_from_slice(&p1);
    assert_eq!(convert_to_raw(&img_path, &raw_path), after_regrow);
}

#[test]
fn interop_across_v2_v3_cluster_sizes_and_refcount_bits() {
    if qemu_missing() {
        return;
    }
    let dir = TempDir::new("matrix");

    // Test QCOW2 v2 (compat=0.10) + v3 across all valid refcount_bits and varied cluster sizes.
    let cases = [
        ("v2", "compat=0.10,cluster_size=65536"),
        ("rb1", "compat=1.1,cluster_size=4096,refcount_bits=1"),
        ("rb2", "compat=1.1,cluster_size=4096,refcount_bits=2"),
        ("rb4", "compat=1.1,cluster_size=4096,refcount_bits=4"),
        ("rb8", "compat=1.1,cluster_size=4096,refcount_bits=8"),
        ("rb16", "compat=1.1,cluster_size=65536,refcount_bits=16"),
        ("rb32", "compat=1.1,cluster_size=4096,refcount_bits=32"),
        ("rb64", "compat=1.1,cluster_size=512,refcount_bits=64"),
    ];

    for (name, opts) in cases {
        let path = dir.path(&format!("{name}.qcow2"));
        let raw = dir.path(&format!("{name}.raw"));
        qemu_img(&[
            "create",
            "-f",
            "qcow2",
            "-o",
            opts,
            "--",
            path.to_str().unwrap(),
            "256K",
        ]);

        let p1 = pattern(21, 5000);
        let p2 = pattern(22, 3000);
        {
            let mut img = Qcow2File::open_rw(&path).unwrap();
            img.write_at(1024, &p1).unwrap();
            img.resize(1024 * 1024).unwrap();
            img.write_at(700 * 1024, &p2).unwrap();
            img.flush().unwrap();
        }
        qemu_check(&path);

        // Resize with qemu-img (both grow and shrink) and verify we still read cleanly.
        qemu_img(&["resize", "--", path.to_str().unwrap(), "1536K"]);
        {
            let mut img = Qcow2File::open_rw(&path).unwrap();
            assert_eq!(img.virtual_size(), 1536 * 1024);
            let mut got = vec![0u8; p2.len()];
            img.read_at(700 * 1024, &mut got).unwrap();
            assert_eq!(got, p2);
            img.write_at(1500 * 1024, &p1).unwrap();
            img.flush().unwrap();
        }
        qemu_check(&path);

        let raw_bytes = convert_to_raw(&path, &raw);
        assert_eq!(raw_bytes.len(), 1536 * 1024);
        assert_eq!(&raw_bytes[1024..1024 + p1.len()], p1.as_slice());
        assert_eq!(&raw_bytes[700 * 1024..700 * 1024 + p2.len()], p2.as_slice());
        assert_eq!(
            &raw_bytes[1500 * 1024..1500 * 1024 + p1.len()],
            p1.as_slice()
        );
    }
}

#[test]
fn tiny_cluster_refcount_table_and_l1_growth_passes_qemu_check() {
    if qemu_missing() {
        return;
    }
    let dir = TempDir::new("tiny-check");
    let path = dir.path("tiny-rc64.qcow2");
    let opts = CreateOptions {
        cluster_bits: MIN_CLUSTER_BITS,
        refcount_order: MAX_REFCOUNT_ORDER,
    };

    {
        let mut img = Qcow2File::create_with_options(&path, 4 * 1024 * 1024, opts).unwrap();
        for c in 0u64..4300 {
            let mut block = [0u8; 512];
            block[..8].copy_from_slice(&c.to_le_bytes());
            img.write_at(c * 512, &block).unwrap();
        }
        // Multi-cluster L1 table (> 64 clusters, exceeding rpb=64).
        img.resize(160 * 1024 * 1024).unwrap();
        img.write_at(160 * 1024 * 1024 - 512, &pattern(5, 512))
            .unwrap();
        img.flush().unwrap();
    }
    qemu_check(&path);

    // Shrink back down and verify zero leaked clusters.
    {
        let mut img = Qcow2File::open_rw(&path).unwrap();
        img.resize(1024 * 1024).unwrap();
        img.flush().unwrap();
    }
    qemu_check(&path);
}

#[test]
fn handles_qemu_zero_clusters_and_rejects_unsupported_qemu_features() {
    if qemu_missing() {
        return;
    }
    let dir = TempDir::new("features");
    let path = dir.path("prealloc-zero.qcow2");

    // Preallocated zero clusters (L2_ZERO_FLAG with non-zero host_offset and stale on-disk data).
    {
        let mut img = Qcow2File::create(&path, 2 * 65536).unwrap();
        img.write_at(0, &[0xdd; 65536]).unwrap();
        img.flush().unwrap();
    }
    // Locate cluster 0's L2 entry via the L1 table and set L2_ZERO_FLAG (bit 0) directly,
    // leaving stale 0xdd bytes on disk exactly as a QEMU/CHV preallocated zero cluster does.
    {
        let bytes = fs::read(&path).unwrap();
        let l1_off = u64::from_be_bytes(bytes[40..48].try_into().unwrap()) as usize;
        let l1_entry = u64::from_be_bytes(bytes[l1_off..l1_off + 8].try_into().unwrap());
        let l2_off = (l1_entry & 0x00ff_ffff_ffff_fe00) as usize;
        let l2_entry = u64::from_be_bytes(bytes[l2_off..l2_off + 8].try_into().unwrap());
        let mut f = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&path)
            .unwrap();
        f.seek(SeekFrom::Start(l2_off as u64)).unwrap();
        f.write_all(&(l2_entry | 1).to_be_bytes()).unwrap();
    }
    qemu_check(&path);

    // Must read as zeroes (ignoring stale 0xdd), and partial write must zero untouched bytes.
    // Also verify write_zeroes_at frees a preallocated zero cluster cleanly.
    let prealloc_free = dir.path("prealloc-zero-free.qcow2");
    fs::copy(&path, &prealloc_free).unwrap();
    {
        let mut img = Qcow2File::open_rw(&prealloc_free).unwrap();
        img.write_zeroes_at(0, 65536).unwrap();
        img.flush().unwrap();
    }
    qemu_check(&prealloc_free);
    {
        let mut img = Qcow2File::open_rw(&path).unwrap();
        let mut buf = vec![0xffu8; 65536];
        img.read_at(0, &mut buf).unwrap();
        assert!(buf.iter().all(|&b| b == 0));

        img.write_at(100, b"hi").unwrap();
        img.flush().unwrap();
    }
    qemu_check(&path);
    let raw = convert_to_raw(&path, &dir.path("prealloc-zero.raw"));
    assert!(raw[..100].iter().all(|&b| b == 0));
    assert_eq!(&raw[100..102], b"hi");
    assert!(raw[102..].iter().all(|&b| b == 0));

    // Compressed clusters -> Unsupported on read.
    let compressed = dir.path("compressed.qcow2");
    qemu_img(&[
        "convert",
        "-c",
        "-f",
        "qcow2",
        "-O",
        "qcow2",
        "--",
        path.to_str().unwrap(),
        compressed.to_str().unwrap(),
    ]);
    let mut comp = Qcow2File::open(&compressed).unwrap();
    assert_eq!(
        comp.read_at(0, &mut [0u8; 512]).unwrap_err().kind(),
        ErrorKind::Unsupported
    );

    // Backing-file overlay -> Unsupported on open.
    let overlay = dir.path("overlay.qcow2");
    qemu_img(&[
        "create",
        "-f",
        "qcow2",
        "-F",
        "qcow2",
        "-b",
        path.to_str().unwrap(),
        "--",
        overlay.to_str().unwrap(),
    ]);
    assert_eq!(
        Qcow2File::open(&overlay).err().unwrap().kind(),
        ErrorKind::Unsupported
    );

    // Extended L2 -> Unsupported on open.
    let extl2 = dir.path("extl2.qcow2");
    qemu_img(&[
        "create",
        "-f",
        "qcow2",
        "-o",
        "extended_l2=on",
        "--",
        extl2.to_str().unwrap(),
        "1M",
    ]);
    assert_eq!(
        Qcow2File::open(&extl2).err().unwrap().kind(),
        ErrorKind::Unsupported
    );

    // Internal snapshot: readable read-only, rejected read-write.
    let snap = dir.path("snap.qcow2");
    fs::copy(&path, &snap).unwrap();
    qemu_img(&["snapshot", "-c", "s1", "--", snap.to_str().unwrap()]);
    let mut ro = Qcow2File::open(&snap).unwrap();
    let mut hi = [0u8; 2];
    ro.read_at(100, &mut hi).unwrap();
    assert_eq!(&hi, b"hi");
    assert_eq!(
        Qcow2File::open_rw(&snap).err().unwrap().kind(),
        ErrorKind::Unsupported
    );
}

#[test]
fn reads_and_modifies_copy_of_shipped_motor_os_image_if_present() {
    if qemu_missing() {
        return;
    }
    let shipped =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../vm_images/release/motor-os.qcow2");
    if !shipped.is_file() {
        return;
    }

    // Read-only inspection of the real 32 GiB Motor OS image.
    let mut ro = Qcow2File::open(&shipped).unwrap();
    let mut mbr = [0u8; 512];
    ro.read_at(0, &mut mbr).unwrap();
    assert_eq!(&mbr[510..512], &[0x55, 0xaa]);
    assert_eq!(ro.next_allocated_offset(0).unwrap(), Some(0));
    drop(ro);

    // Mutate a copy in-place and confirm qemu-img check is completely clean.
    let dir = TempDir::new("motor-os-copy");
    let copy = dir.path("motor-os-copy.qcow2");
    fs::copy(&shipped, &copy).unwrap();
    {
        let mut rw = Qcow2File::open_rw(&copy).unwrap();
        let size = rw.virtual_size();
        rw.write_at(size - 512, &[0x42; 512]).unwrap();
        rw.flush().unwrap();
    }
    qemu_check(&copy);
}

#[test]
fn qemu_io_block_driver_mutations_round_trip_cleanly() {
    if qemu_missing() {
        return;
    }
    let dir = TempDir::new("qemu-io");
    let path = dir.path("qemu-io.qcow2");
    let raw = dir.path("qemu-io.raw");

    {
        let mut img = Qcow2File::create(&path, 4 * 1024 * 1024).unwrap();
        img.write_at(0, &[0x11; 65536]).unwrap();
        img.flush().unwrap();
    }

    // Mutate our image using QEMU's actual qcow2 block driver: write data,
    // write explicit zero clusters (both keeping and unmapping allocation), and discard.
    qemu_io(
        &path,
        &[
            "write -P 0x22 65536 131072",
            "write -P 0x33 262144 65536",
            "write -z 65536 65536",
            "write -z -u 262144 65536",
            "discard 0 65536",
            "write -P 0x44 524288 4096",
            "flush",
        ],
    );
    qemu_check(&path);

    // Open with our library, verify every region QEMU wrote/zeroed/discarded,
    // then mutate on top of QEMU's zero clusters and re-check with qemu-img.
    {
        let mut img = Qcow2File::open_rw(&path).unwrap();
        let mut buf = vec![0xffu8; 65536];

        // Cluster 0 (discarded by qemu-io) -> reads as zero.
        img.read_at(0, &mut buf).unwrap();
        assert!(buf.iter().all(|&b| b == 0));

        // Cluster 1 (explicit zero cluster written by qemu-io) -> reads as zero.
        img.read_at(65536, &mut buf).unwrap();
        assert!(buf.iter().all(|&b| b == 0));

        // Cluster 2 (0x22 written by qemu-io).
        img.read_at(131072, &mut buf).unwrap();
        assert!(buf.iter().all(|&b| b == 0x22));

        // Cluster 4 (unmapped zero cluster written by qemu-io) -> reads as zero.
        img.read_at(262144, &mut buf).unwrap();
        assert!(buf.iter().all(|&b| b == 0));

        // Cluster 8 prefix (0x44 written by qemu-io).
        let mut small = [0u8; 4096];
        img.read_at(524288, &mut small).unwrap();
        assert!(small.iter().all(|&b| b == 0x44));

        // Partially overwrite QEMU's explicit zero cluster and grow the image.
        img.write_at(65536 + 512, &[0x55; 1024]).unwrap();
        img.resize(6 * 1024 * 1024).unwrap();
        img.write_at(5 * 1024 * 1024, &[0x66; 4096]).unwrap();
        img.flush().unwrap();
    }
    qemu_check(&path);

    let raw_bytes = convert_to_raw(&path, &raw);
    assert_eq!(raw_bytes.len(), 6 * 1024 * 1024);
    assert!(raw_bytes[..65536 + 512].iter().all(|&b| b == 0));
    assert!(
        raw_bytes[65536 + 512..65536 + 1536]
            .iter()
            .all(|&b| b == 0x55)
    );
    assert!(raw_bytes[65536 + 1536..131072].iter().all(|&b| b == 0));
    assert!(raw_bytes[131072..196608].iter().all(|&b| b == 0x22));
    assert!(raw_bytes[524288..524288 + 4096].iter().all(|&b| b == 0x44));
    assert!(
        raw_bytes[5 * 1024 * 1024..5 * 1024 * 1024 + 4096]
            .iter()
            .all(|&b| b == 0x66)
    );
}

#[test]
fn qemu_shrunk_overallocated_l1_passes_qemu_check() {
    if qemu_missing() {
        return;
    }
    let dir = TempDir::new("overalloc-l1");
    let path = dir.path("shrink-by-qemu.qcow2");

    // Create a 2 GiB image (4 L1 entries), shrink with qemu-img (leaving L1 over-allocated),
    // then mutate, grow, and shrink with our library.
    qemu_img(&["create", "-f", "qcow2", "--", path.to_str().unwrap(), "2G"]);
    qemu_img(&["resize", "--shrink", "--", path.to_str().unwrap(), "1M"]);
    {
        let mut img = Qcow2File::open_rw(&path).unwrap();
        img.write_at(0, &pattern(77, 8192)).unwrap();
        img.resize(2 * 1024 * 1024).unwrap();
        img.resize(512 * 1024).unwrap();
        img.flush().unwrap();
    }
    qemu_check(&path);
}

#[test]
fn shrink_releases_refcount_blocks_around_table_holes_left_by_qemu() {
    if qemu_missing() {
        return;
    }
    let dir = TempDir::new("rt-holes");
    let path = dir.path("holes.qcow2");
    let kib = 1024u64;
    let mib = 1024 * kib;
    // 512 B clusters + 64-bit refcounts: one refblock covers 64 clusters, and a
    // single refcount-table cluster covers 4,096 clusters (2 MiB) without moving.
    let opts = CreateOptions {
        cluster_bits: MIN_CLUSTER_BITS,
        refcount_order: MAX_REFCOUNT_ORDER,
    };
    let fill = pattern(31, (1520 * kib) as usize);
    let fresh_host = {
        let mut img = Qcow2File::create_with_options(&path, 2 * mib, opts).unwrap();
        let fresh = fs::metadata(&path).unwrap().len();
        // Touch every L1 entry (32 KiB stride) first so all L2 tables pack near
        // the front and data refblocks in the middle can empty completely on discard.
        for l1_idx in 0..64u64 {
            img.write_at(l1_idx * 32 * kib, &[1u8; 512]).unwrap();
        }
        img.write_at(0, &fill).unwrap();
        img.flush().unwrap();
        fresh
    };

    // QEMU discards the middle and shrinks the tail, freeing the refcount blocks it
    // emptied: the refcount table now has holes below ranges that are still in use.
    qemu_io(&path, &["discard 262144 1048576"]);
    qemu_img(&["resize", "--shrink", "--", path.to_str().unwrap(), "1520K"]);
    qemu_check(&path);

    // Refilling the hole needs refcount blocks for those ranges again. They land past
    // the used tail across a 64-cluster refblock boundary, so a self-tracking block
    // ends up tracking a non-self hole block at a lower cluster offset.
    let refill = pattern(32, mib as usize);
    {
        let mut img = Qcow2File::open_rw(&path).unwrap();
        img.write_at(256 * kib, &refill).unwrap();
        img.flush().unwrap();
    }
    qemu_check(&path);

    // Confirm from the on-disk refcount table that the refill actually placed a
    // non-self hole refblock below a self-tracking refblock in the same range.
    {
        let raw_img = fs::read(&path).unwrap();
        let rt_off = u64::from_be_bytes(raw_img[48..56].try_into().unwrap()) as usize;
        let rt_clusters = u32::from_be_bytes(raw_img[56..60].try_into().unwrap()) as usize;
        let table: Vec<u64> = raw_img[rt_off..rt_off + rt_clusters * 512]
            .as_chunks::<8>()
            .0
            .iter()
            .map(|&c| u64::from_be_bytes(c) >> MIN_CLUSTER_BITS)
            .collect();
        let has_pinned_pair = table.iter().enumerate().any(|(rt_idx, &c_hole)| {
            if c_hole == 0 {
                return false;
            }
            let tracker = (c_hole / 64) as usize;
            let c_tracker = table.get(tracker).copied().unwrap_or(0);
            tracker != rt_idx && c_tracker / 64 == tracker as u64 && c_tracker > c_hole
        });
        assert!(
            has_pinned_pair,
            "expected a non-self refblock below its self-tracking tracker"
        );
    }

    let raw = convert_to_raw(&path, &dir.path("holes.raw"));
    assert_eq!(&raw[..(256 * kib) as usize], &fill[..(256 * kib) as usize]);
    assert_eq!(
        &raw[(256 * kib) as usize..(1280 * kib) as usize],
        refill.as_slice()
    );
    assert_eq!(
        &raw[(1280 * kib) as usize..],
        &fill[(1280 * kib) as usize..]
    );

    // Discarding everything and shrinking must release all emptied refblocks of
    // both kinds, bringing the host file back down near fresh size.
    {
        let mut img = Qcow2File::open_rw(&path).unwrap();
        img.write_zeroes_at(0, 1520 * kib).unwrap();
        img.resize(16 * kib).unwrap();
        img.flush().unwrap();
    }
    qemu_check(&path);
    let shrunk_host = fs::metadata(&path).unwrap().len();
    assert!(
        shrunk_host <= 2 * fresh_host && shrunk_host < 32 * kib,
        "shrunk host still pinned: shrunk={shrunk_host}, fresh={fresh_host}"
    );
}

#[test]
fn failed_write_zeroes_on_mixed_compressed_and_bitmap_autoclear_preserve_qemu_integrity() {
    if qemu_missing() {
        return;
    }
    let dir = TempDir::new("mixed-and-bitmaps");

    // 1. Mixed uncompressed + compressed image: failed write_zeroes_at must not
    // destroy earlier clusters or leak refcounts on Drop.
    let src = dir.path("src.qcow2");
    {
        let mut img = Qcow2File::create(&src, 2 * 65536).unwrap();
        img.write_at(65536, &[0x55; 65536]).unwrap();
        img.flush().unwrap();
    }
    let mixed = dir.path("mixed.qcow2");
    qemu_img(&[
        "convert",
        "-c",
        "-f",
        "qcow2",
        "-O",
        "qcow2",
        "--",
        src.to_str().unwrap(),
        mixed.to_str().unwrap(),
    ]);
    {
        let mut img = Qcow2File::open_rw(&mixed).unwrap();
        img.write_at(0, b"keep-me").unwrap();
        img.flush().unwrap();
    }
    qemu_check(&mixed);
    {
        let mut img = Qcow2File::open_rw(&mixed).unwrap();
        assert_eq!(
            img.write_zeroes_at(0, 2 * 65536).unwrap_err().kind(),
            ErrorKind::Unsupported
        );
    }
    qemu_check(&mixed);
    {
        let mut ro = Qcow2File::open(&mixed).unwrap();
        let mut got = [0u8; 7];
        ro.read_at(0, &mut got).unwrap();
        assert_eq!(&got, b"keep-me");
    }

    // 2. Persistent QEMU bitmap (autoclear bit 0 + 0x23852875 header extension):
    // open_rw without writes leaves the bitmap consistent; writing clears only
    // autoclear_features while keeping header extensions intact so qemu-img can
    // still inspect and remove the stale bitmap without orphaned cluster leaks.
    let bm = dir.path("bitmap.qcow2");
    qemu_img(&["create", "-f", "qcow2", "--", bm.to_str().unwrap(), "1M"]);
    qemu_img(&["bitmap", "--add", "--", bm.to_str().unwrap(), "bm0"]);
    {
        let mut rw_read_only = Qcow2File::open_rw(&bm).unwrap();
        let mut buf = [0u8; 16];
        rw_read_only.read_at(0, &mut buf).unwrap();
    }
    qemu_check(&bm);
    assert_ne!(&fs::read(&bm).unwrap()[88..96], &[0u8; 8]);

    {
        let mut rw = Qcow2File::open_rw(&bm).unwrap();
        rw.write_at(0, b"updated").unwrap();
        rw.flush().unwrap();
    }
    assert_eq!(&fs::read(&bm).unwrap()[88..96], &[0u8; 8]);
    // Feature Name Table extension (0x6803f857 at header_length = 112) must remain intact,
    // and QEMU must recognize the cleared bitmap autoclear bit and repair cleanly via check -r.
    assert_eq!(
        &fs::read(&bm).unwrap()[112..116],
        &0x6803_f857u32.to_be_bytes()
    );
    let repair = Command::new("qemu-img")
        .args(["check", "-r", "all", "--", bm.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(repair.status.success());
    assert!(
        String::from_utf8_lossy(&repair.stderr)
            .contains("a program lacking bitmap support modified this file"),
        "expected QEMU bitmap autoclear diagnostic, got: {}",
        String::from_utf8_lossy(&repair.stderr)
    );
    qemu_check(&bm);
    assert_eq!(
        &fs::read(&bm).unwrap()[112..116],
        &0x6803_f857u32.to_be_bytes()
    );
}
