#[allow(dead_code)]
mod set_support;

use set_support::{Fixture, BASE, CERT};
use std::fs::{self, OpenOptions};
use std::io::{self, Seek, SeekFrom, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};

const IMAGER: &str = env!("CARGO_BIN_EXE_imager");

fn run(args: &[&str]) -> Output {
    Command::new(IMAGER).args(args).output().unwrap()
}

#[track_caller]
fn ok(args: &[&str]) -> String {
    let output = run(args);
    assert!(
        output.status.success(),
        "imager {args:?} failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout).unwrap()
}

#[track_caller]
fn fail(args: &[&str]) {
    let output = run(args);
    assert!(
        !output.status.success(),
        "imager {args:?} unexpectedly succeeded"
    );
}

struct TempDir(PathBuf);

impl TempDir {
    fn new(label: &str) -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let path = std::env::temp_dir().join(format!(
            "imager-edit-{label}-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&path).unwrap();
        Self(path)
    }

    fn path(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::set_permissions(&self.0, fs::Permissions::from_mode(0o700));
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn mkfs_mkdir_put_and_chmod_work_on_raw_and_qcow2() {
    let dir = TempDir::new("ops");

    // Sparse raw and qcow2 bare images; mkfs never replaces an existing file.
    let raw = dir.path("sparse.img");
    let raw_s = raw.to_str().unwrap();
    ok(&["mkfs", "--size", "64M", raw_s]);
    assert_eq!(fs::metadata(&raw).unwrap().len(), 64 << 20);
    assert!(fs::metadata(&raw).unwrap().blocks() * 512 < 4 << 20);
    fail(&["mkfs", "--size", "1M", raw_s]);
    ok(&["mkdir", raw_s, "/user"]);
    assert_eq!(fs::metadata(&raw).unwrap().len(), 64 << 20);
    assert!(fs::metadata(&raw).unwrap().blocks() * 512 < 4 << 20);

    let qcow2 = dir.path("data.qcow2");
    let img = qcow2.to_str().unwrap();
    ok(&["mkfs", "--mode", "rwxr-xr-x", "--size", "1M", img]);
    assert_eq!(&fs::read(&qcow2).unwrap()[..4], b"QFI\xfb");

    // mkdir and put apply policy defaults, scripts vs regular files, and explicit modes.
    ok(&["mkdir", img, "/user"]);
    ok(&["mkdir", "--mode", "rwx------", img, "/user/private"]);
    let source = dir.path("src");
    let src = source.to_str().unwrap();
    fs::write(&source, b"hello").unwrap();
    ok(&["put", img, src, "/user/data"]);

    let script = dir.path("run.sh");
    fs::write(&script, b"#!/user/bin/rush\n").unwrap();
    fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).unwrap();
    ok(&["put", img, script.to_str().unwrap(), "/user/run.sh"]);

    assert_eq!(
        ok(&["ls", "-i", img, "/user"]),
        "drwx------    private\n-rw-rw-r--  5 data\n-rwxrwxr-x 17 run.sh\n"
    );

    // Replacing a file updates contents and mode; regular files cannot gain execute.
    fs::write(&source, b"updated").unwrap();
    ok(&["put", "--mode", "rw-------", img, src, "/user/data"]);
    fail(&["put", "--mode", "rwxr-xr-x", img, src, "/user/bad"]);
    let got = dir.path("got");
    ok(&["get", "-i", img, "/user/data", got.to_str().unwrap()]);
    assert_eq!(fs::read(&got).unwrap(), b"updated");
    assert_eq!(
        ok(&["ls", "-i", img, "/user/data"]),
        "-rw------- 7 /user/data\n"
    );

    // Offline edits refuse None-write under /system and /user, but allow it under /none.
    ok(&["mkdir", img, "/system"]);
    let before = fs::read(&qcow2).unwrap();
    for tree in ["/system", "/user"] {
        fail(&["mkdir", "--mode", "rwxrwxrwx", img, &format!("{tree}/new")]);
        fail(&[
            "put",
            "--mode",
            "rw-rw-rw-",
            img,
            src,
            &format!("{tree}/new"),
        ]);
        fail(&["chmod", "rwxrwxrwx", img, tree]);
    }
    assert_eq!(fs::read(&qcow2).unwrap(), before);
    ok(&["mkdir", "--mode", "rwxrwxrwx", img, "/none"]);
    ok(&["put", "--mode", "rw-rw-rw-", img, src, "/none/data"]);

    // chmod works on MBR raw and qcow2 images and preserves qcow2 on error.
    for is_qcow2 in [false, true] {
        let fixture = Fixture::new(is_qcow2, BASE);
        let fimg = fixture.image.to_str().unwrap();
        ok(&["chmod", "r-xr--r--", fimg, CERT]);
        assert_eq!(
            ok(&["ls", "-i", fimg, CERT]),
            "-r-xr--r-- 15 /system/cfg/ssl/ssl-cert.pem\n"
        );
        let unchanged = fs::read(&fixture.image).unwrap();
        fail(&["chmod", "r-xr--r--", fimg, "/missing"]);
        assert_eq!(fs::read(&fixture.image).unwrap(), unchanged);

        // chmod refuses symlinks without modifying the target or clobbering the link.
        let link = fixture.root.join("alias.img");
        std::os::unix::fs::symlink(&fixture.image, &link).unwrap();
        fail(&["chmod", "r--r--r--", link.to_str().unwrap(), CERT]);
        assert!(fs::symlink_metadata(&link)
            .unwrap()
            .file_type()
            .is_symlink());
        assert_eq!(fs::read(&fixture.image).unwrap(), unchanged);
        fixture.no_temporaries();
    }
}

/// Takes the shared lock on one byte that QEMU holds while it writes to a disk.
fn lock_like_qemu(image: &Path) -> fs::File {
    let file = fs::File::open(image).unwrap();
    let mut lock: libc::flock = unsafe { std::mem::zeroed() };
    lock.l_type = libc::F_RDLCK as _;
    lock.l_start = 101;
    lock.l_len = 1;
    let result = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_OFD_SETLK, &lock) };
    assert_eq!(result, 0, "{}", io::Error::last_os_error());
    file
}

/// Takes an exclusive `flock`, as flock(1) or another `imager` does.
fn lock_with_flock(image: &Path) -> fs::File {
    let file = fs::File::open(image).unwrap();
    file.try_lock().unwrap();
    file
}

#[test]
fn edits_refuse_an_image_in_use_by_a_vm() {
    for is_qcow2 in [false, true] {
        let fixture = Fixture::new(is_qcow2, BASE);
        let image = fixture.image.to_str().unwrap();
        let source = fixture.root.join("source");
        fs::write(&source, b"data").unwrap();
        let resized_out = fixture
            .root
            .join(if is_qcow2 { "out.qcow2" } else { "out.raw" });
        let resized_out_s = resized_out.to_str().unwrap();
        let edits: [&[&str]; 5] = [
            &["mkdir", image, "/user/new"],
            &["put", image, source.to_str().unwrap(), "/user/file"],
            &["chmod", "r-xr--r--", image, CERT],
            &["set", "--ssh-password", "offline-pass", "-i", image],
            &["resize", "-i", image, "-o", resized_out_s, "--size", "2M"],
        ];

        let before = fs::read(&fixture.image).unwrap();
        let inode = fs::metadata(&fixture.image).unwrap().ino();
        for locker in [lock_like_qemu, lock_with_flock] {
            let _vm = locker(&fixture.image);
            for args in edits {
                let output = run(args);
                let stderr = String::from_utf8_lossy(&output.stderr);
                assert!(!output.status.success(), "imager {args:?} succeeded");
                assert!(stderr.contains("in use"), "imager {args:?}: {stderr}");
            }
            assert!(!resized_out.exists());
            assert_eq!(fs::read(&fixture.image).unwrap(), before);
            assert_eq!(fs::metadata(&fixture.image).unwrap().ino(), inode);
            fixture.no_temporaries();
        }

        // resize also refuses to overwrite an existing output that is locked.
        fs::write(&resized_out, b"existing").unwrap();
        for locker in [lock_like_qemu, lock_with_flock] {
            let _out_vm = locker(&resized_out);
            let args = ["resize", "-i", image, "-o", resized_out_s, "--size", "2M"];
            let output = run(&args);
            let stderr = String::from_utf8_lossy(&output.stderr);
            assert!(!output.status.success(), "imager {args:?} succeeded");
            assert!(stderr.contains("in use"), "imager {args:?}: {stderr}");
            assert_eq!(fs::read(&resized_out).unwrap(), b"existing");
            fixture.no_temporaries();
        }
    }
}

#[test]
fn staged_edit_validates_image_before_creating_temporary() {
    let dir = TempDir::new("fail-fast");
    let raw = dir.path("bad.img");
    fs::write(&raw, [0_u8; 4096]).unwrap();
    let qcow2 = dir.path("bad.qcow2");
    moto_qcow2::Qcow2File::create(&qcow2, 1 << 20).unwrap();

    fs::set_permissions(&dir.0, fs::Permissions::from_mode(0o555)).unwrap();
    for image in [&raw, &qcow2] {
        let output = run(&["mkdir", image.to_str().unwrap(), "/user/new"]);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(!output.status.success(), "{image:?} unexpectedly succeeded");
        assert!(
            stderr.contains("failed to read MBR"),
            "{image:?}: expected MBR error before staging, got: {stderr}"
        );
    }
}

#[test]
fn raw_fixture_operations_reject_qcow2_without_writing() {
    let dir = TempDir::new("fixture-format");
    let image = dir.path("disk.img");
    ok(&[
        "mkfs",
        "--size",
        "1M",
        dir.path("disk.qcow2").to_str().unwrap(),
    ]);
    fs::rename(dir.path("disk.qcow2"), &image).unwrap();
    let before = fs::read(&image).unwrap();
    let path = image.to_str().unwrap();
    let out = dir.path("out");
    for args in [
        &["block-mount-fixture", "dirty", path][..],
        &["block-mount-fixture", "corrupt", path, "magic"],
        &["block-mount-fixture", "corrupt", path, "short"],
        &["block-mount-fixture", "create", path, out.to_str().unwrap()],
    ] {
        let result = run(args);
        let stderr = String::from_utf8_lossy(&result.stderr);
        assert_eq!(result.status.code(), Some(1), "{args:?}: {stderr}");
        assert!(stderr.contains("raw image"), "{args:?}: {stderr}");
        assert_eq!(fs::read(&image).unwrap(), before);
    }
    assert!(!out.exists());
}

#[test]
fn block_mount_fixture_builds_configures_and_dirties_images() {
    let dir = TempDir::new("fixture");
    let partition = dir.path("root.raw");
    ok(&["mkfs", "--size", "64M", partition.to_str().unwrap()]);
    ok(&["mkdir", partition.to_str().unwrap(), "/user"]);
    ok(&["mkdir", partition.to_str().unwrap(), "/system"]);
    ok(&["mkdir", partition.to_str().unwrap(), "/system/cfg"]);
    let empty_cfg = dir.path("empty.toml");
    fs::write(&empty_cfg, b"").unwrap();
    ok(&[
        "put",
        partition.to_str().unwrap(),
        empty_cfg.to_str().unwrap(),
        "/system/cfg/sys-fs.toml",
    ]);

    let source = dir.path("source.img");
    let part_len = fs::metadata(&partition).unwrap().len();
    let mut disk = OpenOptions::new()
        .create_new(true)
        .read(true)
        .write(true)
        .open(&source)
        .unwrap();
    disk.set_len(512 + part_len).unwrap();
    let mut table = mbrman::MBR::new_from(&mut disk, 512, [1, 2, 3, 4]).unwrap();
    table[3] = mbrman::MBRPartitionEntry {
        boot: mbrman::BOOT_INACTIVE,
        first_chs: mbrman::CHS::empty(),
        sys: motor_fs::PARTITION_ID,
        last_chs: mbrman::CHS::empty(),
        starting_lba: 1,
        sectors: (part_len / 512) as u32,
    };
    table.write_into(&mut disk).unwrap();
    disk.seek(SeekFrom::Start(512)).unwrap();
    io_copy(&partition, &mut disk);
    drop(disk);

    let out = dir.path("out");
    ok(&[
        "block-mount-fixture",
        "create",
        source.to_str().unwrap(),
        out.to_str().unwrap(),
    ]);
    let root_img = out.join("root.img");
    let new_cfg = dir.path("sys-fs.toml");
    fs::write(
        &new_cfg,
        b"[[mount]]\npath='/user/data'\ntype='motor-fs'\ndevice=0\npartition=4\n",
    )
    .unwrap();
    ok(&[
        "block-mount-fixture",
        "config",
        root_img.to_str().unwrap(),
        new_cfg.to_str().unwrap(),
    ]);

    let bare_root = out.join("bare-root.img");
    ok(&[
        "block-mount-fixture",
        "extract-root",
        root_img.to_str().unwrap(),
        bare_root.to_str().unwrap(),
    ]);
    let got_cfg = dir.path("got.toml");
    ok(&[
        "get",
        "-i",
        bare_root.to_str().unwrap(),
        "/system/cfg/sys-fs.toml",
        got_cfg.to_str().unwrap(),
    ]);
    assert_eq!(fs::read(&got_cfg).unwrap(), fs::read(&new_cfg).unwrap());

    // `dirty` leaves an unapplied journal that `check-recovery` rejects until replayed.
    let bare = out.join("bare.img");
    ok(&["block-mount-fixture", "dirty", bare.to_str().unwrap()]);
    fail(&[
        "block-mount-fixture",
        "check-recovery",
        bare.to_str().unwrap(),
    ]);
    // Reading via `ls` does not mutate the disk; `chmod` replays and commits it.
    assert!(ok(&["ls", "-i", bare.to_str().unwrap(), "/"]).contains("recovery-probe"));
    fail(&[
        "block-mount-fixture",
        "check-recovery",
        bare.to_str().unwrap(),
    ]);
    ok(&["chmod", "rwxrwxr-x", bare.to_str().unwrap(), "/"]);
    ok(&[
        "block-mount-fixture",
        "check-recovery",
        bare.to_str().unwrap(),
    ]);
}

fn io_copy(src: &Path, dst: &mut fs::File) {
    let mut input = fs::File::open(src).unwrap();
    std::io::copy(&mut input, dst).unwrap();
    dst.flush().unwrap();
}
