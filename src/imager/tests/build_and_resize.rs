#[allow(dead_code)]
mod set_support;

use moto_sdk::async_fs::{
    AccessPermissions, EntryKind, FileSystem, Role, RolePermissions, BLOCK_SIZE,
};
use set_support::{resolve, Fixture, BASE, OFFSET};
use std::fs;
use std::io;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};

const IMAGER: &str = env!("CARGO_BIN_EXE_imager");
const TEST_CERT: &str =
    include_str!("../../../img_files/motor-os-base/system/cfg/ssl/ssl-cert.pem");

fn run(args: &[&str]) -> Output {
    // The executable is a regular file, so even short-lived TMPDIR scratch files fail.
    Command::new(IMAGER)
        .args(args)
        .env("PATH", "")
        .env("TMPDIR", IMAGER)
        .env_remove("MOTOR_ASSEMBLY_IMAGE_ROOT")
        .output()
        .unwrap()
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
fn fail(args: &[&str]) -> String {
    let output = run(args);
    assert!(
        !output.status.success(),
        "imager {args:?} unexpectedly succeeded"
    );
    String::from_utf8_lossy(&output.stderr).into_owned()
}

struct TempDir(PathBuf);

impl TempDir {
    fn new(label: &str) -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let path = std::env::temp_dir().join(format!(
            "imager-build-resize-{label}-{}-{}",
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
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn build_image_applies_overlays_sources_ca_bundle_and_policy() {
    let dir = TempDir::new("build");
    let repo = dir.path("repo");
    let bin = repo.join("build/bin/release");
    let vm_out = repo.join("vm_images/release");
    fs::create_dir_all(&bin).unwrap();
    fs::create_dir_all(&vm_out).unwrap();

    // Minimal boot artifacts and a mock ELF executable input.
    let mut mbr = [0_u8; 512];
    mbr[510..].copy_from_slice(&[0x55, 0xaa]);
    fs::write(bin.join("mbr.bin"), mbr).unwrap();
    for name in ["boot.bin", "kloader", "kloader.bin", "kernel", "sys-io"] {
        fs::write(bin.join(name), [0x11; 64]).unwrap();
    }
    let mut elf = [0_u8; 64];
    elf[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
    elf[16..18].copy_from_slice(&3_u16.to_le_bytes());
    let tool = bin.join("tool");
    fs::write(&tool, elf).unwrap();
    fs::set_permissions(&tool, fs::Permissions::from_mode(0o755)).unwrap();

    // Static overlays (second wins), source dir (excludes .git/target), and CA bundle.
    fs::create_dir_all(repo.join("static1/user/cfg")).unwrap();
    fs::create_dir_all(repo.join("static2/user/cfg")).unwrap();
    fs::create_dir_all(repo.join("static2/user/bin")).unwrap();
    fs::write(repo.join("static1/user/cfg/profile"), "first\n").unwrap();
    fs::write(repo.join("static2/user/cfg/profile"), "second\n").unwrap();
    let script = repo.join("static2/user/bin/sh");
    fs::write(&script, "#!/user/bin/rush\n").unwrap();
    fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).unwrap();

    fs::create_dir_all(repo.join("src_tree/target")).unwrap();
    fs::create_dir_all(repo.join("src_tree/.git")).unwrap();
    fs::write(repo.join("src_tree/main.rs"), "fn main() {}\n").unwrap();
    fs::write(repo.join("src_tree/target/out"), "skip\n").unwrap();
    fs::write(repo.join("src_tree/.git/HEAD"), "skip\n").unwrap();

    fs::write(repo.join("ca.pem"), TEST_CERT).unwrap();

    let policy = repo.join("permissions.yaml");
    fs::write(
        &policy,
        r#"default:
  directory: "rwxr-xr-x"
  file: "rw-r--r--"
  script: "rwxr-xr-x"
  elf: "r-xr-xr-x"
trees:
  - path: "/user"
    directory: "rwxrwxr-x"
    file: "rw-rw-r--"
    script: "rwxrwxr-x"
    elf: "r-xr-xr-x"
  - path: "/none"
    directory: "rwxrwxrwx"
    file: "rw-rw-rw-"
    script: "rwxrwxrwx"
    elf: "r-xr-xr-x"
entries: []
"#,
    )
    .unwrap();

    let config = repo.join("image.yaml");
    let base_yaml = r#"permission_policy: "permissions.yaml"
input_files:
  - "/user/bin/tool"
directories:
  - "/system/cfg/ssl"
  - "/none/dev"
static_dirs:
  - "static1"
  - "static2"
source_dirs:
  - source: "src_tree"
    destination: "/none/dev/app"
ca_bundle: "ca.pem"
filesystem: "motor-fs"
data_partition_size_mb: 2
raw_data_partition_size_mb: 1
img_name: "test.qcow2"
image_format: "qcow2"
"#;
    fs::write(&config, base_yaml).unwrap();

    // Build qcow2 and raw-output variants and inspect them through `ls` and `get`.
    ok(&[repo.to_str().unwrap(), "release", config.to_str().unwrap()]);
    let qcow2 = vm_out.join("test.qcow2");
    assert_eq!(&fs::read(&qcow2).unwrap()[..4], b"QFI\xfb");
    assert!(!repo.join("build/vm_images/release/disk.raw").exists());
    assert_eq!(
        ok(&["ls", "-i", qcow2.to_str().unwrap(), "/user/bin"]),
        "-rwxrwxr-x 17 sh\n-r-xr-xr-x 64 tool\n"
    );
    assert_eq!(
        ok(&["ls", "-i", qcow2.to_str().unwrap(), "/none/dev/app"]),
        "-rw-rw-rw- 13 main.rs\n"
    );
    let profile = dir.path("profile");
    ok(&[
        "get",
        "-i",
        qcow2.to_str().unwrap(),
        "/user/cfg/profile",
        profile.to_str().unwrap(),
    ]);
    assert_eq!(fs::read_to_string(&profile).unwrap(), "second\n");
    let ca = dir.path("ca");
    ok(&[
        "get",
        "-i",
        qcow2.to_str().unwrap(),
        "/system/cfg/ssl/ca-certificates.crt",
        ca.to_str().unwrap(),
    ]);
    assert_eq!(fs::read_to_string(&ca).unwrap(), TEST_CERT);

    ok(&[
        repo.to_str().unwrap(),
        "release",
        config.to_str().unwrap(),
        "--raw-output",
        "test.img",
    ]);
    let raw = vm_out.join("test.img");
    assert!(fs::metadata(&raw).unwrap().blocks() * 512 < 1 << 20);

    // Reject a CA bundle containing non-certificate blocks and an invalid raw output name.
    fs::write(
        repo.join("bad-ca.pem"),
        format!("{TEST_CERT}-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n"),
    )
    .unwrap();
    let bad_cfg = repo.join("bad.yaml");
    fs::write(&bad_cfg, base_yaml.replace("ca.pem", "bad-ca.pem")).unwrap();
    fail(&[repo.to_str().unwrap(), "release", bad_cfg.to_str().unwrap()]);
    fail(&[
        repo.to_str().unwrap(),
        "release",
        config.to_str().unwrap(),
        "--raw-output",
        "bad.qcow2",
    ]);

    // Assembly configs require a normalized absolute MOTOR_ASSEMBLY_IMAGE_ROOT.
    let asm_cfg = repo.join("asm.yaml");
    fs::write(&asm_cfg, format!("{base_yaml}assembly_dirs:\n  - \"rg\"\n")).unwrap();
    fail(&[repo.to_str().unwrap(), "release", asm_cfg.to_str().unwrap()]);
}

#[test]
fn resize_grows_shrinks_replays_journal_and_rejects_bad_requests() {
    let fixture = Fixture::new(false, BASE);
    let sparse_size = 5 * BLOCK_SIZE as u64 + 7;
    let sealed_mode = RolePermissions::all(AccessPermissions::None);

    fixture.edit(async |fs| {
        let user = resolve(fs, "/user").await?;
        let open = RolePermissions::all(AccessPermissions::Rwx);
        let sparse = fs
            .create_entry(Role::System, user, EntryKind::File, "sparse.bin", open)
            .await?;
        fs.write(Role::System, sparse, 2 * BLOCK_SIZE as u64, b"data")
            .await?;
        fs.resize(Role::System, sparse, sparse_size).await?;

        let secret = fs
            .create_entry(Role::System, user, EntryKind::File, "secret", open)
            .await?;
        fs.write(Role::System, secret, 0, b"sealed").await?;
        fs.set_all_permissions_image_admin(Role::System, secret, sealed_mode)
            .await
    });

    // Capture a pre-journal snapshot, then commit one more file and revert main blocks.
    let checkpointed = fs::read(&fixture.image).unwrap();
    fixture.edit(async |fs| {
        let user = resolve(fs, "/user").await?;
        let late = fs
            .create_entry(
                Role::System,
                user,
                EntryKind::File,
                "late",
                RolePermissions::all(AccessPermissions::Rw),
            )
            .await?;
        fs.write(Role::System, late, 0, b"logged").await?;
        Ok(())
    });
    let mut crashed = fs::read(&fixture.image).unwrap();
    let log_start = crashed.len() - 64 * BLOCK_SIZE;
    crashed[..log_start].copy_from_slice(&checkpointed[..log_start]);
    fs::write(&fixture.image, &crashed).unwrap();

    let input = fixture.image.to_str().unwrap();
    let grown = fixture.root.join("grown.qcow2");
    let shrunk = fixture.root.join("shrunk.raw");

    // Grow raw -> qcow2 (replaying journal without mutating input), then shrink qcow2 -> raw.
    ok(&[
        "resize",
        "-i",
        input,
        "-o",
        grown.to_str().unwrap(),
        "--size",
        "2M",
    ]);
    assert_eq!(fs::read(&fixture.image).unwrap(), crashed);
    assert_eq!(&fs::read(&grown).unwrap()[..4], b"QFI\xfb");
    assert_eq!(
        fs::metadata(&grown).unwrap().permissions().mode() & 0o777,
        0o640
    );

    ok(&[
        "resize",
        "-i",
        grown.to_str().unwrap(),
        "-o",
        shrunk.to_str().unwrap(),
        "--size",
        "1M",
    ]);
    let shrunk_bytes = fs::read(&shrunk).unwrap();
    assert_eq!(shrunk_bytes.len() as u64, OFFSET + (1 << 20));
    assert_eq!(&shrunk_bytes[..446], &crashed[..446]);

    // Verify replayed file, sealed file, and sparse file survived both resizes intact.
    assert!(
        ok(&["ls", "-i", shrunk.to_str().unwrap(), "/user"]).contains("----------     6 secret")
    );
    for (guest, expected) in [
        ("/user/late", b"logged".as_slice()),
        ("/user/secret", b"sealed".as_slice()),
    ] {
        let out = fixture.root.join(guest.rsplit_once('/').unwrap().1);
        ok(&[
            "get",
            "-i",
            shrunk.to_str().unwrap(),
            guest,
            out.to_str().unwrap(),
        ]);
        assert_eq!(fs::read(&out).unwrap(), expected);
    }
    let got_sparse = fixture.root.join("got-sparse");
    ok(&[
        "get",
        "-i",
        shrunk.to_str().unwrap(),
        "/user/sparse.bin",
        got_sparse.to_str().unwrap(),
    ]);
    let mut expected_sparse = vec![0_u8; sparse_size as usize];
    expected_sparse[2 * BLOCK_SIZE..2 * BLOCK_SIZE + 4].copy_from_slice(b"data");
    assert_eq!(fs::read(&got_sparse).unwrap(), expected_sparse);

    // Reject same-file, bad suffix, bad size, and missing options without modifying input.
    fail(&["resize", "-i", input, "-o", input, "--size", "2M"]);
    fail(&[
        "resize",
        "-i",
        input,
        "-o",
        fixture.root.join("bad.vdi").to_str().unwrap(),
        "--size",
        "2M",
    ]);
    fail(&[
        "resize",
        "-i",
        input,
        "-o",
        grown.to_str().unwrap(),
        "--size",
        "0M",
    ]);
    assert_eq!(fs::read(&fixture.image).unwrap(), crashed);
}

#[test]
fn resize_replaces_only_an_output_it_could_lock() {
    let fixture = Fixture::new(false, BASE);
    let output = fixture.root.join("copy.raw");
    let args = [
        "resize",
        "-i",
        fixture.image.to_str().unwrap(),
        "-o",
        output.to_str().unwrap(),
        "--size",
        "2M",
    ];

    // A dangling link gives the same collision as a file arriving mid-resize.
    // Opening the output returns NotFound, but the name is occupied at publication.
    std::os::unix::fs::symlink("missing", &output).unwrap();
    assert_eq!(run(&args).status.code(), Some(1));
    assert_eq!(fs::read_link(&output).unwrap(), Path::new("missing"));
    fixture.no_temporaries();

    fs::remove_file(&output).unwrap();
    fs::write(&output, b"old output").unwrap();
    ok(&args);
    assert_eq!(fs::metadata(&output).unwrap().len(), OFFSET + (2 << 20));
    fixture.no_temporaries();
}

/// Converts a clean QCOW2 image into one with an internal snapshot header and
/// shared (non-COPIED) L1 entries so `Qcow2File::open_rw` rejects it while
/// read-only `Qcow2File::open` accepts it.
fn mark_qcow2_with_internal_snapshot(path: &Path) {
    let mut bytes = fs::read(path).unwrap();
    let cluster_bits = u32::from_be_bytes(bytes[20..24].try_into().unwrap());
    let cluster_size = 1_usize << cluster_bits;
    let l1_size = u32::from_be_bytes(bytes[36..40].try_into().unwrap()) as usize;
    let l1_offset = u64::from_be_bytes(bytes[40..48].try_into().unwrap()) as usize;

    let snap_offset = bytes.len().next_multiple_of(cluster_size);
    bytes.resize(snap_offset + cluster_size, 0);
    bytes[60..64].copy_from_slice(&1_u32.to_be_bytes());
    bytes[64..72].copy_from_slice(&(snap_offset as u64).to_be_bytes());

    for i in 0..l1_size {
        let off = l1_offset + i * 8;
        let entry = u64::from_be_bytes(bytes[off..off + 8].try_into().unwrap());
        let shared = entry & !(1_u64 << 63);
        bytes[off..off + 8].copy_from_slice(&shared.to_be_bytes());
    }
    fs::write(path, &bytes).unwrap();

    assert!(moto_qcow2::Qcow2File::open(path).is_ok());
    assert_eq!(
        moto_qcow2::Qcow2File::open_rw(path).err().unwrap().kind(),
        io::ErrorKind::Unsupported
    );
}

fn assert_clean_writable_qcow2(path: &Path) {
    let bytes = fs::read(path).unwrap();
    assert_eq!(&bytes[..4], b"QFI\xfb");
    assert_eq!(u32::from_be_bytes(bytes[60..64].try_into().unwrap()), 0);
    assert!(moto_qcow2::Qcow2File::open_rw(path).is_ok());
}

#[test]
fn qcow2_operations_run_without_path_or_tmp_intermediates() {
    let dir = TempDir::new("no-path");

    // Bare qcow2 lifecycle: mkfs, mkdir, put, chmod, ls, get.
    let bare = dir.path("bare.qcow2");
    let bare_s = bare.to_str().unwrap();
    ok(&["mkfs", "--size", "1M", bare_s]);
    assert_eq!(&fs::read(&bare).unwrap()[..4], b"QFI\xfb");
    assert_eq!(
        fs::metadata(&bare).unwrap().permissions().mode() & 0o777,
        0o600
    );
    ok(&["mkdir", bare_s, "/user"]);
    let payload = dir.path("payload.txt");
    fs::write(&payload, b"hello").unwrap();
    ok(&["put", bare_s, payload.to_str().unwrap(), "/user/note.txt"]);
    ok(&["chmod", "rw-r-----", bare_s, "/user/note.txt"]);
    assert_eq!(
        ok(&["ls", "-i", bare_s, "/user"]),
        "-rw-r----- 5 note.txt\n"
    );
    let got = dir.path("got.txt");
    ok(&["get", "-i", bare_s, "/user/note.txt", got.to_str().unwrap()]);
    assert_eq!(fs::read(&got).unwrap(), b"hello");

    // Clusters smaller and larger than the chunks in which `chmod` copies an image.
    for cluster_bits in [12, 21] {
        let image = dir.path(&format!("clusters-{cluster_bits}.qcow2"));
        {
            let mut src = moto_qcow2::Qcow2File::open(&bare).unwrap();
            let options = moto_qcow2::CreateOptions {
                cluster_bits,
                refcount_order: 4,
            };
            let mut dst =
                moto_qcow2::Qcow2File::create_with_options(&image, src.virtual_size(), options)
                    .unwrap();
            io::copy(&mut src, &mut dst).unwrap();
            dst.flush().unwrap();
        }
        let image = image.to_str().unwrap();
        ok(&["chmod", "rw-r--r--", image, "/user/note.txt"]);
        assert_eq!(
            ok(&["ls", "-i", image, "/user/note.txt"]),
            "-rw-r--r-- 5 /user/note.txt\n"
        );
        let got = dir.path(&format!("got-{cluster_bits}.txt"));
        ok(&["get", "-i", image, "/user/note.txt", got.to_str().unwrap()]);
        assert_eq!(fs::read(&got).unwrap(), b"hello");
    }

    // Partitioned qcow2: set, chmod, and qcow2 -> qcow2 resize.
    let fixture = Fixture::new(true, BASE);
    let fimg = fixture.image.to_str().unwrap();
    ok(&["set", "--ssh-password", "offline-pass", "-i", fimg]);
    ok(&["chmod", "r-xr--r--", fimg, "/system/cfg/ssl/ssl-cert.pem"]);
    let resized = dir.path("resized.qcow2");
    let resized_s = resized.to_str().unwrap();
    ok(&["resize", "-i", fimg, "-o", resized_s, "--size", "2M"]);
    assert_clean_writable_qcow2(&resized);
    assert_eq!(
        ok(&["ls", "-i", resized_s, "/system/cfg/ssl/ssl-cert.pem"]),
        "-r-xr--r-- 15 /system/cfg/ssl/ssl-cert.pem\n"
    );
    fixture.no_temporaries();
}

#[test]
fn qcow2_with_internal_snapshot_is_read_and_rewritten_without_qemu_img() {
    let fixture = Fixture::new(true, BASE);

    mark_qcow2_with_internal_snapshot(&fixture.image);
    let snapshot_bytes = fs::read(&fixture.image).unwrap();
    let img = fixture.image.to_str().unwrap();

    // Read-only ls and get succeed without modifying the snapshot image.
    assert_eq!(
        ok(&["ls", "-i", img, "/system/cfg/ssl/ssl-cert.pem"]),
        "-r--r--r-- 15 /system/cfg/ssl/ssl-cert.pem\n"
    );
    let cert_out = fixture.root.join("cert.pem");
    ok(&[
        "get",
        "-i",
        img,
        "/system/cfg/ssl/ssl-cert.pem",
        cert_out.to_str().unwrap(),
    ]);
    assert_eq!(fs::read(&cert_out).unwrap(), b"old certificate");
    assert_eq!(fs::read(&fixture.image).unwrap(), snapshot_bytes);

    // resize succeeds and produces a clean writable qcow2 without snapshots.
    let resized = fixture.root.join("resized.qcow2");
    ok(&[
        "resize",
        "-i",
        img,
        "-o",
        resized.to_str().unwrap(),
        "--size",
        "2M",
    ]);
    assert_eq!(fs::read(&fixture.image).unwrap(), snapshot_bytes);
    assert_clean_writable_qcow2(&resized);
    let resized_cert = fixture.root.join("resized-cert.pem");
    ok(&[
        "get",
        "-i",
        resized.to_str().unwrap(),
        "/system/cfg/ssl/ssl-cert.pem",
        resized_cert.to_str().unwrap(),
    ]);
    assert_eq!(fs::read(&resized_cert).unwrap(), b"old certificate");

    // chmod drops snapshots and leaves a clean writable qcow2 with the new mode.
    let for_chmod = fixture.root.join("for-chmod.qcow2");
    fs::copy(&fixture.image, &for_chmod).unwrap();
    ok(&[
        "chmod",
        "r-xr--r--",
        for_chmod.to_str().unwrap(),
        "/system/cfg/ssl/ssl-cert.pem",
    ]);
    assert_clean_writable_qcow2(&for_chmod);
    assert_eq!(
        ok(&[
            "ls",
            "-i",
            for_chmod.to_str().unwrap(),
            "/system/cfg/ssl/ssl-cert.pem",
        ]),
        "-r-xr--r-- 15 /system/cfg/ssl/ssl-cert.pem\n"
    );

    // set drops snapshots and leaves a clean writable qcow2 with updated credentials.
    let for_set = fixture.root.join("for-set.qcow2");
    fs::copy(&fixture.image, &for_set).unwrap();
    ok(&[
        "set",
        "--ssh-password",
        "snap-pass",
        "-i",
        for_set.to_str().unwrap(),
    ]);
    assert_clean_writable_qcow2(&for_set);
    let users_out = fixture.root.join("users.toml");
    ok(&[
        "get",
        "-i",
        for_set.to_str().unwrap(),
        "/user/cfg/russhd/users.toml",
        users_out.to_str().unwrap(),
    ]);
    assert!(fs::read_to_string(&users_out)
        .unwrap()
        .contains("password_hash = "));
    fixture.no_temporaries();
}

#[test]
fn resize_rejects_bad_mbr_on_huge_sparse_qcow2_and_copies_prefix_sparsely() {
    let dir = TempDir::new("sparse-mbr");

    // 16 GiB sparse qcow2 inputs with malformed MBR layouts fail fast without creating outputs.
    const HUGE_BYTES: u64 = 16 << 30;
    const HUGE_SECTORS: u32 = (HUGE_BYTES / 512) as u32;
    let part = |sys: u8, starting_lba: u32, sectors: u32| mbrman::MBRPartitionEntry {
        boot: mbrman::BOOT_INACTIVE,
        first_chs: mbrman::CHS::empty(),
        sys,
        last_chs: mbrman::CHS::empty(),
        starting_lba,
        sectors,
    };
    for (label, reason) in [
        ("overlap", "overlaps another partition"),
        ("out-of-bounds", "bounds or alignment"),
        ("unaligned", "bounds or alignment"),
        ("not-last", "is not the last one"),
    ] {
        let input = dir.path(&format!("{label}.qcow2"));
        let output = dir.path(&format!("{label}-out.qcow2"));
        {
            let mut img = moto_qcow2::Qcow2File::create(&input, HUGE_BYTES).unwrap();
            let mut mbr = mbrman::MBR::new_from(&mut img, 512, [1, 2, 3, 4]).unwrap();
            match label {
                "overlap" => {
                    mbr[1] = part(0x20, 1, 200);
                    mbr[3] = part(motor_fs::PARTITION_ID, 100, 2048);
                }
                "out-of-bounds" => {
                    mbr[3] = part(motor_fs::PARTITION_ID, HUGE_SECTORS - 8, 2048);
                }
                "unaligned" => {
                    mbr[3] = part(motor_fs::PARTITION_ID, 16, 17);
                }
                "not-last" => {
                    mbr[1] = part(motor_fs::PARTITION_ID, 16, 2048);
                    mbr[2] = part(0x83, 4096, 2048);
                }
                _ => unreachable!(),
            }
            mbr.write_into(&mut img).unwrap();
            img.flush().unwrap();
        }
        let stderr = fail(&[
            "resize",
            "-i",
            input.to_str().unwrap(),
            "-o",
            output.to_str().unwrap(),
            "--size",
            "2M",
        ]);
        assert!(stderr.contains(reason), "{label}: {stderr}");
        assert!(!output.exists(), "{label} should not create output");
        for entry in fs::read_dir(&dir.0).unwrap() {
            assert!(
                !entry
                    .unwrap()
                    .file_name()
                    .to_str()
                    .unwrap()
                    .contains(".tmp-"),
                "{label} left a temporary file"
            );
        }
    }

    // A valid sparse qcow2 with a 256 MiB sparse prefix before Motor FS resizes
    // without densifying the hole into either qcow2 or raw outputs.
    let fixture = Fixture::new(false, BASE);
    let raw_bytes = fs::read(&fixture.image).unwrap();
    let motor_fs_bytes = &raw_bytes[OFFSET as usize..];
    let prefix_bytes: u64 = 256 << 20;
    let sparse_in = dir.path("sparse-prefix.qcow2");
    {
        let mut img =
            moto_qcow2::Qcow2File::create(&sparse_in, prefix_bytes + motor_fs_bytes.len() as u64)
                .unwrap();
        let mut mbr = mbrman::MBR::new_from(&mut img, 512, [9, 8, 7, 6]).unwrap();
        mbr[1] = mbrman::MBRPartitionEntry {
            boot: mbrman::BOOT_ACTIVE,
            first_chs: mbrman::CHS::empty(),
            sys: motor_fs::PARTITION_ID,
            last_chs: mbrman::CHS::empty(),
            starting_lba: (prefix_bytes / 512) as u32,
            sectors: (motor_fs_bytes.len() / 512) as u32,
        };
        mbr.write_into(&mut img).unwrap();
        img.write_at(512, b"BOOTMARKER").unwrap();
        img.write_at(prefix_bytes, motor_fs_bytes).unwrap();
        img.flush().unwrap();
    }

    let out_qcow2 = dir.path("sparse-out.qcow2");
    let out_raw = dir.path("sparse-out.raw");
    for out in [&out_qcow2, &out_raw] {
        ok(&[
            "resize",
            "-i",
            sparse_in.to_str().unwrap(),
            "-o",
            out.to_str().unwrap(),
            "--size",
            "2M",
        ]);
        assert_eq!(
            ok(&[
                "ls",
                "-i",
                out.to_str().unwrap(),
                "/system/cfg/ssl/ssl-cert.pem",
            ]),
            "-r--r--r-- 15 /system/cfg/ssl/ssl-cert.pem\n"
        );
    }
    assert!(fs::metadata(&out_qcow2).unwrap().len() < 4 << 20);
    assert!(fs::metadata(&out_raw).unwrap().blocks() * 512 < 4 << 20);
    let mut marker = [0_u8; 10];
    moto_qcow2::Qcow2File::open(&out_qcow2)
        .unwrap()
        .read_at(512, &mut marker)
        .unwrap();
    assert_eq!(&marker, b"BOOTMARKER");
}
