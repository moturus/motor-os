#[allow(dead_code)]
mod set_support;

use moto_sdk::async_fs::{
    AccessPermissions, EntryKind, FileSystem, Role, RolePermissions, BLOCK_SIZE,
};
use set_support::{resolve, Fixture, BASE, OFFSET};
use std::fs;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::PathBuf;
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};

const IMAGER: &str = env!("CARGO_BIN_EXE_imager");
const TEST_CERT: &str =
    include_str!("../../../img_files/motor-os-base/system/cfg/ssl/ssl-cert.pem");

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
    let output = Command::new(IMAGER)
        .args([repo.to_str().unwrap(), "release", asm_cfg.to_str().unwrap()])
        .env_remove("MOTOR_ASSEMBLY_IMAGE_ROOT")
        .output()
        .unwrap();
    assert!(!output.status.success());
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
