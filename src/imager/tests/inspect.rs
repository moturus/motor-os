#[allow(dead_code)]
mod set_support;

use moto_sdk::async_fs::{
    AccessPermissions, EntryKind, FileSystem, Role, RolePermissions, BLOCK_SIZE,
};
use set_support::{resolve, Fixture, BASE, CERT};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};

const IMAGER: &str = env!("CARGO_BIN_EXE_imager");

fn run(cwd: &Path, args: &[&str]) -> Output {
    Command::new(IMAGER)
        .args(args)
        .current_dir(cwd)
        .output()
        .unwrap()
}

#[track_caller]
fn stdout_ok(cwd: &Path, args: &[&str]) -> String {
    let output = run(cwd, args);
    assert!(
        output.status.success(),
        "imager {args:?} failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout).unwrap()
}

#[track_caller]
fn expect_fail(cwd: &Path, args: &[&str]) {
    let output = run(cwd, args);
    assert!(
        !output.status.success(),
        "imager {args:?} unexpectedly succeeded: {}",
        String::from_utf8_lossy(&output.stdout)
    );
}

struct TempDir(PathBuf);

impl TempDir {
    fn new(label: &str) -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let path = std::env::temp_dir().join(format!(
            "imager-inspect-{label}-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&path).unwrap();
        Self(path)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        fn make_writable(dir: &Path) {
            let _ = fs::set_permissions(dir, fs::Permissions::from_mode(0o755));
            if let Ok(entries) = fs::read_dir(dir) {
                for entry in entries.flatten() {
                    let path = entry.path();
                    if entry.file_type().is_ok_and(|kind| kind.is_dir()) {
                        make_writable(&path);
                    } else {
                        let _ = fs::set_permissions(&path, fs::Permissions::from_mode(0o644));
                    }
                }
            }
        }
        make_writable(&self.0);
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn ls_and_get_work_on_mbr_raw_and_qcow2_images() {
    for qcow2 in [false, true] {
        let fixture = Fixture::new(qcow2, BASE);
        let multi_block: Vec<u8> = (0..(2 * BLOCK_SIZE + 137))
            .map(|i| (i % 251) as u8)
            .collect();
        let sparse_size = 3 * BLOCK_SIZE as u64 + 19;
        let sealed_mode = RolePermissions::all(AccessPermissions::None);

        fixture.edit(async |fs| {
            let user = resolve(fs, "/user").await?;
            let open = RolePermissions::all(AccessPermissions::Rwx);
            fs.create_entry(Role::System, user, EntryKind::Directory, "empty", open)
                .await?;
            let bin = fs
                .create_entry(Role::System, user, EntryKind::Directory, "bin", open)
                .await?;
            fs.create_entry(
                Role::System,
                bin,
                EntryKind::File,
                "empty.dat",
                RolePermissions::new(
                    AccessPermissions::Rw,
                    AccessPermissions::R,
                    AccessPermissions::None,
                ),
            )
            .await?;

            let big = fs
                .create_entry(Role::System, bin, EntryKind::File, "big.bin", open)
                .await?;
            for (index, chunk) in multi_block.chunks(BLOCK_SIZE).enumerate() {
                assert_eq!(
                    fs.write(Role::System, big, (index * BLOCK_SIZE) as u64, chunk)
                        .await?,
                    chunk.len()
                );
            }
            fs.set_all_permissions_image_admin(
                Role::System,
                big,
                RolePermissions::all(AccessPermissions::Rx),
            )
            .await?;

            let readme = fs
                .create_entry(
                    Role::System,
                    user,
                    EntryKind::File,
                    "a-readme.txt",
                    RolePermissions::new(
                        AccessPermissions::Rw,
                        AccessPermissions::Rw,
                        AccessPermissions::R,
                    ),
                )
                .await?;
            fs.write(Role::System, readme, 0, b"hello motor").await?;

            let sparse = fs
                .create_entry(
                    Role::System,
                    bin,
                    EntryKind::File,
                    "sparse.bin",
                    RolePermissions::all(AccessPermissions::Rw),
                )
                .await?;
            fs.write(Role::System, sparse, BLOCK_SIZE as u64, b"middle")
                .await?;
            fs.resize(Role::System, sparse, sparse_size).await?;

            let sealed_dir = fs
                .create_entry(Role::System, user, EntryKind::Directory, "sealed", open)
                .await?;
            let secret = fs
                .create_entry(Role::System, sealed_dir, EntryKind::File, "secret", open)
                .await?;
            fs.write(Role::System, secret, 0, b"top-secret").await?;
            fs.set_all_permissions_image_admin(Role::System, secret, sealed_mode)
                .await?;
            fs.set_all_permissions_image_admin(Role::System, sealed_dir, sealed_mode)
                .await
        });

        let original = fs::read(&fixture.image).unwrap();
        let img = fixture.image.to_str().unwrap();

        assert_eq!(
            stdout_ok(&fixture.root, &["ls", "-i", img, "/"]),
            "drwxrwxrwx   system\ndrwxrwxr-x   user\n"
        );
        let expected_user = concat!(
            "drwxrwxrwx    bin\n",
            "drwxrwxr-x    cfg\n",
            "drwxrwxrwx    empty\n",
            "d---------    sealed\n",
            "-rw-rw-r-- 11 a-readme.txt\n",
        );
        assert_eq!(
            stdout_ok(&fixture.root, &["ls", "-i", img, "/user"]),
            expected_user
        );
        assert_eq!(
            stdout_ok(&fixture.root, &["ls", "/user/", "-i", img]),
            expected_user
        );
        assert_eq!(
            stdout_ok(&fixture.root, &["ls", "-i", img, "/user/empty"]),
            ""
        );
        assert_eq!(
            stdout_ok(&fixture.root, &["ls", "-i", img, "/user/sealed"]),
            "---------- 10 secret\n"
        );
        assert_eq!(
            stdout_ok(&fixture.root, &["ls", "-i", img, CERT]),
            "-r--r--r-- 15 /system/cfg/ssl/ssl-cert.pem\n"
        );

        let width = sparse_size.to_string().len();
        assert_eq!(
            stdout_ok(&fixture.root, &["ls", "-i", img, "/user/bin"]),
            format!(
                "-r-xr-xr-x {:>width$} big.bin\n-rw-r----- {:>width$} empty.dat\n-rw-rw-rw- {:>width$} sparse.bin\n",
                multi_block.len(),
                0,
                sparse_size
            )
        );

        // `get`: default cwd, explicit overwrite keeping mode, existing dir, leading dash, `/dev/null`, long name.
        let cwd = fixture.root.join("cwd");
        fs::create_dir(&cwd).unwrap();
        stdout_ok(&cwd, &["get", "-i", img, "/user/bin/big.bin"]);
        assert_eq!(fs::read(cwd.join("big.bin")).unwrap(), multi_block);

        let custom = fixture.root.join("out.bin");
        fs::write(&custom, b"stale").unwrap();
        fs::set_permissions(&custom, fs::Permissions::from_mode(0o600)).unwrap();
        stdout_ok(
            &fixture.root,
            &[
                "get",
                "/user/bin/sparse.bin",
                custom.to_str().unwrap(),
                "-i",
                img,
            ],
        );
        let mut expected_sparse = vec![0_u8; sparse_size as usize];
        expected_sparse[BLOCK_SIZE..BLOCK_SIZE + 6].copy_from_slice(b"middle");
        assert_eq!(fs::read(&custom).unwrap(), expected_sparse);
        assert_eq!(
            fs::metadata(&custom).unwrap().permissions().mode() & 0o777,
            0o600
        );

        let out_dir = fixture.root.join("downloads");
        fs::create_dir(&out_dir).unwrap();
        stdout_ok(
            &fixture.root,
            &[
                "get",
                "-i",
                img,
                "/user/bin/empty.dat",
                out_dir.to_str().unwrap(),
            ],
        );
        assert_eq!(fs::read(out_dir.join("empty.dat")).unwrap(), b"");

        let long_name = "f".repeat(250);
        stdout_ok(
            &fixture.root,
            &["get", "-i", img, "--", "/user/sealed/secret", "-secret.txt"],
        );
        stdout_ok(
            &fixture.root,
            &["get", "-i", img, "/user/sealed/secret", &long_name],
        );
        assert_eq!(
            fs::read(fixture.root.join("-secret.txt")).unwrap(),
            b"top-secret"
        );
        assert_eq!(
            fs::read(fixture.root.join(&long_name)).unwrap(),
            b"top-secret"
        );
        stdout_ok(&fixture.root, &["get", "-i", img, CERT, "/dev/null"]);

        assert_eq!(fs::read(&fixture.image).unwrap(), original);
        fixture.no_temporaries();
    }
}

#[test]
fn ls_and_get_handle_bare_readonly_and_dirty_journal_images() {
    let dir = TempDir::new("bare-dirty");
    let root = dir.path();
    let source = root.join("payload.txt");
    fs::write(&source, b"bare payload\n").unwrap();
    let scratch = root.join("tmpdir");
    fs::create_dir(&scratch).unwrap();

    for name in ["data.img", "data.qcow2"] {
        let ro_dir = root.join(format!("ro-{name}"));
        fs::create_dir(&ro_dir).unwrap();
        let image = ro_dir.join(name);
        let img = image.to_str().unwrap();

        stdout_ok(root, &["mkfs", "--size", "1M", img]);
        stdout_ok(root, &["mkdir", img, "/docs"]);
        stdout_ok(
            root,
            &[
                "put",
                "--mode",
                "rw-r--r--",
                img,
                source.to_str().unwrap(),
                "/docs/note.txt",
            ],
        );

        let before = fs::read(&image).unwrap();
        fs::set_permissions(&image, fs::Permissions::from_mode(0o444)).unwrap();
        fs::set_permissions(&ro_dir, fs::Permissions::from_mode(0o555)).unwrap();

        let ls_out = Command::new(IMAGER)
            .args(["ls", "-i", img, "/docs"])
            .env("TMPDIR", &scratch)
            .output()
            .unwrap();
        assert!(ls_out.status.success());
        assert_eq!(
            String::from_utf8(ls_out.stdout).unwrap(),
            "-rw-r--r-- 13 note.txt\n"
        );

        let extracted = root.join(format!("got-{name}.txt"));
        let get_out = Command::new(IMAGER)
            .args([
                "get",
                "-i",
                img,
                "/docs/note.txt",
                extracted.to_str().unwrap(),
            ])
            .env("TMPDIR", &scratch)
            .output()
            .unwrap();
        assert!(get_out.status.success());
        assert_eq!(fs::read(&extracted).unwrap(), b"bare payload\n");
        assert_eq!(fs::read(&image).unwrap(), before);
        assert_eq!(fs::read_dir(&scratch).unwrap().count(), 0);
    }

    // Dirty transaction log replays in memory without modifying the image file.
    let dirty = root.join("dirty.img");
    let img = dirty.to_str().unwrap();
    stdout_ok(root, &["mkfs", "--size", "1M", img]);
    let checkpointed = fs::read(&dirty).unwrap();
    stdout_ok(root, &["put", img, source.to_str().unwrap(), "/late.txt"]);
    let mut crashed = fs::read(&dirty).unwrap();
    let log_start = crashed.len() - 64 * BLOCK_SIZE;
    crashed[..log_start].copy_from_slice(&checkpointed[..log_start]);
    fs::write(&dirty, &crashed).unwrap();

    assert_eq!(
        stdout_ok(root, &["ls", "-i", img, "/"]),
        "-rw-r--r-- 13 late.txt\n"
    );
    let recovered = root.join("recovered.txt");
    stdout_ok(
        root,
        &["get", "-i", img, "/late.txt", recovered.to_str().unwrap()],
    );
    assert_eq!(fs::read(&recovered).unwrap(), b"bare payload\n");
    assert_eq!(fs::read(&dirty).unwrap(), crashed);
}

#[test]
fn ls_and_get_reject_invalid_inputs_and_destinations() {
    let fixture = Fixture::new(false, BASE);
    let img = fixture.image.to_str().unwrap();
    let original = fs::read(&fixture.image).unwrap();

    for args in [
        &["ls", "-i", img][..],
        &["ls", "/"],
        &["ls", "-i", img, "-x", "/"],
        &["ls", "-i", img, "/user/../system"],
        &["ls", "-i", img, "/missing"],
        &["ls", "-i", img, &format!("{CERT}/")],
        &["get", "-i", img],
        &["get", "-i", img, "/"],
        &["get", "-i", img, "/system/cfg/ssl/"],
        &["get", "-i", img, CERT, "missing-dir/."],
        &["get", "-i", img, CERT, "missing-dir/file.pem"],
    ] {
        expect_fail(&fixture.root, args);
    }

    // Missing or directory guest targets fail without creating the host output.
    let untouched = fixture.root.join("should-not-exist");
    expect_fail(
        &fixture.root,
        &["get", "-i", img, "/user/cfg", untouched.to_str().unwrap()],
    );
    assert!(!untouched.exists());

    // Never overwrite the input image (direct, hard link, or symlink) or an existing directory.
    let link = fixture.root.join("hardlink.raw");
    fs::hard_link(&fixture.image, &link).unwrap();
    let sym = fixture.root.join("symlink.raw");
    std::os::unix::fs::symlink(&fixture.image, &sym).unwrap();
    expect_fail(&fixture.root, &["get", "-i", img, CERT, img]);
    expect_fail(
        &fixture.root,
        &["get", "-i", img, CERT, link.to_str().unwrap()],
    );
    expect_fail(
        &fixture.root,
        &["get", "-i", img, CERT, sym.to_str().unwrap()],
    );

    let clash_dir = fixture.root.join("clash");
    fs::create_dir_all(clash_dir.join("ssl-cert.pem")).unwrap();
    expect_fail(&clash_dir, &["get", "-i", img, CERT]);

    assert_eq!(fs::read(&fixture.image).unwrap(), original);
    fixture.no_temporaries();
}
