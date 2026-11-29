use std::{fs, path::Path, process::Command};

fn expect_cp(root: &Path, operands: &str, status: i32) {
    // Rush expands the glob and runs the sysbox built for this suite.
    let output = Command::new("/user/bin/rush")
        .arg("-c")
        .arg(format!(r#""$SYSBOX" cp {operands}"#))
        .env("SYSBOX", env!("CARGO_BIN_EXE_sysbox"))
        .current_dir(root)
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(status), "{operands}: {output:?}");
}

pub fn run_test() {
    let root = crate::temp_path("systest-sysbox-cp");
    fs::create_dir(&root).unwrap();
    fs::create_dir(root.join("copies")).unwrap();
    fs::write(root.join("first.md"), b"first").unwrap();
    fs::write(root.join("two words.md"), b"second").unwrap();
    fs::write(root.join("other.txt"), b"other").unwrap();

    expect_cp(&root, "*.md copies/", 0);
    assert_eq!(fs::read(root.join("copies/first.md")).unwrap(), b"first");
    assert_eq!(
        fs::read(root.join("copies/two words.md")).unwrap(),
        b"second"
    );
    assert!(!root.join("copies/other.txt").exists());

    expect_cp(&root, "*.md other.txt", 1);
    assert_eq!(fs::read(root.join("other.txt")).unwrap(), b"other");
    expect_cp(&root, "*.md absent", 1);
    assert!(!root.join("absent").exists());

    expect_cp(&root, "first.md renamed", 0);
    assert_eq!(fs::read(root.join("renamed")).unwrap(), b"first");
    expect_cp(&root, "missing other.txt copies", 1);
    assert_eq!(fs::read(root.join("copies/other.txt")).unwrap(), b"other");

    fs::create_dir(root.join("tree")).unwrap();
    fs::write(root.join("tree/leaf"), b"leaf").unwrap();
    expect_cp(&root, "-r tree renamed copies", 0);
    assert_eq!(fs::read(root.join("copies/tree/leaf")).unwrap(), b"leaf");
    assert_eq!(fs::read(root.join("copies/renamed")).unwrap(), b"first");

    expect_cp(&root, "*.md .", 1);
    assert_eq!(fs::read(root.join("first.md")).unwrap(), b"first");
    assert_eq!(fs::read(root.join("two words.md")).unwrap(), b"second");
    fs::remove_dir_all(root).unwrap();
    println!("sysbox_cp::run_test PASS");
}
