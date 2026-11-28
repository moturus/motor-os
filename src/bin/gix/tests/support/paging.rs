use std::{fs, path::PathBuf};

use super::{Client, Result};

fn fixture(client: &Client) -> Result<PathBuf> {
    let root = client.0.join("repo");
    client.ok(&client.0, &["init", root.to_str().unwrap()]);
    fs::write(root.join("file"), "--old\n")?;
    client.ok(&root, &["add", "file"]);
    client.ok(
        &root,
        &[
            "-c",
            "user.name=Test",
            "-c",
            "user.email=test@example.invalid",
            "commit",
            "-m",
            "first",
        ],
    );
    Ok(root)
}

#[test]
fn pipes_are_plain_and_explicit_color_uses_the_diff_structure() -> Result {
    let client = Client::new();
    let root = fixture(&client)?;
    fs::write(root.join("file"), "++new\n")?;
    let plain = client.ok(&root, &["diff"]);
    assert!(!plain.contains('\x1b'));
    assert_eq!(
        client.ok(&root, &["diff", "--color=always", "--no-color"]),
        plain
    );
    assert_eq!(client.ok(&root, &["diff", "--color=auto"]), plain);
    let color = client.ok(&root, &["-P", "diff", "--no-color", "--color"]);
    for span in [
        "\x1b[1mdiff --git a/file b/file\x1b[m",
        "\x1b[1m--- a/file\x1b[m",
        "\x1b[1m+++ b/file\x1b[m",
        "\x1b[36m@@ -1 +1 @@\x1b[m",
        "\x1b[31m---old\x1b[m",
        "\x1b[32m+++new\x1b[m",
    ] {
        assert!(color.contains(span), "{color:?}");
    }
    let stat = client.ok(&root, &["diff", "--stat", "--color=always"]);
    assert!(
        stat.contains("2 \x1b[32m+\x1b[m\x1b[31m-\x1b[m"),
        "{stat:?}"
    );
    let hash = client
        .ok(&root, &["log"])
        .split_whitespace()
        .next()
        .unwrap()
        .to_owned();
    assert_eq!(
        client.ok(&root, &["log", "--color=always"]),
        format!("\x1b[33m{hash}\x1b[m first\n")
    );
    Ok(())
}

#[cfg(target_os = "motor")]
mod terminal {
    use super::*;
    use std::{
        io::{BufReader, Read, Write},
        path::Path,
        process::{Child, ChildStdout, Stdio},
    };

    fn start(client: &Client, root: &Path, args: &[&str]) -> std::io::Result<Child> {
        client
            .command(root)
            .args(args)
            .env(moto_rt::process::STDIO_IS_TERMINAL_ENV_KEY, "true")
            .env("TERM", "xterm")
            .env("LINES", "6")
            .env("COLUMNS", "72")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
    }

    fn frame(out: &mut BufReader<ChildStdout>) -> Result<String> {
        let mut bytes = Vec::new();
        let mut byte = [0];
        loop {
            out.read_exact(&mut byte)?;
            bytes.push(byte[0]);
            if bytes.ends_with(b"\x1b[0m") && bytes.windows(10).any(|s| s == b"\x1b[6;1H\x1b[7m") {
                break;
            }
        }
        Ok(String::from_utf8(bytes)?)
    }

    fn short_output(client: &Client, root: &Path, args: &[&str]) -> Result<std::process::Output> {
        let mut child = start(client, root, args)?;
        // The session keyboard stays connected while the command returns on its own.
        let _keyboard = child.stdin.take().unwrap();
        Ok(child.wait_with_output()?)
    }

    #[test]
    fn short_output_and_direct_terminal_quoting() -> Result {
        let client = Client::new();
        let root = fixture(&client)?;
        for args in [&["diff"][..], &["log"]] {
            let output = short_output(&client, &root, args)?;
            assert!(output.status.success(), "{output:?}");
            if args == ["diff"] {
                assert!(output.stdout.is_empty());
            } else {
                let line = String::from_utf8(output.stdout)?;
                assert!(
                    line.starts_with("\x1b[33m") && line.contains("\x1b[m first"),
                    "{line:?}"
                );
                assert!(!line.contains("\x1b[?1049h"), "{line:?}");
            }
        }
        fs::write(root.join("file"), b"++new\x1b[2J\xff\r\n")?;
        let patch = client.command(&root).arg("diff").output()?;
        assert!(patch.status.success());
        assert!(patch.stdout.windows(11).any(|s| s == b"++new\x1b[2J\xff\r"));
        let output = short_output(&client, &root, &["--no-pager", "diff"])?;
        assert!(output.status.success(), "{output:?}");
        let visible = String::from_utf8(output.stdout)?;
        assert!(
            visible.contains("\x1b[32m+++new^[[2J\\xff^M\x1b[m"),
            "{visible:?}"
        );
        let repo = gix::open(&root)?;
        let head = repo.head_commit()?;
        let mut commit = head.decode()?;
        commit.message = b"subject\xff\x1b[2J\n".as_slice().into();
        let id = repo.write_object(commit)?;
        fs::write(repo.git_dir().join("HEAD"), format!("{id}\n"))?;
        let output = short_output(&client, &root, &["log"])?;
        assert!(output.status.success(), "{output:?}");
        let line = String::from_utf8(output.stdout)?;
        assert!(line.contains(" subject\\xff\\u{1b}[2J\n"), "{line:?}");
        Ok(())
    }

    #[test]
    fn diff_and_log_scroll_and_quit_on_the_terminal() -> Result {
        let client = Client::new();
        let root = fixture(&client)?;
        // Exceed the child pipe capacity so quitting the first page also stops the producer.
        fs::write(root.join("file"), "++new\n".repeat(20_000))?;
        let opened = motor_gix::repository::open(
            &root,
            &["user.name=Test", "user.email=test@example.invalid"],
            false,
        )?;
        let repo = &opened.repo;
        let mut head = repo.head_id()?.detach();
        let tree = repo.find_commit(head)?.tree_id()?.detach();
        for n in 1..=15 {
            head = repo.new_commit(format!("revision {n}"), tree, [head])?.id;
        }
        fs::write(repo.git_dir().join("HEAD"), format!("{head}\n"))?;
        for (command, first, second, third, resized) in [
            (
                "diff",
                "\x1b[1mdiff --git",
                "\x1b[31m---old",
                "\x1b[32m+++new",
                "\x1b[2;1H\x1b[1mfile\x1b[m",
            ),
            (
                "log",
                "revision 15",
                "revision 10",
                "revision 9",
                "revision 15",
            ),
        ] {
            let mut child = start(&client, &root, &[command])?;
            let mut out = BufReader::new(child.stdout.take().unwrap());
            let mut keys = child.stdin.take().unwrap();
            for (key, expected) in [
                ("", first),
                ("\x1b[6~", second),
                ("\x1b[B", third),
                ("\x1b[A", second),
                ("\x1b[5~", first),
            ] {
                keys.write_all(key.as_bytes())?;
                let screen = frame(&mut out)?;
                let top = screen
                    .split("\x1b[1;1H")
                    .last()
                    .unwrap()
                    .split("\x1b[2;1H")
                    .next()
                    .unwrap();
                assert!(top.contains(expected), "{command} {key:?}: {top:?}");
            }
            keys.write_all(b"\x1b[48;6;20;0;0t")?;
            let screen = frame(&mut out)?;
            assert!(screen.contains(resized), "{command}: {screen:?}");
            keys.write_all(b"q")?;
            let mut tail = String::new();
            out.read_to_string(&mut tail)?;
            assert!(tail.contains("\x1b[?1049l"), "{tail:?}");
            let output = child.wait_with_output()?;
            assert!(
                output.status.success() && output.stderr.is_empty(),
                "{output:?}"
            );
        }
        Ok(())
    }
}
