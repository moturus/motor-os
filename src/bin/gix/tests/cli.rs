use std::{
    fs,
    io::Write,
    path::{Path, PathBuf},
    process::{Command, Output, Stdio},
    sync::atomic::{AtomicUsize, Ordering},
};

use gix::bstr::ByteSlice;

type Result<T = ()> = std::result::Result<T, Box<dyn std::error::Error + Send + Sync>>;
#[path = "support/paging.rs"]
mod paging;
#[path = "support/patches.rs"]
mod patches;
#[path = "support/repository.rs"]
mod repository;

struct Client(PathBuf);

impl Client {
    fn new() -> Self {
        let base = if cfg!(target_os = "motor") {
            PathBuf::from("/none/tmp")
        } else {
            std::env::temp_dir()
        };
        // The tests run at once in one process, and two of them can read the same time.
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let root = base.join(format!(
            "gix-cli-{}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        // Two tests in one directory would fail in ways that are hard to read.
        fs::create_dir(&root).unwrap();
        for directory in ["home", "xdg/git", "bin"] {
            fs::create_dir_all(root.join(directory)).unwrap();
        }
        Self(root)
    }

    fn command(&self, directory: &Path) -> Command {
        // Cross-compiled tests can select the executable uploaded to the guest.
        let executable =
            std::env::var_os("GIX_TEST_BIN").unwrap_or_else(|| env!("CARGO_BIN_EXE_gix").into());
        let mut command = Command::new(executable);
        command
            .current_dir(directory)
            .env_clear()
            .env("HOME", self.0.join("home"))
            .env("XDG_CONFIG_HOME", self.0.join("xdg"))
            .env("PATH", self.0.join("bin"))
            .env("GIX_FAKE_GIT_SENTINEL", self.0.join("git-invoked"))
            .env("GIX_FILTER_SENTINEL", self.0.join("filter-invoked"));
        command
    }

    fn ok(&self, directory: &Path, args: &[&str]) -> String {
        let output = self.command(directory).args(args).output().unwrap();
        assert!(output.status.success(), "{args:?}: {output:?}");
        String::from_utf8(output.stdout).unwrap()
    }

    fn error(&self, directory: &Path, args: &[&str], message: &str) {
        let output = self.command(directory).args(args).output().unwrap();
        assert_error(&output, message);
    }

    fn edit_commit(&self, directory: &Path, vim_command: &str, red_keys: &[u8]) -> Output {
        let mut child = self
            .command(directory)
            .args(["commit"])
            .env("TERM", "xterm")
            .env("MOTURUS_STDIO_NO_TERMINAL", "true")
            .env(
                "VIMINIT",
                format!("set noswapfile viminfo= nomore | autocmd VimEnter * {vim_command}"),
            )
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        // Red reads the scripted keys on Motor; Vim uses VimEnter on Linux.
        child.stdin.take().unwrap().write_all(red_keys).unwrap();
        child.wait_with_output().unwrap()
    }
}

impl Drop for Client {
    fn drop(&mut self) {
        if std::thread::panicking() {
            eprintln!("gix CLI evidence: {}", self.0.display());
        } else {
            fs::remove_dir_all(&self.0).unwrap();
        }
    }
}

fn assert_error(output: &Output, message: &str) {
    assert!(!output.status.success(), "{output:?}");
    assert!(
        String::from_utf8_lossy(&output.stderr).contains(message),
        "expected {message:?}: {output:?}"
    );
}

fn lines(text: &str, expected: &[&str]) {
    for line in expected {
        assert!(
            text.lines().any(|actual| actual == *line),
            "{line:?}: {text}"
        );
    }
}

#[test]
fn commit_edits_the_message_and_preserves_staging_on_abort() -> Result {
    let client = Client::new();
    let root = client.0.join("repository with spaces");
    client.ok(&client.0, &["init", root.to_str().unwrap()]);
    fs::OpenOptions::new()
        .append(true)
        .open(root.join(".git/config"))?
        .write_all(b"\n[user]\nname = Test\nemail = test@example.invalid\n")?;
    fs::write(root.join("file"), "first\n")?;
    client.ok(&root, &["add", "file"]);
    let output = client.edit_commit(
        &root,
        "call setline(1, ['Subject  ', '', '', '# comment', 'Body', '', '']) | wq",
        // CSI-u encodes Escape unambiguously even when all keys arrive together.
        b"iSubject  \r\r\r# comment\rBody\r\r\x1b[27u:wq\r",
    );
    assert!(output.status.success(), "{output:?}");
    let repo = gix::open(&root)?;
    let head = repo.head_id()?.detach();
    assert_eq!(
        repo.head_commit()?.message_raw()?.as_bytes(),
        b"Subject\n\nBody\n"
    );
    assert_eq!(client.ok(&root, &["status"]), "");

    fs::write(root.join("file"), "second\n")?;
    client.ok(&root, &["add", "file"]);
    let index = fs::read(root.join(".git/index"))?;
    let output = client.edit_commit(&root, "q!", b":q!\r");
    assert_error(&output, "empty commit message");
    assert_eq!(repo.head_id()?.detach(), head);
    assert_eq!(fs::read(root.join(".git/index"))?, index);
    assert_eq!(client.ok(&root, &["status"]), "M  file\n");
    assert!(!root.join(".git/index.lock").exists());

    #[cfg(not(target_os = "motor"))]
    {
        let output = client.edit_commit(&root, "cquit 9", b"");
        assert_error(&output, "commit aborted");
        assert_eq!(repo.head_id()?.detach(), head);
        assert_eq!(fs::read(root.join(".git/index"))?, index);
        assert!(!root.join(".git/index.lock").exists());
    }

    // An explicit message bypasses the editor and leaves its last file alone.
    let last_message = fs::read(root.join(".git/COMMIT_EDITMSG"))?;
    client.ok(&root, &["commit", "-m", "explicit message"]);
    assert_eq!(
        repo.head_commit()?.message_raw()?.as_bytes(),
        b"explicit message"
    );
    assert_eq!(fs::read(root.join(".git/COMMIT_EDITMSG"))?, last_message);
    client.error(&root, &["commit"], "nothing to commit");

    client.ok(&root, &["checkout", "-b", "topic"]);
    fs::write(root.join("file"), "topic\n")?;
    client.ok(&root, &["add", "file"]);
    client.ok(&root, &["commit", "-m", "topic"]);
    client.ok(&root, &["checkout", "main"]);
    fs::write(root.join("file"), "main\n")?;
    client.ok(&root, &["add", "file"]);
    client.ok(&root, &["commit", "-m", "main"]);
    client.error(&root, &["merge", "topic"], "merge has conflicts");
    fs::write(root.join("file"), "resolved\n")?;
    client.ok(&root, &["add", "file"]);
    let merge_message = fs::read(root.join(".git/MERGE_MSG"))?;
    let output = client.edit_commit(&root, "wq", b":wq\r");
    assert!(output.status.success(), "{output:?}");
    let commit = repo.head_commit()?;
    assert_eq!(commit.parent_ids().count(), 2);
    assert_eq!(commit.message_raw()?.as_bytes(), merge_message);
    assert!(!root.join(".git/gix-operation").exists());
    assert!(!root.join(".git/MERGE_MSG").exists());
    Ok(())
}

#[test]
fn init_stage_commit_recover_switch_and_merge() -> Result {
    let client = Client::new();
    let root = client.0.join("repository");
    fs::create_dir(&root)?;
    fs::write(root.join("sentinel"), "preserve\n")?;
    client.ok(&root, &["init"]);
    assert_eq!(fs::read(root.join(".git/HEAD"))?, b"ref: refs/heads/main\n");
    assert_eq!(fs::read(root.join("sentinel"))?, b"preserve\n");
    fs::write(root.join("-leading"), "cli stage\n")?;
    client.ok(&root, &["add", "--", "-leading"]);
    client.ok(&root, &["unstage", "--", "-leading"]);
    assert_eq!(client.ok(&root, &["status"]), "?? -leading\n?? sentinel\n");
    assert_eq!(fs::read(root.join("-leading"))?, b"cli stage\n");
    assert!(!root.join(".git/index.lock").exists());
    client.ok(&root, &["add", "--", "-leading"]);
    client.ok(
        &root,
        &[
            "-c",
            "user.name=CLI",
            "-c",
            "user.email=cli@example.com",
            "commit",
            "-m",
            "cli-initial",
        ],
    );
    let repo = gix::open(&root)?;
    let commit = repo.head_commit()?;
    assert_eq!(commit.message_raw()?.as_bytes(), b"cli-initial");
    assert_eq!(commit.parent_ids().count(), 0);
    let blob = repo
        .rev_parse_single(b"HEAD:-leading".as_bstr())?
        .object()?
        .try_into_blob()?;
    assert_eq!(blob.data, b"cli stage\n");
    fs::write(root.join("-leading"), "dirty\n")?;
    lines(
        &client.ok(&root, &["diff", "--", "-leading"]),
        &["--- a/-leading", "+++ b/-leading", "-cli stage", "+dirty"],
    );
    client.ok(&root, &["restore", "--", "-leading"]);
    assert_eq!(fs::read(root.join("-leading"))?, b"cli stage\n");
    client.ok(&root, &["branch", "create", "cli-topic"]);
    fs::write(root.join(".git/HEAD.lock"), "foreign\n")?;
    assert!(
        !client
            .command(&root)
            .args(["switch", "cli-topic"])
            .output()?
            .status
            .success()
    );
    assert!(root.join(".git/gix-operation").is_file());
    assert_eq!(
        client.ok(&root, &["recover"]),
        "restored recorded original state\n"
    );
    assert!(!root.join(".git/gix-operation").exists());
    assert_eq!(fs::read(root.join(".git/HEAD"))?, b"ref: refs/heads/main\n");
    assert_eq!(fs::read(root.join(".git/HEAD.lock"))?, b"foreign\n");
    fs::remove_file(root.join(".git/HEAD.lock"))?;
    client.ok(&root, &["switch", "cli-topic"]);
    assert_eq!(
        fs::read(root.join(".git/HEAD"))?,
        b"ref: refs/heads/cli-topic\n"
    );
    client.ok(&root, &["merge", "main"]);
    client.error(
        &root,
        &["merge", "--abort"],
        "repository has no ready merge",
    );
    Ok(())
}

// A local upstream (`branch.<name>.remote = .`) exercises everything in pull but the fetch.
#[test]
fn pull_merges_the_upstream_as_git_does() -> Result {
    let client = Client::new();
    let root = client.0.join("repository");
    client.ok(&client.0, &["init", root.to_str().unwrap()]);
    let identity = [
        "-c",
        "user.name=Test",
        "-c",
        "user.email=test@example.invalid",
    ];
    let commit = |file: &str| {
        fs::write(root.join(file), file).unwrap();
        client.ok(&root, &["add", file]);
        client.ok(&root, &[&identity[..], &["commit", "-m", file]].concat());
    };
    let commit_on_main = |file: &str| {
        client.ok(&root, &["checkout", "main"]);
        commit(file);
        client.ok(&root, &["checkout", "topic"]);
    };
    let tip = |name: &str| {
        let repo = gix::open(&root).unwrap();
        repo.find_reference(name).unwrap().id().detach()
    };
    let head = || gix::open(&root).unwrap().head_id().unwrap().detach();
    commit("base");
    client.error(&root, &["pull"], "branch 'main' has no upstream branch");
    client.ok(&root, &["checkout", "--track", "-b", "topic", "main"]);
    assert_eq!(client.ok(&root, &["pull"]), "Already up to date.\n");
    client.error(
        &root,
        &["pull", "origin"],
        "branch 'topic' has no upstream on remote 'origin'",
    );

    // Behind the upstream: every choice but `pull.ff = false` fast-forwards.
    commit_on_main("upstream-1");
    client.error(
        &root,
        &["-c", "pull.ff=false", "pull"],
        "pull.ff = false asks for a merge commit",
    );
    assert!(!root.join("upstream-1").exists());
    let pulled = client.ok(&root, &["-c", "pull.rebase=true", "pull"]);
    assert!(
        pulled.starts_with("Updating ") && pulled.ends_with("\nFast-forward\n"),
        "{pulled}"
    );
    assert!(root.join("upstream-1").is_file());
    assert_eq!(head(), tip("refs/heads/main"));
    let reflog = fs::read_to_string(root.join(".git/logs/HEAD"))?;
    assert!(
        reflog.trim_end().ends_with("\tpull: Fast-forward"),
        "{reflog}"
    );

    // Diverged: only an explicit choice to merge goes ahead.
    commit("topic-1");
    commit_on_main("upstream-2");
    let ours = head();
    for (args, message) in [
        (
            &["pull"][..],
            "run 'gix pull --rebase' to rebase or 'gix pull --no-rebase' to merge",
        ),
        (&["pull", "--ff-only"], "a fast-forward is not possible"),
        (
            &["-c", "pull.ff=only", "pull"],
            "a fast-forward is not possible",
        ),
        (&["pull", "--rebase", "--no-rebase"], "cannot be used with"),
        (
            &[
                "-c",
                "pull.rebase=false",
                "-c",
                "branch.topic.rebase=merges",
                "pull",
            ],
            "a kind of rebase that gix cannot do",
        ),
        // Empty values: a user configuration outside the test may name an identity.
        (
            &[
                "-c",
                "user.name=",
                "-c",
                "user.email=",
                "pull",
                "--no-rebase",
            ],
            "author identity requires a nonempty name and email",
        ),
    ] {
        client.error(&root, args, message);
    }
    assert_eq!(head(), ours);
    assert!(!root.join("upstream-2").exists());
    let merge = [
        &identity[..],
        &["-c", "pull.ff=only", "pull", "--no-rebase"],
    ]
    .concat();
    assert_eq!(client.ok(&root, &merge), "Merge made.\n");
    let repo = gix::open(&root)?;
    let merged = repo.head_commit()?;
    assert_eq!(
        merged.message_raw()?.as_bytes(),
        b"Merge branch 'main' into topic"
    );
    let theirs = tip("refs/heads/main");
    assert_eq!(
        merged.parent_ids().map(gix::Id::detach).collect::<Vec<_>>(),
        [ours, theirs]
    );
    assert!(root.join("upstream-2").is_file());
    assert_eq!(
        client.ok(&root, &["-c", "pull.rebase=false", "pull", ".", "main"]),
        "Already up to date.\n"
    );

    fs::write(root.join(".git/HEAD"), format!("{theirs}\n"))?;
    client.error(
        &root,
        &["pull", ".", "main"],
        "pull requires HEAD attached to a local branch",
    );
    Ok(())
}

#[test]
fn pull_rebase_replays_local_commits() -> Result {
    let client = Client::new();
    let root = client.0.join("repository");
    client.ok(&client.0, &["init", root.to_str().unwrap()]);
    let identity = [
        "-c",
        "user.name=Test",
        "-c",
        "user.email=test@example.invalid",
    ];
    let other = [
        "-c",
        "user.name=Other",
        "-c",
        "user.email=other@example.invalid",
    ];
    let commit_file = |who: &[&str], message: &str, file: &str, text: &str| {
        fs::write(root.join(file), text).unwrap();
        client.ok(&root, &["add", file]);
        client.ok(&root, &[who, &["commit", "-m", message]].concat());
    };
    // Most commits write their own name into a file of that name.
    let commit = |name: &str| commit_file(&identity, name, name, name);
    let on_main = |message: &str, file: &str, text: &str| {
        client.ok(&root, &["checkout", "main"]);
        commit_file(&identity, message, file, text);
        client.ok(&root, &["checkout", "topic"]);
    };
    // Subject, author and committer of every commit on the first-parent line, newest first.
    let history = || {
        let repo = gix::open(&root).unwrap();
        let mut commit = repo.head_commit().unwrap();
        let mut seen = Vec::new();
        loop {
            let parent = {
                let decoded = commit.decode().unwrap();
                seen.push(format!(
                    "{} {}/{}",
                    decoded.message.trim().as_bstr(),
                    decoded.author().unwrap().name,
                    decoded.committer().unwrap().name
                ));
                decoded.parents().next()
            };
            let Some(parent) = parent else {
                return seen;
            };
            commit = repo.find_commit(parent).unwrap();
        }
    };
    let pull = |args: &[&str]| client.ok(&root, &[&identity[..], args].concat());
    let last_reflog = |name: &str| {
        let log = fs::read_to_string(root.join(".git/logs").join(name)).unwrap();
        let line = log.lines().last().unwrap();
        line.split_once('\t').unwrap().1.to_owned()
    };
    let rev = |name: &str| {
        let repo = gix::open(&root).unwrap();
        repo.rev_parse_single(name).unwrap().detach().to_string()
    };

    commit("base");
    client.ok(&root, &["checkout", "--track", "-b", "topic", "main"]);
    commit_file(&other, "topic-1", "topic-1", "topic-1");
    assert_eq!(
        pull(&["pull", "--rebase"]),
        "Current branch topic is up to date.\n"
    );

    // The upstream has two changes that the branch makes too. `shared` is a commit of its
    // own there, with the same patch. `also` came with another file in one commit.
    on_main("shared", "shared", "shared");
    client.ok(&root, &["checkout", "main"]);
    fs::write(root.join("also"), "also")?;
    client.ok(&root, &["add", "also"]);
    commit_file(&identity, "also and more", "more", "more");
    client.ok(&root, &["checkout", "topic"]);
    // The branch also has a merge of its own.
    client.ok(&root, &["checkout", "-b", "side"]);
    commit("side-1");
    client.ok(&root, &["checkout", "topic"]);
    commit("shared");
    let shared = rev("HEAD");
    commit("also");
    let also = rev("HEAD");
    client.ok(&root, &[&identity[..], &["merge", "side"]].concat());
    commit("topic-2");
    let upstream = rev("main");
    // Git leaves `shared` out before it replays anything, and `also` when its replay
    // changes nothing. `--rebase` on the command line overrides `pull.ff = only`.
    assert_eq!(
        pull(&["-c", "pull.ff=only", "pull", "--rebase"]),
        format!(
            "warning: skipped previously applied commit {} (shared)\n\
             dropping {} (also) -- patch contents already upstream\n\
             Successfully rebased and updated refs/heads/topic.\n",
            &shared[..7],
            &also[..7]
        )
    );
    assert_eq!(
        history(),
        [
            "topic-2 Test/Test",
            "side-1 Test/Test",
            "topic-1 Other/Test",
            "also and more Test/Test",
            "shared Test/Test",
            "base Test/Test",
        ]
    );
    let finished = format!("pull --rebase (finish): refs/heads/topic onto {upstream}");
    assert_eq!(last_reflog("HEAD"), finished);
    assert_eq!(last_reflog("refs/heads/topic"), finished);
    assert_eq!(
        fs::read(root.join(".git/HEAD"))?,
        b"ref: refs/heads/topic\n"
    );
    assert_eq!(client.ok(&root, &["status"]), "");
    for file in ["topic-1", "side-1", "topic-2", "shared", "also", "more"] {
        assert_eq!(fs::read_to_string(root.join(file))?, file);
    }

    // The settings ask for a rebase as well. The one of the branch wins.
    on_main("upstream-2", "upstream-2", "upstream-2");
    commit("topic-3");
    let configured = ["-c", "pull.rebase=false", "-c", "branch.topic.rebase=true"];
    assert_eq!(
        pull(&[&configured[..], &["-c", "pull.ff=false", "pull"]].concat()),
        "Successfully rebased and updated refs/heads/topic.\n"
    );
    assert_eq!(
        history()[..5],
        [
            "topic-3 Test/Test",
            "topic-2 Test/Test",
            "side-1 Test/Test",
            "topic-1 Other/Test",
            "upstream-2 Test/Test",
        ]
    );
    assert!(last_reflog("HEAD").starts_with("pull (finish): refs/heads/topic onto "));

    // A missing identity stops the rebase before anything changes.
    on_main("theirs", "base", "theirs\n");
    commit_file(&identity, "mine", "base", "mine\n");
    let mine = rev("HEAD");
    commit("topic-4");
    let before = rev("HEAD");
    client.error(
        &root,
        &["-c", "user.name=", "-c", "user.email=", "pull", "--rebase"],
        "author identity requires a nonempty name and email",
    );
    assert_eq!(rev("HEAD"), before);
    assert_eq!(client.ok(&root, &["status"]), "");
    assert!(!root.join(".git/gix-operation").exists());

    // A conflict stops the rebase at the last commit that applied, with the conflict in
    // the files. The branch itself does not move.
    let stops_at = |commit: &str, subject: &str| {
        let mut pull = client.command(&root);
        pull.args(identity).args(["pull", "--rebase"]);
        let expected = format!(
            "could not apply {} ({subject})\n\nResolve the conflict in your files",
            &commit[..7]
        );
        assert_error(&pull.output().unwrap(), &expected);
    };
    stops_at(&mine, "mine");
    assert_eq!(
        fs::read_to_string(root.join("base"))?,
        format!(
            "<<<<<<< HEAD\ntheirs\n=======\nmine\n>>>>>>> {} (mine)\n",
            &mine[..7]
        )
    );
    assert_eq!(
        client.ok(&root, &["status"]),
        "operation rebase ready\nUU base\n"
    );
    assert_eq!(
        client.ok(&root, &["branch"]),
        "* (no branch, rebasing topic)\n  main\n  side\n  topic\n"
    );
    assert_eq!(history()[0], "topic-3 Test/Test");
    assert_eq!(rev("refs/heads/topic"), before);
    assert_eq!(
        fs::read_to_string(root.join(".git/HEAD"))?,
        format!("{}\n", rev("HEAD"))
    );
    let in_progress = "a rebase is in progress; run 'gix rebase --continue'";
    for (args, message) in [
        (&["switch", "main"][..], in_progress),
        (&["pull"], in_progress),
        (&["merge", "main"], in_progress),
        (&["recover"], in_progress),
        (&["restore", "base"], in_progress),
        (&["unstage", "base"], in_progress),
        (
            &["commit", "-m", "resolved"],
            "a rebase is stopped at a conflict",
        ),
        (&["merge", "--abort"], "operation is not a ready merge"),
    ] {
        client.error(&root, &[&identity[..], args].concat(), message);
    }

    assert_eq!(client.ok(&root, &["rebase", "--abort"]), "");
    assert_eq!(
        fs::read(root.join(".git/HEAD"))?,
        b"ref: refs/heads/topic\n"
    );
    assert_eq!(rev("HEAD"), before);
    assert_eq!(client.ok(&root, &["status"]), "");
    assert_eq!(fs::read_to_string(root.join("base"))?, "mine\n");
    assert!(!root.join(".git/gix-operation").exists());
    assert_eq!(
        last_reflog("HEAD"),
        "rebase (abort): returning to refs/heads/topic"
    );
    for action in ["--continue", "--skip", "--abort"] {
        client.error(&root, &["rebase", action], "no rebase is in progress");
    }

    // Again. This time the conflict is resolved, and the rebase goes on to its end.
    stops_at(&mine, "mine");
    client.error(
        &root,
        &["rebase", "--continue"],
        "a conflict is not resolved yet",
    );
    fs::write(root.join("base"), "resolved\n")?;
    client.ok(&root, &["add", "base"]);
    fs::write(root.join("topic-1"), "not staged")?;
    client.error(&root, &["rebase", "--continue"], "has local changes");
    fs::write(root.join("topic-1"), "topic-1")?;
    let rebased = "Successfully rebased and updated refs/heads/topic.\n";
    assert_eq!(pull(&["rebase", "--continue"]), rebased);
    assert_eq!(
        history()[..3],
        ["topic-4 Test/Test", "mine Test/Test", "topic-3 Test/Test"]
    );
    assert_eq!(fs::read_to_string(root.join("base"))?, "resolved\n");
    assert_eq!(
        fs::read(root.join(".git/HEAD"))?,
        b"ref: refs/heads/topic\n"
    );
    assert_eq!(client.ok(&root, &["status"]), "");
    assert!(!root.join(".git/gix-operation").exists());
    assert_eq!(
        last_reflog("HEAD"),
        "rebase (finish): returning to refs/heads/topic"
    );
    assert_eq!(
        last_reflog("refs/heads/topic"),
        format!("rebase (finish): refs/heads/topic onto {}", rev("main"))
    );

    // Both sides add the same file. The commit of the branch is skipped.
    on_main("their clash", "clash", "theirs\n");
    commit_file(&identity, "my clash", "clash", "mine\n");
    let clash = rev("HEAD");
    commit("topic-5");
    stops_at(&clash, "my clash");
    assert_eq!(
        client.ok(&root, &["status"]),
        "operation rebase ready\nUU clash\n"
    );
    assert_eq!(pull(&["rebase", "--skip"]), rebased);
    assert_eq!(
        history()[..3],
        ["topic-5 Test/Test", "topic-4 Test/Test", "mine Test/Test"]
    );
    assert_eq!(fs::read_to_string(root.join("clash"))?, "theirs\n");
    assert_eq!(client.ok(&root, &["status"]), "");

    // A resolution that takes the upstream version leaves nothing of the commit, so the
    // commit is dropped.
    on_main("their change", "clash", "theirs again\n");
    commit_file(&identity, "my change", "clash", "mine again\n");
    let change = rev("HEAD");
    commit("topic-6");
    stops_at(&change, "my change");
    fs::write(root.join("clash"), "theirs again\n")?;
    client.ok(&root, &["add", "clash"]);
    assert_eq!(pull(&["rebase", "--continue"]), rebased);
    assert_eq!(history()[..2], ["topic-6 Test/Test", "topic-5 Test/Test"]);
    assert_eq!(fs::read_to_string(root.join("clash"))?, "theirs again\n");
    assert_eq!(client.ok(&root, &["status"]), "");

    // The last commit of the branch conflicts. Resolving it ends the rebase.
    on_main("their end", "clash", "their end\n");
    commit_file(&identity, "my end", "clash", "my end\n");
    stops_at(&rev("HEAD"), "my end");
    fs::write(root.join("clash"), "both ends\n")?;
    client.ok(&root, &["add", "clash"]);
    assert_eq!(pull(&["rebase", "--continue"]), rebased);
    assert_eq!(history()[..2], ["my end Test/Test", "topic-6 Test/Test"]);
    assert_eq!(fs::read_to_string(root.join("clash"))?, "both ends\n");

    // Again the last commit conflicts. Skipping it ends the rebase too, and that makes
    // no commit, so it needs no identity.
    on_main("their close", "close", "their close\n");
    commit_file(&identity, "my close", "close", "my close\n");
    stops_at(&rev("HEAD"), "my close");
    let replayed = rev("HEAD");
    let anonymous = ["-c", "user.name=", "-c", "user.email=", "rebase", "--skip"];
    assert_eq!(client.ok(&root, &anonymous), rebased);
    assert_eq!(history()[0], "my end Test/Test");
    assert_eq!(rev("HEAD"), replayed);
    assert_eq!(fs::read_to_string(root.join("close"))?, "their close\n");
    assert_eq!(client.ok(&root, &["status"]), "");
    Ok(())
}

#[test]
fn rebase_pauses_before_a_conflict_it_cannot_show() -> Result {
    let client = Client::new();
    let root = client.0.join("repository");
    client.ok(&client.0, &["init", root.to_str().unwrap()]);
    let identity = [
        "-c",
        "user.name=Test",
        "-c",
        "user.email=test@example.invalid",
    ];
    let gix = |args: &[&str]| client.ok(&root, &[&identity[..], args].concat());
    let commit = |message: &str, file: &str, bytes: &[u8]| {
        fs::write(root.join(file), bytes).unwrap();
        gix(&["add", file]);
        gix(&["commit", "-m", message]);
    };
    // Both sides change a binary file. Gix cannot write such a conflict into the file.
    commit("base", "data", &[0, b'b']);
    gix(&["checkout", "--track", "-b", "topic", "main"]);
    commit("first", "first", b"first\n");
    commit("my data", "data", &[0, b'm']);
    let conflicting = gix::open(&root)?.head_id()?.to_string();
    commit("last", "last", b"last\n");
    gix(&["checkout", "main"]);
    commit("their data", "data", &[0, b't']);
    gix(&["checkout", "topic"]);

    let cannot_show = format!(
        "could not apply {} (my data)\n\nGix cannot show this kind of conflict. \
         The rebase is paused before the commit.",
        &conflicting[..7]
    );
    let paused = || {
        assert_eq!(client.ok(&root, &["status"]), "operation rebase paused\n");
        assert_eq!(
            client.ok(&root, &["branch"]),
            "* (no branch, rebasing topic)\n  main\n  topic\n"
        );
        // The files are those of the last commit that applied, on top of the upstream.
        assert_eq!(fs::read(root.join("data")).unwrap(), [0, b't']);
        assert!(root.join("first").is_file() && !root.join("last").exists());
    };
    client.error(
        &root,
        &[&identity[..], &["pull", "--rebase"]].concat(),
        &cannot_show,
    );
    paused();
    // Going on meets the same commit again, and nothing can be staged for it.
    client.error(
        &root,
        &[&identity[..], &["rebase", "--continue"]].concat(),
        &cannot_show,
    );
    paused();
    client.error(&root, &["add", "data"], "a rebase is in progress");

    assert_eq!(
        gix(&["rebase", "--skip"]),
        "Successfully rebased and updated refs/heads/topic.\n"
    );
    assert_eq!(
        fs::read(root.join(".git/HEAD"))?,
        b"ref: refs/heads/topic\n"
    );
    assert_eq!(client.ok(&root, &["status"]), "");
    assert_eq!(fs::read(root.join("data"))?, [0, b't']);
    assert!(root.join("first").is_file() && root.join("last").is_file());
    let subjects: Vec<_> = gix(&["log"])
        .lines()
        .map(|line| line.split_once(' ').unwrap().1.to_owned())
        .collect();
    assert_eq!(subjects, ["last", "first", "their data", "base"]);
    Ok(())
}

#[test]
fn pull_rebase_leaves_out_what_a_rewritten_upstream_dropped() -> Result {
    let client = Client::new();
    let root = client.0.join("repository");
    client.ok(&client.0, &["init", root.to_str().unwrap()]);
    let identity = [
        "-c",
        "user.name=Test",
        "-c",
        "user.email=test@example.invalid",
    ];
    let gix = |args: &[&str]| client.ok(&root, &[&identity[..], args].concat());
    let commit = |message: &str, file: &str, text: &str| {
        fs::write(root.join(file), text).unwrap();
        gix(&["add", file]);
        gix(&["commit", "-m", message]);
        gix::open(&root).unwrap().head_id().unwrap().to_string()
    };
    // The branch `topic` starts at the commit `dropped` of its upstream `main`.
    let base = commit("base", "base", "base\n");
    let dropped = commit("dropped", "file", "old\n");
    gix(&["checkout", "--track", "-b", "topic", "main"]);
    commit("mine", "mine", "mine\n");
    // Then `main` is rewritten, as by a forced fetch: `kept` takes the place of `dropped`
    // and conflicts with it. Only the reflog of `main` still knows `dropped`.
    gix(&["checkout", "-b", "rewritten", &base]);
    let kept = commit("kept", "file", "new\n");
    gix(&["checkout", "topic"]);
    fs::write(root.join(".git/refs/heads/main"), format!("{kept}\n"))?;
    let log = root.join(".git/logs/refs/heads/main");
    let line = format!("{dropped} {kept} Test <test@example.invalid> 0 +0000\tforced\n");
    fs::write(&log, fs::read_to_string(&log)? + &line)?;

    // The rebase replays `mine` alone. Replaying `dropped` too would stop at a conflict.
    assert_eq!(
        gix(&["pull", "--rebase"]),
        "Successfully rebased and updated refs/heads/topic.\n"
    );
    let subjects: Vec<_> = gix(&["log"])
        .lines()
        .map(|line| line.split_once(' ').unwrap().1.to_owned())
        .collect();
    assert_eq!(subjects, ["mine", "kept", "base"]);
    assert_eq!(fs::read_to_string(root.join("file"))?, "new\n");
    assert_eq!(client.ok(&root, &["status"]), "");

    // A commit counts as dropped by the upstream only if the reflog names it. Here `main`
    // takes `early` and `ahead` in one step, so its reflog names `ahead` alone. Then
    // `main` is rewritten without them. The branch `other` has `early`, and nothing shows
    // that it is not a commit of that branch: it is replayed, and it conflicts.
    gix(&["checkout", "--track", "-b", "other", "main"]);
    let early = commit("early", "file", "early\n");
    commit("late", "late", "late\n");
    gix(&["checkout", "-b", "ahead", &early]);
    let ahead = commit("ahead", "ahead", "ahead\n");
    gix(&["checkout", "-b", "rewritten-again", &kept]);
    let again = commit("kept again", "file", "newer\n");
    gix(&["checkout", "other"]);
    fs::write(root.join(".git/refs/heads/main"), format!("{again}\n"))?;
    let lines = format!(
        "{kept} {ahead} Test <test@example.invalid> 0 +0000\tfast-forward\n\
         {ahead} {again} Test <test@example.invalid> 0 +0000\tforced\n"
    );
    fs::write(&log, fs::read_to_string(&log)? + &lines)?;
    client.error(
        &root,
        &[&identity[..], &["pull", "--rebase"]].concat(),
        &format!("could not apply {} (early)", &early[..7]),
    );
    Ok(())
}

#[test]
fn relative_paths_are_relative_to_the_invocation_directory() -> Result {
    let client = Client::new();
    let root = client.0.join("repository");
    client.ok(&client.0, &["init", root.to_str().unwrap()]);
    let deep = root.join("sub/deep");
    fs::create_dir_all(&deep)?;
    fs::write(deep.join("file"), "base\n")?;
    client.ok(&deep, &["add", "file"]);
    client.ok(
        &root,
        &[
            "-c",
            "user.name=Test",
            "-c",
            "user.email=test@example.invalid",
            "commit",
            "-m",
            "base",
        ],
    );
    fs::write(deep.join("file"), "changed\n")?;
    fs::write(root.join("root-untracked"), "root\n")?;
    assert_eq!(
        client.ok(&deep, &["status"]),
        "?? ../../root-untracked\n M file\n"
    );
    lines(
        &client.ok(&deep, &["diff", "file"]),
        &[
            "--- a/sub/deep/file",
            "+++ b/sub/deep/file",
            "-base",
            "+changed",
        ],
    );
    client.ok(&deep, &["add", "../.."]);
    assert_eq!(
        client.ok(&deep, &["status"]),
        "A  ../../root-untracked\nM  file\n"
    );
    client.ok(&deep, &["unstage", "file"]);
    assert_eq!(
        client.ok(&deep, &["status"]),
        "A  ../../root-untracked\n M file\n"
    );
    client.ok(&deep, &["restore", "file"]);
    assert_eq!(client.ok(&deep, &["status"]), "A  ../../root-untracked\n");
    assert!(!root.join(".git/index.lock").exists());
    Ok(())
}

#[test]
fn refs_configuration_policy_and_read_only_status() -> Result {
    let client = Client::new();
    let root = client.0.join("repository");
    repository::create(&root)?;
    let opened = motor_gix::repository::open(&root, &[], false)?;
    motor_gix::checkout::initial(&opened, &motor_gix::cancellation::Cancellation::new())?;
    let head = opened.repo.head_id()?.detach();
    let parent = opened.repo.rev_parse_single(b"HEAD^".as_bstr())?.detach();
    client.ok(&root, &["branch", "create", "cli-earlier", "HEAD^"]);
    client.ok(&root, &["tag", "create", "cli-head"]);
    assert_eq!(client.ok(&root, &["branch", "list"]), "cli-earlier\nmain\n");
    assert_eq!(client.ok(&root, &["tag", "list"]), "cli-head\n");
    let repo = gix::open(&root)?;
    assert_eq!(repo.find_reference("refs/heads/cli-earlier")?.id(), parent);
    assert_eq!(repo.find_reference("refs/tags/cli-head")?.id(), head);
    fs::create_dir(root.join(".git/refs/replace"))?;
    fs::write(
        root.join(format!(".git/refs/replace/{head}")),
        format!("{parent}\n"),
    )?;
    fs::write(root.join(".git/info/grafts"), format!("{head}\n"))?;
    let log = format!(
        "{:.12} second\n{:.12} initial\n",
        head.to_string(),
        parent.to_string()
    );
    assert_eq!(client.ok(&root, &["-c", "core.abbrev=12", "log"]), log);
    for variable in ["GIT_INDEX_FILE", "GIT_WORK_TREE"] {
        let output = client
            .command(&root)
            .env(variable, client.0.join("unselected"))
            .arg("log")
            .output()?;
        assert_error(&output, &format!("{variable} is not supported"));
    }
    let config_path = root.join(".git/config");
    let config = fs::read_to_string(&config_path)?;
    fs::write(
        &config_path,
        format!("{config}\n[gitoxide \"core\"]\nindexFile = unselected-index\n"),
    )?;
    client.error(
        &root,
        &["log"],
        "repository configuration selected a different index",
    );
    fs::write(config_path, config)?;
    fs::write(
        root.join(".git/info/attributes"),
        "editable filter=blocked\n",
    )?;
    client.error(
        &root,
        &[
            "-c",
            "filter.blocked.clean=must-not-run",
            "-c",
            "filter.blocked.required=true",
            "status",
        ],
        "path 'editable' uses unsupported filter 'blocked'",
    );
    fs::write(
        root.join(".git/info/attributes"),
        "editable filter=required-only\n",
    )?;
    client.error(
        &root,
        &["-c", "filter.required-only.required=true", "status"],
        "unsupported filter 'required-only'",
    );
    fs::remove_file(root.join(".git/info/attributes"))?;
    fs::write(root.join("café"), "UTF8\n")?;
    let index = fs::read(root.join(".git/index"))?;
    assert_eq!(client.ok(&root, &["status"]), " M café\n");
    assert_eq!(fs::read(root.join(".git/index"))?, index);
    fs::create_dir_all(root.join("discovery/deep"))?;
    assert_eq!(
        client.ok(
            &root.join("discovery/deep"),
            &["-c", "core.abbrev=12", "log"]
        ),
        log
    );
    Ok(())
}

#[test]
#[cfg_attr(
    target_os = "motor",
    ignore = "pipe closure is not reported as BrokenPipe; see docs/plans/future-work.md"
)]
fn closed_stdout_reports_broken_pipe() -> Result {
    let client = Client::new();
    let root = client.0.join("repository");
    repository::create(&root)?;
    #[cfg(not(target_os = "motor"))]
    let output = {
        let (reader, writer) = std::io::pipe()?;
        drop(reader);
        client
            .command(&root)
            .arg("log")
            .stdout(Stdio::from(writer))
            .stderr(Stdio::piped())
            .output()?
    };
    #[cfg(target_os = "motor")]
    let output = {
        // Motor supports captured child pipes, not std::io::pipe(). A title
        // larger than its one-page pipe makes early successful exit impossible
        // even if gix runs before this parent drops the captured reader.
        let opened = motor_gix::repository::open(
            &root,
            &["user.name=Native Test", "user.email=native@example.test"],
            false,
        )?;
        let head = opened.repo.head_id()?.detach();
        let tree = opened.repo.find_commit(head)?.tree_id()?.detach();
        let commit = opened
            .repo
            .new_commit("x".repeat(64 * 1024), tree, [head])?
            .id;
        fs::write(root.join(".git/HEAD"), format!("{commit}\n"))?;
        let mut child = client
            .command(&root)
            .arg("log")
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?;
        drop(child.stdout.take().unwrap());
        child.wait_with_output()?
    };
    assert_error(&output, "Broken pipe");
    let diagnostic = String::from_utf8_lossy(&output.stderr);
    assert!(diagnostic.starts_with("gix: "), "{diagnostic}");
    assert!(!diagnostic.contains("panicked"));
    Ok(())
}

#[cfg(unix)]
#[test]
fn user_configuration_paths_are_reported_without_running_git() -> Result {
    use std::os::unix::fs::PermissionsExt;
    let client = Client::new();
    let root = client.0.join("repository");
    repository::create(&root)?;
    for (path, text) in [
        ("xdg/git/config", "[core]\nabbrev = 6\n".to_owned()),
        ("included.gitconfig", "[core]\nabbrev = 9\n".to_owned()),
        (
            "command-only.gitconfig",
            "[merge \"path-only\"]\ndriver = must-not-run\n".to_owned(),
        ),
        (
            "home/.gitconfig",
            format!(
                "[core]\nabbrev = 8\n[include]\npath = {}\npath = {}\n",
                client.0.join("included.gitconfig").display(),
                client.0.join("command-only.gitconfig").display()
            ),
        ),
    ] {
        fs::write(client.0.join(path), text)?;
    }
    fs::write(
        client.0.join("bin/git"),
        "#!/bin/sh\n: > \"$GIX_FAKE_GIT_SENTINEL\"\nexit 97\n",
    )?;
    fs::set_permissions(client.0.join("bin/git"), fs::Permissions::from_mode(0o755))?;
    let output = client
        .command(&root)
        .args(["-c", "core.abbrev=12", "--config-paths", "log"])
        .output()?;
    assert!(output.status.success(), "{output:?}");
    let reported = String::from_utf8(output.stderr)?;
    for path in [
        client.0.join("xdg/git/config"),
        client.0.join("home/.gitconfig"),
        client.0.join("included.gitconfig"),
        client.0.join("command-only.gitconfig"),
        root.join(".git/config"),
    ] {
        assert!(
            reported.contains(path.to_str().unwrap()),
            "{}: {reported}",
            path.display()
        );
    }
    let repo = gix::open(&root)?;
    let head = repo.head_id()?.detach();
    let parent = repo.rev_parse_single(b"HEAD^".as_bstr())?.detach();
    assert_eq!(
        String::from_utf8(output.stdout)?,
        format!(
            "{:.12} second\n{:.12} initial\n",
            head.to_string(),
            parent.to_string()
        )
    );
    assert!(!client.0.join("git-invoked").exists());
    Ok(())
}

#[test]
fn switch_and_merge_keep_the_directory_they_are_started_in() -> Result {
    let client = Client::new();
    let root = client.0.join("repository");
    client.ok(&client.0, &["init", root.to_str().unwrap()]);
    let commit = |message: &str| {
        client.ok(&root, &["add", "-A"]);
        let identity = [
            "-c",
            "user.name=Test",
            "-c",
            "user.email=test@example.invalid",
        ];
        client.ok(&root, &[&identity[..], &["commit", "-m", message]].concat());
    };
    // `main` has the directory `d`, `gone` has nothing there, and `file` has a file.
    fs::create_dir_all(root.join("d/e"))?;
    for path in ["top", "d/f", "d/e/g"] {
        fs::write(root.join(path), "contents\n")?;
    }
    commit("a directory");
    client.ok(&root, &["checkout", "-b", "gone"]);
    fs::remove_dir_all(root.join("d"))?;
    commit("no directory");
    client.ok(&root, &["checkout", "-b", "file"]);
    fs::write(root.join("d"), "a file\n")?;
    commit("a file");
    client.ok(&root, &["switch", "main"]);

    // As Git: the directory that the command is started in stays when the switch
    // empties it. The directories below it go, and so does one that it is not in.
    client.ok(&root.join("d"), &["switch", "gone"]);
    assert!(!root.join("d/e").exists());
    fs::remove_dir(root.join("d"))?;
    client.ok(&root, &["switch", "main"]);
    client.ok(&root.join("d/e"), &["checkout", "gone"]);
    fs::remove_dir(root.join("d/e"))?;
    fs::remove_dir(root.join("d"))?;
    client.ok(&root, &["switch", "main"]);
    client.ok(&root, &["switch", "gone"]);
    assert!(!root.join("d").exists());
    client.ok(&root, &["switch", "main"]);

    // A file does not take its place: Git refuses that, and so does gix.
    let refusal = "worktree path 'd' is the current working directory and would be removed";
    client.error(&root.join("d"), &["switch", "file"], refusal);
    client.error(&root.join("d"), &["merge", "file"], refusal);
    assert_eq!(client.ok(&root, &["status"]), "");
    assert_eq!(fs::read(root.join(".git/HEAD"))?, b"ref: refs/heads/main\n");
    assert_eq!(fs::read_to_string(root.join("d/e/g"))?, "contents\n");
    // Started in a directory below it, the directory makes way for the file, as in Git.
    client.ok(&root.join("d/e"), &["switch", "file"]);
    assert_eq!(fs::read_to_string(root.join("d"))?, "a file\n");
    client.ok(&root, &["switch", "main"]);

    // A merge treats the start directory as a switch does.
    client.ok(&root.join("d"), &["merge", "gone"]);
    fs::remove_dir(root.join("d"))?;
    assert_eq!(client.ok(&root, &["status"]), "");
    Ok(())
}

/// What `git diff` writes for the changes that `diff_writes_what_git_writes_and_apply_reads_it`
/// makes. It was written by Git 2.43, so the test needs no Git.
const WORKTREE_PATCH: &str = concat!(
    "diff --git \"a/caf\\303\\251\" \"b/caf\\303\\251\"\n",
    "index 4ae8ef0..765140b 100644\n",
    "--- \"a/caf\\303\\251\"\n",
    "+++ \"b/caf\\303\\251\"\n",
    "@@ -1 +1 @@\n",
    "-u\n",
    "+U\n",
    "diff --git a/d/e/deep b/d/e/deep\n",
    "deleted file mode 100644\n",
    "index 4cdb226..0000000\n",
    "--- a/d/e/deep\n",
    "+++ /dev/null\n",
    "@@ -1 +0,0 @@\n",
    "-deep\n",
    "diff --git a/gone-empty b/gone-empty\n",
    "deleted file mode 100644\n",
    "index e69de29..0000000\n",
    "diff --git a/it's b/it's\n",
    "index bca70f3..73c52c3 100644\n",
    "--- a/it's\n",
    "+++ b/it's\n",
    "@@ -1 +1 @@\n",
    "-q\n",
    "+Q\n",
    "diff --git a/noeol b/noeol\n",
    "index eeed123..e84fa9b 100644\n",
    "--- a/noeol\n",
    "+++ b/noeol\n",
    "@@ -1 +1 @@\n",
    "-tail\n",
    "\\ No newline at end of file\n",
    "+tail\n",
    "diff --git a/text b/text\n",
    "index 624b469..2067ace 100644\n",
    "--- a/text\n",
    "+++ b/text\n",
    "@@ -1,5 +1,5 @@\n",
    " line 1\n",
    "-line 2\n",
    "+line two\n",
    " line 3\n",
    " line 4\n",
    " line 5\n",
    "@@ -8,5 +8,5 @@ line 7\n",
    " line 8\n",
    " line 9\n",
    " line 10\n",
    "-line 11\n",
    "+line eleven\n",
    " line 12\n",
    "diff --git a/with space b/with space\n",
    "index f05367e..9d8fed6 100644\n",
    "--- a/with space\t\n",
    "+++ b/with space\t\n",
    "@@ -1 +1 @@\n",
    "-sp\n",
    "+SP\n",
);

#[test]
fn diff_writes_what_git_writes_and_apply_reads_it() -> Result {
    let client = Client::new();
    let root = client.0.join("repository");
    client.ok(&client.0, &["init", root.to_str().unwrap()]);
    let text = |change: fn(usize) -> Option<&'static str>| {
        let line = |n| change(n).map_or(format!("line {n}\n"), |line| format!("{line}\n"));
        (1..=12).map(line).collect::<String>()
    };
    let base = [
        ("text", text(|_| None)),
        ("with space", "sp\n".into()),
        ("it's", "q\n".into()),
        ("caf\u{e9}", "u\n".into()),
        ("noeol", "tail".into()),
        ("d/e/deep", "deep\n".into()),
        ("gone-empty", String::new()),
        ("exec", "x\n".into()),
    ];
    fs::create_dir_all(root.join("d/e"))?;
    for (path, contents) in &base {
        fs::write(root.join(path), contents)?;
    }
    client.ok(&root, &["add", "-A"]);
    client.ok(
        &root,
        &[
            "-c",
            "user.name=Test",
            "-c",
            "user.email=test@example.invalid",
            "commit",
            "-m",
            "base",
        ],
    );
    let change = || -> Result {
        fs::write(
            root.join("text"),
            text(|n| match n {
                2 => Some("line two"),
                11 => Some("line eleven"),
                _ => None,
            }),
        )?;
        for (path, contents) in [
            ("with space", "SP\n"),
            ("it's", "Q\n"),
            ("caf\u{e9}", "U\n"),
            ("noeol", "tail\n"),
        ] {
            fs::write(root.join(path), contents)?;
        }
        fs::remove_file(root.join("d/e/deep"))?;
        fs::remove_file(root.join("gone-empty"))?;
        Ok(())
    };
    let is_base = || {
        assert_eq!(client.ok(&root, &["status"]), "");
        for (path, contents) in &base {
            assert_eq!(&fs::read_to_string(root.join(path)).unwrap(), contents);
        }
    };
    change()?;
    assert_eq!(client.ok(&root, &["diff"]), WORKTREE_PATCH);
    let patch = client.0.join("worktree.diff");
    fs::write(&patch, WORKTREE_PATCH)?;
    let patch = patch.to_str().unwrap();
    let index = fs::read(root.join(".git/index"))?;

    // Applying the patch to the files as they were makes the same changes again.
    client.ok(&root, &["restore", "."]);
    is_base();
    assert_eq!(client.ok(&root, &["apply", "--check", patch]), "");
    is_base();
    assert_eq!(client.ok(&root, &["apply", patch]), "");
    assert_eq!(client.ok(&root, &["diff"]), WORKTREE_PATCH);
    assert!(!root.join("d").exists(), "an emptied directory stayed");
    assert_eq!(fs::read(root.join(".git/index"))?, index);
    assert!(!root.join(".git/index.lock").exists());
    // It does not apply twice, and it applies backwards.
    client.error(&root, &["apply", "--check", patch], "patch failed: text:1");
    assert_eq!(client.ok(&root, &["apply", "-R", "--check", patch]), "");
    assert_eq!(client.ok(&root, &["apply", "-R", patch]), "");
    is_base();

    // The patch comes from standard input if no file is named, or if `-` is.
    for args in [&["apply"][..], &["apply", "-"]] {
        let mut child = client
            .command(&root)
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?;
        child
            .stdin
            .take()
            .unwrap()
            .write_all(WORKTREE_PATCH.as_bytes())?;
        let output = child.wait_with_output()?;
        assert!(output.status.success(), "{output:?}");
        assert_eq!(client.ok(&root, &["diff"]), WORKTREE_PATCH);
        client.ok(&root, &["restore", "."]);
    }

    // Started in a subdirectory, apply leaves out the files outside of it. As Git, it
    // does not remove the directory that it was started in, also when that is empty now.
    assert_eq!(client.ok(&root.join("d/e"), &["apply", patch]), "");
    assert_eq!(client.ok(&root, &["status"]), " D d/e/deep\n");
    assert!(root.join("d/e").is_dir(), "the start directory is gone");
    client.ok(&root, &["restore", "."]);
    assert_eq!(client.ok(&root.join("d"), &["apply", patch]), "");
    assert!(root.join("d").is_dir() && !root.join("d/e").exists());
    client.ok(&root, &["restore", "."]);

    // One hunk that does not match, and nothing is changed. Every file that does not
    // apply is named, in the words of Git.
    fs::write(
        root.join("text"),
        text(|n| (n == 3).then_some("line three")),
    )?;
    fs::write(root.join("with space"), "other\n")?;
    let output = client.command(&root).args(["apply", patch]).output()?;
    assert_eq!(output.status.code(), Some(1));
    assert_eq!(
        String::from_utf8(output.stderr)?,
        "gix: patch failed: text:1\ngix: text: patch does not apply\n\
         gix: patch failed: with space:1\ngix: with space: patch does not apply\n"
    );
    assert_eq!(client.ok(&root, &["status"]), " M text\n M with space\n");
    assert_eq!(fs::read_to_string(root.join("it's"))?, "q\n");
    assert!(root.join("d/e/deep").is_file());
    // A hunk is found a few lines away from where the patch has it.
    fs::write(root.join("with space"), "sp\n")?;
    fs::write(
        root.join("text"),
        text(|n| (n == 6).then_some("line 6\n0\n0\n0")),
    )?;
    client.ok(&root, &["apply", patch]);
    let moved = text(|n| match n {
        2 => Some("line two"),
        6 => Some("line 6\n0\n0\n0"),
        11 => Some("line eleven"),
        _ => None,
    });
    assert_eq!(fs::read_to_string(root.join("text"))?, moved);
    client.ok(&root, &["restore", "."]);

    // A mode is applied and shown as Git shows it.
    let mode = "diff --git a/exec b/exec\nold mode 100644\nnew mode 100755\n";
    fs::write(client.0.join("mode.diff"), mode)?;
    let mode_patch = client.0.join("mode.diff");
    client.ok(&root, &["apply", mode_patch.to_str().unwrap()]);
    assert_eq!(client.ok(&root, &["diff"]), mode);
    client.ok(&root, &["apply", "-R", mode_patch.to_str().unwrap()]);
    is_base();

    // A patch file that cannot be read stops the run. The file that the patch file before
    // it changed stays changed.
    client.error(
        &root,
        &["apply", mode_patch.to_str().unwrap(), "missing.diff"],
        "can't open patch 'missing.diff'",
    );
    assert_eq!(client.ok(&root, &["status"]), " M exec\n");
    for (input, message) in [
        ("", "No valid patches in input"),
        (
            "@@ -1 +1 @@\n-a\n+b\n",
            "patch fragment without header at line 1",
        ),
        (
            &WORKTREE_PATCH[..WORKTREE_PATCH.len() - 1],
            "corrupt patch at line 57",
        ),
        // The newline after a name was lost. That is no rename to the name that is left.
        (
            "diff --git a/text b/text\n--- a/text\n+++ b/text@@ -1 +1 @@\n-a\n+b\n",
            "patch with only garbage at line 4",
        ),
        (
            "diff --git a/.git/config b/.git/config\n--- a/.git/config\n+++ b/.git/config\n@@ -1 +1 @@\n-a\n+b\n",
            "invalid path '.git/config'",
        ),
        (
            "diff --git a/text b/text\nindex 1111111..2222222 100644\nBinary files a/text and b/text differ\n",
            "cannot apply binary patch to 'text' without full index line",
        ),
    ] {
        fs::write(client.0.join("bad.diff"), input)?;
        let bad = client.0.join("bad.diff");
        client.error(&root, &["apply", bad.to_str().unwrap()], message);
    }
    assert_eq!(client.ok(&root, &["status"]), " M exec\n");
    Ok(())
}

/// A patch that Git 2.43 wrote with `git diff --cached -M`: a new executable file, a
/// deleted file, a changed file, a renamed file with a change, and a new empty file.
const STAGED_PATCH: &str = concat!(
    "diff --git a/bin/tool b/bin/tool\n",
    "new file mode 100755\n",
    "index 0000000..0f5f08a\n",
    "--- /dev/null\n",
    "+++ b/bin/tool\n",
    "@@ -0,0 +1,2 @@\n",
    "+#!/bin/rush\n",
    "+echo tool\n",
    "diff --git a/gone b/gone\n",
    "deleted file mode 100644\n",
    "index 9e257a5..0000000\n",
    "--- a/gone\n",
    "+++ /dev/null\n",
    "@@ -1 +0,0 @@\n",
    "-going\n",
    "diff --git a/keep b/keep\n",
    "index 8d58cef..a965d72 100644\n",
    "--- a/keep\n",
    "+++ b/keep\n",
    "@@ -1,7 +1,7 @@\n",
    " k1\n",
    " k2\n",
    " k3\n",
    "-k4\n",
    "+k four\n",
    " k5\n",
    " k6\n",
    " k7\n",
    "diff --git a/old name b/new name\n",
    "similarity index 73%\n",
    "rename from old name\n",
    "rename to new name\n",
    "index cf59613..761bbd6 100644\n",
    "--- a/old name\t\n",
    "+++ b/new name\t\n",
    "@@ -1,4 +1,4 @@\n",
    " first\n",
    "-second\n",
    "+SECOND\n",
    " third\n",
    " fourth\n",
    "diff --git a/newempty b/newempty\n",
    "new file mode 100644\n",
    "index 0000000..e69de29\n",
);

#[test]
fn apply_changes_the_index_and_reads_other_patches() -> Result {
    let client = Client::new();
    let root = client.0.join("repository");
    client.ok(&client.0, &["init", root.to_str().unwrap()]);
    let keep = "k1\nk2\nk3\nk4\nk5\nk6\nk7\nk8\n";
    let base = [
        ("old name", "first\nsecond\nthird\nfourth\n"),
        ("gone", "going\n"),
        ("keep", keep),
    ];
    for (path, contents) in base {
        fs::write(root.join(path), contents)?;
    }
    client.ok(&root, &["add", "-A"]);
    client.ok(
        &root,
        &[
            "-c",
            "user.name=Test",
            "-c",
            "user.email=test@example.invalid",
            "commit",
            "-m",
            "base",
        ],
    );
    let write = |name: &str, patch: &str| {
        let path = client.0.join(name);
        fs::write(&path, patch).unwrap();
        path.to_str().unwrap().to_owned()
    };
    let staged = write("staged.diff", STAGED_PATCH);
    // The paths and modes of the index.
    let index = || {
        let index = gix::open(&root).unwrap().index_or_empty().unwrap();
        let entry =
            |entry: &gix::index::Entry| format!("{:o} {}", entry.mode.bits(), entry.path(&index));
        index.entries().iter().map(entry).collect::<Vec<_>>()
    };
    let is_base = || {
        assert_eq!(client.ok(&root, &["status"]), "");
        for (path, contents) in base {
            assert_eq!(fs::read_to_string(root.join(path)).unwrap(), contents);
        }
        assert!(!root.join("bin").exists() && !root.join("newempty").exists());
    };
    let after = [
        "100755 bin/tool",
        "100644 keep",
        "100644 new name",
        "100644 newempty",
    ];
    let is_executable = |path: &str| {
        let file = fs::File::open(root.join(path)).unwrap();
        let metadata = gix::index::fs::Metadata::from_file(&file).unwrap();
        metadata.is_executable()
    };

    // Without an option the files change and the index does not.
    client.ok(&root, &["apply", &staged]);
    assert_eq!(
        client.ok(&root, &["status"]),
        "?? bin/tool\n D gone\n M keep\n?? new name\n?? newempty\n D old name\n"
    );
    assert_eq!(
        fs::read_to_string(root.join("new name"))?,
        "first\nSECOND\nthird\nfourth\n"
    );
    assert_eq!(
        fs::read_to_string(root.join("keep"))?,
        keep.replace("k4", "k four")
    );
    assert_eq!(fs::read(root.join("newempty"))?, b"");
    assert!(is_executable("bin/tool") && !is_executable("keep"));
    client.ok(&root, &["apply", "-R", &staged]);
    is_base();

    // `--index` changes both, and the next commit has the patch.
    client.ok(&root, &["apply", "--index", &staged]);
    assert_eq!(index(), after);
    assert_eq!(
        client.ok(&root, &["status"]),
        "A  bin/tool\nD  gone\nM  keep\nA  new name\nA  newempty\nD  old name\n"
    );
    assert!(is_executable("bin/tool") && !root.join("gone").exists());
    client.error(
        &root,
        &["apply", "--index", &staged],
        "gone: does not exist in index",
    );
    client.ok(&root, &["apply", "--index", "-R", &staged]);
    is_base();

    // `--cached` changes the index only.
    client.ok(&root, &["apply", "--cached", &staged]);
    assert_eq!(index(), after);
    for (path, contents) in base {
        assert_eq!(fs::read_to_string(root.join(path))?, contents);
    }
    assert!(!root.join("bin").exists());
    client.ok(&root, &["apply", "--cached", "-R", &staged]);
    is_base();
    assert!(!root.join(".git/index.lock").exists());

    // With `--index` a file has to be as the index has it. `--cached` does not look at it.
    fs::write(root.join("keep"), "local\n")?;
    client.error(
        &root,
        &["apply", "--index", &staged],
        "keep: does not match index",
    );
    client.error(&root, &["apply", &staged], "patch failed: keep:1");
    assert_eq!(client.ok(&root, &["status"]), " M keep\n");
    client.ok(&root, &["apply", "--cached", "--check", &staged]);
    client.ok(&root, &["restore", "keep"]);
    // A file that is in the way is not overwritten.
    fs::write(root.join("newempty"), "mine\n")?;
    client.error(
        &root,
        &["apply", &staged],
        "newempty: already exists in working directory",
    );
    fs::remove_file(root.join("newempty"))?;
    is_base();

    // A patch as `diff -u` writes it: no header from Git, times after the names, and
    // names that are relative to the directory that apply is started in.
    let traditional = write(
        "traditional.diff",
        concat!(
            "--- keep.orig\t2026-11-27 07:55:07.806905537 +0000\n",
            "+++ keep.new\t2026-11-27 07:55:07.807479594 +0000\n",
            "@@ -5,4 +5,4 @@\n k5\n k6\n k7\n-k8\n+k eight\n",
        ),
    );
    client.error(
        &root,
        &["apply", &traditional],
        "keep.new: No such file or directory",
    );
    fs::rename(root.join("keep"), root.join("keep.new"))?;
    client.ok(&root, &["apply", &traditional]);
    assert_eq!(
        fs::read_to_string(root.join("keep.new"))?,
        keep.replace("k8", "k eight")
    );
    fs::remove_file(root.join("keep.new"))?;
    client.ok(&root, &["restore", "keep"]);
    let created = write(
        "created.diff",
        concat!(
            "--- /dev/null\t1970-01-01 00:00:00.000000000 +0000\n",
            "+++ new/sub/made\t2026-11-27 07:55:07.807479594 +0000\n",
            "@@ -0,0 +1 @@\n+made\n",
        ),
    );
    fs::create_dir(root.join("sub"))?;
    client.ok(&root.join("sub"), &["apply", "-p2", &created]);
    assert_eq!(fs::read_to_string(root.join("sub/made"))?, "made\n");
    client.ok(&root.join("sub"), &["apply", "-R", "-p2", &created]);
    // The file is gone. Its directory is the one that apply was started in, so it stays.
    fs::remove_dir(root.join("sub"))?;
    is_base();

    // Two changes to one file apply one after the other, as in a series of commits.
    let one =
        "diff --git a/keep b/keep\n--- a/keep\n+++ b/keep\n@@ -1,3 +1,3 @@\n-k1\n+K1\n k2\n k3\n";
    let two =
        "diff --git a/keep b/keep\n--- a/keep\n+++ b/keep\n@@ -1,3 +1,3 @@\n K1\n-k2\n+K2\n k3\n";
    let series = write("series.diff", &format!("{one}{two}"));
    client.ok(&root, &["apply", "--index", &series]);
    assert_eq!(
        fs::read_to_string(root.join("keep"))?,
        keep.replace("k1\nk2", "K1\nK2")
    );
    assert_eq!(client.ok(&root, &["status"]), "M  keep\n");
    client.ok(&root, &["apply", "--index", "-R", &series]);
    is_base();

    // A file takes the place of a directory whose only file the patch deletes, and back.
    for leaf in ["gone/below", "gone/inner/below"] {
        let exchange = write(
            "exchange.diff",
            &format!(
                "diff --git a/gone b/gone\ndeleted file mode 100644\n--- a/gone\n+++ /dev/null\n\
                 @@ -1 +0,0 @@\n-going\n\
                 diff --git a/{leaf} b/{leaf}\nnew file mode 100644\n--- /dev/null\n\
                 +++ b/{leaf}\n@@ -0,0 +1 @@\n+below\n"
            ),
        );
        client.ok(&root, &["apply", "--index", &exchange]);
        assert_eq!(fs::read_to_string(root.join(leaf))?, "below\n");
        assert_eq!(
            client.ok(&root, &["status"]),
            format!("D  gone\nA  {leaf}\n")
        );
        client.ok(&root, &["apply", "--index", "-R", "--check", &exchange]);
        client.ok(&root, &["apply", "--index", "-R", &exchange]);
        is_base();
    }

    // A patch from `git diff --binary` has the contents of a binary file, in both
    // directions.
    let binary = write(
        "binary.diff",
        concat!(
            "diff --git a/created b/created\n",
            "new file mode 100644\n",
            "index 0000000000000000000000000000000000000000..25753d037454cf6bd3f3a0c765cda5fcf1596ce0\n",
            "GIT binary patch\n",
            "literal 9\n",
            "Qcmc~xEoVr}%t_?}01yfS^#A|>\n",
            "\n",
            "literal 0\n",
            "HcmV?d00001\n",
            "\n",
        ),
    );
    client.ok(&root, &["apply", &binary]);
    assert_eq!(fs::read(root.join("created"))?, b"new\0file\n");
    client.ok(&root, &["apply", "-R", &binary]);
    is_base();
    Ok(())
}

#[test]
fn apply_handles_links_and_refuses_submodules() -> Result {
    let client = Client::new();
    let root = client.0.join("repository");
    repository::create(&root)?;
    let opened = motor_gix::repository::open(&root, &[], false)?;
    motor_gix::checkout::initial(&opened, &motor_gix::cancellation::Cancellation::new())?;
    drop(opened);
    assert_eq!(client.ok(&root, &["status"]), "");
    let write = |name: &str, patch: &str| {
        let path = client.0.join(name);
        fs::write(&path, patch).unwrap();
        path.to_str().unwrap().to_owned()
    };
    // Motor OS has no symbolic links: a link is a file with the target, which the index
    // knows to be a link. Its patch is the one that Git writes for a link.
    let link = concat!(
        "diff --git a/link b/link\n",
        "index a462b3d..f98eb10 120000\n",
        "--- a/link\n",
        "+++ b/link\n",
        "@@ -1 +1 @@\n",
        "-editable\n",
        "\\ No newline at end of file\n",
        "+elsewhere\n",
        "\\ No newline at end of file\n",
    );
    let link_patch = write("link.diff", link);
    client.ok(&root, &["apply", &link_patch]);
    assert_eq!(fs::read(root.join("link"))?, b"elsewhere");
    assert_eq!(client.ok(&root, &["diff"]), link);
    client.ok(&root, &["apply", "-R", &link_patch]);
    assert_eq!(client.ok(&root, &["status"]), "");
    // In the index it stays a link.
    client.ok(&root, &["apply", "--index", &link_patch]);
    assert_eq!(client.ok(&root, &["status"]), "M  link\n");
    assert_eq!(client.ok(&root, &["diff", "--staged"]), link);
    client.ok(&root, &["apply", "--index", "-R", &link_patch]);
    assert_eq!(client.ok(&root, &["status"]), "");
    // A file that is no link is not patched as one.
    client.error(
        &root,
        &[
            "apply",
            &write("type.diff", &link.replace("link", "editable")),
        ],
        "editable: wrong type",
    );

    let inside = "diff --git a/nested/file b/nested/file\nnew file mode 100644\n--- /dev/null\n+++ b/nested/file\n@@ -0,0 +1 @@\n+a\n";
    let commit = concat!(
        "diff --git a/nested b/nested\n",
        "index 1111111..2222222 160000\n",
        "--- a/nested\n",
        "+++ b/nested\n",
        "@@ -1 +1 @@\n",
        "-Subproject commit 1111111111111111111111111111111111111111\n",
        "+Subproject commit 2222222222222222222222222222222222222222\n",
    );
    for patch in [inside, commit] {
        client.error(
            &root,
            &["apply", "--cached", &write("submodule.diff", patch)],
            "changes to submodules are not supported",
        );
    }
    assert_eq!(client.ok(&root, &["status"]), "");
    Ok(())
}
