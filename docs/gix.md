# gix: Git on Motor OS

The toolchain archive installs `gix`, a small Git client, at
`/user/bin/dev/gix`. It works with normal Git repositories: a worktree with a
`.git` directory, full history and SHA-1 object names. Gix reads and writes
the same files as Git does, so you can copy a repository between Motor OS and
a machine that has Git and keep working on either side. Just let gix finish
what it is doing before you copy.

Gix has fewer commands than Git, and some of them are stricter than Git's.
The program is always called `gix`; there is no `git` alias.

## Getting started

Gix has to know who you are before it can write a commit. Put your name and
email into `/user/cfg/gix.config` on Motor OS, `~/.gitconfig` on Linux, or
the repository's `.git/config`:

```ini
[user]
    name = Your Name
    email = you@example.test
```

A first session looks like this: clone a repository, start a branch, change
some files, and commit them.

```sh
gix clone https://example.test/project.git
gix -r project checkout -b topic
# Edit files in project, then:
gix -r project status
gix -r project add -A
gix -r project diff --staged
gix -r project commit -m 'Describe the change'
```

`gix clone` makes a new directory named after the repository, as Git does, so
the clone above ends up in `project`. You can give another name after the
URL. The directory must not exist yet. The remote is recorded as `origin`.

To start a repository of your own, run `gix init DIR`. The files already in
DIR are left alone. The first branch is called `main`, or whatever
`init.defaultBranch` says. Gix will not initialize a directory that is
already a repository.

Gix searches for a repository starting in the current directory, or in
`PATH` with `-r PATH`. You can run commands from a worktree subdirectory.
Worktree paths on the command line are literal and relative to that starting
directory. Put `--` in front of a name that starts with a dash.
`gix COMMAND --help` shows the exact syntax of a command.

On a terminal, `gix diff` and `gix log` show short output directly and open
long output in `less`. Use PgUp and PgDn to move by a page, the up and down
arrows to move by a line, and `q` to quit. Use `gix -P diff` or
`gix --no-pager log` to print directly. Added lines are green, removed
lines are red, and log commit IDs are yellow. Both commands accept
`--no-color` and `--color=auto|always|never`. By default, pipes and files
receive plain output, so `gix diff > change.diff` produces an applicable patch.

## Commands

| Command                                    | What it does                                      |
| ------------------------------------------ | ------------------------------------------------- |
| `init [DIR]`                               | Create a new repository.                          |
| `clone URL [DIR]`                          | Clone over HTTPS or SSH (default: repo name).     |
| `fetch [REMOTE]`                           | Fetch commits and tags (`origin` by default).     |
| `pull [OPTIONS] [REMOTE [BRANCH]]`         | Fetch, then merge or rebase the current branch.   |
| `status`                                   | Show changes and any unfinished operation.        |
| `log`                                      | Show the history of the current branch.           |
| `diff [--staged] [--stat] [PATH…]`         | Show patch (`--staged`), or summary (`--stat`).   |
| `apply [OPTIONS] [PATCH…]`                 | Apply a patch to files, the index, or both.       |
| `add PATH…`, `add -A`                      | Stage named files, or all changes with `-A`.      |
| `unstage PATH…`                            | Unstage files without touching the working files. |
| `restore PATH…`                            | Discard unstaged changes to the named files.      |
| `commit [-m MSG]`                          | Commit staged changes to the current branch.      |
| `branch [-a] [-v]`                         | List branches.                                    |
| `branch list`                              | Print branch names only.                          |
| `branch create NAME [REV]`                 | Create a branch without switching to it.          |
| `tag list`                                 | List tags.                                        |
| `tag create NAME [REV]`                    | Create a lightweight tag.                         |
| `remote [-v]`                              | List remotes.                                     |
| `switch BRANCH`, `checkout BRANCH`         | Switch to another local branch.                   |
| `checkout [--track] -b NEW [START]`        | Create a branch and switch to it.                 |
| `merge REV`, `merge --abort`               | Merge a commit into the current branch, or abort. |
| `rebase --continue`, `--skip`, `--abort`   | Continue, skip, or abort a `pull --rebase`.       |
| `recover`                                  | Finish or undo an interrupted operation.          |
| `push [OPTIONS] REMOTE SOURCE:DESTINATION` | Publish one branch or tag over HTTPS or SSH.      |

A few things work differently from Git:

- `fetch` downloads new commits and tags without changing your current branch
  or files.
- A rebase starts only with `pull --rebase`. `rebase --continue` keeps the
  message of the commit and does not open an editor.
- `add -A` stages every new, changed, and deleted file while skipping new
  files that match an ignore rule; naming an ignored file explicitly is an
  error. To stage a deleted file by name, delete it in the shell and run `add`
  on its name.
- `commit` refuses to make an empty commit, except to conclude a merge, and
  refuses while a merge still has unresolved conflicts. Without `-m`, it opens
  `.git/COMMIT_EDITMSG` in `red` on Motor OS or `vim` on Linux; save and quit
  to commit, or leave the message empty to abort. Lines starting with `#` are
  ignored.
- `unstage` on a branch that has no commits yet simply removes the files from
  the index.
- `restore` will not touch a file that is in conflict.
- Gix cannot edit configuration for you. Edit the configuration files, or
  pass `-c key=value` as many times as you need. The only thing gix writes to
  `.git/config` itself is the upstream of a branch made with `checkout -b`,
  and it leaves the rest of the file as it found it.

### Patches

`gix diff` writes a patch as `git diff` writes it, and `gix apply` applies a
patch as `git apply` does. A patch from one program is input for the other:

```sh
gix diff > change.diff     # your unstaged changes, as a patch
gix restore .              # take them out of your files
gix apply change.diff      # and put them back
```

`diff` uses the patch format of `git diff --no-renames`, including shortened
object IDs in the `index` line and Git's quoting for file names. `core.abbrev`,
`core.quotePath` and `diff.algorithm` are honored.

`gix diff --stat` shows a graph of the lines added and removed in each text file,
byte sizes for binary changes, and totals for the selected paths.

- A renamed file is shown as a deleted file and a new file.
- An absent file marked `skip-worktree` is omitted from an unstaged diff.
- Hunk headings use Git's default rule. A language-specific diff driver in
  Git may pick a different function or line for the heading.
- Once in a while the changed lines of a hunk are grouped in another way
  than Git groups them. Both patches are correct, and both programs apply
  both.
- A file with an unresolved conflict stops `diff`. The contents of a binary
  file are not shown, as in Git.

`apply` reads the named patch files one after the other. Without a file
name, or for the name `-`, it reads standard input.

| Option            | What it does                                                             |
| ----------------- | ------------------------------------------------------------------------ |
| (none)            | Update files only, leaving the index alone; created files are untracked. |
| `--index`         | Update files and index; existing files must match the index.             |
| `--cached`        | Change only the index.                                                   |
| `--check`         | Only say whether the patch applies.                                      |
| `-R`, `--reverse` | Apply the patch backwards, undoing it.                                   |
| `-p N`            | Strip N leading directories from patch paths (default 1, for `a/`/`b/`). |

With `--index`, a missing source file is read from the index and restored if
the patch keeps it.

A patch file is applied completely or not at all. If a part of it does not
match your files, `apply` names every file that the patch does not apply to
and changes nothing:

```text
gix: patch failed: src/main.rs:120
gix: src/main.rs: patch does not apply
```

With several patch files, `apply` stops at the first one that does not apply.
As in Git, the files that the patch files before it changed stay changed.
The index is written only after the last patch file, so `--index` and
`--cached` then leave it as it was.

The rules are those of Git:

- The lines of a hunk have to be in the file exactly, but they may be a few
  lines above or below the place that the patch names. A worktree-only
  patch can match literal CRLF line endings. With `--index` or `--cached`,
  the hunk must match the line endings stored in the index.
- A file that the patch creates must not exist. A file that the patch
  deletes must have the contents that the patch removes, and a directory
  that it leaves empty is removed, unless it is the directory that you
  started `apply` in.
- From a subdirectory, `apply` selects a change by its destination, or by its
  source for a deletion. A selected rename moves both ends. With `-R`, these
  rules use the reversed paths.
- Patches from `git diff`, `git show` and `git format-patch` are read, also
  with renames and copies, and so are patches from `diff -u`, whose file
  names are relative to the directory that `apply` is started in.
- A patch for a binary file applies if it has the contents of the file, as
  patches from `git diff --binary` and `git format-patch` have. Without
  them it applies only if it has the full object IDs (`git diff
  --full-index`) and the repository has the new contents. By default,
  `gix diff` abbreviates those IDs and writes a binary summary.

What `apply` does differently:

- It has no other options of `git apply`, such as `--3way`, `--reject`,
  `--stat` and `--whitespace`, and it does not warn about whitespace.
- Changes to submodules are refused.
- With an intent-to-add entry (`git add -N`), worktree-only patches work.
  To use `--index` or `--cached`, use Git to stage or unstage the entry first.
- A symbolic link is patched as the file that stands for it on Motor OS. In
  the index it stays a symbolic link.
- Like `restore`, it does not work while a merge or a rebase is in progress.
  `apply --check` does.
- If writing fails half-way, for example because the disk is full, some
  files are changed and others are not. `apply` says so.

### Branches

`gix branch` prints the same list as `git branch`, with a `*` in front of the
current branch. With `-a` it also lists the remote branches, such as
`remotes/origin/main`. With `-v` every line also shows the short commit ID,
the first line of the commit message, and how the branch compares with its
upstream: `[ahead 2]`, `[behind 1]`, `[ahead 2, behind 1]`, or `[gone]` if the
upstream branch no longer exists. `gix remote` prints the remote names, and
`gix remote -v` adds the URLs used for fetching and pushing, as `git remote
-v` does.

`branch create` and `tag create` take a name and an optional commit, which
defaults to HEAD. They never replace a branch or tag that already exists.

`switch BRANCH` and `checkout BRANCH` do the same thing: they move you to a
local branch that already exists. Both need a clean repository, meaning
nothing staged and no changes to tracked files. `checkout` also prints what
Git prints, for example `Your branch is behind 'origin/main' by 1 commit, and
can be fast-forwarded.`

As in Git, a switch does not remove the directory you are in. If the other
branch has nothing in that directory, it stays behind empty. If the other
branch has a file of that name, gix refuses to switch. `merge` and `pull`
follow the same rule.

`checkout -b NEW [START]` creates the branch NEW and moves you to it. START
is where the branch begins; it defaults to HEAD.

- If START is a remote branch such as `origin/main`, it becomes the upstream
  of the new branch, and gix says so.
- With `--track`, START may also be a local branch. `--track` without START
  makes the current branch the upstream.
- If the new branch begins at the commit you are already on, your staged and
  unstaged changes come along, as in Git. This is the usual way to start a
  topic after you have already begun editing.
- If it begins anywhere else, the repository has to be clean first. When gix
  refuses, it does not create the branch either.

## Configuration

Gix reads configuration files in this order: the XDG Git configuration,
the user configuration and its includes, the repository's `.git/config`,
and finally the `-c key=value` options on the command line. The user
configuration is `/user/cfg/gix.config` on Motor OS and `~/.gitconfig` on
Linux. On Linux, `HOME` selects the home directory. `XDG_CONFIG_HOME`
selects the XDG directory, defaulting to `~/.config`. Run a command with
`--config-paths` to see which files were read.

Some settings are fixed and no configuration can change them: the ones that
concern the Motor OS filesystem, and the size limits listed below. Gix does
not accept the `GIT_DIR`, `GIT_WORK_TREE` and `GIT_INDEX_FILE` environment
variables; use `-r` instead.

Gix never runs other programs on a repository's behalf. Hooks, credential
helpers, external filters, diff and merge drivers and signing programs are
all ignored. If a repository cannot be handled without one of them, for
example a file that needs an external filter, the command stops with an error
instead of guessing. Gix starts `/user/bin/curl` for HTTPS, `/user/bin/ssh`
for SSH, `/user/bin/red` for commit messages, and `/user/bin/sysbox less`
for paging (`/usr/bin/curl`, `/usr/bin/ssh`, `/usr/bin/vim`, and
`/usr/bin/less` on Linux). These helpers have fixed paths.
`GIT_EDITOR`, `VISUAL`, `EDITOR`, and `core.editor` do not change the editor.

## Remotes

### HTTPS

You can clone, fetch and push over HTTPS. The server's certificate is always
checked against the system's trusted certificates. If your server uses a
private certificate authority, name it on the command line:

```sh
gix -c http.sslCAInfo=/path/to/ca.pem clone https://git.example.test/project.git
```

A repository's own configuration cannot replace the trusted certificates or
turn the check off. Plain HTTP and cloning from a local path do not work.

When the server wants you to log in, gix asks on the terminal for your user
name, and then for your password or token, which it does not show:

```text
Username for 'https://github.com': you
Password or token for 'https://you@github.com':
```

Gix asks every time a server wants a login, and it keeps nothing: it stores
no credentials, reads none from files, and ignores credential helpers. URLs
that contain a user name or password are refused. Servers such as GitHub
want a personal access token instead of your password, and they want a
login for every push, even to a public repository. Without a terminal, for
example in a script, a command that needs a login fails. Ctrl+C at a question
stops the command. Linux builds of gix never ask.

### SSH

SSH addresses can be written as `ssh://git@host/path` or as `git@host:path`.
Before you use one, set up your key in `/user/cfg/ssh/id_ed25519` and the
server's key in `/user/cfg/ssh/known_hosts` with the SSH tools. Gix never
asks questions: if the key is missing or the host is unknown, the command
fails.

### Pulling

`gix pull` fetches and then merges or rebases, like `git pull`. Without
arguments it
uses the upstream of the current branch: the remote branch that the current
branch follows. A clone sets the upstream of its first branch, and `checkout
-b NEW origin/BRANCH` sets it for a new branch. You can also name what to
pull:

```sh
gix pull                # the upstream of the current branch
gix pull origin main    # the branch main of the remote origin
```

REMOTE is the name of a configured remote. BRANCH is a branch or a tag on
that remote. The fetch is the same as `gix fetch REMOTE`, so it updates all
your `origin/…` branches. If the upstream is a local branch, as after
`checkout --track -b NEW BRANCH`, nothing is fetched.

Pull needs a clean repository. It prints `Already up to date.`, or
`Updating OLD..NEW` and `Fast-forward`, when nothing has to be merged or
rebased.

If your branch and the remote branch both have new commits, they have
diverged. As in Git, pull then stops unless you have said what to do:

- `gix pull --rebase` rebases. Set `pull.rebase = true` to rebase on every
  pull, or `branch.NAME.rebase = true` for one branch.
- `gix pull --no-rebase` merges. Set `pull.rebase = false` to merge on every
  pull.
- `gix pull --ff-only` stops. Set `pull.ff = only` to stop on every pull.

A merge follows the rules under [Merging](#merging), and pull prints `Merge
made.` The merge commit gets the message Git gives it, such as `Merge branch
'main' of https://example.test/project`.

A rebase replays your commits on top of the remote branch, oldest first.
Each new commit keeps its author and message, and you become its committer.
So a rebase needs your name and email, as a commit does. Pull prints
`Successfully rebased and updated refs/heads/BRANCH.` Three kinds of commits
are not replayed, as in Git:

- A commit that makes the same change as a commit that only the remote
  branch has. Pull prints `warning: skipped previously applied commit ID
  (SUBJECT)`. The changes are compared as Git compares them: by the lines
  they remove and add and the three lines around them, without whitespace
  and without line numbers. Such a commit stays out even if the remote
  branch has undone the change since.
- A commit that changes nothing once it is replayed, because the remote
  branch has its changes in some other form. Pull prints `dropping ID
  (SUBJECT) -- patch contents already upstream`.
- A merge commit of your own. The commits that it merged are replayed, so
  your history becomes one line.

The remote branch may have been rewritten, for example by a forced push
that replaced its last commit. Your branch then still has the commit that
the remote branch dropped. As in Git, the rebase leaves that commit out. Gix
knows that it was a commit of the remote branch from the reflog of
`origin/BRANCH`, so this works only for commits that your repository has
seen `origin/BRANCH` at. After such a rewrite the changes of your commits
are not compared with those of the remote branch, in gix as in Git: every
commit is replayed.

If one of your commits conflicts with the remote branch, the rebase stops
at that commit. [Rebasing](#rebasing) says how to go on.

Gix can only do this plain rebase. Pull stops on diverged branches when
`pull.rebase` or `branch.NAME.rebase` is `merges` or `interactive`. Gix also
cannot record a fast-forward as a merge commit, so pull stops when `pull.ff =
false` asks for one and no rebase was asked for.

When pull stops after the fetch, your `origin/…` branches are already
updated. Fix the problem and pull again, or run `merge origin/BRANCH`.

### Rebasing

A rebase starts with `gix pull --rebase`. When one of your commits does not
apply on the remote branch, the rebase stops and pull says which commit it
was:

```text
gix: could not apply 3256f45 (Fix the parser)
```

At that point:

- The files that conflict have conflict markers, as after a merge. `gix
  status` shows `operation rebase ready` and marks the files `UU`.
- You are on the last of your commits that did apply. `gix branch` shows
  `(no branch, rebasing BRANCH)`.
- Your branch has not moved. It still has your commits as they were.

Then do one of these:

- Edit the files, run `gix add` on them, and run `gix rebase --continue`.
  Gix commits your resolution with the author and message of the commit
  that stopped the rebase, and replays the commits after it. If your
  resolution keeps nothing of that commit, the commit is dropped.
- Run `gix rebase --skip` to leave that commit out and replay the rest.
- Run `gix rebase --abort` to return to your branch as it was.

The rebase may stop again at a later commit. After the last commit, gix
moves your branch to the new commits and prints `Successfully rebased and
updated refs/heads/BRANCH.`

`rebase --skip` and `rebase --abort` discard the conflict, everything
staged, and the changes to the files that the rebase touched. They keep your
unstaged changes to other files, and they keep untracked and ignored files.
`rebase --continue` refuses while a tracked file has changes that are not
staged.

Gix can show a conflict only where both sides changed the text of the same
file, as in a merge. For any other conflict, for example in a binary file or
in a file that one side deleted, the rebase pauses before the commit instead.
The files are then clean, and `gix status` shows `operation rebase paused`.
Run `gix rebase --skip` to leave the commit out, or `gix rebase --abort`.
Gix cannot apply such a commit; use Git for that rebase.

While a rebase is stopped, `status`, `diff`, `log` and `branch` work, and
`add` works while there is a conflict to resolve. Everything else that
changes the repository refuses until the rebase has ended: `commit`,
`restore`, `unstage`, `switch`, `checkout`, `merge`, `pull` and `fetch`.

Git cannot continue a rebase that gix stopped, and gix cannot continue a
rebase that Git stopped. End the rebase with the program that started it.

### Pushing

Push works over HTTPS and SSH. You name the remote, by its configured name or
by its URL, and exactly one source and destination. If the remote has a
`pushurl`, gix uses it. For example, to publish a branch from the HTTPS clone
above:

```sh
gix -r project push --dry-run origin HEAD:refs/heads/topic
gix -r project push origin HEAD:refs/heads/topic
```

Naming an SSH address instead, such as `git@example.test:project.git`, pushes
over SSH. `--dry-run` contacts the server and checks that the push would be
allowed, but changes nothing. Over HTTPS, it asks for a login just like a
push.

The source is a local branch or tag, `HEAD`, or a full 40-character object
ID. The destination is a full name under `refs/heads/` or `refs/tags/`, and a
branch has to point to a commit.

Gix will create a new branch or tag, and it will fast-forward a branch.
Anything else, such as rewriting a branch or replacing a tag, needs
`--force-with-lease=DESTINATION:OID`, where OID is the commit the remote
branch has right now. This protects you from overwriting work you have not
seen. An empty OID means "only if the destination does not exist yet". A
lease is checked even when there is nothing to push. If gix
cannot tell whether your push is a fast-forward because it does not have the
remote's commit, fetch first, or give a lease.

Push has no default destination, cannot push several branches at once, cannot
delete, and has no plain `--force`. It does not update your `origin/…`
branches either; run `fetch` afterwards.

Gix never sends an update twice. If a push ends with an unknown result, look
at the branch on the server before you push again. If the server accepted the
push, gix says so even when something goes wrong afterwards, for instance
while cleaning up.

## Merging

Like `switch`, `merge` needs a clean repository: nothing staged and no
changes to tracked files. Both also stop if an untracked or ignored file is
in the way of a file they have to write.

If REV is already part of your branch, there is nothing to do. Otherwise
`merge REV` fast-forwards when it can. If both sides have new commits and
they do not collide, gix creates a merge commit with two parents. Gix refuses
to merge histories that have nothing in common.

If the two sides changed the same lines of a text file, gix writes conflict
markers into the file and marks it as conflicted. Fix the file, run `add` on
it, and then `commit -m MSG`. Or run `merge --abort` to give up. Any other
kind of conflict, for example one side deleting a file that the other
changed, makes gix refuse the merge before it touches your files.

`merge --abort` discards the merge, everything staged, and the changes to the
files the merge touched. It keeps your unstaged changes to other files, and
it keeps untracked and ignored files. `restore` and `unstage` do not work
while a merge is in progress.

## When something goes wrong

If a switch, a merge, an abort or a step of a rebase is interrupted, by an
error or by Ctrl+C, the repository is left half-way. `gix status` tells you
so but does not fix it, and gix refuses to change the repository any
further. Fix whatever caused the problem (a full disk, for instance), then
run `gix recover`.

`recover` normally puts the repository back the way it was before the
interrupted command. If the command had already moved the branch, `recover`
keeps that result and only finishes the cleanup. If a merge commit was not
written, `recover` keeps your staged conflict resolutions, so you can still
commit the merge or abort it. When it has to put files back, it discards the
same things as `merge --abort`. If `recover` itself fails, it keeps its
record of the interrupted command, so you can run it again. A merge that is
waiting for you to resolve conflicts is not a job for `recover`; commit it or
abort it.

A rebase is different, because it cannot go back to where a step began.
`recover` finishes the step in the simplest way: it puts the files to the
last commit that the rebase has replayed and leaves the rebase paused.
`gix status` then shows `operation rebase paused`, and `gix rebase
--continue` goes on. A conflict that the interrupted step was showing is
shown again. If you would rather give up, `gix rebase --abort` works on an
interrupted rebase too, without `recover`. A rebase that is stopped at a
conflict is not a job for `recover`; use the three `rebase` commands.

A few more things to know:

- `recover` does not remove Git lock files (`*.lock`) left behind by a program
  that crashed. Remove one by hand, and only when you are sure nothing is
  still writing to the repository.
- The file `.git/gix-operation-lock` is always there. It is normal; leave it.
- Do not edit files while gix is switching or merging, and do not use Git on
  the repository until gix has finished or recovered.
- Gix does not promise that a repository survives a power loss in the middle
  of an operation.
- A clone that fails keeps its directory, marked with
  `.git/gix-incomplete-clone`, so that you can look at it. Remove the
  directory yourself before you clone again.
- An interrupted `restore` can leave some of the named files changed or
  missing. Fix the cause and run the same `restore` again.
- Ctrl+C makes gix exit with status 130. When gix reports an error, do not
  assume that nothing was changed; check with `gix status`.

## What gix does not do

- Bare repositories and linked worktrees are not supported. Gix will not
  commit to, merge in or push from a shallow, partial or sparse repository.
- There is no rebase other than `pull --rebase`, and that one is plain: it
  is not interactive, it does not keep merge commits, and it does not stash
  local changes. There is no stash, cherry-pick or amend, no annotated tags,
  no signing and no LFS.
- File names have to be valid UTF-8 and valid Motor OS file names. Names and
  characters that Windows reserves are rejected as well.
- Motor OS has no symbolic links. A symbolic link in a repository is checked
  out as a small regular file that contains the link's target, and it is
  still committed as a symbolic link.
- Executable files stay writable.
- Submodule entries are kept as they are, but gix does not operate on
  submodules and refuses a switch or merge that would change one.
- Text diffs use the Myers algorithm, as in Git, or Histogram if
  `diff.algorithm` asks for it. The `minimal` setting is not supported.
- Gix sends whole objects when it pushes, without Git's delta compression, so
  the first push of a repository can be larger than Git's.
- Gix never repacks or garbage-collects a repository, so loose objects pile
  up over time.

## Limits

| What                          | Limit                                                          |
| ----------------------------- | -------------------------------------------------------------- |
| Index file                    | 16 MiB                                                         |
| Text diff                     | 262,144 lines on each side                                     |
| Patch file or stdin (`apply`) | 128 MiB                                                        |
| Loose reference file          | 8 MiB                                                          |
| HTTPS service advertisement   | 128 MiB                                                        |
| Push response (HTTPS or SSH)  | 128 MiB                                                        |
| Outgoing push pack            | 128 MiB                                                        |
| SSH session                   | 8 MiB refs, 64 KiB stderr, 30 s connect, 300 s total           |
| HTTPS request                 | 30 s connect, 300 s total, 30 s without data                   |
| HTTPS login                   | 256 bytes user name, 4 KiB password or token                   |
| One push                      | 65,536 objects/commits/tree-pair changes; 131,072 parent links |

The 30-second HTTPS idle limit includes the time a server spends checking a
pushed pack. Clones and fetches accept the object count encoded in the Git
pack header. Available memory and disk space determine how large an incoming
pack the VM can index. Gix holds each file or object in memory in full while
it receives, checks out, stages, diffs or pushes it. The files in one checkout
can add up to 128 MiB.

## Source and tests

The program and its Cargo tests are in their own repository,
[moturus/gix](https://github.com/moturus/gix). The toolchain build builds gix
from it, and it reaches Motor OS with the native toolchain archive.
`src/tests/full-test.sh` fetches the repository into `external-sources/gix`
for the tests: `src/tests/full-native-test.sh` runs the supported native
harnesses on Linux and Motor, and `src/tests/cross-test.sh` checks guest
HTTPS/SSH transports with local host servers and compares Git index and pack
formats. Generated repositories stay in temporary directories.

### Testing changes to the Gitoxide fork

The notes below are for maintainers updating the Gitoxide fork used by
`moturus/gix`. Gix is built on that fork, pinned in `moturus/gix`'s
`Cargo.lock` (aligned in `src/bin/lorry/Cargo.lock`) and delivered through
`motor-os-toolchain`. The Motor OS tests cover gix itself and how it uses the
fork at that revision. They do not run the fork's own tests, because those
need far more dependencies than gix does; fetching the dependencies of gix
does not download them.

When you change the fork, run its tests in a checkout of the fork before
updating `moturus/gix` and `motor-os-toolchain` to the new revision. The
fork's `.github/workflows/ci.yml` runs the whole workspace. The commands below
are the ones that matter most for the Motor OS port. Download the fork's
dependencies once with `cargo fetch --locked`, then run:

```sh
cargo test --release --locked --offline -p gix-motor-filetime \
  system_times_are_normalized_and_ordered
cargo test --release --locked --offline -p gix-index --features sha1 --test index \
  an_index_shorter_than_its_checksum_is_rejected
cargo test --release --locked --offline -p gix-features --test features fs::
cargo test --release --locked --offline -p gix-worktree --features sha1 --test worktree \
  stack::attributes::index_mappings_accept_all_regular_file_modes
cargo test --release --locked --offline -p gix-ref --features sha1 --test refs file::store::
cargo test --release --locked --offline -p gix-ref --features sha1 --test refs file::transaction::
cargo test --release --locked --offline -p gix-commitgraph --lib --features sha1 native::tests::
cargo test --release --locked --offline -p gix-pack --lib --features sha1,streaming-input
cargo test --release --locked --offline -p gix-pack --features sha1 --test pack \
  iter::new_from_header::
cargo test --release --locked --offline -p gix-pack --features sha1 --test pack \
  bundle::write_to_directory::
cargo test --release --locked --offline -p gix --test gix \
  --features blocking-network-client,worktree-mutation \
  clone::blocking_io::from_shallow_allowed_by_default
cargo test --release --locked --offline -p gix --test gix \
  --features blocking-network-client,worktree-mutation init::
```

The Motor OS tests still check, on Linux and on Motor OS, that file reads
are limited in size and that a cut-off index is rejected, and they exercise
creating repositories, references, file modes, timestamps, commit graphs and
packs. Two things are tested only in the fork: how it normalizes timestamps,
and the size limit of its commit-graph reader.
