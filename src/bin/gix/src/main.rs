use std::{
    io::{self, Write},
    path::PathBuf,
    process::ExitCode,
};

use clap::{Arg, ArgAction, ArgGroup, ArgMatches, Command, value_parser};

mod log;
mod pager;

use motor_gix::{
    Result, add, apply, branch_checkout, branches, cancellation, clone, commit, diff, fetch, init,
    merge, network, pull, push, rebase, recover, refs, remotes, repository, restore, status,
    switch, unstage,
};

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            let was_cancelled = cancellation::was_cancelled(err.as_ref());
            let mut stderr = io::stderr().lock();
            _ = writeln!(stderr, "gix: {err}");
            let mut source = err.source();
            while let Some(err) = source {
                _ = writeln!(stderr, "  caused by: {err}");
                source = err.source();
            }
            if was_cancelled {
                ExitCode::from(130)
            } else {
                ExitCode::FAILURE
            }
        }
    }
}

fn run() -> Result {
    let matches = Command::new("gix")
        .version(env!("CARGO_PKG_VERSION"))
        .about("Git for Motor OS")
        .disable_help_subcommand(true)
        .subcommand_required(true)
        .arg(Arg::new("no-pager").short('P').long("no-pager").global(true)
             .action(ArgAction::SetTrue).help("Write output directly to the terminal"))
        .arg(
            Arg::new("repository")
                .short('r')
                .long("repository")
                .value_name("REPOSITORY")
                .help("Worktree to operate on, or a directory within one")
                .value_parser(value_parser!(PathBuf))
                .default_value(".")
                .global(true),
        )
        .arg(
            Arg::new("config")
                .short('c')
                .value_name("key=value")
                .action(ArgAction::Append)
                .global(true),
        )
        .arg(
            Arg::new("config-paths")
                .long("config-paths")
                .help("Report configuration files used while opening the repository")
                .action(ArgAction::SetTrue)
                .global(true),
        )
        .subcommand(
            Command::new("add")
                .about("Stage worktree changes")
                .arg(
                    Arg::new("all")
                        .short('A')
                        .long("all")
                        .action(ArgAction::SetTrue)
                        .conflicts_with("paths"),
                )
                .arg(
                    Arg::new("paths")
                        .value_name("PATH")
                        .action(ArgAction::Append)
                        .num_args(1..)
                        .required_unless_present("all"),
                ),
        )
        .subcommand(
            Command::new("apply")
                .about("Apply a patch to files, to the index, or to both")
                .arg(
                    Arg::new("check")
                        .long("check")
                        .action(ArgAction::SetTrue)
                        .help("Only say whether the patch applies; change nothing"),
                )
                .arg(
                    Arg::new("reverse")
                        .short('R')
                        .long("reverse")
                        .action(ArgAction::SetTrue)
                        .help("Apply the patch backwards"),
                )
                .arg(
                    Arg::new("index")
                        .long("index")
                        .action(ArgAction::SetTrue)
                        .help("Also apply the patch to the index, which the files have to match"),
                )
                .arg(
                    Arg::new("cached")
                        .long("cached")
                        .action(ArgAction::SetTrue)
                        .help("Apply the patch to the index only"),
                )
                .arg(
                    Arg::new("strip")
                        .short('p')
                        .value_name("N")
                        .value_parser(value_parser!(usize))
                        .help("Remove N leading directories from the file names [default: 1]"),
                )
                .arg(
                    Arg::new("patches")
                        .value_name("PATCH")
                        .action(ArgAction::Append)
                        .num_args(1..)
                        .value_parser(value_parser!(PathBuf))
                        .help("Patch files; - is standard input [default: standard input]"),
                ),
        )
        .subcommand(
            pager::color_args(Command::new("diff"))
                .about("Show worktree or staged changes")
                .arg(Arg::new("staged").long("staged").action(ArgAction::SetTrue))
                .arg(
                    Arg::new("stat")
                        .long("stat")
                        .action(ArgAction::SetTrue)
                        .help("Show per-file change statistics and a total"),
                )
                .arg(
                    Arg::new("paths")
                        .value_name("PATH")
                        .action(ArgAction::Append)
                        .num_args(1..),
                ),
        )
        .subcommand(
            Command::new("unstage")
                .about("Restore index entries from HEAD without changing the worktree")
                .arg(
                    Arg::new("paths")
                        .value_name("PATH")
                        .action(ArgAction::Append)
                        .num_args(1..)
                        .required(true),
                ),
        )
        .subcommand(
            Command::new("restore")
                .about("Restore worktree files from the index")
                .arg(
                    Arg::new("paths")
                        .value_name("PATH")
                        .action(ArgAction::Append)
                        .num_args(1..)
                        .required(true),
                ),
        )
        .subcommand(
            Command::new("commit").about("Commit the staged index").arg(
                Arg::new("message")
                    .short('m')
                    .help("Commit message; otherwise open vim on Linux or red on Motor OS")
                    .value_name("MSG"),
            ),
        )
        .subcommand(
            Command::new("clone")
                .about("Clone an HTTPS or SSH repository into a new directory")
                .arg(Arg::new("url").required(true).value_name("URL"))
                .arg(
                    Arg::new("directory")
                        .help("New directory to create [default: the repository name]")
                        .value_name("DIR")
                        .value_parser(value_parser!(PathBuf)),
                ),
        )
        .subcommand(
            Command::new("init")
                .about("Initialize an ordinary SHA-1 worktree repository")
                .arg(
                    Arg::new("directory")
                        .default_value(".")
                        .value_name("DIR")
                        .value_parser(value_parser!(PathBuf)),
                ),
        )
        .subcommand(
            Command::new("fetch")
                .about("Fetch a configured remote without changing the worktree")
                .arg(
                    Arg::new("remote")
                        .default_value("origin")
                        .value_name("REMOTE"),
                ),
        )
        .subcommand(
            Command::new("pull")
                .about("Fetch a remote, then merge its branch or rebase onto it")
                .arg(
                    Arg::new("ff-only")
                        .long("ff-only")
                        .action(ArgAction::SetTrue)
                        .help("Only fast-forward; fail if the branches have diverged"),
                )
                .arg(
                    Arg::new("rebase")
                        .long("rebase")
                        .action(ArgAction::SetTrue)
                        .conflicts_with("no-rebase")
                        .help("Replay your commits on the remote branch if the branches have diverged"),
                )
                .arg(
                    Arg::new("no-rebase")
                        .long("no-rebase")
                        .action(ArgAction::SetTrue)
                        .help("Merge if the branches have diverged"),
                )
                .arg(
                    Arg::new("remote")
                        .value_name("REMOTE")
                        .help("The remote to fetch [default: the upstream remote]"),
                )
                .arg(
                    Arg::new("branch")
                        .value_name("BRANCH")
                        .help("The remote's branch or tag to merge [default: the upstream branch]"),
                ),
        )
        .subcommand(
            Command::new("push")
                .about("Push one branch or tag to an HTTPS or SSH remote")
                .arg(
                    Arg::new("dry-run")
                        .long("dry-run")
                        .action(ArgAction::SetTrue),
                )
                .arg(
                    Arg::new("lease")
                        .long("force-with-lease")
                        .require_equals(true)
                        .value_name("DESTINATION:OID"),
                )
                .arg(Arg::new("remote").required(true).value_name("REMOTE"))
                .arg(
                    Arg::new("refspec")
                        .required(true)
                        .value_name("SOURCE[:DESTINATION]")
                        .help("The source ref; the destination defaults to it, and short names resolve like git"),
                ),
        )
        .subcommand(
            // Without a subcommand this lists branches as `git branch` does.
            reference_command("branch", "List or create branches")
                .subcommand_required(false)
                .args_conflicts_with_subcommands(true)
                .arg(
                    Arg::new("all")
                        .short('a')
                        .long("all")
                        .action(ArgAction::SetTrue)
                        .help("Also list remote-tracking branches"),
                )
                .arg(verbose_arg(
                    "Show each branch's commit and its relation to the upstream",
                )),
        )
        .subcommand(
            Command::new("checkout")
                .about("Check out a local branch, or create one with -b and check it out")
                .arg(
                    Arg::new("new-branch")
                        .short('b')
                        .value_name("NEW_BRANCH")
                        .help("Create this branch at START, or at HEAD, first"),
                )
                .arg(
                    Arg::new("track")
                        .long("track")
                        .action(ArgAction::SetTrue)
                        .requires("new-branch")
                        .help("Make START the upstream even if it is a local branch"),
                )
                .arg(
                    Arg::new("branch")
                        .value_name("BRANCH|START")
                        .required_unless_present("new-branch")
                        .help("The local branch; with -b, the start point such as origin/main"),
                ),
        )
        .subcommand(
            Command::new("remote")
                .about("List configured remotes")
                .arg(verbose_arg("Show the fetch and push URLs")),
        )
        .subcommand(reference_command("tag", "Manage lightweight tags"))
        .subcommand(pager::color_args(Command::new("log").about("Show commit history")))
        .subcommand(
            Command::new("merge")
                .about("Merge a commit into the attached local branch")
                .arg(
                    Arg::new("abort")
                        .long("abort")
                        .action(ArgAction::SetTrue)
                        .conflicts_with("revision"),
                )
                .arg(
                    Arg::new("revision")
                        .value_name("REV")
                        .required_unless_present("abort"),
                ),
        )
        .subcommand(
            Command::new("rebase")
                .about("Go on with a rebase that 'pull --rebase' had to stop")
                .arg(
                    Arg::new("continue")
                        .long("continue")
                        .action(ArgAction::SetTrue)
                        .help("Commit the conflicts you resolved and replay the remaining commits"),
                )
                .arg(
                    Arg::new("skip")
                        .long("skip")
                        .action(ArgAction::SetTrue)
                        .help("Leave out the commit that stopped the rebase and replay the rest"),
                )
                .arg(
                    Arg::new("abort")
                        .long("abort")
                        .action(ArgAction::SetTrue)
                        .help("Return to the branch as it was before the rebase"),
                )
                .group(
                    ArgGroup::new("action")
                        .args(["continue", "skip", "abort"])
                        .required(true),
                ),
        )
        .subcommand(Command::new("status").about("Show worktree status"))
        .subcommand(
            Command::new("switch")
                .about("Switch a clean worktree to an existing local branch")
                .arg(Arg::new("branch").required(true).value_name("BRANCH")),
        )
        .subcommand(Command::new("recover").about("Repair a recorded interrupted operation"))
        .get_matches();

    let cancellation = cancellation::Cancellation::install()?;

    let path = matches
        .get_one::<PathBuf>("repository")
        .expect("the repository path has a default");
    let overrides = matches
        .get_many::<String>("config")
        .into_iter()
        .flatten()
        .map(String::as_str)
        .collect::<Vec<_>>();
    if let Some(("init", command)) = matches.subcommand() {
        let result = init::run(
            command
                .get_one::<PathBuf>("directory")
                .expect("the init directory has a default"),
            &overrides,
            matches.get_flag("config-paths"),
            &cancellation,
        );
        result?;
        return cancellation.check();
    }
    if let Some(("clone", command)) = matches.subcommand() {
        let result = clone::run(
            command.get_one::<String>("url").expect("required URL"),
            command
                .get_one::<PathBuf>("directory")
                .map(PathBuf::as_path),
            &overrides,
            matches.get_flag("config-paths"),
            &cancellation,
        );
        result?;
        return cancellation.check();
    }
    let opened = repository::open(path, &overrides, matches.get_flag("config-paths"));
    let mut opened = opened?;
    cancellation.check()?;

    let result = match matches.subcommand_name() {
        Some("add") => {
            let command = matches.subcommand_matches("add").expect("matched add");
            let paths = command
                .get_many::<String>("paths")
                .into_iter()
                .flatten()
                .cloned()
                .collect::<Vec<_>>();
            add::run(&opened, command.get_flag("all"), &paths, &cancellation)
        }
        Some("apply") => {
            let command = matches.subcommand_matches("apply").expect("matched apply");
            let patches = command
                .get_many::<PathBuf>("patches")
                .into_iter()
                .flatten()
                .cloned()
                .collect::<Vec<_>>();
            let options = apply::Options {
                check: command.get_flag("check"),
                reverse: command.get_flag("reverse"),
                index: command.get_flag("index"),
                cached: command.get_flag("cached"),
                strip: command.get_one::<usize>("strip").copied(),
            };
            apply::run(&opened, options, &patches, io::stdin(), &cancellation)
        }
        Some("branch") => {
            let command = matches
                .subcommand_matches("branch")
                .expect("matched branch");
            if command.subcommand().is_some() {
                reference_run(&mut opened, command, refs::Kind::Branch, &cancellation)
            } else {
                let options = branches::Options {
                    all: command.get_flag("all"),
                    verbose: command.get_flag("verbose"),
                };
                branches::list(&opened.repo, options, io::stdout().lock(), &cancellation)
            }
        }
        Some("checkout") => {
            let command = matches
                .subcommand_matches("checkout")
                .expect("matched checkout");
            let branch = command.get_one::<String>("branch").map(String::as_str);
            match command.get_one::<String>("new-branch") {
                Some(new_branch) => branch_checkout::create(
                    &mut opened,
                    new_branch,
                    branch,
                    command.get_flag("track"),
                    io::stdout().lock(),
                    &cancellation,
                ),
                None => branch_checkout::existing(
                    &mut opened,
                    branch.expect("required without -b"),
                    io::stdout().lock(),
                    &cancellation,
                ),
            }
        }
        Some("commit") => commit::run_or_edit(
            &opened,
            matches
                .subcommand_matches("commit")
                .expect("matched commit")
                .get_one::<String>("message")
                .map(String::as_str),
            &cancellation,
        ),
        Some("diff") => {
            let command = matches.subcommand_matches("diff").expect("matched diff");
            let paths = command
                .get_many::<String>("paths")
                .into_iter()
                .flatten()
                .cloned()
                .collect::<Vec<_>>();
            pager::show(command, matches.get_flag("no-pager"), |display, out| {
                diff::show(
                    &opened,
                    diff::Options {
                        staged: command.get_flag("staged"),
                        stat: command.get_flag("stat"),
                    },
                    &paths,
                    &cancellation,
                    display,
                    out,
                )
            })
        }
        Some("fetch") => {
            let policy = network::Policy::new(&overrides, &cancellation)?;
            fetch::run(
                &mut opened,
                matches
                    .subcommand_matches("fetch")
                    .expect("matched fetch")
                    .get_one::<String>("remote")
                    .expect("default remote"),
                &policy,
                &cancellation,
            )
        }
        Some("pull") => {
            let command = matches.subcommand_matches("pull").expect("matched pull");
            let policy = network::Policy::new(&overrides, &cancellation)?;
            let request = pull::Request {
                remote: command.get_one::<String>("remote").map(String::as_str),
                branch: command.get_one::<String>("branch").map(String::as_str),
                ff_only: command.get_flag("ff-only"),
                rebase: command.get_flag("rebase"),
                no_rebase: command.get_flag("no-rebase"),
            };
            pull::run(
                &mut opened,
                request,
                &policy,
                io::stdout().lock(),
                &cancellation,
            )
        }
        Some("push") => {
            let command = matches.subcommand_matches("push").expect("matched push");
            let policy = network::Policy::new(&overrides, &cancellation)?;
            let request = push::Request {
                remote: command
                    .get_one::<String>("remote")
                    .expect("required remote"),
                refspec: command
                    .get_one::<String>("refspec")
                    .expect("required refspec"),
                lease: command.get_one::<String>("lease").map(String::as_str),
                dry_run: command.get_flag("dry-run"),
            };
            // Push retains confirmed publication facts across late cancellation itself.
            return push::run(
                &opened.repo,
                request,
                &policy,
                &cancellation,
                io::stdout().lock(),
            );
        }
        Some("log") => pager::show(
            matches.subcommand_matches("log").unwrap(),
            matches.get_flag("no-pager"),
            |display, out| log::show(&opened.repo, &cancellation, display, out),
        ),
        Some("remote") => remotes::list(
            &opened.repo,
            matches
                .subcommand_matches("remote")
                .expect("matched remote")
                .get_flag("verbose"),
            io::stdout().lock(),
            &cancellation,
        ),
        Some("merge") => {
            let command = matches.subcommand_matches("merge").expect("matched merge");
            if command.get_flag("abort") {
                merge::abort(&opened, &cancellation)
            } else {
                merge::run(
                    &mut opened,
                    command
                        .get_one::<String>("revision")
                        .expect("required revision"),
                    &cancellation,
                )
            }
        }
        Some("rebase") => {
            let command = matches
                .subcommand_matches("rebase")
                .expect("matched rebase");
            if command.get_flag("abort") {
                rebase::abort(&opened, &cancellation)
            } else {
                let skip = command.get_flag("skip");
                rebase::resume(&opened, skip, io::stdout().lock(), &cancellation)
            }
        }
        Some("recover") => {
            let action = recover::run(&opened, &cancellation)?;
            let mut out = io::stdout().lock();
            writeln!(out, "{action}")?;
            out.flush()?;
            Ok(())
        }
        Some("switch") => switch::run(
            &mut opened,
            matches
                .subcommand_matches("switch")
                .expect("matched switch")
                .get_one::<String>("branch")
                .expect("required branch"),
            &cancellation,
        ),
        Some("restore") => {
            let command = matches
                .subcommand_matches("restore")
                .expect("matched restore");
            let paths = command
                .get_many::<String>("paths")
                .expect("required paths")
                .cloned()
                .collect::<Vec<_>>();
            restore::run(&opened, &paths, &cancellation)
        }
        Some("unstage") => {
            let command = matches
                .subcommand_matches("unstage")
                .expect("matched unstage");
            let paths = command
                .get_many::<String>("paths")
                .expect("required paths")
                .cloned()
                .collect::<Vec<_>>();
            unstage::run(&opened, &paths, &cancellation)
        }
        Some("tag") => reference_run(
            &mut opened,
            matches.subcommand_matches("tag").expect("matched tag"),
            refs::Kind::Tag,
            &cancellation,
        ),
        Some("status") => status::collect(&opened, &cancellation)
            .and_then(|report| report.write_to(io::stdout().lock(), &cancellation)),
        _ => unreachable!("clap accepts only declared subcommands"),
    };
    result?;
    cancellation.check()
}

fn verbose_arg(help: &'static str) -> Arg {
    Arg::new("verbose")
        .short('v')
        .long("verbose")
        .action(ArgAction::SetTrue)
        .help(help)
}

fn reference_command(name: &'static str, about: &'static str) -> Command {
    Command::new(name)
        .about(about)
        .subcommand_required(true)
        .subcommand(Command::new("list").about("List names"))
        .subcommand(
            Command::new("create")
                .about("Create without replacing an existing reference")
                .arg(Arg::new("name").required(true).value_name("NAME"))
                .arg(Arg::new("revision").value_name("REV")),
        )
}

fn reference_run(
    opened: &mut repository::OpenedRepository,
    command: &ArgMatches,
    kind: refs::Kind,
    cancellation: &cancellation::Cancellation,
) -> Result {
    match command.subcommand() {
        Some(("list", _)) => refs::list(&opened.repo, kind, io::stdout().lock(), cancellation),
        Some(("create", create)) => refs::create(
            opened,
            kind,
            create.get_one::<String>("name").expect("required name"),
            create.get_one::<String>("revision").map(String::as_str),
            cancellation,
        ),
        _ => unreachable!("clap requires a declared reference subcommand"),
    }
}
