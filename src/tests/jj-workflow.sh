# Host-side checks for the installed native archive, called by Motor OS full-test.sh.
# Use its VM and the host HTTPS server and test CA already prepared for gix.

toolchain_test_jj() (
    set -euo pipefail
    local bin="$1" gix_artifacts="$2" test_ca="$3" guest_root=/none/tmp/jj-toolchain
    local temporary="$RUN_DIR/jj" ca="$guest_root/test-ca.pem" guest_created=0 jj_version
    local pty_pid= pty_in pty_out terminal_output terminal_status
    local https_pid= https_fd ready server origin ssh_base
    fail() { cross_fail "jj: $*"; }
    cleanup_jj() {
        local status=$? pid
        trap - EXIT
        set +e
        for pid in "$pty_pid" "$https_pid"; do
            [ -z "$pid" ] || { kill "$pid"; wait "$pid"; }
        done
        cleanup_ssh_client_host
        [ "$guest_created" = 0 ] || vm_ssh "rm -r $guest_root"
        exit "$status"
    }
    trap cleanup_jj EXIT
    mkdir -p "$temporary/home" "$temporary/template"
    vm_ssh "mkdir $guest_root"
    guest_created=1
    jj_version="$(vm_ssh "$bin --version")"
    echo "$jj_version"
    start_guest_terminal() {
        coproc JJ_PTY { exec ssh "${SSH_OPTIONS[@]}" -e none -tt motor@192.168.4.2 "$1" 2>&1; }
        pty_pid="$JJ_PTY_PID"
        exec {pty_in}>&"${JJ_PTY[1]}" {pty_out}<&"${JJ_PTY[0]}"
        terminal_output=
    }
    wait_terminal_text() {
        local char deadline=$((SECONDS + 20))
        while [[ "$terminal_output" != *"$1"* ]]; do
            [ "$SECONDS" -lt "$deadline" ] && IFS= read -r -N 1 -t 20 char <&"$pty_out" ||
                fail "terminal did not show '$1': $terminal_output"
            terminal_output+="$char"
        done
    }
    finish_guest_terminal() {
        terminal_output+="$(cat <&"$pty_out")"
        terminal_status=0
        wait "$pty_pid" || terminal_status=$?
        pty_pid=
        exec {pty_in}>&- {pty_out}<&-
    }
    motor_jj_help_pager "$bin"
    motor_jj_local_workflow "$bin" "$guest_root"

    # Host Git owns both bare repositories. Each transport publishes distinct bookmarks.
    clean_git() {
        env -i PATH="$PATH" HOME="$temporary/home" GIT_CONFIG_NOSYSTEM=1 \
            GIT_TEMPLATE_DIR="$temporary/template" git -c core.hooksPath=/dev/null "$@"
    }
    clean_git init -q -b main "$temporary/seed"
    printf 'seed\n' > "$temporary/seed/tracked"
    clean_git -C "$temporary/seed" add tracked
    clean_git -C "$temporary/seed" -c user.name=Motor -c user.email=motor@example.invalid \
        commit -qm seed
    clean_git clone -q --bare "$temporary/seed" "$temporary/repo.git"
    clean_git init -q --bare "$temporary/push.git"
    server="$(jq -r 'select(.reason == "compiler-artifact" and .target.name == "https-server") | .executable' \
        "$gix_artifacts")"
    [ -x "$server" ] || fail 'missing gix HTTPS fixture'
    printf 'put "%s" "%s"\n' "$test_ca" "$ca" | vm_sftp
    vm_ssh "chmod rwxrw-r-- $ca"
    coproc JJ_HTTPS {
        exec "$server" "$temporary/repo.git" "$temporary/push.git" "$temporary/https" \
            192.168.4.1 </dev/null 2>"$temporary/https.err"
    }
    https_pid="$JJ_HTTPS_PID"
    exec {https_fd}<&"${JJ_HTTPS[0]}"
    IFS= read -r -t 20 ready <&"$https_fd" && [[ "$ready" =~ ^HTTPS_READY=([0-9]+)$ ]] ||
        fail "HTTPS fixture did not start: $(cat "$temporary/https.err")"
    origin="https://192.168.4.1:${BASH_REMATCH[1]}"
    motor_jj_none_clone "$bin" "$guest_root" "$origin/repo.git" "$ca" "$jj_version"
    motor_jj_remote_workflow "$bin" "$guest_root" https "$origin/repo.git" "$origin/push.git" "$temporary/push.git" "$ca"
    motor_jj_lost_report "$bin" "$guest_root/jj-https" "$origin/lost-report/push.git" "$temporary/push.git" "$ca"
    kill "$https_pid"
    local status=0
    wait "$https_pid" || status=$?
    https_pid=
    exec {https_fd}<&-
    [ "$status" = 143 ] && [ ! -s "$temporary/https.err" ] ||
        fail "HTTPS fixture exited $status: $(cat "$temporary/https.err")"

    prepare_ssh_client_host "$TEST_KEY"
    start_ssh_client_host "$TEST_KEY" 0
    trust_ssh_client_host "$SSH_CLIENT_HOST_PORT"
    ssh_base="ssh://motor@192.168.4.1:$SSH_CLIENT_HOST_PORT$(jq -rn --arg path "$temporary" '$path | split("/") | map(@uri) | join("/")')"
    motor_jj_remote_workflow "$bin" "$guest_root" ssh "$ssh_base/repo.git" "$ssh_base/push.git" "$temporary/push.git" "$ca"
    remove_ssh_client_host_identity || fail 'could not remove the SSH fixture identity'
    echo 'jj installed archive, pager, local, HTTPS and SSH workflows: PASS'
)

motor_jj_none_clone() {
    local jj="GIT_SSL_CAINFO=$4 run-as-none $1" root="$2/none" url="$3" version="$5" config
    config="$(vm_ssh "$jj config path --user")"
    # Only the binary shipped in 1.99.1-5 needs the documented override.
    if [ "$version" = 'jj 0.47.1-4eecdf7520bacdf85ae8736fd754059bd7b2175a' ] &&
        [ "$config" = /user/.config/jj/config.toml ]; then
        echo "jj: published 1.99.1-5 selects $config as None. Testing its XDG_CONFIG_HOME override."
        jj="XDG_CONFIG_HOME=/none/cfg $jj"
    elif [ "$config" != /none/cfg/jj/config.toml ]; then
        fail "None user config is at $config"
    fi
    vm_ssh "mkdir $root && chmod rwxrwxrwx $root"
    vm_ssh "cd $root && $jj git clone '$url'"
    config="$(vm_ssh "cd $root/repo && $jj config path --repo")"
    [[ "$config" == /none/cfg/jj/repos/*/config.toml ]] || fail "None repo config is at $config"
    [ "$(vm_ssh "cd $root/repo && run-as-none cat tracked")" = seed ] || fail 'None clone did not check out HEAD'
}

motor_jj_help_pager() {
    start_guest_terminal "JJ_LOG=jj_cli::ui=info COLUMNS=80 LINES=24 $1 -h"
    wait_terminal_text '"less" "-FR"'
    wait_terminal_text 'Usage:'
    wait_terminal_text 'abandon'
    wait_terminal_text '(stdin)'
    printf G >&"$pty_in"
    wait_terminal_text '--config-file'
    wait_terminal_text '(END)'
    printf q >&"$pty_in"
    finish_guest_terminal
    [ "$terminal_status" -eq 0 ] || fail "jj -h exited $terminal_status: $terminal_output"
    [[ "$terminal_output" != *'^[['* ]] || fail "jj -h showed literal ANSI escapes in less"
}

motor_jj_log_color() {
    local bin="$1" repo="$2" plain
    local log="cd $repo && $bin log -r 'all()'"
    start_guest_terminal "$log"
    wait_terminal_text 'root()'
    [[ "$terminal_output" != *$'\e[?1049h'* ]] || fail "jj log paged a short graph"
    finish_guest_terminal
    [[ "$terminal_status" == 0 && "$terminal_output" == *$'\e[38;5;13m'* &&
        "$terminal_output" != *'^[['* ]] ||
        fail "jj log did not print a short, colored graph: $terminal_output"

    start_guest_terminal "$log --color=never"
    wait_terminal_text 'root()'
    [[ "$terminal_output" != *$'\e[?1049h'* ]] || fail "jj log paged a short plain graph"
    finish_guest_terminal
    [[ "$terminal_status" == 0 && "$terminal_output" != *$'\e['* ]] ||
        fail "jj log --color=never emitted terminal escapes"
    plain="$(vm_ssh "$log")"
    [[ "$plain" == *'root()'* && "$plain" != *$'\e['* ]] ||
        fail "redirected jj log contained terminal escapes or lost the root"

    start_guest_terminal "cd $repo && COLUMNS=40 LINES=3 $bin log -r 'all()'"
    wait_terminal_text '(stdin)'
    printf G >&"$pty_in"
    wait_terminal_text '(END)'
    printf q >&"$pty_in"
    finish_guest_terminal
    [[ "$terminal_status" == 0 && "$terminal_output" == *$'\e[38;5;13m'* &&
        "$terminal_output" == *$'\e[38;5;2mroot()'* && "$terminal_output" != *'^[['* ]] ||
        fail "jj log lost its colors while scrolling: $terminal_output"
}

motor_jj_local_workflow() {
    local bin="$1" root="$2" layout repo id
    local jj="JJ_USER=Motor JJ_EMAIL=motor@example.invalid $bin"
    for layout in colocate no-colocate; do
        repo="$root/local-$layout"
        vm_ssh "$jj git init --$layout $repo"
        vm_ssh "cd $repo && echo first > tracked && $jj commit -m first && $jj bookmark create published -r @-"
        id="$(vm_ssh "cd $repo && $jj log --no-graph -r published -T commit_id")"
        [ "${#id}" = 40 ] || fail "jj created an unexpected commit ID"
        [ "$(vm_ssh "cd $repo && $jj run -r @ -- /user/bin/sysbox cat tracked")" = first ] ||
            fail "jj run could not read the checked-out revision"
        vm_ssh "cd $repo && echo second > tracked && $jj commit -m second && $jj undo"
        [ "$(vm_ssh "cd $repo && $jj file show -r published tracked")" = first ] ||
            fail "jj undo changed the bookmarked revision"
        vm_ssh "cd $repo && $jj util gc --expire now"
        [ "$(vm_ssh "cd $repo && $jj file show -r published tracked")" = first ] ||
            fail "jj could not read the retained revision after GC"
    done
    repo="$root/local-colocate"
    # Overlapping commands wait for the workspace and Git import/export locks.
    local overlap="cd $repo && $jj status && $jj status && $jj status"
    vm_ssh "$overlap" >"$temporary/jj-overlap.log" 2>&1 &
    vm_ssh "$overlap" >/dev/null || fail "a jj command failed while another one ran"
    wait "$!" || fail "an overlapping jj command failed: $(<"$temporary/jj-overlap.log")"
    motor_jj_log_color "$bin" "$repo"
    vm_ssh "cd $repo && $jj workspace add --colocate $root/linked && cd $root/linked && $jj status && $jj workspace forget"
    vm_ssh "cd $repo && $jj status && [ ! -e $root/linked/.git ]"
    vm_ssh "$jj git clone --no-colocate --depth 1 $repo $root/local-clone"
    [ "$(vm_ssh "cd $root/local-clone && $jj file show -r published@origin tracked")" = first ] ||
        fail "local shallow clone lost the bookmarked file"
    vm_ssh "cd $repo && echo pending > .git/gix-operation"
    if vm_ssh "cd $repo && $jj new" >"$temporary/jj-during-gix.log" 2>&1; then
        fail "jj changed a workspace with an unfinished gix operation"
    fi
    grep -F 'gix-operation' "$temporary/jj-during-gix.log" >/dev/null ||
        fail "jj did not identify the unfinished gix operation"
    vm_ssh "cd $repo && rm .git/gix-operation && $jj status"
}

motor_jj_remote_workflow() {
    local bin="$1" root="$2" label="$3" fetch_url="$4" push_url="$5" receiver="$6" ca="$7"
    local repo="$root/jj-$label" a="jj-$label-a" b="jj-$label-b" mixed="jj-$label-mixed" first next parent
    local jj="GIT_SSL_CAINFO=$ca JJ_USER=Motor JJ_EMAIL=motor@example.invalid $bin"
    vm_ssh "$jj git clone '$fetch_url' $repo"
    vm_ssh "cd $repo && $jj git fetch && $jj git remote add sink '$push_url'"
    parent="$(vm_ssh "cd $repo && $jj log --no-graph -r @- -T commit_id")"
    vm_ssh "cd $repo && echo published > jj-file && $jj commit -m published && $jj bookmark create $a $b -r @- && $jj git push --remote sink -b $a -b $b"
    first="$(vm_ssh "cd $repo && $jj log --no-graph -r @- -T commit_id")"
    local ref
    for ref in "$a" "$b"; do
        [ "$(clean_git --git-dir="$receiver" rev-parse "refs/heads/$ref")" = "$first" ] ||
            fail "jj $label push lost $ref"
    done
    vm_ssh "cd $repo && $jj bookmark delete $b && $jj git push --remote sink -b $b"
    if clean_git --git-dir="$receiver" show-ref --verify --quiet "refs/heads/$b"; then
        fail "jj $label push retained the deleted bookmark"
    fi

    # The host races one bookmark while the second bookmark can still succeed.
    clean_git --git-dir="$receiver" update-ref "refs/heads/$a" "$parent" "$first"
    vm_ssh "cd $repo && echo next > jj-file && $jj commit -m next && $jj bookmark set $a -r @- && $jj bookmark create $mixed -r @-"
    if vm_ssh "cd $repo && $jj git push --remote sink -b $a -b $mixed" >"$temporary/jj-$label-mixed.log" 2>&1; then
        fail "jj $label push accepted a stale lease"
    fi
    grep -F 'stale lease' "$temporary/jj-$label-mixed.log" >/dev/null ||
        fail "jj $label push did not report the stale lease"
    next="$(vm_ssh "cd $repo && $jj log --no-graph -r @- -T commit_id")"
    [ "$(clean_git --git-dir="$receiver" rev-parse "refs/heads/$a")" = "$parent" ] &&
        [ "$(clean_git --git-dir="$receiver" rev-parse "refs/heads/$mixed")" = "$next" ] &&
        [ "$(vm_ssh "cd $repo && $jj log --no-graph -r $mixed@sink -T commit_id")" = "$next" ] &&
        [ "$(vm_ssh "cd $repo && $jj log --no-graph -r $a@sink -T commit_id")" = "$first" ] ||
        fail "jj $label mixed push left incorrect remote or tracking refs"
    clean_git --git-dir="$receiver" fsck --strict --no-dangling >/dev/null
}

motor_jj_lost_report() {
    local bin="$1" repo="$2" url="$3" receiver="$4" ca="$5" tip
    local jj="GIT_SSL_CAINFO=$ca JJ_USER=Motor JJ_EMAIL=motor@example.invalid $bin"
    vm_ssh "cd $repo && $jj git remote add uncertain '$url' && $jj bookmark create jj-lost-report -r @-"
    tip="$(vm_ssh "cd $repo && $jj log --no-graph -r @- -T commit_id")"
    if vm_ssh "cd $repo && $jj git push --remote uncertain -b jj-lost-report" >"$temporary/jj-lost-report.log" 2>&1; then
        fail "jj reported success without a receive-pack report"
    fi
    grep -F 'push outcome unknown' "$temporary/jj-lost-report.log" >/dev/null ||
        fail "jj omitted the uncertain push outcome"
    [ "$(clean_git --git-dir="$receiver" rev-parse refs/heads/jj-lost-report)" = "$tip" ] ||
        fail "the server did not commit the update before dropping its report"
    [ -z "$(vm_ssh "cd $repo && $jj log --no-graph -r 'present(jj-lost-report@uncertain)' -T commit_id")" ] ||
        fail "jj recorded a tracking ref without confirmation"
}
