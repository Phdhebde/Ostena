#!/usr/bin/env bash
# The jobs that ci.yml runs for an event: the whole suite runs once per
# content, on dev (CONTRIBUTING.md, « Intégration continue »).
#
# - pull request to dev: the tests of the parts it changes;
# - push to dev: everything, unless only documentation changed since the last
#   commit of dev that passed;
# - dev to main, as a pull request then as a push: nothing is run again if dev
#   passed on exactly this content; the push only builds what it publishes;
# - anything else (pull request to main from another branch, merge queue,
#   weekly and manual runs): everything.
#
# When in doubt (unknown file, no answer from the API), it runs more.
#
# Environment: EVENT, REF, BASE_REF, HEAD_REF, BASE, HEAD (commits), GH_REPO.
# Prints `key=value` lines for GITHUB_OUTPUT; explains itself on stderr.
set -euo pipefail

# Every job that ci-ok waits for, except changes and checks, which always run.
ALL="linux portal offline-build ssh-interop vnc-interop core-db pair-lab release-linux references-linux
agent-linux portal-e2e fuzz-smoke windows-tests release-windows
references-windows agent-windows rdp-windows bench package msi-sign
install-windows install-debian all-in-one all-in-one-update appliance vault-add backup
release-sign demo-m1 docker"

PORTAL="portal release-linux portal-e2e"
# The all-in-one node, installed by docs/guide-installation.md as written
# (ADR-0032), then updated: that guide is code.
AIO="portal release-linux all-in-one all-in-one-update"
# The vault added to a node in service (ADR-0038), and the backups restored on
# new machines (ADR-0043): their guides are code too, and both begin with a
# node installed by the first one.
VAULT="portal release-linux vault-add"
BACKUP="portal release-linux backup"
# The appliance (ADR-0050), configured by the first guide.
APPLIANCE="portal release-linux appliance"
PACKAGES="portal release-linux references-linux agent-linux release-windows
references-windows agent-windows package msi-sign install-windows
install-debian docker $AIO $VAULT $BACKUP $APPLIANCE"
# What docker-publish needs (ADR-0027).
PUBLISH="portal release-linux docker"

say() { echo "ci-plan: $*" >&2; }

emit() { # code, jobs
    local jobs
    # shellcheck disable=SC2086 # one job per word
    jobs="$(printf '%s\n' $2 | sort -u | tr '\n' ' ')"
    say "jobs: ${jobs:-none}"
    echo "code=$1"
    # A space around each name: contains(jobs, ' linux ') matches whole names.
    echo "jobs= ${jobs}"
    exit 0
}

everything() {
    say "$1: everything runs"
    emit true "$ALL"
}

# Whether the files between two commits are documentation only, its site
# included: site.yml builds and checks it.
docs_only() {
    local files
    files="$(git diff --name-only "$1" "$2")" || return 1
    ! grep -qvE '^docs/|^site/|\.md$|^LICENSE$|^$' <<< "$files" \
        && ! grep -qxE 'docs/(guide-installation|exploitation/(coffre-installation|sauvegarde|paire-de-noeuds))\.md' <<< "$files"
}

tree() { git rev-parse --verify --quiet "$1^{tree}"; }

# The conclusion of the run of the push of commit $1 to dev: success,
# failure..., `running`, or `none`.
dev_result() {
    gh api "repos/$GH_REPO/actions/workflows/ci.yml/runs?branch=dev&event=push&head_sha=$1&per_page=1" \
        --jq '.workflow_runs[0] | if . == null then "none" elif .status == "completed" then .conclusion else "running" end'
}

# The jobs for one file of a pull request to dev.
jobs_of() {
    case "$1" in
        docs/guide-installation.md | packaging/bundle/* | tests/packaging/all-in-one.sh | tests/packaging/sign-bundle.sh) echo "$AIO $VAULT $BACKUP $APPLIANCE" ;;
        packaging/appliance/* | tests/packaging/appliance*) echo "$APPLIANCE" ;;
        crates/ostena-cli/src/appliance.rs) echo "linux core-db windows-tests $APPLIANCE" ;;
        docs/exploitation/coffre-installation.md | tests/packaging/vault-add.sh) echo "$VAULT" ;;
        docs/exploitation/sauvegarde.md | tests/packaging/backup-restore.sh) echo "$BACKUP" ;;
        # The order of the update of a pair, held by a test of ostena-cli.
        docs/exploitation/paire-de-noeuds.md) echo "core-db" ;;
        tests/packaging/all-in-one* | tests/packaging/previous-* | tests/packaging/replay.mjs) echo "$AIO" ;;
        xtask/src/bundle.rs) echo "linux windows-tests $AIO $VAULT $BACKUP $APPLIANCE" ;;
        docs/* | site/* | *.md | LICENSE) ;;
        # Used by everything, or the CI itself.
        Cargo.toml | Cargo.lock | rust-toolchain.toml | .cargo/*) echo "$ALL" ;;
        .github/workflows/ci.yml | .github/ci-plan.sh) echo "$ALL" ;;
        # The access benches and their gate (docs/bancs.md).
        .github/workflows/bench.yml | tests/bench/* | portal/e2e/bench*) echo "bench" ;;
        xtask/src/bench.rs) echo "linux windows-tests bench" ;;
        crates/*/benches/* | crates/*/examples/bench_target.rs) echo "linux bench" ;;
        .github/* | deny.toml) ;;
        # The build without network, from the vendored dependencies.
        tests/offline/*) echo "offline-build" ;;
        portal/package-lock.json | portal/.node-version | tools/wasm-bindgen/*) echo "$PORTAL offline-build" ;;
        portal/* | tests/portal/*) echo "$PORTAL" ;;
        # The backups, restored by the real binary.
        crates/*/src/backup*.rs | crates/ostena-cli/tests/backup.rs) echo "linux core-db windows-tests $BACKUP" ;;
        # The signed updates, played by the packages (ADR-0017).
        crates/ostena-crypto/src/release*.rs | crates/ostena-cli/src/release.rs | crates/ostena-cli/src/update.rs \
            | crates/ostena-cli/tests/update.rs) echo "linux core-db windows-tests $AIO" ;;
        # The update of an agent, played by its real packages (ADR-0063).
        crates/ostena-crypto/src/agent_release* | crates/ostena-cli/src/agent_update/*) echo "linux core-db windows-tests $PACKAGES" ;;
        # A migration must also pass on a node in use, and back.
        crates/ostena-core/migrations/*) echo "linux core-db $AIO" ;;
        crates/ostena-web-client/* | crates/ostena-core/src/web/*) echo "linux core-db $PORTAL" ;;
        crates/ostena-rdp/* | third_party/*) echo "linux core-db windows-tests rdp-windows vnc-interop" ;;
        crates/ostena-rfb/* | crates/ostena-recorder/*) echo "linux core-db vnc-interop" ;;
        crates/ostena-ssh/* | crates/ostena-tunnel/*) echo "linux core-db windows-tests ssh-interop" ;;
        # The pair of nodes and its failover (ADR-0041): three machines.
        crates/ostena-pair/* | crates/ostena-core/src/node.rs | crates/ostena-core/src/pair.rs) echo "linux core-db pair-lab" ;;
        crates/ostena-cli/src/pair.rs | crates/ostena-cli/src/witness.rs | crates/ostena-cli/tests/pair*) echo "linux core-db windows-tests pair-lab" ;;
        tests/pair/*) echo "pair-lab" ;;
        # The code of the agent service and of its control pipe.
        crates/ostena-cli/* | crates/ostena-platform/*) echo "linux core-db windows-tests" ;;
        # The window of the Windows agent, played from the MSI (ADR-0061).
        crates/ostena-agent-gui/*) echo "linux windows-tests release-windows references-windows release-linux portal package msi-sign install-windows" ;;
        crates/*) echo "linux core-db" ;;
        fuzz/*) echo "linux fuzz-smoke" ;;
        packaging/docker/* | compose.yaml | tests/docker/*) echo "$PUBLISH" ;;
        packaging/* | tests/packaging/* | tests/agent/*) echo "$PACKAGES" ;;
        tests/rdp/*) echo "rdp-windows" ;;
        tests/kerberos/*) echo "linux" ;;
        tests/ssh/*) echo "ssh-interop" ;;
        xtask/*) echo "linux windows-tests offline-build" ;;
        # Run by hand or by the workflows of the lab.
        lab/demo-m1.sh) echo "$ALL" ;;
        # The laboratory SIEM, played by the job docker.
        lab/siem-check.sh) echo "$PUBLISH" ;;
        lab/* | tests/docs/*) ;;
        *)
            say "no rule for $1"
            echo "$ALL"
            ;;
    esac
}

to_dev() {
    local base files jobs="" file
    base="$(git merge-base "$BASE" "$HEAD")" || everything "no common ancestor"
    # From the common ancestor: what dev gained meanwhile is not a change of
    # the pull request. Without renames, so that both paths count.
    files="$(git diff --no-renames --name-only "$base" "$HEAD")" || everything "no difference"
    if docs_only "$base" "$HEAD"; then
        say "documentation only"
        emit false ""
    fi
    while IFS= read -r file; do
        jobs+=" $(jobs_of "$file")"
    done <<< "$files"
    say "pull request to dev: the parts it changes"
    emit true "$jobs"
}

pushed_to_dev() {
    local last
    # Not the previous push: its run may have been replaced by this one in
    # the queue, untested.
    last="$(gh api "repos/$GH_REPO/actions/workflows/ci.yml/runs?branch=dev&event=push&status=success&per_page=1" \
        --jq '.workflow_runs[0].head_sha // empty')" || last=""
    if [ -n "$last" ] && git merge-base --is-ancestor "$last" "$HEAD" 2> /dev/null \
        && docs_only "$last" "$HEAD"; then
        say "documentation only since $last, which passed"
        emit false ""
    fi
    everything "dev"
}

# dev merged, or to be merged, into main: $1 is the merged commit, $2 the
# commit of dev, $3 what to run if dev passed on the same content.
from_dev() {
    local result
    if [ "$(tree "$1")" != "$(tree "$2")" ]; then
        everything "main has changes that dev has not"
    fi
    result="$(dev_result "$2")" || everything "no answer about dev"
    case "$result" in
        success)
            say "dev passed on the same content ($2)"
            emit true "$3"
            ;;
        running)
            echo "::error::the CI of dev is still running on $2: run this job again when it is green" >&2
            exit 1
            ;;
        *) everything "the CI of dev on $2: $result" ;;
    esac
}

case "$EVENT" in
    pull_request)
        if [ "$BASE_REF" = main ]; then
            if [ "$HEAD_REF" = dev ]; then
                # HEAD^{commit} of the checkout: the merge GitHub tests.
                from_dev "$(git rev-parse HEAD)" "$HEAD" ""
            fi
            everything "pull request to main"
        fi
        to_dev
        ;;
    push)
        if [ "$REF" = refs/heads/dev ]; then
            pushed_to_dev
        fi
        # main or a version tag: the second parent of the merge is dev.
        if dev="$(git rev-parse --verify --quiet "$HEAD^2")"; then
            if [ "$(dev_result "$dev")" = success ]; then
                from_dev "$HEAD" "$dev" "$PUBLISH"
            fi
        fi
        everything "push to $REF"
        ;;
    *) everything "$EVENT" ;;
esac
