#!/usr/bin/env bash
# Tests of .github/ci-plan.sh, on a repository made for them and a `gh` that
# answers what each case says; then ci.yml against the list of the plan.
#
#   tests/ci/plan.sh
set -euo pipefail

root="$(cd "$(dirname "$0")/../.." && pwd)"
plan="$root/.github/ci-plan.sh"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
failures=0

fail() {
    echo "::error::$*"
    failures=$((failures + 1))
}

mkdir "$work/bin"
cat > "$work/bin/gh" <<'GH'
#!/usr/bin/env bash
# The run of one commit, or the last commit that passed.
case "$2" in
    *head_sha=*) [ -n "${FAKE_RESULT:-}" ] && echo "$FAKE_RESULT" ;;
    *) echo "${FAKE_LAST:-}" ;;
esac
GH
chmod +x "$work/bin/gh"
export PATH="$work/bin:$PATH" GH_REPO=owner/repo
export GIT_AUTHOR_NAME=t GIT_AUTHOR_EMAIL=t@t GIT_COMMITTER_NAME=t GIT_COMMITTER_EMAIL=t@t

git init -q -b main "$work/repo"
cd "$work/repo"
commit() { # file...: one commit that changes them; prints its id
    local f
    for f in "$@"; do
        mkdir -p "$(dirname "$f")"
        echo "$RANDOM$RANDOM" >> "$f"
    done
    git add -A
    git commit -qm "$*"
    git rev-parse HEAD
}

# expect NAME CODE JOBS, the environment of the event being set before it.
# JOBS: the exact list, `all`, or `error`.
expect() {
    local out status=0 jobs want
    out="$("$plan" 2> "$work/err")" || status=$?
    if [ "$3" = error ]; then
        [ "$status" -ne 0 ] || fail "$1: expected an error"
        return
    fi
    [ "$status" -eq 0 ] || { fail "$1: $(cat "$work/err")"; return; }
    want="$3"
    if [ "$want" = all ]; then want="$all"; fi
    jobs="$(sed -n 's/^jobs=//p' <<< "$out" | xargs -n1 | sort | xargs)"
    want="$(xargs -n1 <<< "$want" | sort | xargs)"
    [ "$jobs" = "$want" ] || fail "$1: jobs '$jobs', expected '$want'"
    grep -qx "code=$2" <<< "$out" || fail "$1: expected code=$2"
}

all="$(sed -n '/^ALL="/,/"$/p' "$plan" | tr -d '"' | sed 's/^ALL=//' | xargs)"
base="$(commit README.md crates/ostena-core/src/lib.rs)"

pr() { # name, code, jobs, file...
    local name="$1" code="$2" jobs="$3" head
    shift 3
    git checkout -q --detach "$base"
    head="$(commit "$@")"
    EVENT=pull_request BASE_REF=dev HEAD_REF=x BASE="$base" HEAD="$head" REF=x \
        expect "$name" "$code" "$jobs"
}
pr "documentation" false "" docs/a.md README.md
pr "site" false "" site/src/pages/index.astro site/package-lock.json docs/a.md
pr "core and site" true "linux core-db" crates/ostena-core/src/lib.rs site/astro.config.mjs
pr "core" true "linux core-db" crates/ostena-core/src/lib.rs docs/a.md
pr "portal" true "portal release-linux portal-e2e" portal/src/App.svelte
pr "RDP" true "linux core-db windows-tests rdp-windows vnc-interop" crates/ostena-rdp/src/lib.rs
pr "two parts" true "linux core-db vnc-interop ssh-interop windows-tests" \
    crates/ostena-rfb/src/lib.rs crates/ostena-ssh/src/lib.rs
pr "installation guide" true "portal release-linux all-in-one all-in-one-update appliance vault-add backup" docs/guide-installation.md
pr "guide of the vault" true "portal release-linux vault-add" docs/exploitation/coffre-installation.md tests/packaging/vault-add.sh
pr "guide of the backups" true "portal release-linux backup" docs/exploitation/sauvegarde.md
pr "another guide" false "" docs/exploitation/coffre-fort.md
pr "guide of the pair" true "core-db" docs/exploitation/paire-de-noeuds.md
pr "signed updates" true "linux core-db windows-tests portal release-linux all-in-one all-in-one-update" crates/ostena-crypto/src/release_key.rs crates/ostena-cli/src/release.rs crates/ostena-cli/src/update.rs crates/ostena-cli/tests/update.rs
pr "handover of a pair" true "linux core-db windows-tests" crates/ostena-cli/src/update_pair.rs
pr "signature of the bundle" true "portal release-linux all-in-one all-in-one-update appliance vault-add backup" tests/packaging/sign-bundle.sh
pr "appliance" true "portal release-linux appliance" packaging/appliance/build-image.sh packaging/appliance/debian/control tests/packaging/appliance.mjs
pr "the backups" true "linux core-db windows-tests portal release-linux backup" crates/ostena-crypto/src/backup.rs crates/ostena-cli/tests/backup.rs
pr "offline bundle" true "linux windows-tests portal release-linux all-in-one all-in-one-update appliance vault-add backup" xtask/src/bundle.rs packaging/bundle/debian12-amd64.lock
pr "the window of the Windows agent" true "linux windows-tests portal release-linux release-windows references-windows package msi-sign install-windows" crates/ostena-agent-gui/src/main.rs
pr "a bench" true "linux bench" crates/ostena-ssh/benches/relay.rs tests/bench/paired.rs
pr "the gate of the benches" true "linux windows-tests bench" xtask/src/bench.rs
pr "the bench of the portal" true "bench" portal/e2e/bench/latency.spec.ts portal/e2e/bench.config.ts
pr "lockfile" true all Cargo.lock
pr "build tasks" true "linux windows-tests offline-build" xtask/src/main.rs
pr "offline build" true "offline-build" tests/offline/build.sh
pr "npm packages" true "portal release-linux portal-e2e offline-build" portal/package-lock.json
pr "a migration" true "linux core-db portal release-linux all-in-one all-in-one-update" \
    crates/ostena-core/migrations/0040_x.up.sql
pr "the vault" true "linux core-db" crates/ostena-vault/src/vault.rs crates/ostena-vault/migrations/0002_x.up.sql
pr "the relay of a pair" true "linux core-db pair-lab" crates/ostena-pair/src/relay.rs
pr "the witness of a pair" true "linux core-db windows-tests pair-lab" \
    crates/ostena-cli/src/witness.rs crates/ostena-cli/tests/pair/witness.rs tests/pair/witness-lab.sh
pr "the CI itself" true all .github/ci-plan.sh
pr "unknown file" true all something/new.bin
pr "laboratory only" true "" lab/x.sh
pr "laboratory SIEM" true "portal release-linux docker" lab/siem-check.sh
pr "test environment" true "portal release-linux docker" compose.yaml tests/docker/test-env.py

# What dev gained since the branch left it is not part of the pull request.
git checkout -q --detach "$base"
head="$(commit portal/x.ts)"
git checkout -q --detach "$base"
ahead="$(commit Cargo.lock)"
EVENT=pull_request BASE_REF=dev HEAD_REF=x BASE="$ahead" HEAD="$head" REF=x \
    expect "dev moved on" true "portal release-linux portal-e2e"

# Pushes to dev.
git checkout -q --detach "$base"
code="$(commit crates/ostena-core/src/lib.rs)"
docs="$(commit docs/b.md)"
push_dev() { EVENT=push REF=refs/heads/dev BASE_REF='' HEAD_REF='' BASE='' HEAD="$docs" expect "$@"; }
FAKE_LAST="$code" push_dev "dev, documentation since the last green" false ""
FAKE_LAST="$base" push_dev "dev, code never tested before documentation" true all
FAKE_LAST="" push_dev "dev, no answer" true all

# dev to main.
dev="$docs"
git checkout -q --detach "$base"
git merge -q --no-ff -m merge "$dev"
merge="$(git rev-parse HEAD)"
to_main() { EVENT=pull_request BASE_REF=main HEAD_REF=dev REF=x BASE="$base" HEAD="$dev" expect "$@"; }
FAKE_RESULT=success to_main "dev to main, green" true ""
FAKE_RESULT=running to_main "dev to main, running" true error
FAKE_RESULT=failure to_main "dev to main, red" true all
FAKE_RESULT=none to_main "dev to main, no run" true all
FAKE_RESULT="" to_main "dev to main, the API fails" true all
on_main() { EVENT=push REF=refs/heads/main BASE_REF='' HEAD_REF='' BASE="$base" HEAD="$merge" expect "$@"; }
FAKE_RESULT=success on_main "main, green on dev" true "portal release-linux docker"
FAKE_RESULT=failure on_main "main, red on dev" true all

# main has a commit of its own: dev did not test this content.
git checkout -q --detach "$base"
git checkout -q --detach "$(commit xtask/hotfix.rs)"
git merge -q --no-ff -m merge "$dev"
merge="$(git rev-parse HEAD)"
FAKE_RESULT=success to_main "dev to main, main differs" true all
FAKE_RESULT=success on_main "main differs" true all
EVENT=pull_request BASE_REF=main HEAD_REF=fix REF=x BASE="$base" HEAD="$dev" FAKE_RESULT=success \
    expect "another branch to main" true all
for event in schedule workflow_dispatch merge_group; do
    EVENT=$event REF=refs/heads/main BASE_REF='' HEAD_REF='' BASE='' HEAD="$merge" expect "$event" true all
done

# ci.yml: ci-ok waits for the jobs of the plan, and each runs when planned.
# A job missing from the plan would never run.
ci="$root/.github/workflows/ci.yml"
needs="$(sed -n '/^  ci-ok:/,/runs-on:/s/^      - //p' "$ci" | grep -vxE 'changes|checks' | sort | xargs)"
[ "$needs" = "$(xargs -n1 <<< "$all" | sort | xargs)" ] \
    || fail "ALL of ci-plan.sh and the needs of ci-ok differ: $needs"
for job in $all; do
    sed -n "/^  $job:/,/runs-on:/p" "$ci" \
        | grep -qF "if: contains(needs.changes.outputs.jobs, ' $job ')" \
        || fail "ci.yml: $job does not follow the plan"
done


# A job whose `needs` are not planned with it is skipped by GitHub, and
# ci-ok then fails: every list of the plan holds the needs of its jobs.
needs_of() {
    sed -n "/^  $1:/,/^    [a-z-]*:/{/^    needs:/p}" "$ci" | tr -d '[],' | sed 's/^ *needs: *//'
}
closed() { # name, jobs
    local job need
    for job in $2; do
        for need in $(needs_of "$job"); do
            [[ " changes checks $2 " == *" $need "* ]] || fail "$1: $job is planned without $need"
        done
    done
}
[ "$(needs_of all-in-one)" = "changes release-linux" ] || fail "needs of ci.yml not read"
for file in docs/guide-installation.md docs/exploitation/coffre-installation.md docs/exploitation/sauvegarde.md docs/exploitation/paire-de-noeuds.md packaging/debian/build-deb.sh packaging/docker/Dockerfile \
    portal/src/App.svelte xtask/src/bundle.rs crates/ostena-agent-gui/src/main.rs crates/ostena-core/migrations/1.sql tests/offline/build.sh; do
    git checkout -q --detach "$base"
    head="$(commit "$file")"
    closed "$file" "$(EVENT=pull_request BASE_REF=dev HEAD_REF=x BASE="$base" HEAD="$head" REF=x \
        "$plan" 2> /dev/null | sed -n 's/^jobs=//p' | xargs)"
done

[ "$failures" -eq 0 ] || exit 1
echo "ci-plan: all tests passed"
