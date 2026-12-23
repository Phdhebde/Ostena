#!/usr/bin/env bash
# The offline build of CONTRIBUTING.md, « Construction hors ligne », with
# the network really cut (NF-07):
#
# 1. connected: `cargo xtask vendor` in a clean copy of the sources;
# 2. isolated: the copy goes to a network namespace that has nothing but
#    its loopback, with an empty CARGO_HOME and an empty npm cache, as a
#    machine that never saw the registry. The commands of CONTRIBUTING.md
#    build the portal, then the Linux release binary that embeds it.
#
# The same commands must fail there without one of the vendored crates, and
# without one of the npm packages: nothing comes from elsewhere.
#
#   tests/offline/build.sh [directory where the binary is copied]
#
# Needs the pinned toolchain with its musl target, musl-gcc, the pinned
# Node, and sudo (or root) for the namespace.
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../.." && pwd)
target=x86_64-unknown-linux-musl

if [ "${1:-}" != --isolated ]; then
    out=${1:-}
    [ -z "$out" ] || out=$(mkdir -p "$out" && cd "$out" && pwd)
    work=$(mktemp -d)
    trap 'rm -rf "$work"' EXIT
    echo "=== Connected: sources and vendored dependencies"
    git -C "$root" archive --format=tar --prefix=ostena/ HEAD | tar -xf - -C "$work"
    unset CARGO_TARGET_DIR
    (cd "$work/ostena" && cargo xtask vendor)
    # The portal of a connected build, whose digest the isolated one must
    # give too (ADR-0020), from a copy without vendor/.
    git -C "$root" archive --format=tar --prefix=connected/ HEAD | tar -xf - -C "$work"
    (cd "$work/connected" && cargo xtask portal)
    # What only the connected machine has: its build directory.
    rm -rf "$work/ostena/target"
    du -sh "$work/ostena/vendor" | cut -f1
    mkdir "$work/home"
    echo "=== Isolated"
    as_root=()
    back=()
    if [ "$(id -u)" -ne 0 ]; then
        as_root=(sudo)
        back=(sudo -u "$(id -un)")
    fi
    # The toolchain is brought with the sources; no other variable passes.
    "${as_root[@]}" unshare --net -- bash -c 'ip link set lo up; exec "$@"' isolated \
        "${back[@]}" env -i \
        PATH="$PATH" HOME="$work/home" LANG=C.UTF-8 TERM="${TERM:-dumb}" \
        CARGO_HOME="$work/home/cargo" RUSTUP_HOME="$(rustup show home)" \
        ${CARGO_BUILD_JOBS:+CARGO_BUILD_JOBS="$CARGO_BUILD_JOBS"} \
        bash "$work/ostena/tests/offline/build.sh" --isolated
    cmp "$work/connected/portal/dist/SHA256SUMS" "$work/ostena/portal/dist/SHA256SUMS" \
        || { echo "::error::offline build: another portal than the connected build"; exit 1; }
    binary=$work/ostena/target/$target/release/ostena
    # It reads the dependency tree through the registry: on this side.
    (cd "$work/connected" && cargo xtask check-release "$binary")
    [ -z "$out" ] || install -m 0755 "$binary" "$out/ostena"
    if [ -n "${GITHUB_STEP_SUMMARY:-}" ]; then
        {
            echo "## Construction hors ligne"
            echo
            echo "Binaire Linux (musl) avec le portail, construit sans réseau depuis \`vendor/\` ($(du -sh "$work/ostena/vendor" | cut -f1)) : $(stat -c %s "$binary") octets, \`$(sha256sum "$binary" | cut -d' ' -f1)\`."
        } >>"$GITHUB_STEP_SUMMARY"
    fi
    exit 0
fi

fail() { echo "::error::offline build: $*"; exit 1; }
cd "$root"
build() { cargo build --offline --locked --config .cargo/vendor.toml "$@"; }
xtask() { cargo --offline --config .cargo/vendor.toml xtask "$@"; }

echo "=== No network"
[ "$(sed -n 's/^ *\([^ :]*\):.*/\1/p' /proc/net/dev)" = lo ] || fail "an interface besides the loopback"
! timeout 10 bash -c 'exec 3<>/dev/tcp/1.1.1.1/443' 2>/dev/null || fail "an outside address answers"
! timeout 10 getent hosts index.crates.io >/dev/null || fail "an outside name resolves"
# Without the vendored sources, cargo has nothing: neither here nor in a cache.
! timeout 60 cargo fetch --locked >/dev/null 2>&1 || fail "cargo fetch found the dependencies elsewhere"

echo "=== Without one of the dependencies: refused"
# One dependency of the binary, and one npm package of the portal.
crate=$(find vendor -maxdepth 1 -name 'clap-[0-9]*')
[ -d "$crate" ] || fail "clap is not vendored: choose another crate for this check"
mv "$crate" vendor.aside
! build --release --package ostena-cli --target "$target" >refused.log 2>&1 || fail "built without $crate"
grep -q clap refused.log || { cat refused.log; fail "refused for another reason"; }
mv vendor.aside "$crate"
# npm finds a package by the digest of package-lock.json, or by its address:
# its content is what must go.
digest=$(node -p 'Buffer.from(require("./portal/package-lock.json").packages["node_modules/svelte"].integrity.replace("sha512-", ""), "base64").toString("hex")')
entry=vendor/npm/_cacache/content-v2/sha512/${digest:0:2}/${digest:2:2}/${digest:4}
[ -f "$entry" ] || fail "svelte is not in vendor/npm: choose another package for this check"
mv "$entry" npm.aside
! xtask portal --offline >refused.log 2>&1 || fail "portal built without svelte"
grep -Eqi 'ENOTCACHED|cache' refused.log || { cat refused.log; fail "refused for another reason"; }
mv npm.aside "$entry"
rm -rf refused.log target portal/dist portal/node_modules

echo "=== The commands of CONTRIBUTING.md"
for command in 'cargo --offline --config .cargo/vendor.toml xtask portal --offline' \
    "cargo build --release --offline --locked --config .cargo/vendor.toml --package ostena-cli --target $target"; do
    grep -qF "$command" CONTRIBUTING.md || fail "CONTRIBUTING.md no longer says: $command"
    echo "\$ $command"
    $command
done

echo "=== The binary"
binary=target/$target/release/ostena
file "$binary" | grep -Eq 'static(-pie)? linked|statically linked' || fail "not static"
"$binary" --version
"$binary" core portal-manifest >portal-manifest.txt
grep -Fq "$(sha256sum portal/dist/SHA256SUMS | cut -d' ' -f1)" portal-manifest.txt || fail "another portal in the binary"
echo "offline build: OK"
