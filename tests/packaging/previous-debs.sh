#!/usr/bin/env bash
# Builds the Debian packages of the version that all-in-one-update.sh
# installs before the update: the commit named by previous-commit, a former
# state of main with fewer migrations, built from its own sources, portal
# included, by its own packaging. Every build carries the version 0.0.0
# until the first release: the packages of that commit are numbered
# 0.0.0~prev, so that APT sees an update.
#
#   tests/packaging/previous-debs.sh <output directory>
#
# Needs the pinned Node, musl-gcc and the history of the repository. The
# build takes about ten minutes; CI keeps the packages in a cache whose key
# is the commit.
set -euo pipefail

out=$(mkdir -p "${1:?output directory}" && cd "$1" && pwd)
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../.." && pwd)
commit=$(grep -v '^#' "$here/previous-commit")
target=x86_64-unknown-linux-musl

git -C "$root" merge-base --is-ancestor "$commit" HEAD \
    || { echo "::error::$commit is not in the history (shallow clone?)" >&2; exit 1; }
work=$(mktemp -d)
trap 'git -C "$root" worktree remove --force "$work/src" 2>/dev/null || true; rm -rf "$work"' EXIT
git -C "$root" worktree add --quiet --detach "$work/src" "$commit"
cd "$work/src"
unset CARGO_TARGET_DIR
rustup toolchain install
cargo xtask portal
cargo build --release --locked --package ostena-cli --target "$target"
sed -i '/^\[workspace.package\]/,/^\[/s/^version = "\(.*\)"/version = "\1-prev"/' Cargo.toml
packaging/debian/build-deb.sh "target/$target/release/ostena" "$out"
