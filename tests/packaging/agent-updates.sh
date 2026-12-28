#!/usr/bin/env bash
# The signed files that the installation tests of the agent play (ADR-0063),
# from the binaries of this run:
#
#   tests/packaging/agent-updates.sh <ostena (Linux)> <ostena.exe> <ostena-agent-gui.exe> <output directory>
#
#   next.ostena      the same programs under a higher serial
#   broken.ostena    a still higher serial, whose program does not run: it
#                    must be refused by the machine, which keeps what it had
#   publication.pub  the key that signed them, and its fingerprint
#
# The key is drawn here and its private half is not kept. It is declared
# `publication` because the agents run in production mode, where a key
# declared `test` is refused: what makes it harmless is that only the
# machines of these tests pin it.
set -euo pipefail

linux=$(realpath "${1:?path to the Linux binary}")
windows=$(realpath "${2:?path to ostena.exe}")
gui=$(realpath "${3:?path to ostena-agent-gui.exe}")
out=${4:?output directory}
root=$(cd "$(dirname "$0")/../.." && pwd)

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
mkdir -p "$out"
"$linux" release key new --use publication --key-out "$work/release.key" \
    --public-out "$out/publication.pub" >"$work/new.txt"
sed -n 's/^Empreinte SHA-256 : //p' "$work/new.txt" >"$out/fingerprint"
[ -s "$out/fingerprint" ] || { echo "no fingerprint" >&2; exit 1; }

version=$(sed -n '/^\[workspace.package\]/,/^\[/s/^version = "\(.*\)"/\1/p' "$root/Cargo.toml")
version=${version/-/\~}
serial=$(git -C "$root" log -1 --format=%ct)

# make <name> <serial> <Linux binary> <Windows binary>
make() {
    export SOURCE_DATE_EPOCH=$2
    "$root/packaging/debian/build-deb.sh" "$3" "$work/$1" >/dev/null
    "$root/packaging/windows/build-msi.sh" "$4" "$gui" "$work/$1" >/dev/null
    rm -f "$out/$1.ostena"
    "$linux" release agents --key "$work/release.key" --version "$version" --serial "$2" \
        --out "$out/$1.ostena" "$work/$1"/ostena_*.deb "$work/$1"/ostena-agent_*.deb "$work/$1"/*.msi
}

make next $((serial + 100)) "$linux" "$windows"
printf 'not a program\n' >"$work/not-a-program"
make broken $((serial + 200)) "$work/not-a-program" "$work/not-a-program"
ls -l "$out"
