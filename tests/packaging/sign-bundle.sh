#!/usr/bin/env bash
# Signs an offline bundle for the tests, with a key drawn for them and never
# published: what the publisher does by hand with the real key
# (docs/exploitation/cle-de-publication.md, ADR-0017).
#
#   tests/packaging/sign-bundle.sh <ostena-bundle-….tar> <key directory> [use]
#
# The key directory receives, the first time, release.key, publication.pub,
# publication.p256 and fingerprint. The key is declared `publication` by
# default, because the guides are played in production mode, where a key
# declared `test` is refused: what makes it harmless is that no machine but
# those of this run pins it.
#
# The tool is the `ostena` of the bundle, or OSTENA.
set -euo pipefail

bundle=$(realpath "${1:?path to the bundle .tar}")
keys=${2:?key directory}
use=${3:-publication}
base=${bundle%.tar}

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
tool=${OSTENA:-}
if [ -z "$tool" ]; then
    tar -xf "$bundle" -C "$work" --wildcards '*/debs/ostena_*_amd64.deb' --strip-components=2
    dpkg-deb -x "$work"/ostena_*_amd64.deb "$work/root"
    tool=$work/root/usr/bin/ostena
fi
if [ ! -e "$keys/release.key" ]; then
    mkdir -p "$keys"
    "$tool" release key new --use "$use" --key-out "$keys/release.key" \
        --public-out "$keys/publication.pub" --p256-out "$keys/publication.p256" | tee "$keys/new.txt"
    sed -n 's/^Empreinte SHA-256 : //p' "$keys/new.txt" >"$keys/fingerprint"
fi
rm -f "$base.manifest" "$base.manifest.sig"
"$tool" release sign --key "$keys/release.key" --out "$base.manifest" "$base.tar" "$base.update"
