#!/usr/bin/env bash
# Builds the bundle and the installation medium of the appliance (ADR-0050)
# as a publisher does, twice, and compares; signs the bundle for the tests.
#
#   tests/packaging/appliance-build.sh <directory of the ostena .deb> <output directory>
#
# The output directory receives ostena-appliance.img, bundle/ and keys/.
set -euo pipefail

debs=${1:?directory of the ostena packages}
out=${2:?output directory}
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../.." && pwd)
appliance=$root/packaging/appliance
lock=$appliance/appliance-debian12-amd64.lock
as_root=()
[ "$(id -u)" = 0 ] || as_root=(sudo "--preserve-env=SOURCE_DATE_EPOCH,PATH")
SOURCE_DATE_EPOCH=${SOURCE_DATE_EPOCH:-$(git -C "$root" log -1 --format=%ct)}
export SOURCE_DATE_EPOCH

bundle() { # packages, output directory -> the archive
    (cd "$root" && cargo xtask offline-bundle --lock "$lock" --debs "$(realpath "$1")" --out "$(realpath -m "$2")")
}
build() { # output directory
    local dir=$1
    mkdir -p "$dir/deb"
    cp "$debs"/*.deb "$dir/deb/"
    # A first bundle, without the packages that are built from it.
    first=$(bundle "$dir/deb" "$dir/first")
    "${as_root[@]}" bash "$appliance/build-debs.sh" "${first%.tar}" "$dir/deb"
    rm -rf "$dir/first"
    final=$(bundle "$dir/deb" "$dir/bundle")
    "${as_root[@]}" bash "$appliance/build-image.sh" "${final%.tar}" "$dir/deb/ostena-installer.efi" "$dir/ostena-appliance.img"
    rm -rf "${final%.tar}"
}

# The system of a medium, unpacked, and its listing: to say what differs.
unpack() { # image, directory
    local start
    start=$(sgdisk -i 2 "$1" | awk '/^First sector/ {print $3}')
    "${as_root[@]}" unsquashfs -quiet -no-progress -offset $((start * 512)) -dest "$2" "$1" >/dev/null 2>&1 || true
    "${as_root[@]}" find "$2" -printf '%P %y %m %U:%G %n %T@ %s %l\n' | sort >"$2.list"
}
explain() {
    local dir
    dir=$(mktemp -d)
    unpack "$out/ostena-appliance.img" "$dir/a"
    unpack "$out/again/ostena-appliance.img" "$dir/b"
    diff "$dir/a.list" "$dir/b.list" | head -n 40 || true
    "${as_root[@]}" diff -r --no-dereference --text "$dir/a" "$dir/b" 2>&1 | head -n 60 || true
    "${as_root[@]}" rm -rf "$dir"
}

mkdir -p "$out"
build "$out"
build "$out/again"
status=0
for file in deb/ostena-installer.efi ostena-appliance.img; do
    cmp "$out/$file" "$out/again/$file" || {
        status=1
        cmp -l "$out/$file" "$out/again/$file" | head -n 20 || true
        echo "$file: $(cmp -l "$out/$file" "$out/again/$file" | wc -l) bytes differ"
    }
done
(cd "$out/bundle" && for tar in *.tar; do cmp "$tar" "../again/bundle/$tar" || exit 1; done) || status=1
[ "$status" = 0 ] || explain
[ "$status" = 0 ] || { echo "::error::appliance: two builds differ"; exit 1; }
"${as_root[@]}" rm -rf "$out/again"
bash "$here/sign-bundle.sh" "$out"/bundle/*.tar "$out/keys"
ls -l "$out" "$out/bundle"
if [ -n "${GITHUB_STEP_SUMMARY:-}" ]; then
    {
        echo "## Support d'installation de l'appliance"
        echo
        echo "\`$(cut -d' ' -f1 "$out/ostena-appliance.img.sha256")\` ($(stat -c %s "$out/ostena-appliance.img") octets, $(grep -c '^pgdg\|^debian' "$lock") paquets épinglés), construit deux fois à l'identique."
        echo
    } >>"$GITHUB_STEP_SUMMARY"
fi
