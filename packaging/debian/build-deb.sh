#!/usr/bin/env bash
# Builds the .deb packages of Ostena for Debian 12 and 13 with dpkg-deb
# only, offline, from the static (musl) release binary:
#
#   ostena        the binary, shared by the roles (ADR-0032)
#   ostena-agent  the gateway agent: system user, service set up by the
#                 binary (ADR-0024); the isolated browser service, not
#                 enabled (ADR-0013)
#   ostena-core   the core: system users, hardened units (those of a
#                 pair of nodes stay disabled, ADR-0041), example
#                 configuration (ADR-0032)
#   ostena-witness  the third machine of a pair (ADR-0041)
#   ostena-vault  the vault, on a machine of its own: system users,
#                 hardened unit, example configuration (ADR-0038)
#
#   packaging/debian/build-deb.sh <ostena (x86_64 musl)> <output directory>
#
# Prints the paths of the five packages. Reproducible for a given binary
# and commit: owners root:root, file times set to SOURCE_DATE_EPOCH (the
# commit time by default), xz compression.
set -euo pipefail

bin=${1:?path to the static ostena binary}
out=${2:?output directory}
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../.." && pwd)

version=$(sed -n '/^\[workspace.package\]/,/^\[/s/^version = "\(.*\)"/\1/p' "$root/Cargo.toml")
[ -n "$version" ] || { echo "workspace version not found" >&2; exit 1; }
# Debian sorts "~" before anything: 1.0.0-rc.1 becomes 1.0.0~rc.1.
version=${version/-/\~}
SOURCE_DATE_EPOCH=${SOURCE_DATE_EPOCH:-$(git -C "$root" log -1 --format=%ct 2>/dev/null || date +%s)}
export SOURCE_DATE_EPOCH

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
mkdir -p "$out"

# build <package> <source directory>: the files are already under
# $work/<package>; adds the copyright, the maintainer scripts found in the
# source directory, the control file and the checksums.
build() {
    local name=$1 src=$2
    local pkg="$work/$name"
    local doc="$pkg/usr/share/doc/$name"
    install -d -m 0755 "$pkg/DEBIAN" "$doc"
    {
        cat "$here/copyright"
        sed -e 's/^$/./' -e 's/^/ /' "$root/LICENSE"
    } >"$doc/copyright"
    chmod 0644 "$doc/copyright"
    local script
    for script in postinst prerm postrm; do
        [ ! -f "$src/$script" ] || install -m 0755 "$src/$script" "$pkg/DEBIAN/$script"
    done
    local size
    size=$(du -sk --exclude=DEBIAN "$pkg" | cut -f1)
    sed -e "s/@VERSION@/$version/g" -e "s/@SIZE@/$size/" "$src/control" >"$pkg/DEBIAN/control"
    (cd "$pkg" && find usr -type f -print0 | sort -z | xargs -0 md5sum) >"$pkg/DEBIAN/md5sums"
    chmod 0644 "$pkg/DEBIAN/control" "$pkg/DEBIAN/md5sums"
    find "$pkg" -type d -exec chmod 0755 {} +
    find "$pkg" -exec touch -h -d "@$SOURCE_DATE_EPOCH" {} +
    local deb="$out/${name}_${version}_amd64.deb"
    rm -f "$deb"
    dpkg-deb --root-owner-group -Zxz --build "$pkg" "$deb" >/dev/null
    echo "$deb"
}

install -d -m 0755 "$work/ostena/usr/bin"
install -m 0755 "$bin" "$work/ostena/usr/bin/ostena"
# What `ostena update` compares with a bundle (ADR-0017): the serial is the
# time of the commit, which only grows.
install -d -m 0755 "$work/ostena/usr/share/ostena"
printf 'version: %s\nserial: %s\n' "$version" "$SOURCE_DATE_EPOCH" >"$work/ostena/usr/share/ostena/release"
chmod 0644 "$work/ostena/usr/share/ostena/release"
build ostena "$here/ostena"

agent="$work/ostena-agent/usr"
install -d -m 0755 "$agent/lib/systemd/system" "$agent/lib/tmpfiles.d" "$agent/share/ostena"
install -m 0644 "$here/agent/ostena-webiso.service" "$here/agent/ostena-agent-update.path" \
    "$here/agent/ostena-agent-update.service" "$agent/lib/systemd/system/"
install -m 0644 "$here/agent/ostena-webiso.conf" "$agent/lib/tmpfiles.d/"
install -m 0644 "$here/agent/webiso.toml.example" "$agent/share/ostena/"
build ostena-agent "$here/agent"

install -d -m 0755 "$work/ostena-core/usr/lib/systemd/system" "$work/ostena-core/usr/share/ostena"
install -m 0644 "$here/core/ostena-core.service" "$here/core/ostena-pair.service" \
    "$here/core/ostena-witness.service" "$here/core/ostena-witness-follow.service" \
    "$here/core/ostena-core-backup.service" "$here/core/ostena-core-backup.timer" \
    "$work/ostena-core/usr/lib/systemd/system/"
install -m 0644 "$here/core/core.toml.example" "$work/ostena-core/usr/share/ostena/"
build ostena-core "$here/core"

# The same two units, with the configuration of that machine: the package
# conflicts with ostena-core.
units="$work/ostena-witness/usr/lib/systemd/system"
install -d -m 0755 "$units"
for unit in ostena-pair.service ostena-witness.service; do
    sed '/^Exec/s#/etc/ostena/core\.toml#/etc/ostena/witness.toml#' "$here/core/$unit" >"$units/$unit"
    grep -q '^ExecStart=.* /etc/ostena/witness.toml$' "$units/$unit"
    chmod 0644 "$units/$unit"
done
build ostena-witness "$here/witness"

install -d -m 0755 "$work/ostena-vault/usr/lib/systemd/system" "$work/ostena-vault/usr/share/ostena"
install -m 0644 "$here/vault/ostena-vault.service" "$here/vault/ostena-vault-backup.service" \
    "$here/vault/ostena-vault-backup.timer" "$work/ostena-vault/usr/lib/systemd/system/"
install -m 0644 "$here/vault/vault.toml.example" "$work/ostena-vault/usr/share/ostena/"
build ostena-vault "$here/vault"
