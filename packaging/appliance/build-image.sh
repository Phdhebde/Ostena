#!/usr/bin/env bash
# Builds the installation medium of the appliance (ADR-0050) from its bundle:
# a disk image to write on a USB stick, or to give to a virtual machine.
#
#   packaging/appliance/build-image.sh <repository> <ostena-installer.efi> <image>
#
# <repository> is the unpacked bundle of the appliance, with its own two
# packages; packaging/appliance/build-debs.sh writes the EFI file. The medium holds two
# partitions: the EFI file that starts it, and the system, the same one that
# the installer copies.
#
# Root, or a user with user namespaces; mmdebstrap, squashfs-tools, mtools,
# dosfstools, gdisk. No network. Reproducible for a given repository.
set -euo pipefail

repository=$(realpath "${1:?unpacked bundle of the appliance}")
installer=$(realpath "${2:?EFI file of the medium}")
image=${3:?image to write}
here=$(cd "$(dirname "$0")" && pwd)
SOURCE_DATE_EPOCH=${SOURCE_DATE_EPOCH:-$(git -C "$here" log -1 --format=%ct)}
export SOURCE_DATE_EPOCH
export TZ=UTC
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

# PostgreSQL makes its cluster, and ssl-cert its key, on the machine: an image
# must not give the same to all.
# shellcheck disable=SC2016 # $1 is the hook's
mmdebstrap --variant=essential --include=ostena-appliance --format=tar \
    --aptopt='APT::Install-Recommends "false"' --aptopt='Acquire::Languages "none"' \
    --essential-hook='mkdir -p "$1/etc/postgresql-common/createcluster.d"' \
    --essential-hook='echo "create_main_cluster = false" >"$1/etc/postgresql-common/createcluster.d/ostena.conf"' \
    --customize-hook='rm -f "$1"/etc/ssl/private/ssl-cert-snakeoil.key "$1"/etc/ssl/certs/ssl-cert-snakeoil.pem "$1"/etc/apt/sources.list "$1"/etc/apt/sources.list.d/*' \
    --customize-hook='sed -i -E "s#(= /tmp/[a-z-]+)\.[[:alnum:]]+\$#\1#" "$1/var/cache/debconf/config.dat"' \
    --customize-hook='find "$1/etc/ssl/certs" -xtype l -delete' \
    --customize-hook='rm -rf "$1"/var/lib/systemd/random-seed "$1"/var/lib/systemd/credential.secret "$1"/var/log/* "$1"/var/cache/debconf/*-old "$1"/var/cache/ldconfig' \
    --customize-hook='mkdir -p "$1/efi" "$1/mnt/ostena"' \
    "" "$work/system.tar" "deb [trusted=yes] copy:$repository ./" >&2
# The archive says nothing of the root itself: without its mode, everyone may
# write there.
# mksquashfs takes its dates from SOURCE_DATE_EPOCH, and refuses an option for them.
mksquashfs - "$work/system.squashfs" -tar -comp zstd -Xcompression-level 15 -reproducible \
    -root-mode 0755 -root-uid 0 -root-gid 0 -default-mode 0755 -default-uid 0 -default-gid 0 \
    -no-progress -quiet <"$work/system.tar" >&2
rm "$work/system.tar"

mib() { echo $((($(stat -c %s "$1") + 1048575) / 1048576)); }
install -m 0644 "$installer" "$work/ostena-installer.efi"
esp=$(($(mib "$installer") + 40))
system=$(mib "$work/system.squashfs")
truncate -s "${esp}M" "$work/esp"
mkfs.vfat -F 32 --invariant -i 05e7a500 -n OSTENA "$work/esp" >/dev/null
touch -d "@$SOURCE_DATE_EPOCH" "$work/ostena-installer.efi"
mmd -i "$work/esp" ::/EFI ::/EFI/BOOT
mcopy -m -i "$work/esp" "$work/ostena-installer.efi" ::/EFI/BOOT/BOOTX64.EFI

rm -f "$image"
truncate -s "$((esp + system + 2))M" "$image"
sgdisk --disk-guid=05E7A000-0000-4000-8000-000000000000 \
    -n1:2048:+"${esp}M" -t1:ef00 -c1:ostena-installer-esp -u1:05E7A000-0000-4000-8000-000000000001 \
    -n2:0:+"${system}M" -t2:8300 -c2:ostena-installer -u2:05E7A000-0000-4000-8000-000000000002 \
    "$image" >/dev/null
dd if="$work/esp" of="$image" bs=1M seek=1 conv=notrunc status=none
dd if="$work/system.squashfs" of="$image" bs=1M seek=$((esp + 1)) conv=notrunc status=none
(cd "$(dirname "$image")" && sha256sum "$(basename "$image")" >"$(basename "$image").sha256")
echo "$image"
