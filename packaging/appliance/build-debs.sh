#!/usr/bin/env bash
# Builds the two packages of the appliance (ADR-0050):
#
#   ostena-appliance       installer, confinement, firewall, console
#   ostena-appliance-boot  kernel, initrd and command line in one EFI file
#
#   packaging/appliance/build-debs.sh <repository> <output directory>
#
# <repository> is an unpacked bundle made with the lock of the appliance: a
# flat APT repository with every package of the system, dracut and binutils
# included, which stay in the builder. The output directory holds the other
# Ostena packages already, of the same version; ostena-installer.efi, which
# starts the medium (build-image.sh), is written there too.
#
# Root, or a user with user namespaces; mmdebstrap. No network. Reproducible
# for a given repository and commit.
set -euo pipefail

repository=$(realpath "${1:?unpacked bundle of the appliance}")
out=$(realpath "${2:?directory of the ostena packages}")
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../.." && pwd)
SOURCE_DATE_EPOCH=${SOURCE_DATE_EPOCH:-$(git -C "$root" log -1 --format=%ct)}
export SOURCE_DATE_EPOCH
# The package that brings the kernel, and what the initrd is made of.
KERNEL=${OSTENA_KERNEL:-linux-image-amd64}
BUILDER=dracut,binutils,systemd-boot-efi,cryptsetup-bin,lvm2,tpm2-tools,libtss2-rc0,libtss2-tcti-device0,systemd-sysv,udev,kmod,e2fsprogs,dbus,zstd

version=$(cd "$out" && set -- ostena_*_amd64.deb && v=${1#ostena_} && echo "${v%_amd64.deb}")
[ "$version" != '*' ] || { echo "no ostena package in $out" >&2; exit 1; }
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

# ------------------------------------------------------------ boot files

chmod 0755 "$work"
cat >"$work/boot.sh" <<'IN'
set -euo pipefail
export SOURCE_DATE_EPOCH
kernel=$(ls /lib/modules)
[ "$(wc -w <<<"$kernel")" = 1 ] || { echo "one kernel expected: $kernel" >&2; exit 1; }
# Generic: the same file for every machine. No network, no other root.
dracut --force --no-hostonly --no-hostonly-cmdline --reproducible --zstd --kver "$kernel" \
    --modules "bash systemd systemd-initrd dracut-systemd kernel-modules kernel-modules-extra rootfs-block udev-rules base fs-lib shutdown crypt dm lvm tpm2-tss usrmount ostena-appliance" \
    --add-drivers "tpm_tis tpm_crb squashfs overlay vfat ext4" \
    --no-early-microcode /tmp/ostena/initrd >&2
stub=/usr/lib/systemd/boot/efi/linuxx64.efi.stub
align=$((16#$(objdump -p "$stub" | awk '/^SectionAlignment/ {print $2}')))
place() { # size of the previous section
    at=$(((at + $1 + align - 1) / align * align))
}
uki() { # command line, output
    printf '%s\0' "$(cat "$1")" >/tmp/ostena/line
    at=$(objdump -h -w "$stub" | awk '$1 ~ /^[0-9]+$/ {print $3, $4}' | while read -r size vma; do
        echo $((16#$size + 16#$vma)); done | sort -n | tail -n 1)
    local args=() previous=0 name file
    for part in osrel:/usr/lib/os-release cmdline:/tmp/ostena/line linux:"/boot/vmlinuz-$kernel" initrd:/tmp/ostena/initrd; do
        name=${part%%:*} file=${part#*:}
        place "$previous"
        args+=(--add-section ".$name=$file" --change-section-vma ".$name=$(printf '0x%x' "$at")")
        previous=$(stat -Lc %s "$file")
    done
    objcopy "${args[@]}" "$stub" "$2"
    # objcopy dates the file from the clock: from the commit instead, and no
    # checksum, which covers that date and which the firmware does not read.
    local pe
    pe=$(od -An -tu4 -j60 -N4 "$2" | tr -d ' ')
    little "$SOURCE_DATE_EPOCH" | dd of="$2" bs=1 seek=$((pe + 8)) conv=notrunc status=none
    little 0 | dd of="$2" bs=1 seek=$((pe + 88)) conv=notrunc status=none
}
little() { # number -> its four bytes, the lowest first
    local at
    for at in 0 8 16 24; do printf "\\x$(printf %02x $((($1 >> at) & 255)))"; done
}
uki /tmp/ostena/cmdline /tmp/ostena/ostena.efi
uki /tmp/ostena/cmdline-installer /tmp/ostena/ostena-installer.efi
cp /usr/lib/systemd/boot/efi/systemd-bootx64.efi /tmp/ostena/
dpkg-query -W -f '${Package} (= ${Version})' "linux-image-$kernel" >/tmp/ostena/kernel
IN
mkdir "$work/boot"
# shellcheck disable=SC2016 # $1 is the hook's
mmdebstrap --variant=essential --include="$KERNEL,$BUILDER" --format=null --skip=cleanup/reproducible \
    --aptopt='Acquire::Languages "none"' \
    --customize-hook='mkdir "$1/tmp/ostena"' \
    --customize-hook="copy-in $here/dracut/90ostena-appliance /usr/lib/dracut/modules.d" \
    --customize-hook="copy-in $here/cmdline $here/cmdline-installer $work/boot.sh /tmp/ostena" \
    --customize-hook='chmod 0755 "$1"/usr/lib/dracut/modules.d/90ostena-appliance/*.sh' \
    --customize-hook='chroot "$1" env SOURCE_DATE_EPOCH="$SOURCE_DATE_EPOCH" LC_ALL=C.UTF-8 bash /tmp/ostena/boot.sh' \
    --customize-hook="copy-out /tmp/ostena/ostena.efi /tmp/ostena/ostena-installer.efi /tmp/ostena/systemd-bootx64.efi /tmp/ostena/kernel $work/boot" \
    "" - "deb [trusted=yes] copy:$repository ./" >&2

# -------------------------------------------------------------- packages

finish() { # package, directory of its control files
    local name=$1 src=$2 pkg="$work/$1" file
    install -d "$pkg/DEBIAN" "$pkg/usr/share/doc/$name"
    {
        cat "$root/packaging/debian/copyright"
        sed -e 's/^$/./' -e 's/^/ /' "$root/LICENSE"
    } >"$pkg/usr/share/doc/$name/copyright"
    for file in postinst conffiles; do
        [ ! -f "$src/$file" ] || install -m 0644 "$src/$file" "$pkg/DEBIAN/$file"
    done
    chmod 0755 "$pkg/DEBIAN/postinst"
    sed -e "s/@VERSION@/$version/g" -e "s/@KERNEL@/$(cat "$work/boot/kernel" 2>/dev/null)/" \
        -e "s/@SIZE@/$(du -sk --exclude=DEBIAN "$pkg" | cut -f1)/" "$src/control" >"$pkg/DEBIAN/control"
    (cd "$pkg" && find . -path ./DEBIAN -prune -o -type f -printf '%P\0' | sort -z | xargs -0 md5sum) >"$pkg/DEBIAN/md5sums"
    find "$pkg" -exec touch -h -d "@$SOURCE_DATE_EPOCH" {} +
    dpkg-deb --root-owner-group -Zxz --build "$pkg" "$out/${name}_${version}_amd64.deb" >/dev/null
    echo "$out/${name}_${version}_amd64.deb"
}

mkdir -p "$work/ostena-appliance"
cp -r "$here/files/." "$work/ostena-appliance/"
find "$work/ostena-appliance" -type d -exec chmod 0755 {} +
find "$work/ostena-appliance" -type f -exec chmod 0644 {} +
chmod 0755 "$work"/ostena-appliance/usr/lib/ostena/appliance/*
chmod 0440 "$work/ostena-appliance/etc/sudoers.d/ostena-appliance"
finish ostena-appliance "$here/debian"

install -d "$work/ostena-appliance-boot/usr/lib/ostena/boot"
install -m 0644 "$work/boot/ostena.efi" "$work/boot/systemd-bootx64.efi" "$work/ostena-appliance-boot/usr/lib/ostena/boot/"
finish ostena-appliance-boot "$here/boot"
install -m 0644 "$work/boot/ostena-installer.efi" "$out/"
