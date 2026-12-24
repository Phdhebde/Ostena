#!/usr/bin/env bash
# The laboratory of the automatic failover (ADR-0041, « Essais exigés »):
# three machines on this one, as network namespaces joined by a bridge, with
# the real binary, real PostgreSQL instances and the real failover tool.
#
#   sudo tests/pair/witness-lab.sh <test binary> [filter]
#
# The test binary is the one of crates/ostena-cli/tests/pair.rs, built by:
#   cargo test -p ostena-cli --test pair --no-run
#
# As root, but on nothing that is not its own: it runs in new mount, network
# and process namespaces, and all of it, processes included, ends with this
# script. OSTENA_LAB_PG names a tree that stands for /usr, to play another
# version of the tool than the one installed.
set -euo pipefail

if [ "${OSTENA_LAB_INSIDE:-}" != 1 ]; then
    [ "$(id -u)" = 0 ] || { echo "witness-lab: run it as root" >&2; exit 2; }
    [ -x "${1:-}" ] || { echo "usage: $0 <test binary> [filter]" >&2; exit 2; }
    OSTENA_LAB_INSIDE=1 exec unshare --mount --net --pid --fork --kill-child --mount-proc \
        --propagation private "$0" "$@"
fi

binary="$(realpath "$1")"
filter="${2:-witness::}"

mkdir -p /run/netns
mount -t tmpfs -o mode=0755 tmpfs /run/netns
# The default directory of the sockets of PostgreSQL: seen from here, the
# server of this machine is dead (another process namespace), and an instance
# of the laboratory would take the place of its socket.
mkdir -p /run/postgresql
mount -t tmpfs -o mode=0775,uid="$(id -u postgres)",gid="$(id -g postgres)" tmpfs /run/postgresql
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

if [ -n "${OSTENA_LAB_PG:-}" ]; then
    for dir in lib share; do
        mount --bind "$OSTENA_LAB_PG/usr/$dir/postgresql/16" "/usr/$dir/postgresql/16"
    done
fi

# The test names its directory after its process number, which is the same in
# two laboratories played at once.
mkdir -m 1777 "$work/tmp"
chmod 1777 "$work/tmp"
chmod 0711 "$work"

# The account of the relay, as the package guide creates it.
for file in passwd group; do
    cp "/etc/$file" "$work/$file"
done
if ! grep -q '^ostena_pair:' "$work/passwd"; then
    echo 'ostena_pair:x:59998:59998::/nonexistent:/usr/sbin/nologin' >> "$work/passwd"
    echo 'ostena_pair:x:59998:' >> "$work/group"
fi
chmod 0644 "$work/passwd" "$work/group"
for file in passwd group; do
    mount --bind "$work/$file" "/etc/$file"
done

mount --bind "$work/tmp" /tmp
trap 'umount --lazy /tmp; rm -rf "$work"' EXIT

ip link set lo up
ip link add lab type bridge
ip link set lab up
i=0
for machine in a b w; do
    i=$((i + 1))
    ip netns add "lab-$machine"
    ip link add "to-$machine" type veth peer name eth0 netns "lab-$machine"
    ip link set "to-$machine" master lab up
    ip -n "lab-$machine" link set lo up
    ip -n "lab-$machine" address add "10.84.0.$i/24" dev eth0
    ip -n "lab-$machine" link set eth0 up
done

OSTENA_WITNESS_LAB=1 "$binary" --nocapture --test-threads=1 "$filter"
