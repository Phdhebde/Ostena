#!/usr/bin/env bash
# Timed installation of an all-in-one node from the offline bundle
# (ADR-0032), by the steps of docs/guide-installation.md as they are
# written. Runs on a CI runner with Docker.
#
#   tests/packaging/all-in-one.sh <ostena-bundle-…-debian12-amd64.tar> [guide.md]
#
# Three Debian 12 containers on an internal Docker network (no gateway, no
# route out): the node (systemd as PID 1, no APT source), the target
# (OpenSSH) and a workstation that plays the ceremony workstation and the
# administrator's workstation. Each block of the guide marked
# `<!-- aio: <machine> <id> -->` runs on its machine, each
# `<!-- aio-copy: <machine>:<path> <machine>:<path> -->` is done with
# docker cp; the inputs (root shares, fingerprint, password, TOTP codes)
# are given on standard input. Fails if a step fails, if the node reaches
# the outside, if the installation takes more than AIO_LIMIT_SECS (default
# 1800 s: 30 minutes), or if the SSH session through the node does not
# work.
#
# For a demonstration that goes on from the installed node (lab/demo-m3.sh):
#   AIO_NET=10.30.0   first three bytes of the site network (default 10.20.0,
#                     the example of the guide), put in the blocks as the
#                     operator does in step 1
#   SIGN_KEYS=<dir>   key that signs the bundle if it is not signed
#                     (sign-bundle.sh), kept for another bundle
#   AIO_KEEP=<dir>    on success, keeps the machines running and writes there
#                     what the next steps need: node.env (names of the
#                     containers), admin.json (first administrator: a secret),
#                     shares (two root shares: a secret), times.md, total
set -euo pipefail

BUNDLE=${1:?path to the bundle .tar}
here=$(cd "$(dirname "$0")" && pwd)
GUIDE=${2:-$here/../../docs/guide-installation.md}
LIMIT=${AIO_LIMIT_SECS:-1800}
BASE_IMAGE=${AIO_BASE_IMAGE:-debian:12}
PASSWORD="installation tout-en-un $$"
SITE=${AIO_NET:-10.20.0}
KEEP=${AIO_KEEP:-}
[[ "$SITE" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || { echo "AIO_NET: three bytes, as in 10.20.0" >&2; exit 2; }

tag=aio-$$
NET=$tag
NODE=$tag-node
TARGET=$tag-target
WS=$tag-ws
VOLUME=$tag-state
work=$(mktemp -d)

cleanup() {
    local status=$?
    if [ "$status" -ne 0 ] && docker inspect "$NODE" >/dev/null 2>&1; then
        for unit in ostena-core ostena-agent postgresql@16-main; do
            echo "::group::journal $unit"
            docker exec "$NODE" journalctl -u "$unit" --no-pager -o cat -n 80 2>/dev/null || true
            echo "::endgroup::"
        done
    fi
    if [ "$status" -eq 0 ] && [ -n "$KEEP" ]; then
        rm -rf "$work"
        exit 0
    fi
    docker rm -f "$NODE" "$TARGET" "$WS" "$tag-prep" >/dev/null 2>&1 || true
    docker volume rm "$VOLUME" >/dev/null 2>&1 || true
    docker network rm "$NET" >/dev/null 2>&1 || true
    docker rmi "$tag-node-img" "$tag-target-img" "$tag-ws-img" >/dev/null 2>&1 || true
    rm -rf "$work"
    exit "$status"
}
trap cleanup EXIT
fail() { echo "::error::all-in-one: $*"; exit 1; }

container_of() {
    case "$1" in
    node) echo "$NODE" ;;
    cible) echo "$TARGET" ;;
    ceremonie | poste) echo "$WS" ;;
    *) fail "unknown machine '$1' in the guide" ;;
    esac
}

# --- Steps of the guide ---------------------------------------------------
# One file per step, in order: <n>.block (machine, id, then the script) or
# <n>.copy (source and destination).
mkdir -p "$work/steps" "$work/out" "$work/in" "$work/xfer"
awk -v dir="$work/steps" '
    function next_file(kind) { n++; return sprintf("%s/%03d.%s", dir, n, kind) }
    /^<!-- aio: [a-z]+ [a-z0-9-]+ -->$/ { machine = $3; id = $4; pending = 1; next }
    /^<!-- aio-copy: [a-z]+:[^ ]+ [a-z]+:[^ ]+ -->$/ {
        f = next_file("copy"); print $3 > f; print $4 > f; close(f); next
    }
    pending && /^```bash$/ { f = next_file("block"); print machine " " id > f; inside = 1; pending = 0; next }
    inside && /^```$/ { inside = 0; close(f); next }
    inside { print > f; next }
    pending && NF { print "aio marker not followed by a bash block: " $0 > "/dev/stderr"; exit 1 }
' "$GUIDE"
steps=$(find "$work/steps" -type f | sort)
[ -n "$steps" ] || fail "no aio step in $GUIDE"
# The addresses of the site, in place of the example of the guide.
# shellcheck disable=SC2086 # one path per word
[ "$SITE" = 10.20.0 ] || sed -i "s/10\.20\.0\./$SITE./g" $steps

# The bundle as it is delivered: signed, with the key to pin. A guide older
# than `ostena update` does without.
SIGNED=
if grep -q '^<!-- aio: node cle -->$' "$GUIDE"; then
    SIGN_KEYS=${SIGN_KEYS:-$work/keys}
    bash "$here/sign-bundle.sh" "$BUNDLE" "$SIGN_KEYS"
    SIGNED=1
fi
echo "Guide: $(grep -c . <<<"$steps") steps ($(find "$work/steps" -name '*.block' | wc -l) blocks)"

# --- Machines ---------------------------------------------------------------
# Images prepared with network (what a Debian 12 installation gives), then
# run on the internal network only.
prepare() {
    local image=$1 cmd=$2 script=$3
    docker rm -f "$tag-prep" >/dev/null 2>&1 || true
    docker run --name "$tag-prep" "$BASE_IMAGE" bash -euc "$script" >/dev/null
    docker commit --change "CMD $cmd" "$tag-prep" "$image" >/dev/null
    docker rm "$tag-prep" >/dev/null
}
echo "=== Images: Debian 12 node (systemd), target (OpenSSH), workstation"
# systemd mounts the credentials of a unit (LoadCredential=) in a mount
# namespace of its own, then moves them under /run/credentials: the move
# reaches PID 1 only if / propagates mounts. systemd marks / shared at boot
# on a machine, but not in a container, where Docker leaves it private: the
# service then finds an empty credentials directory. / made shared before
# systemd starts, as on the installed Debian 12 the guide is written for.
prepare "$tag-node-img" '["/bin/sh", "-c", "mount --make-rshared / && exec /sbin/init"]' '
    export DEBIAN_FRONTEND=noninteractive
    apt-get update -qq
    apt-get install -qq -y --no-install-recommends systemd systemd-sysv dbus iproute2
    # Docker images refuse to start services from maintainer scripts; an
    # installed Debian does not.
    rm -f /usr/sbin/policy-rc.d
    # An offline node: no APT source, no cached index.
    rm -f /etc/apt/sources.list /etc/apt/sources.list.d/*
    apt-get clean
    rm -rf /var/lib/apt/lists/*'
prepare "$tag-target-img" '["/bin/sh", "-c", "mkdir -p /run/sshd && exec /usr/sbin/sshd -D -e"]' '
    export DEBIAN_FRONTEND=noninteractive
    apt-get update -qq
    apt-get install -qq -y --no-install-recommends openssh-server
    useradd --create-home --shell /bin/bash exploit
    usermod -p "*" exploit
    test -f /etc/ssh/ssh_host_ecdsa_key.pub
    rm -f /etc/apt/sources.list /etc/apt/sources.list.d/*
    rm -rf /var/lib/apt/lists/*'
prepare "$tag-ws-img" '["sleep", "infinity"]' '
    export DEBIAN_FRONTEND=noninteractive
    apt-get update -qq
    apt-get install -qq -y --no-install-recommends openssh-client
    rm -f /etc/apt/sources.list /etc/apt/sources.list.d/*
    rm -rf /var/lib/apt/lists/*'

docker network create --internal --subnet "$SITE.0/24" "$NET" >/dev/null
docker volume create "$VOLUME" >/dev/null
# The node: systemd as PID 1 in its own cgroup namespace, privileged for the
# sandboxing of the units; /var/lib/ostena-core on a volume (ext4 of the
# host), which takes the append-only and immutable attributes.
docker run -d --name "$NODE" --hostname bastion --network "$NET" --ip "$SITE.10" \
    --network-alias bastion.exemple.lan --privileged --cgroupns=private -e container=docker \
    --tmpfs /run --tmpfs /run/lock -v "$VOLUME:/var/lib/ostena-core" "$tag-node-img" >/dev/null
docker run -d --name "$TARGET" --hostname cible --network "$NET" --ip "$SITE.20" "$tag-target-img" >/dev/null
docker run -d --name "$WS" --hostname poste --network "$NET" --ip "$SITE.30" "$tag-ws-img" >/dev/null
for _ in $(seq 1 120); do
    state=$(docker exec "$NODE" systemctl is-system-running 2>/dev/null || true)
    case "$state" in running | degraded) break ;; esac
    sleep 1
done
case "$state" in running | degraded) ;; *) fail "systemd of the node did not start ($state)" ;; esac
docker exec "$NODE" cat /etc/debian_version

echo "=== The node has no network out"
if docker exec "$NODE" timeout 5 bash -c 'exec 3<>/dev/tcp/1.1.1.1/443' 2>/dev/null; then
    fail "the node reaches the outside"
fi
if docker exec "$NODE" timeout 5 getent hosts deb.debian.org >/dev/null 2>&1; then
    fail "the node resolves an outside name"
fi
[ -z "$(docker exec "$NODE" find /etc/apt/sources.list.d -type f)" ] || fail "the node has an APT source"

# --- Inputs, from the outputs of earlier steps -------------------------------
totp_code() { # <base32 secret> <offset in steps>
    python3 -I -c '
import base64, hashlib, hmac, struct, sys, time
secret = sys.argv[1].replace(" ", "").replace("-", "").upper()
key = base64.b32decode(secret + "=" * (-len(secret) % 8))
step = int(time.time()) // 30 + int(sys.argv[2])
mac = hmac.new(key, struct.pack(">Q", step), hashlib.sha1).digest()
o = mac[-1] & 15
print("%06d" % ((struct.unpack(">I", mac[o:o + 4])[0] & 0x7FFFFFFF) % 1000000))
' "$1" "$2"
}
input_for() {
    local id=$1
    case "$id" in
    issuing | serveur)
        grep 'Dépositaire [12] :' "$work/out/racine" | sed 's/.*: //'
        echo
        ;;
    cle) cat "$SIGN_KEYS/fingerprint" ;;
    certificats) sed -n 's/^Empreinte SHA-256 du certificat racine : //p' "$work/out/racine" ;;
    administrateur) echo "$PASSWORD" ;;
    totp) totp_code "$(sed -n 's/^ *clé : //p' "$work/out/administrateur")" 0 ;;
    login)
        echo "$PASSWORD"
        # The confirmation code is used up: the next step, accepted at ±30 s.
        totp_code "$(sed -n 's/^ *clé : //p' "$work/out/administrateur")" 1
        ;;
    esac
}

copy() { # <machine>:<path> <machine>:<path>
    local src=$1 dst=$2
    local from to
    from=$(container_of "${src%%:*}")
    to=$(container_of "${dst%%:*}")
    rm -rf "$work/xfer"/*
    docker cp -q "$from:${src#*:}" "$work/xfer/item"
    docker exec "$to" mkdir -p "$(dirname "${dst#*:}")"
    docker cp -q "$work/xfer/item" "$to:${dst#*:}"
    docker exec "$to" chown -R root:root "${dst#*:}"
}

# --- The installation, timed ---------------------------------------------
echo "=== Installation (limit ${LIMIT} s)"
printf '| Étape | Machine | Durée (s) |\n|---|---|---|\n' >"$work/times.md"
now() { date +%s.%N; }
since() { awk -v a="$1" -v b="$(now)" 'BEGIN { printf "%.1f", b - a }'; }
start=$(now)
t0=$(now)
docker cp -q "$BUNDLE" "$NODE:/root/"
docker cp -q "$BUNDLE.sha256" "$NODE:/root/"
if [ -n "$SIGNED" ]; then
    for file in "${BUNDLE%.tar}".{update,manifest,manifest.sig} "$SIGN_KEYS"/publication.{pub,p256}; do
        docker cp -q "$file" "$NODE:/root/"
    done
fi
printf '| copie du bundle | node | %.1f |\n' "$(since "$t0")" >>"$work/times.md"

for step in $steps; do
    t0=$(now)
    case "$step" in
    *.copy)
        { read -r src; read -r dst; } <"$step"
        copy "$src" "$dst"
        label="copie ${src##*/}"
        machine="${src%%:*} → ${dst%%:*}"
        ;;
    *.block)
        read -r machine id <"$step"
        input_for "$id" >"$work/in/$id"
        echo "::group::[$machine] $id"
        status=0
        docker exec -i "$(container_of "$machine")" bash -euo pipefail -c "$(tail -n +2 "$step")" \
            <"$work/in/$id" >"$work/out/$id" 2>&1 || status=$?
        # The root shares are shown only once, and never in the CI log.
        sed -E 's/(Dépositaire [123] :) .*/\1 [masquée]/; s/^( *clé :) .*/\1 [masquée]/; s/(secret=)[A-Z2-7]+/\1[masqué]/' \
            "$work/out/$id"
        echo "::endgroup::"
        [ "$status" -eq 0 ] || fail "step $id on $machine failed (exit $status)"
        label=$id
        ;;
    esac
    elapsed=$(since "$t0")
    printf '| %s | %s | %.1f |\n' "$label" "$machine" "$elapsed" >>"$work/times.md"
    total=$(since "$start")
    if awk -v t="$total" -v l="$LIMIT" 'BEGIN { exit !(t > l) }'; then
        fail "installation longer than $LIMIT s (${total} s at step $label)"
    fi
done
total=$(since "$start")
printf '| **Total** | | **%.1f** |\n' "$total" >>"$work/times.md"

# --- Checks -------------------------------------------------------------------
echo "=== Checks"
if [ -n "$SIGNED" ]; then
    docker exec "$NODE" ostena update key list | grep -q ' publication ' || fail "no release key is pinned"
    [ -z "$(docker exec "$NODE" find /etc/apt/sources.list.d -type f)" ] || fail "an unchecked APT source is left"
fi
# The SSH banner of the bastion (notice to the recorded persons, on standard
# error) may end without a newline: the line of the command follows it.
grep -q 'session ouverte sur cible en tant que exploit$' "$work/out/session" \
    || fail "the SSH session through the node did not reach the target"
for unit in ostena-core ostena-agent postgresql@16-main; do
    [ "$(docker exec "$NODE" systemctl is-active "$unit")" = active ] || fail "$unit is not active"
done
sealed=
for _ in $(seq 1 30); do
    if docker exec "$NODE" journalctl -u ostena-core -o cat | grep -q transcript.sealed; then
        sealed=1
        break
    fi
    sleep 1
done
[ -n "$sealed" ] || fail "no transcript.sealed in the journal of the core"
docker exec "$NODE" journalctl -u ostena-core -o cat | grep -q core.database_role_weak \
    && fail "weakened database roles"
docker exec "$NODE" ss -Hltnp >"$work/listen.txt"
cat "$work/listen.txt"
grep -q ':5432 ' "$work/listen.txt" && fail "PostgreSQL listens on TCP"
grep -q 'mode = "production"' <(docker exec "$NODE" cat /etc/ostena/core.toml) || fail "core not in production mode"

printf 'Installation : %.0f s (limite %s s)\n' "$total" "$LIMIT"
cat "$work/times.md"
if [ -n "${GITHUB_STEP_SUMMARY:-}" ]; then
    {
        echo "## Nœud tout-en-un hors ligne (docs/guide-installation.md)"
        echo
        printf 'Installation chronométrée : **%.0f s** (limite %s s). Session SSH par le nœud : `%s`.\n\n' \
            "$total" "$LIMIT" "$(grep -o 'session ouverte.*' "$work/out/session")"
        cat "$work/times.md"
    } >>"$GITHUB_STEP_SUMMARY"
fi
if [ -n "$KEEP" ]; then
    mkdir -p "$KEEP"
    chmod 700 "$KEEP"
    printf 'AIO_NODE=%s\nAIO_TARGET=%s\nAIO_WS=%s\nAIO_NETWORK=%s\nAIO_VOLUME=%s\nAIO_IMAGES="%s"\n' \
        "$NODE" "$TARGET" "$WS" "$NET" "$VOLUME" "$tag-node-img $tag-target-img $tag-ws-img" >"$KEEP/node.env"
    (
        umask 077
        input_for issuing >"$KEEP/shares"
        printf '{"name":"admin1","password":"%s","secret":"%s"}\n' "$PASSWORD" \
            "$(sed -n 's/^ *clé : //p' "$work/out/administrateur")" >"$KEEP/admin.json"
    )
    cp "$work/times.md" "$KEEP/times.md"
    echo "$total" >"$KEEP/total"
fi
echo "OK"
