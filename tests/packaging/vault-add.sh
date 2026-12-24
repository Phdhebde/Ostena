#!/usr/bin/env bash
# The vault added, without network, to a gateway group in service (ADR-0038,
# section 16), by the steps of docs/exploitation/coffre-installation.md as
# they are written. Runs on a CI runner with Docker, and root (or sudo) for
# the packet counters of the vault.
#
#   tests/packaging/vault-add.sh <ostena-bundle-…-debian12-amd64.tar>
#
# The node, the target and the workstation come from all-in-one.sh, on a
# network without any route out; the vault and a second gateway are two more
# Debian 12 machines there. An SSH session opened before the first step
# prints ten lines a second until the last one: it must lose none, nor stay
# silent. Whatever connection the vault begins is blocked and counted: there
# must be none. Each block marked `<!-- vault: <machine> <id> -->` runs on its
# machine; what a person carries from one screen to another is given on the
# standard input.
#
#   VAULT_LIMIT_SECS=900   limit of steps 1 to 12
#   VAULT_KEEP=<dir>       on success, keeps the machines and writes
#                          <dir>/vault.env and <dir>/shares (a secret)
set -euo pipefail

BUNDLE=$(realpath "${1:?path to the bundle .tar}")
here=$(cd "$(dirname "$0")" && pwd)
GUIDE=$here/../../docs/exploitation/coffre-installation.md
LIMIT=${VAULT_LIMIT_SECS:-900}
KEEP=${VAULT_KEEP:-}
# Longest silence of the open session, in seconds (ten lines a second).
MAX_GAP=2
VAULT_IP=10.20.0.40
GATEWAY_IP=10.20.0.11
SUDO=""
[ "$(id -u)" = 0 ] || SUDO=sudo

work=$(mktemp -d)
AIO_NODE="" AIO_WS="" AIO_TARGET="" AIO_NETWORK="" AIO_VOLUME="" AIO_IMAGES=""
VAULT=vault-$$ GATEWAY=gateway-$$
reader_pid=

cleanup() {
    local status=$?
    if [ "$status" -ne 0 ] && [ -n "$AIO_NODE" ]; then
        for place in "$VAULT ostena-vault" "$GATEWAY ostena-agent" "$AIO_NODE ostena-core" "$AIO_NODE ostena-agent"; do
            echo "::group::journal $place"
            # shellcheck disable=SC2086 # container, then unit
            set -- $place
            docker exec "$1" journalctl -u "$2" --no-pager -o cat -n 60 2>/dev/null | cut -c1-500 || true
            echo "::endgroup::"
        done
        echo "::group::sshd of the target"
        docker logs "$AIO_TARGET" 2>&1 | tail -n 40 || true
        echo "::endgroup::"
    fi
    [ -z "$reader_pid" ] || kill "$reader_pid" 2>/dev/null || true
    if [ "$status" -ne 0 ] || [ -z "$KEEP" ]; then
        docker rm -f "$VAULT" "$GATEWAY" >/dev/null 2>&1 || true
        if [ -n "$AIO_NODE" ]; then
            docker rm -f "$AIO_NODE" "$AIO_WS" "$AIO_TARGET" >/dev/null 2>&1 || true
            docker volume rm "$AIO_VOLUME" >/dev/null 2>&1 || true
            docker network rm "$AIO_NETWORK" >/dev/null 2>&1 || true
            # shellcheck disable=SC2086 # one image per word
            docker rmi $AIO_IMAGES >/dev/null 2>&1 || true
        fi
    fi
    rm -rf "$work"
    exit "$status"
}
trap cleanup EXIT
fail() { echo "::error::vault-add: $*"; exit 1; }
ok() { echo "ok: $*"; echo "- $*" >>"$work/proofs.md"; }

# The vault refuses to start in production beside a swap area (VLT-E026), and
# a container sees those of its host.
[ "$(wc -l </proc/swaps)" -le 1 ] || fail "swap on this machine: swapoff -a first"

export SIGN_KEYS=$work/keys
echo "=== A node in service, installed by its own guide"
AIO_KEEP=$work/aio bash "$here/all-in-one.sh" "$BUNDLE" >"$work/install.log" 2>&1 \
    || { tail -n 80 "$work/install.log"; fail "installation of the node"; }
# shellcheck source=/dev/null
. "$work/aio/node.env"
NODE_IMAGE=${AIO_IMAGES%% *}

container_of() {
    case "$1" in
    node) echo "$AIO_NODE" ;;
    cible) echo "$AIO_TARGET" ;;
    poste) echo "$AIO_WS" ;;
    coffre) echo "$VAULT" ;;
    passerelle) echo "$GATEWAY" ;;
    *) fail "unknown machine '$1' in the guide" ;;
    esac
}
on() { # <machine> <command…>
    local machine=$1
    shift
    docker exec -i -w / "$(container_of "$machine")" "$@"
}
core() { on node runuser -u ostena_core -- ostena core "$@"; }

echo "=== Two more machines on the same network, without any route out"
machine() { # <container> <host name> <address>
    docker run -d --name "$1" --hostname "$2" --network "$AIO_NETWORK" --ip "$3" \
        --privileged --cgroupns=private -e container=docker --tmpfs /run --tmpfs /run/lock \
        "$NODE_IMAGE" >/dev/null
    local state=
    for _ in $(seq 1 120); do
        state=$(docker exec "$1" systemctl is-system-running 2>/dev/null || true)
        case "$state" in running | degraded) return ;; esac
        sleep 1
    done
    fail "systemd of $2 did not start ($state)"
}
machine "$VAULT" coffre "$VAULT_IP"
machine "$GATEWAY" passerelle-2 "$GATEWAY_IP"
for m in coffre passerelle; do
    if on "$m" timeout 5 bash -c 'exec 3<>/dev/tcp/1.1.1.1/443' 2>/dev/null; then
        fail "$m reaches the outside"
    fi
done
# What the vault begins is dropped and counted, by the host, out of its reach.
vault_net() { $SUDO nsenter -t "$(docker inspect -f '{{.State.Pid}}' "$VAULT")" -n "$@"; }
vault_net iptables -A OUTPUT ! -o lo -m conntrack --ctstate NEW -j DROP
begun() { vault_net iptables -nvxL OUTPUT | awk '$3 == "DROP" { print $1 }'; }
# The counter does count.
on coffre timeout 2 bash -c "exec 3<>/dev/tcp/10.20.0.10/8443" 2>/dev/null && fail "the vault is not held back"
[ "$(begun)" -ge 1 ] || fail "the connections begun by the vault are not counted"
vault_net iptables -Z OUTPUT

# --- The session that must live through it all --------------------------------
echo "=== An SSH session, opened before the first step"
# Each line with the time it reached the workstation.
{
    docker exec "$AIO_WS" ssh -n exploit@srv-cible@bastion.exemple.lan \
        'i=0; while [ ! -e /tmp/fin ]; do i=$((i+1)); echo "ligne $i"; sleep 0.1; done; echo "fin $i"' 2>/dev/null \
        | python3 -I -c '
import sys, time
for line in sys.stdin:
    print("%.3f %s" % (time.time(), line.strip()), flush=True)'
} >"$work/session" &
reader_pid=$!
for _ in $(seq 1 30); do grep -q 'ligne 10$' "$work/session" && break; sleep 1; done
grep -q 'ligne 10$' "$work/session" || fail "the session did not open"
alive() { # <when>: it wrote during the last two seconds
    local last
    last=$(tail -n 1 "$work/session" | cut -d. -f1)
    [ $(($(date +%s) - last)) -le "$MAX_GAP" ] || fail "the open session is silent: $1"
}
core_pid=$(on node systemctl show -p MainPID --value ostena-core)
agent_pid=$(on node systemctl show -p MainPID --value ostena-agent)

# --- Steps of the guide ---------------------------------------------------
mkdir -p "$work/steps" "$work/out" "$work/in" "$work/xfer"
awk -v dir="$work/steps" '
    function next_file(kind) { n++; return sprintf("%s/%03d.%s", dir, n, kind) }
    /^<!-- vault: [a-z]+ [a-z0-9-]+ -->$/ { machine = $3; id = $4; pending = 1; next }
    /^<!-- vault-copy: [a-z]+:[^ ]+ [a-z]+:[^ ]+ -->$/ {
        f = next_file("copy"); print $3 > f; print $4 > f; close(f); next
    }
    pending && /^```bash$/ { f = next_file("block"); print machine " " id > f; inside = 1; pending = 0; next }
    inside && /^```$/ { inside = 0; close(f); next }
    inside { print > f; next }
    pending && NF { print "vault marker not followed by a bash block: " $0 > "/dev/stderr"; exit 1 }
' "$GUIDE"
[ "$(find "$work/steps" -name '*.block' | wc -l)" -eq 22 ] || fail "22 blocks expected in $GUIDE"

field() { sed -n "s/^$2//p" "$work/out/$1" | tail -n 1; }
authority() { field ouverture "empreinte de l'autorité : "; }
agents() { core agent list | awk -F '\t' 'NR > 1 { print $1 }' | sort; }
former_agent=$(agents)
token() { grep -o 'ostena-vault-pair-v1\.[^ ]*' "$work/out/$1"; }
input_for() {
    case "$1" in
    cle) cat "$SIGN_KEYS/fingerprint" ;;
    ouverture) sed -n 's/^part [2-4] : //p' "$work/out/init" ;;
    appairage)
        echo "$VAULT_IP:7443"
        authority
        token jeton-core
        ;;
    validation)
        # On the screen of the core, never from the list of the vault.
        sed -n 's/.*ostena vault peer confirm \([^ ]*\) --fingerprint \(.*\)/\1\n\2/p' "$work/out/appairage"
        ;;
    agent)
        echo "$VAULT_IP:7443"
        authority
        ;;
    jeton-passerelle)
        agents | grep -vx "$former_agent"
        on node sed -n 's/^GROUPE_ID=//p' /root/ostena-installation.env
        echo "$GATEWAY_IP"
        ;;
    appairage-agent) token jeton-passerelle ;;
    fiche)
        on node runuser -u postgres -- psql -d ostena -XqtAc "SELECT id FROM resource WHERE name = 'srv-cible'"
        echo "10.20.0.20:22,ssh-host-key=$(on cible ssh-keygen -lf /etc/ssh/ssh_host_ecdsa_key.pub | cut -d' ' -f2)"
        ;;
    ancienne-passerelle)
        echo "$VAULT_IP:7443"
        authority
        cat "$work/token-former"
        ;;
    esac
}
copy() { # <machine>:<path> <machine>:<path>
    local from to
    from=$(container_of "${1%%:*}")
    to=$(container_of "${2%%:*}")
    rm -rf "$work/xfer"/*
    docker cp -q "$from:${1#*:}" "$work/xfer/item"
    docker exec "$to" mkdir -p "$(dirname "${2#*:}")"
    docker cp -q "$work/xfer/item" "$to:${2#*:}"
    docker exec "$to" chown -R root:root "${2#*:}"
}
now() { date +%s.%N; }
since() { awk -v a="$1" -v b="$(now)" 'BEGIN { printf "%.1f", b - a }'; }
printf '| Étape | Machine | Durée (s) |\n|---|---|---|\n' >"$work/times.md"
run_step() { # <file>
    local t0 label machine id status=0
    t0=$(now)
    case "$1" in
    *.copy)
        { read -r src; read -r dst; } <"$1"
        copy "$src" "$dst"
        label="copie ${src##*/}"
        machine="${src%%:*} → ${dst%%:*}"
        ;;
    *.block)
        read -r machine id <"$1"
        input_for "$id" >"$work/in/$id"
        echo "::group::[$machine] $id"
        docker exec -i "$(container_of "$machine")" bash -euo pipefail -c "$(tail -n +2 "$1")" \
            <"$work/in/$id" >"$work/out/$id" 2>&1 || status=$?
        # The shares and the tokens are secrets, even here.
        sed -E 's/^(part [0-9]+ :) .*/\1 [masquée]/; s/ostena-vault-pair-v1\.[^ ]*/[jeton masqué]/' "$work/out/$id"
        echo "::endgroup::"
        [ "$status" -eq 0 ] || fail "step $id on $machine failed (exit $status)"
        label=$id
        ;;
    esac
    printf '| %s | %s | %.1f |\n' "$label" "$machine" "$(since "$t0")" >>"$work/times.md"
}

echo "=== Steps 1 to 12 (limit $LIMIT s), the session open"
start=$(now)
docker cp -q "$BUNDLE" "$VAULT:/root/"
docker cp -q "$BUNDLE.sha256" "$VAULT:/root/"
for file in "${BUNDLE%.tar}".{update,manifest,manifest.sig} "$SIGN_KEYS/publication.pub"; do
    docker cp -q "$file" "$VAULT:/root/"
done
last_step=
for step in $(find "$work/steps" -type f | sort); do
    if [ "${step##*.}" = block ] && read -r _ id <"$step" && [ "$id" = ancienne-passerelle ]; then
        last_step=$step
        break
    fi
    if [ "${step##*.}" = block ] && [ "$id" = session ]; then
        # No grant issued within 5 s of the opening is served (VLT-E007):
        # shorter than a person, not than this script.
        while [ $(($(date +%s) - opened)) -le 6 ]; do sleep 1; done
    fi
    run_step "$step"
    [ "${id:-}" != ouverture ] || [ -n "${opened:-}" ] || opened=$(date +%s)
    alive "after $(tail -n 1 "$work/times.md")"
done
total=$(since "$start")
printf '| **Total** | | **%.1f** |\n' "$total" >>"$work/times.md"
[ -n "$last_step" ] || fail "no step ancienne-passerelle"
awk -v t="$total" -v l="$LIMIT" 'BEGIN { exit !(t <= l) }' || fail "$total s, limit $LIMIT s"

echo "=== Proofs"
grep -qx 'session ouverte par le coffre sur cible' "$work/out/session" || fail "no session by the vault"
certified() { docker logs "$AIO_TARGET" 2>&1 | grep -c 'Accepted publickey for exploit .* CA ECDSA' || true; }
[ "$(certified)" -eq 1 ] || fail "the target did not see one certificate of the vault"
ok "session SSH entrée sur la cible par un certificat du coffre"
[ "$(on node systemctl show -p MainPID --value ostena-core)" = "$core_pid" ] || fail "the core restarted"
[ "$(on node systemctl show -p MainPID --value ostena-agent)" = "$agent_pid" ] || fail "the agent restarted"
grep -q '^Sessions : 1$' <(on node ostena agent status) || fail "the former gateway does not hold the session"

# The session ends by itself.
on cible touch /tmp/fin
wait "$reader_pid" || true
reader_pid=
python3 -I - "$work/session" "$MAX_GAP" >"$work/session.txt" <<'PY' || { cat "$work/session.txt"; fail "the open session was disturbed"; }
import sys
rows = [line.split(None, 1) for line in open(sys.argv[1])]
times = [float(at) for at, _ in rows]
lines = [text.strip() for _, text in rows]
count = len(lines) - 1
gap = max(b - a for a, b in zip(times, times[1:]))
print("session ouverte pendant %.0f s : %d lignes, aucune perdue, silence le plus long %.2f s"
      % (times[-1] - times[0], count, gap))
sys.exit(lines != ["ligne %d" % (i + 1) for i in range(count)] + ["fin %d" % count] or gap > float(sys.argv[2]))
PY
ok "$(cat "$work/session.txt")"

echo "=== Step 13: the former gateway, empty"
for _ in $(seq 1 30); do on node ostena agent status | grep -q '^Sessions : 0$' && break; sleep 1; done
group=$(on node sed -n 's/^GROUPE_ID=//p' /root/ostena-installation.env)
on coffre ostena vault peer token --role agent --agent "$former_agent" --group "$group" >"$work/token-former"
run_step "$last_step"
on coffre ostena vault peer addresses "$former_agent" 10.20.0.10 >/dev/null
timeout 60 docker exec "$AIO_WS" ssh -n exploit@srv-cible@bastion.exemple.lan 'echo "par l ancienne"' \
    | grep -qx 'par l ancienne' || fail "no session by the former gateway"
[ "$(certified)" -eq 2 ] || fail "the former gateway did not use the vault"
ok "l'ancienne passerelle ouvre aussi par le coffre, après son redémarrage à vide"

[ "$(begun)" = 0 ] || { vault_net iptables -nvxL OUTPUT; fail "the vault began $(begun) connection(s)"; }
ok "aucune connexion commencée par le coffre"
on coffre ss -Hltn >"$work/listen.txt"
[ "$(awk '{ print $4 }' "$work/listen.txt" | grep -v '^127\.0\.0\.11:')" = "$VAULT_IP:7443" ] \
    || { cat "$work/listen.txt"; fail "the vault listens elsewhere"; }
on coffre systemctl show -p User,NoNewPrivileges,MemorySwapMax,LimitCORE,ProtectSystem ostena-vault

echo "=== The package: refused beside a core, state kept, sealed after an upgrade"
if on node bash -c 'dpkg --dry-run -i /opt/ostena-bundle/debs/ostena-vault_*_amd64.deb' >"$work/conflict" 2>&1 \
    || ! grep -q 'conflict' "$work/conflict"; then
    cat "$work/conflict"
    fail "ostena-vault accepted beside ostena-core"
fi
on coffre bash -c 'dpkg -i /opt/ostena-bundle/debs/ostena-vault_*_amd64.deb' 2>&1 | tail -n 3
state() { on coffre ostena vault status --json | python3 -I -c 'import json, sys; print(json.load(sys.stdin)["state"])'; }
[ "$(state)" = sealed ] || fail "the vault is not sealed after an upgrade"
sed -n 's/^part [135] : //p' "$work/out/init" | while read -r share; do
    on coffre ostena vault unseal --stdin <<<"$share" >/dev/null
done
[ "$(state)" = unsealed ] || fail "the vault does not open after an upgrade"
on coffre ostena vault secret check
ok "mise à jour du paquet : coffre scellé, rouvert par trois autres dépositaires, fiches intactes"

cat "$work/times.md"
if [ -n "${GITHUB_STEP_SUMMARY:-}" ]; then
    {
        echo "## Coffre ajouté hors ligne à un groupe en service (docs/exploitation/coffre-installation.md)"
        echo
        printf 'Étapes 1 à 12 : **%.0f s** (limite %s s).\n\n' "$total" "$LIMIT"
        cat "$work/proofs.md"
        echo
        cat "$work/times.md"
    } >>"$GITHUB_STEP_SUMMARY"
fi
if [ -n "$KEEP" ]; then
    mkdir -p "$KEEP"
    chmod 700 "$KEEP"
    cp "$work/aio/node.env" "$KEEP/vault.env"
    printf 'VAULT=%s\nGATEWAY=%s\n' "$VAULT" "$GATEWAY" >>"$KEEP/vault.env"
    (umask 077; sed -n 's/^part [0-9]* : //p' "$work/out/init" >"$KEEP/shares")
fi
echo "OK"
