#!/usr/bin/env bash
# The encrypted backups of the core and of the vault (ADR-0043), by the
# steps of docs/exploitation/sauvegarde.md as they are written. Runs on a CI
# runner with Docker, and root (or sudo), without any swap area.
#
#   tests/packaging/backup-restore.sh <ostena-bundle-…-debian12-amd64.tar>
#
# The machines come from vault-add.sh. After the backups, life goes on: a
# session, a new sheet, heads kept elsewhere. Then both databases are
# dropped, and restored. The recovery key stays on a machine without any
# network. Each block marked `<!-- sauvegarde: <machine> <id> -->` runs on
# its machine; what a person reads elsewhere is given on the standard input.
set -euo pipefail

BUNDLE=$(realpath "${1:?path to the bundle .tar}")
here=$(cd "$(dirname "$0")" && pwd)
GUIDE=$here/../../docs/exploitation/sauvegarde.md
work=$(mktemp -d)
AIO_NODE="" AIO_WS="" AIO_TARGET="" AIO_NETWORK="" AIO_VOLUME="" AIO_IMAGES=""
VAULT="" GATEWAY="" OFFLINE=offline-$$

cleanup() {
    local status=$?
    if [ "$status" -ne 0 ] && [ -n "$AIO_NODE" ]; then
        for place in "$VAULT ostena-vault" "$VAULT ostena-vault-backup" "$AIO_NODE ostena-core" \
            "$AIO_NODE ostena-core-backup" "$AIO_NODE ostena-agent"; do
            echo "::group::journal $place"
            # shellcheck disable=SC2086 # container, then unit
            set -- $place
            docker exec "$1" journalctl -u "$2" --no-pager -o cat -n 40 2>/dev/null | cut -c1-500 || true
            echo "::endgroup::"
        done
    fi
    docker rm -f "$OFFLINE" >/dev/null 2>&1 || true
    if [ -n "$AIO_NODE" ]; then
        docker rm -f "$VAULT" "$GATEWAY" "$AIO_NODE" "$AIO_WS" "$AIO_TARGET" >/dev/null 2>&1 || true
        docker volume rm "$AIO_VOLUME" >/dev/null 2>&1 || true
        docker network rm "$AIO_NETWORK" >/dev/null 2>&1 || true
        # shellcheck disable=SC2086 # one image per word
        docker rmi $AIO_IMAGES >/dev/null 2>&1 || true
    fi
    rm -rf "$work"
    exit "$status"
}
trap cleanup EXIT
fail() { echo "::error::backup-restore: $*"; exit 1; }
ok() { echo "ok: $*"; echo "- $*" >>"$work/proofs.md"; }

echo "=== A node and its vault, installed by their own guides"
VAULT_KEEP=$work/site bash "$here/vault-add.sh" "$BUNDLE" >"$work/install.log" 2>&1 \
    || { tail -n 80 "$work/install.log"; fail "installation"; }
# shellcheck source=/dev/null
. "$work/site/vault.env"

echo "=== The offline workstation: no network at all"
docker run -d --name "$OFFLINE" --network none "${AIO_IMAGES%% *}" sleep infinity >/dev/null
docker cp -q "$AIO_NODE:/usr/bin/ostena" "$work/ostena"
docker cp -q "$work/ostena" "$OFFLINE:/usr/bin/ostena"

container_of() {
    case "$1" in
    node) echo "$AIO_NODE" ;;
    coffre) echo "$VAULT" ;;
    horsligne) echo "$OFFLINE" ;;
    *) fail "unknown machine '$1' in the guide" ;;
    esac
}
on() { # <machine> <command…>
    local machine=$1
    shift
    docker exec -i -w / "$(container_of "$machine")" "$@"
}

mkdir -p "$work/steps" "$work/out" "$work/in" "$work/xfer"
awk -v dir="$work/steps" '
    function next_file(kind) { n++; return sprintf("%s/%03d.%s", dir, n, kind) }
    /^<!-- sauvegarde: [a-z]+ [a-z0-9-]+ -->$/ { machine = $3; id = $4; pending = 1; next }
    /^<!-- sauvegarde-copie: [a-z]+:[^ ]+ [a-z]+:[^ ]+ -->$/ {
        f = next_file("copy"); print $3 > f; print $4 > f; close(f); next
    }
    pending && /^```bash$/ { f = next_file("block"); print machine " " id > f; inside = 1; pending = 0; next }
    inside && /^```$/ { inside = 0; close(f); next }
    inside { print > f; next }
    pending && NF { print "marker not followed by a bash block: " $0 > "/dev/stderr"; exit 1 }
' "$GUIDE"
[ "$(find "$work/steps" -name '*.block' | wc -l)" -eq 13 ] || fail "13 blocks expected in $GUIDE"

# Noted when the backup was made, by the system journal.
sha_of() { sed -n 's/^sha256 : //p' "$work/out/$1-activer" | tail -n 1; }
input_for() { # <machine-id>
    case "$1" in
    node-restaurer) sha_of node ;;
    coffre-restaurer) sha_of coffre ;;
    coffre-controler) head -n 3 "$work/site/shares" ;;
    horsligne-chaines) sha_of node; sha_of coffre ;;
    esac
}
now() { date +%s.%N; }
since() { awk -v a="$1" -v b="$(now)" 'BEGIN { printf "%.1f", b - a }'; }
printf '| Étape | Machine | Durée (s) |\n|---|---|---|\n' >"$work/times.md"
run_step() { # <file>
    local t0 machine id status=0 src dst
    t0=$(now)
    case "$1" in
    *.copy)
        { read -r src; read -r dst; } <"$1"
        rm -rf "$work/xfer"/*
        docker cp -q "$(container_of "${src%%:*}"):${src#*:}" "$work/xfer/item"
        docker cp -q "$work/xfer/item" "$(container_of "${dst%%:*}"):${dst#*:}"
        on "${dst%%:*}" chown root:root "${dst#*:}"
        return
        ;;
    esac
    read -r machine id <"$1"
    input_for "$machine-$id" >"$work/in/$machine-$id"
    echo "::group::[$machine] $id"
    docker exec -i "$(container_of "$machine")" bash -euo pipefail -c "$(tail -n +2 "$1")" \
        <"$work/in/$machine-$id" >"$work/out/$machine-$id" 2>&1 || status=$?
    cat "$work/out/$machine-$id"
    echo "::endgroup::"
    [ "$status" -eq 0 ] || fail "step $id on $machine failed (exit $status)"
    printf '| %s | %s | %.1f |\n' "$id" "$machine" "$(since "$t0")" >>"$work/times.md"
}

core_head() { on node runuser -u ostena_core -- ostena core audit head; }
sql() { on node runuser -u postgres -- psql -d ostena -XqtAc "$1"; }
session() { # <word>
    timeout 60 docker exec "$AIO_WS" ssh -n exploit@srv-cible@bastion.exemple.lan "echo $1" | grep -qx "$1"
}
new_sheet() { # <account>
    on coffre ostena vault secret put --stdin --resource 11111111-1111-1111-1111-111111111111 \
        --group 22222222-2222-2222-2222-222222222222 --account "$1" \
        --destination "srv1.exemple.lan:3389,pki-name=srv1.exemple.lan" <<<"mot de passe $$ $1"
}

# What the accounts, rights and sheets are, whatever the audit adds.
inventory() {
    for table in app_user resource target_account agent; do
        echo "$table $(sql "SELECT count(*) FROM $table")"
    done
}
kept=$(new_sheet garde)
# vault-add.sh has just opened the vault: no grant issued within 5 s of the
# opening is served (VLT-E007).
sleep 6

for step in $(find "$work/steps" -type f | sort); do
    id=
    [ "${step##*.}" != block ] || read -r machine id <"$step"
    if [ "$id" = temoin ] && [ "$machine" = node ]; then
        echo "=== Life goes on, past the backups"
        session apres || fail "no session after the backup"
        lost=$(new_sheet perdue)
        inventory >"$work/before"
        # A head that covers what follows the backup.
        end=$(sed -n "s/^dernier enregistrement d'audit : n° //p" "$work/out/node-activer")
        for _ in $(seq 1 120); do
            [ "$(sql 'SELECT max(record_seq) FROM audit_head')" -le "$((end + 1))" ] || break
            sleep 1
        done
        [ "$(sql 'SELECT max(record_seq) FROM audit_head')" -gt "$((end + 1))" ] || fail "no new head of the core"
    fi
    if [ "$id" = entete ] && [ "$machine" = node ]; then
        echo "=== Both databases are lost"
        for machine in node coffre; do
            for file in $(on "$machine" sh -c 'ls /var/lib/ostena-backup/*.ostbak'); do
                if on "$machine" grep -aqE 'PGDMP|srv-cible|audit_record' "$file"; then
                    fail "$file is readable"
                fi
            done
        done
        ok "sauvegardes illisibles sur les machines qui les ont faites"
        on node systemctl stop ostena-core
        on node runuser -u postgres -- psql -XqAt -c 'DROP DATABASE ostena WITH (FORCE)'
        on coffre systemctl stop ostena-vault
        on coffre runuser -u postgres -- psql -XqAt -c 'DROP DATABASE ostena_vault WITH (FORCE)'
        start=$(now)
    fi
    if [ "$id" = controler ] && [ "$machine" = node ]; then
        # The first head after the restoration covers it.
        for _ in $(seq 1 120); do
            [ "$(sql "SELECT (SELECT max(record_seq) FROM audit_head) >= (SELECT seq FROM audit_record WHERE event = 'audit.restored')")" != t ] || break
            sleep 1
        done
    fi
    run_step "$step"
    if [ "$id" = restaurer ]; then
        printf '| depuis la perte des bases | %s | %.1f |\n' "$machine" "$(since "$start")" >>"$work/times.md"
    fi
done

echo "=== Proofs"
inventory | diff "$work/before" - || fail "the inventory changed"
ok "comptes, cibles et agents identiques à ceux d'avant la perte"
on coffre ostena vault secret list >"$work/sheets"
grep -q "$kept" "$work/sheets" || fail "a sheet of the backup is missing"
grep -q "$lost" "$work/sheets" && fail "a sheet newer than the backup is there"
ok "fiches de la sauvegarde présentes et ouvertes, celle d'après perdue"
[ "$(grep -c 'Contrôle de la restauration : pertes expliquées par une restauration connue (code 2)' \
    "$work/out/horsligne-chaines")" -eq 2 ] || fail "the chains do not explain the loss"
for base in core coffre; do
    key=/root/audit.pub
    [ "$base" = core ] || key=/root/coffre-audit.pub
    status=0
    on horsligne ostena backup check-chain "/root/controle-$base" --key "$key" \
        --heads "/root/tetes-$base" >"$work/blind" || status=$?
    [ "$status" -eq 1 ] || fail "a restoration nobody announced is accepted ($base)"
done
ok "chaînes d'audit : la restauration annoncée explique la perte, la même non annoncée est une erreur"
for _ in $(seq 1 60); do on node ostena agent status 2>/dev/null | grep -q '^Core : connecté' && break; sleep 1; done
# Again more than 5 s after the opening of the vault (VLT-E007).
sleep 6
session retour || fail "no session after the restoration"
ok "session SSH par le bastion et le coffre restaurés"

cat "$work/times.md"
if [ -n "${GITHUB_STEP_SUMMARY:-}" ]; then
    {
        echo "## Sauvegardes restaurées (docs/exploitation/sauvegarde.md)"
        echo
        cat "$work/proofs.md"
        echo
        cat "$work/times.md"
    } >>"$GITHUB_STEP_SUMMARY"
fi
echo "OK"
