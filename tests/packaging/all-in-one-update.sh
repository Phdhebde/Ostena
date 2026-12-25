#!/usr/bin/env bash
# Offline update of an all-in-one node, then its rollback (ADR-0032), by
# the steps of docs/guide-installation.md, « Mise à jour », as they are
# written. Runs on a CI runner with Docker.
#
#   tests/packaging/all-in-one-update.sh <previous bundle .tar> <its guide.md> <new bundle .tar>
#
# 1. The previous version is installed by its own guide
#    (tests/packaging/all-in-one.sh), on machines without any route out,
#    and used: accounts, inventory, rights, a recorded SSH session, the
#    audit chain.
# 2. Each block of the guide marked `<!-- maj: <machine> <id> -->` runs,
#    while a workstation opens SSH sessions one after the other: the
#    interruption is what it sees.
# 3. Every row of the database is still there, unchanged; the migrations
#    are applied; the chain is verified outside the node, against the head
#    kept before the update, with every transcript; the session recorded
#    before the update is replayed by the portal; an SSH session works.
# 4. The block marked `<!-- maj-retour: … -->` takes the previous version
#    back: same proofs, what was written since the update included.
# 5. The update again, without the configuration step: refused without
#    touching the database, then finished as the guide says.
set -euo pipefail

OLD_BUNDLE=$(realpath "${1:?previous bundle}")
OLD_GUIDE=$(realpath "${2:?guide of the previous version}")
NEW_BUNDLE=$(realpath "${3:?new bundle}")
here=$(cd "$(dirname "$0")" && pwd)
GUIDE=$here/../../docs/guide-installation.md
work=$(mktemp -d)
AIO_NODE="" AIO_WS="" AIO_TARGET="" AIO_NETWORK="" AIO_VOLUME="" AIO_IMAGES=""

cleanup() {
    local status=$?
    if [ "$status" -ne 0 ] && [ -n "$AIO_NODE" ]; then
        for unit in ostena-core ostena-agent; do
            echo "::group::journal $unit"
            docker exec "$AIO_NODE" journalctl -u "$unit" --no-pager -o cat -n 60 2>/dev/null | cut -c1-500 || true
            echo "::endgroup::"
        done
    fi
    if [ -n "$AIO_NODE" ]; then
        docker rm -f "$AIO_NODE" "$AIO_WS" "$AIO_TARGET" >/dev/null 2>&1 || true
        docker volume rm "$AIO_VOLUME" >/dev/null 2>&1 || true
        docker network rm "$AIO_NETWORK" >/dev/null 2>&1 || true
        # shellcheck disable=SC2086 # one image per word
        docker rmi $AIO_IMAGES >/dev/null 2>&1 || true
    fi
    rm -rf "$work"
    exit "$status"
}
trap cleanup EXIT
fail() { echo "::error::all-in-one-update: $*"; exit 1; }
ok() { echo "ok: $*"; echo "- $*" >>"$work/proofs.md"; }

# One key for both versions, as for the project.
export SIGN_KEYS=$work/keys
bash "$here/sign-bundle.sh" "$NEW_BUNDLE" "$SIGN_KEYS"

echo "=== Previous version, installed by its own guide"
AIO_KEEP=$work/aio bash "$here/all-in-one.sh" "$OLD_BUNDLE" "$OLD_GUIDE" >"$work/install.log" 2>&1 \
    || { tail -n 80 "$work/install.log"; fail "installation of the previous version"; }
# shellcheck source=/dev/null
. "$work/aio/node.env"
tail -n 25 "$work/install.log"

node_js() { command node "$@"; }
node() { docker exec -i -w / "$AIO_NODE" bash -euo pipefail -c "$1"; }
core() { docker exec -i -w / "$AIO_NODE" runuser -u ostena_core -- ostena core "$@"; }
sql() { docker exec -i -w / "$AIO_NODE" runuser -u postgres -- psql -d ostena -XqtA -v ON_ERROR_STOP=1 -c "$1"; }
schema() { sql 'SELECT max(version) FROM _sqlx_migrations WHERE success'; }
version() { node "dpkg-query -W -f '\${Version}' ostena"; }
binary() { node 'sha256sum < /usr/bin/ostena' | cut -d' ' -f1; }
session() { # <text>: an SSH session through the node, that prints it
    timeout 60 docker exec "$AIO_WS" ssh -n exploit@srv-cible@bastion.exemple.lan "echo $1"
}
sealed() { sql "SELECT count(*) FROM audit_record WHERE event = 'transcript.sealed'"; }

# --- Real data, besides those of the installation ---------------------------
# A second person with the audit role, a rule in an access window: tables
# that the installation leaves empty.
core user add auditrice1 --display-name "Auditrice" >/dev/null
core user role-grant auditrice1 audit >/dev/null
core schedule create ouvrees --zone Europe/Paris --slot "mon-fri/08:00-18:00" >/dev/null
core rule create --user auditrice1 --account exploit@srv-cible --protocol ssh --days 10 \
    --schedule ouvrees >/dev/null
marker="avant-la-mise-a-jour-$RANDOM"
session "$marker" | tee "$work/session-old" | grep -q "$marker" || fail "no session before the update"

# --- Snapshots -------------------------------------------------------------
# Each table, one line per row, with the columns it has before the update.
tables=$(sql "SELECT table_name FROM information_schema.tables
    WHERE table_schema = 'public' AND table_type = 'BASE TABLE' AND table_name <> '_sqlx_migrations' ORDER BY 1")
mkdir "$work/columns"
for t in $tables; do
    sql "SELECT string_agg(quote_ident(column_name), ', ' ORDER BY ordinal_position)
        FROM information_schema.columns WHERE table_schema = 'public' AND table_name = '$t'" >"$work/columns/$t"
done
snapshot() { # <directory>
    local t
    mkdir "$work/$1"
    for t in $tables; do
        sql "COPY (SELECT $(cat "$work/columns/$t") FROM \"$t\") TO STDOUT" | LC_ALL=C sort >"$work/$1/$t"
    done
}
# What the running service itself rewrites, the last use of the sessions of
# the portal: the rows must remain, not their every column.
LIVE="web_session"
unchanged() { # <directory before> <directory after>: every row is still there
    local t lost rows=0 filled=0
    for t in $tables; do
        if [[ " $LIVE " == *" $t "* ]]; then
            [ "$(wc -l <"$work/$2/$t")" -ge "$(wc -l <"$work/$1/$t")" ] || fail "rows of $t lost"
        else
            lost=$(LC_ALL=C comm -23 "$work/$1/$t" "$work/$2/$t" | wc -l)
            [ "$lost" -eq 0 ] || {
                LC_ALL=C comm -23 "$work/$1/$t" "$work/$2/$t" | cut -c1-200 | head -3
                LC_ALL=C comm -13 "$work/$1/$t" "$work/$2/$t" | cut -c1-200 | head -3
                fail "$t: $lost rows changed or lost"
            }
        fi
        rows=$((rows + $(wc -l <"$work/$1/$t")))
        [ ! -s "$work/$1/$t" ] || filled=$((filled + 1))
    done
    [ "$filled" -ge 10 ] || fail "only $filled tables hold data: the proof is empty"
    ok "$rows lignes de $filled tables retrouvées à l'identique ($LIVE : lignes présentes)"
}

# --- Blocks of the guide ------------------------------------------------------
mkdir "$work/blocks"
awk -v dir="$work/blocks" '
    /^<!-- maj(-retour)?: node [a-z0-9-]+ -->$/ { f = sprintf("%s/%02d.%s%s", dir, ++n, $4, $2 == "maj-retour:" ? ".retour" : ".maj"); pending = 1; next }
    pending && /^```bash$/ { inside = 1; pending = 0; next }
    inside && /^```$/ { inside = 0; close(f); next }
    inside { print > f; next }
    pending && NF { print "marker not followed by a bash block: " $0 > "/dev/stderr"; exit 1 }
' "$GUIDE"
[ "$(find "$work/blocks" -name '*.maj' | wc -l)" -eq 7 ] || fail "7 update blocks expected in $GUIDE"
[ "$(find "$work/blocks" -name '*.retour' | wc -l)" -eq 1 ] || fail "1 rollback block expected in $GUIDE"
block() { # <id>
    local f
    f=$(find "$work/blocks" -name "*.$1.*")
    [ -f "$f" ] || fail "no block $1"
    echo "::group::[node] $1"
    local status=0
    # The two inputs: the digest of the archive, the fingerprint of the
    # release key.
    node "$(cat "$f")" 2>&1 < <(sha256sum <"$NEW_BUNDLE" | cut -d' ' -f1; cat "$SIGN_KEYS/fingerprint") || status=$?
    echo "::endgroup::"
    return "$status"
}
bring() { # the new bundle, where the guide asks for it
    local file
    for file in "$NEW_BUNDLE" "${NEW_BUNDLE%.tar}".{update,manifest,manifest.sig} \
        "$SIGN_KEYS/publication.pub"; do
        docker cp -q "$file" "$AIO_NODE:/root/ostena-maj/"
    done
}
# Bundles that must be refused, each by its code, before anything is
# installed. A copy of the description and of the manifest is enough: the
# archive is a link.
refusals() {
    local name bad new before
    new=$(basename "$NEW_BUNDLE" .tar)
    before=$(node "dpkg-query -W | sha256sum; ls /opt")
    mkdir -p "$work/bad"
    # Same archive, other signatures: another publication key, a test key,
    # and the key of the project for a version older than any.
    for bad in other test older; do
        mkdir "$work/bad/$bad"
        ln "$NEW_BUNDLE" "$work/bad/$bad/$new.tar" 2>/dev/null || cp "$NEW_BUNDLE" "$work/bad/$bad/$new.tar"
        cp "${NEW_BUNDLE%.tar}.update" "$work/bad/$bad/"
    done
    sed -i 's/^version: .*/version: 0.0.0~a/' "$work/bad/older/$new.update"
    bash "$here/sign-bundle.sh" "$work/bad/other/$new.tar" "$work/other-keys"
    bash "$here/sign-bundle.sh" "$work/bad/test/$new.tar" "$work/test-keys" test
    bash "$here/sign-bundle.sh" "$work/bad/older/$new.tar" "$SIGN_KEYS"
    for bad in other test older; do
        for name in update manifest manifest.sig; do
            docker cp -q "$work/bad/$bad/$new.$name" "$AIO_NODE:/tmp/$bad.$name"
        done
    done
    docker cp -q "$work/test-keys/publication.pub" "$AIO_NODE:/tmp/test.pub"
    docker exec -i -w /tmp "$AIO_NODE" bash -euo pipefail -s "$new" <<'REFUSALS' || fail "a bundle was not refused"
new=$1
ostena=/opt/ostena-controle/usr/bin/ostena
refused() { # <label> <code> <command…>
    local label=$1 code=$2 status=0
    shift 2
    "$ostena" update "$@" >/tmp/refused 2>&1 || status=$?
    grep -qF "[$code]" /tmp/refused && [ "$status" -ne 0 ] || { cat /tmp/refused; echo "$label: $code expected"; exit 1; }
    echo "refused: $label ($code)"
}
fresh() { # a copy of the bundle, the archive as a link
    rm -rf /tmp/try && mkdir /tmp/try
    ln -s "/root/ostena-maj/$new.tar" "/tmp/try/$new.tar"
    cp "/root/ostena-maj/$new".{update,manifest,manifest.sig} /tmp/try/
}
try=(open "/tmp/try/$new.manifest" --to /tmp/deballe)
fresh; sed -i '2s/^./x/' "/tmp/try/$new.manifest"; refused "altered manifest" UPD-E004 "${try[@]}"
fresh; truncate -s -10 "/tmp/try/$new.manifest"; refused "truncated manifest" UPD-E004 "${try[@]}"
fresh; rm "/tmp/try/$new.manifest.sig"; refused "no signature" UPD-E004 "${try[@]}"
fresh; rm "/tmp/try/$new.tar"
head -c 1000000 "/root/ostena-maj/$new.tar" >"/tmp/try/$new.tar"; refused "truncated archive" UPD-E006 "${try[@]}"
fresh; echo >>"/tmp/try/$new.update"; refused "altered description" UPD-E006 "${try[@]}"
for bad in other:UPD-E004 test:UPD-E004 older:UPD-E007; do
    fresh
    for name in update manifest manifest.sig; do cp "/tmp/${bad%:*}.$name" "/tmp/try/$new.$name"; done
    refused "signed: ${bad%:*}" "${bad#*:}" "${try[@]}"
done
# Production: a test key is not pinned, whatever its fingerprint.
refused "test key" UPD-E003 key add /tmp/test.pub --fingerprint \
    "$(cut -d: -f3 /tmp/test.pub | tr -d '\n' | tr '_-' '/+' | base64 -d | sha256sum | cut -d' ' -f1)"
[ ! -e /tmp/deballe ]
rm -rf /tmp/try
REFUSALS
    [ "$before" = "$(node "dpkg-query -W | sha256sum; ls /opt")" ] || fail "a refused bundle changed the node"
    ok "bundles altérés, tronqués, d'une autre clé, d'une clé de test ou plus anciens : refusés, rien d'installé"
}

# --- What a user sees meanwhile ----------------------------------------------
# One new SSH session after the other, and one kept open.
cuts=0
probe() { # <name>
    docker exec "$AIO_WS" rm -f /tmp/stop
    docker exec -d "$AIO_WS" bash -c 'exec >/tmp/probe.'"$1"' 2>/dev/null
        while [ ! -e /tmp/stop ]; do
            t=$(date +%s%3N)
            if timeout 5 ssh -n -o ConnectTimeout=2 exploit@srv-cible@bastion.exemple.lan true; then r=ok; else r=ko; fi
            echo "$t $r $(date +%s%3N)"
            sleep 0.2
        done
        echo end'
    docker exec -d "$AIO_WS" bash -c "ssh -n exploit@srv-cible@bastion.exemple.lan 'echo open; sleep 900' >/tmp/kept.$1 2>&1; echo ended >>/tmp/kept.$1"
    for _ in $(seq 1 30); do
        docker exec "$AIO_WS" grep -qs open "/tmp/kept.$1" && return 0
        sleep 1
    done
    fail "no session open before $1"
}
interruption() { # <name> <label>: seconds from the first refused session to the next accepted one
    local i
    # Three sessions in a row: the service is back.
    for i in $(seq 1 120); do
        [ "$(docker exec "$AIO_WS" tail -n 3 "/tmp/probe.$1" | grep -c ' ok ')" -eq 3 ] && break
        sleep 1
    done
    docker exec "$AIO_WS" touch /tmp/stop
    sleep 6
    docker exec "$AIO_WS" cat "/tmp/probe.$1" >"$work/probe.$1"
    awk '$2 == "ko" { if (!first) first = $1; last = NR; lost++ }
        $2 == "ok" { if (last && !(last in back)) back[last] = $3 }
        END { if (!first) { print 0, 0 } else if (!(last in back)) exit 1
              else printf "%.1f %d\n", (back[last] - first) / 1000, lost }' "$work/probe.$1" >"$work/cut.$1" \
        || fail "the service did not come back after $1"
    read -r seconds refused <"$work/cut.$1"
    cuts=$((cuts + 1))
    # The guide announces a few seconds: an agent that waits its whole grace
    # period (30 s) for a core that is gone must not go unnoticed.
    awk -v s="$seconds" 'BEGIN { exit !(s < 15) }' || fail "$2: $seconds s without a new session, 15 at most"
    if docker exec "$AIO_WS" grep -q ended "/tmp/kept.$1"; then kept="session en cours coupée"; else kept="session en cours maintenue"; fi
    ok "$2 : ${seconds} s sans nouvelle session SSH possible ($refused refusées) ; $kept"
    docker exec "$AIO_WS" pkill -x ssh 2>/dev/null || true
}

# --- Proofs outside the node -----------------------------------------------------
audit() { # <label>: export, verified on the workstation, as docs/exploitation/audit-verification.md
    local label=$1 status=0
    rm -rf "$work/evidence"
    mkdir "$work/evidence"
    node 'rm -rf /var/lib/ostena-core/export-maj; runuser -u ostena_core -- mkdir -m 700 /var/lib/ostena-core/export-maj'
    core audit export --out /var/lib/ostena-core/export-maj/audit.export >/dev/null
    docker cp -q "$AIO_NODE:/var/lib/ostena-core/export-maj/audit.export" "$work/evidence/"
    docker cp -q "$AIO_NODE:/var/lib/ostena-core/transcripts" "$work/evidence/"
    docker cp -q "$AIO_NODE:/root/transfert/audit.pub" "$work/evidence/"
    docker cp -q "$AIO_NODE:/root/ostena-maj/tete-audit" "$work/evidence/"
    docker exec "$AIO_WS" rm -rf /root/evidence
    docker cp -q "$work/evidence" "$AIO_WS:/root/evidence"
    docker exec "$AIO_WS" chown -R root:root /root/evidence
    docker exec -w /root/evidence "$AIO_WS" /root/ostena-nouveau/usr/bin/ostena audit verify --key audit.pub \
        --head tete-audit --transcripts transcripts audit.export >"$work/verify.txt" 2>&1 || status=$?
    cat "$work/verify.txt"
    # Exit code 2: warnings only. Accepted: what waits for the next signed
    # head (W001, W008), and the sessions that a cut ended, two at most each
    # time: the one kept open and the one of the moment. Their transcripts
    # are sealed incomplete (W006); the one that the core had opened and the
    # agent could not start has none (W007, ADR-0016).
    [ "$status" -eq 0 ] || [ "$status" -eq 2 ] || fail "$label: the audit chain is not verified (exit $status)"
    ! grep -o '\[AUD-[A-Z0-9]*\]' "$work/verify.txt" | grep -qv 'W00[1678]' || fail "$label: other warnings"
    local incomplete unstarted
    incomplete=$(grep -c 'AUD-W006' "$work/verify.txt" || true)
    unstarted=$(grep -c 'AUD-W007' "$work/verify.txt" || true)
    [ "$unstarted" -le "$cuts" ] || fail "$label: $unstarted sessions without a transcript after $cuts cuts"
    [ $((incomplete + unstarted)) -le $((2 * cuts)) ] \
        || fail "$label: $incomplete transcripts incomplete and $unstarted missing after $cuts cuts"
    ok "$label : chaîne d'audit vérifiée hors du nœud, avec la tête gardée avant la mise à jour et tous les transcripts ($incomplete scellés incomplets : sessions coupées ; $unstarted sessions ouvertes à l'instant de la coupure, jamais commencées)"
}
replay() { # <label>: the portal replays the session recorded before the update
    node_js "$here/replay.mjs" "$work/aio/admin.json" "$work/root.pem" 10.20.0.10 "$marker" \
        || fail "$1: the recording made before the update is not replayed"
    ok "$1 : enregistrement antérieur à la mise à jour relu par le portail"
}
working() { # <label>
    local text="session-$RANDOM" before i
    before=$(sealed)
    session "$text" | grep -q "$text" || fail "$1: no SSH session"
    for i in $(seq 1 30); do
        [ "$(sealed)" -gt "$before" ] && break
        sleep 1
    done
    [ "$(sealed)" -gt "$before" ] || fail "$1: the new session is not sealed"
    ok "$1 : nouvelle session SSH ouverte (même certificat de connexion), transcript scellé"
}
docker cp -q "$AIO_WS:/root/root.pem" "$work/root.pem"

old_version=$(version)
old_schema=$(schema)
old_binary=$(binary)
replay "avant la mise à jour"

# --- Update ------------------------------------------------------------------------
echo "=== Update by the guide"
snapshot before
probe maj
block sauvegarde || fail "block sauvegarde"
bring
block cle || fail "block cle"
refusals
block bundle || fail "block bundle"
# The configuration of the previous version, as it is: the new binary
# refuses it, and says which field is missing.
if node 'cd / && runuser -u ostena_admin -- /opt/ostena-controle/usr/bin/ostena core migrate --check --config /etc/ostena/core.toml' \
    >"$work/refused" 2>&1; then fail "the previous configuration was accepted"; fi
grep -q accounts_days "$work/refused" || { cat "$work/refused"; fail "accounts_days not asked for"; }
docker cp -q "$AIO_NODE:/opt/ostena-controle" "$work/controle"
docker cp -q "$work/controle" "$AIO_WS:/root/ostena-nouveau"
for id in configuration controle installation verifications; do block "$id" || fail "block $id"; done
interruption maj "mise à jour"

new_version=$(version)
new_schema=$(schema)
[ "$old_version" != "$new_version" ] || fail "the same version twice ($old_version)"
[ "$old_binary" != "$(binary)" ] || fail "the same binary twice"
[ "$new_schema" -gt "$old_schema" ] || fail "no migration between the two versions: choose an older previous-commit"
[ "$new_schema" -eq "$(find "$here/../../crates/ostena-core/migrations" -name '*.up.sql' | sed 's/.*\/0*\([0-9]*\)_.*/\1/' | sort -n | tail -1)" ] \
    || fail "schema $new_schema is not the last one"
ok "versions $old_version → $new_version, schéma $old_schema → $new_schema"
snapshot after
unchanged before after
working "après la mise à jour"
replay "après la mise à jour"
audit "après la mise à jour"
node 'grep -q "\"update.apt_done\"" /var/lib/ostena-update/history.jsonl' || fail "the update is not in the history of the machine"
[ "$(sql "SELECT count(*) FROM audit_record WHERE event = 'core.migrated'")" -ge 2 ] || fail "core.migrated is not in the chain"

# --- Rollback -----------------------------------------------------------------------
echo "=== Rollback by the guide"
snapshot updated
probe retour
block retour || fail "block retour"
[ -z "$(node 'find /etc/apt/sources.list.d /run -maxdepth 1 -name "ostena-*.list"')" ] || fail "an unchecked APT source is left"
interruption retour "retour arrière"
[ "$(version)" = "$old_version" ] || fail "version $(version) after the rollback"
[ "$(binary)" = "$old_binary" ] || fail "another binary after the rollback"
[ "$(schema)" -eq "$old_schema" ] || fail "schema $(schema) after the rollback"
[ "$(sql "SELECT count(*) FROM audit_record WHERE event = 'core.migration_reverted'")" -eq 1 ] || fail "core.migration_reverted is not in the chain"
snapshot back
unchanged updated back
working "après le retour arrière"
replay "après le retour arrière"
audit "après le retour arrière"

# --- The step forgotten -----------------------------------------------------------------
echo "=== Update without the configuration step"
block sauvegarde || fail "block sauvegarde"
bring
block cle || fail "block cle"
block bundle || fail "block bundle"
node 'cp -p /etc/ostena/core.toml /etc/ostena/core.toml.nouveau'
if block installation; then fail "installed without accounts_days"; fi
[ "$(schema)" -eq "$old_schema" ] || fail "the refused update changed the schema"
node 'sed -i "/^\[core\.retention\]/a accounts_days = 365" /etc/ostena/core.toml; dpkg --configure -a'
block verifications || fail "block verifications"
[ "$(schema)" -eq "$new_schema" ] || fail "schema $(schema) after dpkg --configure -a"
working "étape 3 oubliée puis reprise par dpkg --configure -a"

echo "=== Summary"
cat "$work/proofs.md"
if [ -n "${GITHUB_STEP_SUMMARY:-}" ]; then
    {
        echo "## Mise à jour hors ligne du nœud tout-en-un, puis retour arrière"
        echo
        cat "$work/proofs.md"
    } >>"$GITHUB_STEP_SUMMARY"
fi
echo "::notice title=Mise à jour hors ligne::$(sed 's/^- //' "$work/proofs.md" | awk '{ printf "%s%%0A", $0 }')"
echo "OK"
