#!/usr/bin/env bash
# Capacity of a gateway (NF-05, docs/bancs.md): the real core and the real
# agent, thousands of native SSH sessions held open and typed in, towards a
# target that echoes in a network namespace. Writes, every minute, what the
# clients see and what each process takes.
#
# Usage : tests/bench/capacity.sh <sessions> <secondes> [dossier de sortie]
#   e.g. tests/bench/capacity.sh 5000 28800
#
# Fails if a session was lost, or could not be opened.
#
# Variables :
#   OSTENA_BIN             binaire optimisé (défaut : target/release/ostena)
#   OSTENA_CAPACITY        l'exemple « capacity » d'ostena-ssh, optimisé
#                          (défaut : target/release/examples/capacity)
#   OSTENA_TEST_DB_SOCKET, OSTENA_TEST_DB_USER
#                          PostgreSQL 16, comme tests/portal/e2e.sh
#   PERIOD_MS              entre deux frappes d'une session (défaut : 5000)
#   TRANSPORT              quic, tcp ou auto (défaut : quic)
#
# Prérequis : root ou sudo (espace de noms réseau), ip, ssh-keygen, node, et
# assez de descripteurs de fichiers (ulimit -n : trois par session).
set -euo pipefail

repo="$(cd "$(dirname "$0")/../.." && pwd)"
bin="${OSTENA_BIN:-$repo/target/release/ostena}"
tool="${OSTENA_CAPACITY:-$repo/target/release/examples/capacity}"
db_socket="${OSTENA_TEST_DB_SOCKET:-/var/run/postgresql}"
db_user="${OSTENA_TEST_DB_USER:?OSTENA_TEST_DB_USER (rôle de test de PostgreSQL)}"
sessions="${1:?sessions}"
seconds="${2:?secondes}"
out="${3:-$repo/target/bench/capacity}"
port=18500

die() { printf 'ÉCHEC %s\n' "$*" >&2; exit 1; }
[ -x "$bin" ] || die "binaire absent : $bin"
[ -x "$tool" ] || die "exemple absent : $tool (cargo build --release -p ostena-ssh --example capacity)"
ulimit -n "$(ulimit -Hn)"
[ "$(ulimit -n)" -ge $((sessions * 3)) ] || die "ulimit -n : $(ulimit -n), il en faut $((sessions * 3))"
SUDO=""
[ "$(id -u)" -eq 0 ] || SUDO="sudo"

work="$(mktemp -d "${TMPDIR:-/tmp}/ostena-capacity.XXXXXX")"
chmod 700 "$work"
mkdir -p "$out"
db="ostena_capacity_$$"
ns="ostena-cap-$$"
veth="ocap$$"
core_pid="" agent_pid="" target_pid="" sampler_pid=""
cleanup() {
  status=$?
  for pid in "$sampler_pid" "$agent_pid" "$target_pid" "$core_pid"; do
    [ -z "$pid" ] || kill "$pid" 2>/dev/null || $SUDO kill "$pid" 2>/dev/null || true
  done
  $SUDO ip link del "${veth}a" 2>/dev/null || true
  $SUDO ip netns del "$ns" 2>/dev/null || true
  wait 2>/dev/null || true
  psql -h "$db_socket" -U "$db_user" -d postgres -q \
    -c "DROP DATABASE IF EXISTS \"$db\" WITH (FORCE)" > /dev/null 2>&1 || true
  cp "$work/core.log" "$work/agent.log" "$out/" 2>/dev/null || true
  [ "$status" -eq 0 ] || tail -n 20 "$work/core.log" "$work/agent.log" >&2 || true
  rm -rf "$work"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

wait_log() {
  for _ in $(seq 1 300); do
    grep -q -- "$1" "$work/$2.log" 2>/dev/null && return 0
    sleep 0.1
  done
  die "« $1 » attendu dans le journal $2"
}

# The PKI and the keys of the core.
mkdir -p "$work/ceremony" "$work/credentials" "$work/users"
chmod 700 "$work/credentials"
(
  cd "$work/ceremony"
  "$bin" ca root init --name "Ostena capacity" --out media1 --out media2 > root-init.txt
  grep 'Dépositaire' root-init.txt | head -n 2 | sed 's/.*: //' > shares.txt
  echo >> shares.txt
  "$bin" ca key new --key-out "$work/credentials/server.key" --public-out server.pub > /dev/null
  "$bin" ca server sign --root media1 --public-key server.pub --name 127.0.0.1 \
    --out "$work/server.pem" < shares.txt > /dev/null 2>&1
  "$bin" ca key new --key-out "$work/credentials/issuing.key" --public-out issuing.pub > /dev/null
  "$bin" ca issuing sign --root media1 --public-key issuing.pub --name "Ostena capacity issuing" \
    --out "$work/issuing.pem" < shares.txt > /dev/null 2>&1
  cp media1/root.pem "$work/root.pem"
)
for key in grant audit user_ca host_ca; do
  "$bin" ca key new --key-out "$work/credentials/$key.key" --public-out "$work/$key.pub" > /dev/null
done
for key in totp mac recording; do
  "$bin" ca key new-mac --out "$work/credentials/$key.key" > /dev/null
done
mkdir -m 700 "$work/transcripts"
cat > "$work/core.toml" <<EOF
mode = "development"

[core]
tunnel_listen = "127.0.0.1:$((port + 1))"
enrollment_listen = "127.0.0.1:$((port + 2))"
tls_root_ca = "$work/root.pem"
tls_certificate = "$work/server.pem"
tls_private_key = { credential = "server.key" }
issuing_certificate = "$work/issuing.pem"
issuing_private_key = { credential = "issuing.key" }
grant_signing_key = { credential = "grant.key" }

[core.ssh]
user_ca_key = { credential = "user_ca.key" }
host_ca_key = { credential = "host_ca.key" }
command_mac_key = { credential = "mac.key" }
recording_key = { credential = "recording.key" }
transcripts_dir = "$work/transcripts"

[core.login]
listen = "127.0.0.1:$((port + 3))"
totp_key = { credential = "totp.key" }
ssh_hosts = ["bastion.capacity"]
attempts_per_minute = 600

[core.audit]
signing_key = { credential = "audit.key" }
worm = "disabled"

[core.retention]
recordings_days = 180
audit_days = 365
sessions_days = 365
accounts_days = 365

[core.database]
socket_dir = "$db_socket"
name = "$db"
user = "$db_user"
migration_user = "$db_user"
EOF
core() { CREDENTIALS_DIRECTORY="$work/credentials" "$bin" core "$@" --config "$work/core.toml"; }
core db init --superuser "$db_user" > /dev/null
core migrate > /dev/null
CREDENTIALS_DIRECTORY="$work/credentials" "$bin" core run --config "$work/core.toml" \
  > "$work/core.log" 2>&1 &
core_pid=$!
wait_log core.started core

# The target, in its namespace: the agent never reaches its own addresses.
target=10.78.0.2:2022
$SUDO ip netns add "$ns"
$SUDO ip link add "${veth}a" type veth peer name "${veth}b"
$SUDO ip link set "${veth}b" netns "$ns"
$SUDO ip addr add 10.78.0.1/24 dev "${veth}a"
$SUDO ip link set "${veth}a" up
$SUDO ip netns exec "$ns" ip addr add 10.78.0.2/24 dev "${veth}b"
$SUDO ip netns exec "$ns" ip link set "${veth}b" up
ssh-keygen -q -t ecdsa -b 256 -N "" -C target -f "$work/target_key"
$SUDO ip netns exec "$ns" bash -c "ulimit -n $(ulimit -n); exec '$tool' target $target '$work/target_key'" \
  > "$work/target.log" 2>&1 &
target_pid=$!
wait_log listening target

group="$(cat /proc/sys/kernel/random/uuid)"
core group add capacity --id "$group" --host-name bastion.capacity > /dev/null
printf '[[allow]]\nnetworks = ["10.78.0.0/24"]\nports = ["2022"]\n' > "$work/policy.toml"
core group policy capacity "$work/policy.toml" > /dev/null
core agent token --group "$group" --out - > "$work/token"
chmod 600 "$work/token"
wait_log enroll.listener_opened core
mkdir "$work/agent"
cat > "$work/agent/ostena.toml" <<EOF
mode = "development"

[agent]
gateway_group = "$group"
core_address = "127.0.0.1:$((port + 1))"
enrollment_address = "127.0.0.1:$((port + 2))"
tls_certificate = "$work/agent/agent.crt"
tls_private_key = "$work/agent/agent.key"
tls_core_ca = "$work/root.pem"
replay_journal = "$work/agent/replay.journal"
shutdown_grace_secs = 2
control_endpoint = "$work/agent/run/agent.sock"
transport = "${TRANSPORT:-quic}"
worker_threads = $(($(nproc) < 64 ? $(nproc) : 64))

[agent.sessions]
max_sessions = 5000
max_sessions_per_user = 256
max_sessions_per_target = 256
idle_timeout_secs = 86400

[[agent.scope.allow]]
networks = ["10.78.0.0/24"]
ports = ["2022"]

[agent.ssh]
listen = ["127.0.0.1:$((port + 4))"]
EOF
"$bin" agent enroll --timeout 10 --config "$work/agent/ostena.toml" --token-file "$work/token" > /dev/null
"$bin" agent run --config "$work/agent/ostena.toml" > "$work/agent.log" 2>&1 &
agent_pid=$!
wait_log agent.ssh_identity_ready agent

# 200 sessions a user, and a resource at most.
count=$(((sessions + 199) / 200))
for i in $(seq 1 "$count"); do
  core resource add "load-ssh-$i" --host 10.78.0.2 --port 2022 --group capacity \
    --host-key "$work/target_key.pub" > /dev/null
  core account add --resource "load-ssh-$i" ops > /dev/null
done
for i in $(seq 1 "$count"); do
  name="load-$i"
  password="mot de passe de charge $i $RANDOM$RANDOM"
  core user add "$name" --display-name "Charge $i" > /dev/null
  printf '%s\n' "$password" | core user set-password "$name" --stdin > /dev/null
  secret="$(core user totp-enroll "$name" | sed -n 's/^ *clé : //p')"
  node "$repo/portal/e2e/tests/totp.mjs" "$secret" \
    | core user totp-enroll "$name" --confirm --stdin > /dev/null
  for r in $(seq 1 "$count"); do
    core right grant --user "$name" --resource "load-ssh-$r" --account ops \
      --days 1 --max-session-mins 720 > /dev/null
  done
  printf '%s\n%s\n' "$password" "$(node "$repo/portal/e2e/tests/totp.mjs" "$secret" 1)" \
    | "$bin" login --core "127.0.0.1:$((port + 3))" --root "$work/root.pem" --user "$name" \
        --dir "$work/users/$name" --stdin > /dev/null
done
echo "préparé : $count utilisateurs, $count ressources"

# seconds, then for the core, the agent and PostgreSQL: memory (KiB) and
# processor time (s); files open by the agent; size of the recordings (KiB).
hz="$(getconf CLK_TCK)"
cpu() { awk -v hz="$hz" '{ sub(/.*\) /, ""); printf "%.1f", ($12 + $13) / hz }' "/proc/$1/stat"; }
rss() { awk '/^VmRSS/ { print $2 }' "/proc/$1/status"; }
postgres() {
  # Shared memory once, whatever the number of its processes.
  for p in $(pgrep -f "postgres.*$db"); do
    awk '/^Pss:/ { print $2 }' "/proc/$p/smaps_rollup" 2>/dev/null || true
  done | awk '{ s += $1 } END { print s + 0 }'
}
sample() {
  printf '%s,%s,%s,%s,%s,%s,%s,%s\n' "$SECONDS" "$(rss "$core_pid")" "$(cpu "$core_pid")" \
    "$(rss "$agent_pid")" "$(cpu "$agent_pid")" "$(postgres)" \
    "$(find "/proc/$agent_pid/fd" -mindepth 1 | wc -l)" \
    "$(du -sk "$work/transcripts" | cut -f1)" >> "$out/resources.csv"
}
echo "seconds,core_kib,core_cpu_s,agent_kib,agent_cpu_s,postgres_kib,agent_files,recordings_kib" \
  > "$out/resources.csv"
sample
(while sleep 60; do sample; done) &
sampler_pid=$!

held=0
"$tool" load --agent "127.0.0.1:$((port + 4))" --target "$target" --users "$work/users" \
  --resources "$count" --account ops --sessions "$sessions" --seconds "$seconds" \
  --period-ms "${PERIOD_MS:-5000}" > "$out/load.jsonl" || held=$?
sample
tail -n 1 "$out/load.jsonl"
tail -n 1 "$out/resources.csv"
[ "$held" -eq 0 ] || die "session perdue ou non ouverte"
# Every session reported and sealed once the clients are gone.
started="$SECONDS"
closed() { psql -h "$db_socket" -U "$db_user" -d "$db" -Atq \
  -c "SET ROLE ostena_owner" -c "SELECT count(*) FROM access_session WHERE closed_at IS NOT NULL"; }
until [ "$(closed)" -ge "$sessions" ]; do
  [ $((SECONDS - started)) -lt 600 ] || die "$(closed) sessions closes sur $sessions après 10 min"
  sleep 1
done
echo "closes : $sessions sessions en $((SECONDS - started)) s"
grep -hoE '"event":"[^"]*(lost|failed|full|limited)[^"]*"' "$work/core.log" "$work/agent.log" \
  | sort | uniq -c || true
