#!/usr/bin/env bash
# End-to-end tests of the portal (ADR-0020, § 6), against the real binary.
#
# Starts a core in development mode with [core.web] on localhost, a PKI made
# by `ostena ca`, a fresh PostgreSQL database, and one user (password and
# TOTP) per test and browser; an agent with [agent.ssh] and an SSH target in
# a network namespace (as lab/demo-m1.sh), with a right for the terminal
# tests; then runs Playwright in portal/e2e/. Fails if the core logged a CSP
# report (web.csp_report), or if no transcript of a portal terminal session
# was sealed with the output of the command typed in the browser. With the
# agent, a web console (tests/portal/console.py, HTTP Basic) in the same
# namespace is opened from the catalogue by the proxy of the web
# applications (ADR-0030): the agent authenticates with the secret of the
# account, and the journal of the session must be sealed, encrypted. With
# OSTENA_TEST_BROWSER, the same console is also opened in the isolated
# browser of the agent (ADR-0013) and used through the images it gives.
#
# Usage : tests/portal/e2e.sh [arguments de playwright test]
#   e.g. tests/portal/e2e.sh --project chromium
#
# Variables :
#   OSTENA_BIN             binaire (défaut : target/debug/ostena), qui doit
#                          embarquer le portail (`cargo xtask portal` avant
#                          sa construction)
#   OSTENA_TEST_DB_SOCKET  socket Unix de PostgreSQL 16 (défaut :
#                          /var/run/postgresql), authentification peer
#   OSTENA_TEST_DB_USER    rôle de test (CREATEDB, CREATEROLE), qui joue le
#                          service et les migrations (mode development)
#   OSTENA_E2E_PORT        port du portail (défaut : 18446)
#   OSTENA_E2E_KEEP=1      conserve le dossier de travail
#   OSTENA_E2E_SSH=0       sans agent ni cible : les tests du terminal sont
#                          sautés
#   OSTENA_E2E_BENCH       bancs du portail (`cargo xtask bench portal` et
#                          `bench load`, portal/e2e/bench) : fichier où écrire
#                          leurs échantillons ; avec la cible VNC des bancs
#                          (OSTENA_BENCH_VNC_TARGET) au lieu de QEMU, et sans
#                          les contrôles propres aux tests
#   OSTENA_E2E_BENCH_LOAD=1  prépare aussi la charge (tests/bench/load.mjs)
#   OSTENA_TEST_BROWSER    le Chromium du navigateur isolé (le programme
#                          lui-même) ; sans lui, son test est sauté
#   OSTENA_E2E_VNC=0|1     bureau VNC (QEMU dans l'espace de noms de la
#                          cible) ; par défaut, s'il y a l'agent et QEMU
#
# Prérequis : node, et `npm ci` fait dans portal/e2e/ (Playwright et ses
# navigateurs : `npx playwright install`, jamais dans le build hors ligne) ;
# pour le terminal, ip (iproute2), sshd et ssh-keygen, root ou sudo (espace
# de noms réseau de la cible) ; pour le bureau VNC, qemu-system-x86_64 ;
# pour la console web, python3 et openssl.
set -euo pipefail

repo="$(cd "$(dirname "$0")/../.." && pwd)"
bin="${OSTENA_BIN:-$repo/target/debug/ostena}"
db_socket="${OSTENA_TEST_DB_SOCKET:-/var/run/postgresql}"
db_user="${OSTENA_TEST_DB_USER:?OSTENA_TEST_DB_USER (rôle de test de PostgreSQL)}"
port="${OSTENA_E2E_PORT:-18446}"
# Where the agents join the core: lab/bench-rdp.sh has one on another machine.
core_host="${OSTENA_E2E_CORE_HOST:-127.0.0.1}"
tunnel_port="${OSTENA_E2E_TUNNEL_PORT:-$((port + 1))}"
origin="https://localhost:$port"

die() { printf 'ÉCHEC %s\n' "$*" >&2; exit 1; }
[ -x "$bin" ] || die "binaire absent : $bin"
[ -d "$repo/portal/e2e/node_modules/@playwright/test" ] || die "npm ci absent dans portal/e2e/"
"$bin" core portal-manifest > /dev/null || die "ce binaire n'embarque pas le portail"

ssh_target="${OSTENA_E2E_SSH:-1}"
SUDO=""
[ "$(id -u)" -eq 0 ] || SUDO="sudo"
sshd_bin="$(command -v sshd || echo /usr/sbin/sshd)"
if [ "$ssh_target" = "1" ]; then
  for tool in ip ssh-keygen python3 openssl; do
    command -v "$tool" > /dev/null || die "outil absent : $tool (ou OSTENA_E2E_SSH=0)"
  done
  [ -x "$sshd_bin" ] || die "sshd absent (ou OSTENA_E2E_SSH=0)"
fi
# The VNC desktop (ADR-0029, section 9): a QEMU VNC server in the network
# namespace of the target, as the interoperability tests of ostena-rfb.
qemu_bin="$(command -v qemu-system-x86_64 || true)"
bench="${OSTENA_E2E_BENCH:-}"
vnc_target="${OSTENA_E2E_VNC:-}"
[ -z "$bench" ] || vnc_target=0
if [ -z "$vnc_target" ]; then
  if [ "$ssh_target" = "1" ] && [ -n "$qemu_bin" ]; then vnc_target=1; else vnc_target=0; fi
fi
if [ "$vnc_target" = "1" ]; then
  [ "$ssh_target" = "1" ] || die "OSTENA_E2E_VNC=1 demande l'agent (OSTENA_E2E_SSH=1)"
  [ -n "$qemu_bin" ] || die "qemu-system-x86_64 absent (ou OSTENA_E2E_VNC=0)"
fi

work="$(mktemp -d "${TMPDIR:-/tmp}/ostena-e2e.XXXXXX")"
chmod 700 "$work"
# The service of the isolated browser runs as another account when the
# tests run as root: it may cross this directory.
browser="${OSTENA_TEST_BROWSER:-}"
iso="$(mktemp -d "${TMPDIR:-/tmp}/ostena-iso.XXXXXX")"
chmod 711 "$iso"
webiso_pid=""
db="ostena_e2e_$$"
ns="ostena-e2e-$$"
veth="oe2e$$"
core_pid=""
agent_pid=""
console_pid=""
bench_pids=()
netns_made=""
db_made=""
cleanup() {
  status=$?
  [ -z "$agent_pid" ] || kill "$agent_pid" 2>/dev/null || true
  [ -z "$webiso_pid" ] || kill "$webiso_pid" 2>/dev/null || true
  for pid in "${bench_pids[@]}"; do
    kill "$pid" 2>/dev/null || $SUDO kill "$pid" 2>/dev/null || true
  done
  [ -z "$console_pid" ] || $SUDO kill "$console_pid" 2>/dev/null || true
  [ -z "$core_pid" ] || kill "$core_pid" 2>/dev/null || true
  for pid in sshd qemu; do
    if [ -f "$work/target/$pid.pid" ]; then
      $SUDO kill "$(cat "$work/target/$pid.pid")" 2>/dev/null || true
    fi
  done
  # PostgreSQL outlives the bench: out of the limits of the node.
  if [ -n "${node_group:-}" ] && [ -d "$node_group" ]; then
    while read -r pid; do
      echo "$pid" | $SUDO tee "/sys/fs/cgroup$node_home/cgroup.procs" > /dev/null 2>&1 || true
    done < "$node_group/cgroup.procs"
    $SUDO rmdir "$node_group" 2>/dev/null || true
  fi
  if [ -n "$netns_made" ]; then
    $SUDO ip link del "${veth}a" 2>/dev/null || true
    $SUDO ip netns del "$ns" 2>/dev/null || true
  fi
  wait 2>/dev/null || true
  if [ -n "$db_made" ]; then
    psql -h "$db_socket" -U "$db_user" -d postgres -q \
      -c "DROP DATABASE IF EXISTS \"$db\" WITH (FORCE)" > /dev/null 2>&1 || true
  fi
  if [ "$status" -ne 0 ]; then
    for log in core agent webiso; do
      if [ -f "$work/$log.log" ]; then
        printf '\n--- fin du journal %s ---\n' "$log" >&2
        tail -n 30 "$work/$log.log" >&2
      fi
    done
    # Set by a bench whose agent or target runs elsewhere.
    if declare -F bench_logs > /dev/null; then bench_logs >&2 || true; fi
  fi
  if [ "${OSTENA_E2E_KEEP:-}" = "1" ]; then
    printf 'Dossier conservé : %s\n' "$work"
  else
    rm -rf "$work" "$iso"
  fi
}
trap cleanup EXIT

wait_log() {
  local log="${2:-core}" i
  for i in $(seq 1 300); do
    grep -q -- "$1" "$work/$log.log" 2>/dev/null && return 0
    kill -0 "$core_pid" 2>/dev/null || die "le core s'est arrêté"
    sleep 0.1
  done
  die "« $1 » attendu dans le journal $log"
}

# PKI: an offline root (2 shares of 3), the core's certificate for
# localhost, its issuing CA and its service keys, in credentials.
mkdir -p "$work/ceremony" "$work/credentials"
chmod 700 "$work/credentials"
(
  cd "$work/ceremony"
  "$bin" ca root init --name "Ostena e2e" --out media1 --out media2 > root-init.txt
  grep 'Dépositaire' root-init.txt | head -n 2 | sed 's/.*: //' > shares.txt
  echo >> shares.txt
  "$bin" ca key new --key-out "$work/credentials/server.key" --public-out server.pub > /dev/null
  # localhost for the browsers, 127.0.0.1 for the agent.
  extra_name=()
  [ "$core_host" = 127.0.0.1 ] || extra_name=(--name "$core_host")
  "$bin" ca server sign --root media1 --public-key server.pub --name localhost --name 127.0.0.1 \
    --name '*.apps-e2e.test' "${extra_name[@]}" \
    --out "$work/server.pem" < shares.txt > /dev/null 2>&1
  "$bin" ca key new --key-out "$work/credentials/issuing.key" --public-out issuing.pub > /dev/null
  "$bin" ca issuing sign --root media1 --public-key issuing.pub --name "Ostena e2e issuing" \
    --out "$work/issuing.pem" < shares.txt > /dev/null 2>&1
  cp media1/root.pem "$work/root.pem"
)
for key in grant audit user_ca host_ca federation; do
  "$bin" ca key new --key-out "$work/credentials/$key.key" --public-out "$work/$key.pub" > /dev/null
done
"$bin" ca key new-mac --out "$work/credentials/totp.key" > /dev/null
"$bin" ca key new-mac --out "$work/credentials/mac.key" > /dev/null
"$bin" ca key new-mac --out "$work/credentials/recording.key" > /dev/null
mkdir -m 700 "$work/transcripts"

# Free ports next to the portal's for the other listeners.
cat > "$work/core.toml" <<EOF
mode = "development"

[core]
tunnel_listen = "$core_host:$tunnel_port"
enrollment_listen = "$core_host:$((tunnel_port + 1))"
tls_root_ca = "$work/root.pem"
tls_certificate = "$work/server.pem"
tls_private_key = { credential = "server.key" }
issuing_certificate = "$work/issuing.pem"
issuing_private_key = { credential = "issuing.key" }
grant_signing_key = { credential = "grant.key" }

# [core.login] requires it: the user CA signs the session certificates.
[core.ssh]
user_ca_key = { credential = "user_ca.key" }
host_ca_key = { credential = "host_ca.key" }
command_mac_key = { credential = "mac.key" }
recording_key = { credential = "recording.key" }
transcripts_dir = "$work/transcripts"

[core.login]
listen = "127.0.0.1:$((port + 3))"
totp_key = { credential = "totp.key" }
ssh_hosts = ["bastion.e2e"]
# Both browsers and their workers log in from 127.0.0.1.
attempts_per_minute = 120

[core.web]
listen = "127.0.0.1:$port"
origin = "$origin"
# Every browser of the tests comes from 127.0.0.1: two workers, their
# keep-alive connections (six per context in Firefox), the WebSockets and
# the second context of an administrator go beyond the default limit of
# one source (16), which the core then closes (NS_ERROR_NET_RESET). The
# limit itself is covered by the tests of the core (login API).
connections_per_source = 256
# The disposable origins of the web applications (ADR-0030): the browsers
# map *.apps-e2e.test to 127.0.0.1 (playwright.config.ts).
apps_domain = "apps-e2e.test"

# The information notice of the login page (portal.spec.ts): French
# inline, English in a file.
[core.notice]
fr = """
Mention d'information du laboratoire E2E.
Vos sessions sont enregistrées."""
en_file = "$work/notice.en.txt"

# The provider of the applications that trust Ostena (ADR-0047).
[core.federation]
signing_key = { credential = "federation.key" }

[core.audit]
signing_key = { credential = "audit.key" }
# The runners cannot make files append-only (CAP_LINUX_IMMUTABLE):
# tolerated in development, refused in production (CFG-P024).
worm = "disabled"

# The ticket numbers of the access requests (ADR-0039).
[core.approval]
ticket_formats = ["INC#{7}"]

# Emergency accesses, under the rules that allow one (ADR-0039).
[core.approval.emergency]
max_secs = 3600

[core.retention]   # durées de conservation (ADR-0033), obligatoires en production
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
printf 'Information notice of the E2E lab.\nYour sessions are recorded.\n' > "$work/notice.en.txt"
core() { CREDENTIALS_DIRECTORY="$work/credentials" "$bin" core "$@" --config "$work/core.toml"; }

core db init --superuser "$db_user" > /dev/null
db_made=1
core migrate > /dev/null
# Not through the function: $! must be the core itself, for the cleanup.
CREDENTIALS_DIRECTORY="$work/credentials" "$bin" core run --config "$work/core.toml" \
  > "$work/core.log" 2>&1 &
core_pid=$!
wait_log web.listener_started

# One user per test and browser: a TOTP step is accepted once per user.
users="$work/users.json"
printf '[' > "$users"
sep=""
for project in chromium firefox; do
  # 1 to 3: login page; 4 and 5: terminal; 6 to 11: catalogue, language,
  # keyboard, expiry, revocation and its administrator; 12: administration
  # of the inventory; 13: security keys; 14: RDP desktop; 15 and 16: access
  # request and its approver; 17: VNC desktop; 18: web application; 19:
  # auditor who replays the session of another user; 20: administrator who
  # names a destination; 21: grant for the native RDP client; 22: keyboard
  # of the RDP desktops; 23 to 25: access request that needs two approvals,
  # and its approvers; 26 to 28: review of the rights, its administrator,
  # its reviewer and the person reviewed; 29 and 30: emergency access and
  # its reviewer; 31 to 33: password of the vault asked for, its approver,
  # the administrator who follows the vault; 34 and 35: session supervised
  # and its supervisor; 36 and 37: desktop watched and its supervisor;
  # 38 and 39: session that needs a supervisor, and who watches it; 40 and 41:
  # web application in the isolated browser, and its supervisor; 42 and
  # 43: applications that trust Ostena; 44: guides read in the portal;
  # 45: administrator of the people; 46 and 47: who gives the rights, and
  # the person who gets one; 48: administrator of the destinations;
  # 49: administrator who reads the journal; 50: who adds the gateways
  # (portal.spec.ts, terminal.spec.ts, catalog.spec.ts, admin.spec.ts, people.spec.ts, rights.spec.ts,
  # gateways.spec.ts, destinations.spec.ts, journal.spec.ts,
  # isolated.spec.ts, keys.spec.ts, rdp.spec.ts, approval.spec.ts, vnc.spec.ts, web.spec.ts,
  # federation.spec.ts, review.spec.ts, emergency.spec.ts, vault.spec.ts, supervision.spec.ts).
  for slot in $(seq 1 53); do
    name="e2e-$project-$slot"
    password="mot de passe e2e $slot $RANDOM$RANDOM"
    core user add "$name" --display-name "E2E $project $slot" > /dev/null
    printf '%s\n' "$password" | core user set-password "$name" --stdin > /dev/null
    secret="$(core user totp-enroll "$name" | sed -n 's/^ *clé : //p')"
    [ -n "$secret" ] || die "secret TOTP non affiché pour $name"
    node "$repo/portal/e2e/tests/totp.mjs" "$secret" \
      | core user totp-enroll "$name" --confirm --stdin > /dev/null
    printf '%s{"name":"%s","password":"%s","secret":"%s"}' "$sep" "$name" "$password" "$secret" >> "$users"
    sep=","
  done
done
printf ']\n' >> "$users"
chmod 600 "$users"
# The administrator who revokes a login session, the one who changes the
# inventory.
for project in chromium firefox; do
  core user role-grant "e2e-$project-11" admin > /dev/null
  core user role-grant "e2e-$project-12" admin > /dev/null
  core user role-grant "e2e-$project-20" admin > /dev/null
  core user role-grant "e2e-$project-45" admin > /dev/null
  core user role-grant "e2e-$project-46" admin > /dev/null
  core user role-grant "e2e-$project-48" admin > /dev/null
  core user role-grant "e2e-$project-49" admin > /dev/null
  core user role-grant "e2e-$project-50" admin > /dev/null
  core user role-grant "e2e-$project-51" admin > /dev/null
  core user role-grant "e2e-$project-52" admin > /dev/null
  core user role-grant "e2e-$project-53" admin > /dev/null
  # The approver of the access requests (ADR-0031, § 8).
  core user role-grant "e2e-$project-16" policy > /dev/null
  core user role-grant "e2e-$project-24" policy > /dev/null
  core user role-grant "e2e-$project-25" policy > /dev/null
  # The review of the rights (ADR-0040, section 10): named in the campaign,
  # so that the other holders of the role policy see nothing of it.
  core user role-grant "e2e-$project-26" admin > /dev/null
  core user role-grant "e2e-$project-27" policy > /dev/null
  # The review of the emergency accesses (ADR-0039, section 11).
  core user role-grant "e2e-$project-30" policy > /dev/null
  # The passwords of the vault (ADR-0038, section 13).
  core user role-grant "e2e-$project-32" policy > /dev/null
  core user role-grant "e2e-$project-33" admin > /dev/null
  # The supervisor of the sessions in progress (ADR-0045).
  core user role-grant "e2e-$project-35" supervisor > /dev/null
  core user role-grant "e2e-$project-37" supervisor > /dev/null
  core user role-grant "e2e-$project-39" supervisor > /dev/null
  core user role-grant "e2e-$project-41" supervisor > /dev/null
  # The auditor who replays the session of another user (plan M3, R8).
  core user role-grant "e2e-$project-19" audit > /dev/null
done

# The terminal: an agent with [agent.ssh] (development mode, like the
# core) and an SSH target in a network namespace, as lab/demo-m1.sh; the
# agent never reaches loopback nor its own addresses (scope control).
ssh_env=()
rdp_env=()
vnc_env=()
web_env=()
if [ "$ssh_target" = "1" ]; then
  target_host=10.79.0.2
  agent_addr=10.79.0.1
  target_port=2022
  vnc_port=5900
  # The scripted target of the benches (tests/bench/portal-setup.sh).
  vnc_ports="$vnc_port"
  [ -z "$bench" ] || vnc_ports=5900-5901
  console_port=8443
  target_user="$(id -un)"
  mkdir -p "$work/agent" "$work/target"
  cp "$work/root.pem" "$work/agent/root.pem"
  group_id="$(cat /proc/sys/kernel/random/uuid)"
  core group add e2e --id "$group_id" --host-name bastion.e2e > /dev/null
  core agent token --group "$group_id" --out - > "$work/token"
  chmod 600 "$work/token"
  wait_log enroll.listener_opened
  cat > "$work/agent/ostena.toml" <<EOF
mode = "development"

[agent]
gateway_group = "$group_id"
core_address = "$core_host:$tunnel_port"
enrollment_address = "$core_host:$((tunnel_port + 1))"
tls_certificate = "$work/agent/agent.crt"
tls_private_key = "$work/agent/agent.key"
tls_core_ca = "$work/agent/root.pem"
replay_journal = "$work/agent/replay.journal"
shutdown_grace_secs = 2
control_endpoint = "$work/agent/run/agent.sock"

[[agent.scope.allow]]
networks = ["10.79.0.0/24"]
ports = ["$target_port", "$vnc_ports", "$console_port"]

[agent.ssh]
listen = ["127.0.0.1:$((port + 4))"]

[agent.vnc]
connect_timeout_secs = 5

# Development mode: the secrets of the web accounts in clear (CFG-P028).
[agent.web]
accounts_dir = "$work/agent/web-accounts"
secret_storage = "plain"
EOF
  if [ -n "$browser" ]; then
    cat >> "$work/agent/ostena.toml" <<EOF

[agent.web.isolated]
service_dir = "$iso/run"
egress_dir = "$iso/egress"
EOF
    cat > "$iso/webiso.toml" <<EOF
mode = "development"

[webiso]
socket_dir = "$iso/run"
agent_account = "$target_user"
browser_path = "$browser"
max_sessions = 2
EOF
    chmod 644 "$iso/webiso.toml"
    mkdir -m 711 "$iso/run"
    install -m 755 "$bin" "$iso/ostena"
    other=()
    if [ "$(id -u)" -eq 0 ]; then
      chown nobody "$iso/run"
      other=(setpriv --reuid=nobody --regid=nogroup --clear-groups)
    fi
    "${other[@]}" "$iso/ostena" webiso run --config "$iso/webiso.toml" > "$work/webiso.log" 2>&1 &
    webiso_pid=$!
    wait_log webiso.started webiso
  fi
  "$bin" agent enroll --timeout 10 --config "$work/agent/ostena.toml" --token-file "$work/token" > /dev/null
  "$bin" agent run --config "$work/agent/ostena.toml" > "$work/agent.log" 2>&1 &
  agent_pid=$!
  wait_log agent.core_connected agent

  $SUDO ip netns add "$ns"
  netns_made=1
  $SUDO ip link add "${veth}a" type veth peer name "${veth}b"
  $SUDO ip link set "${veth}b" netns "$ns"
  $SUDO ip addr add "$agent_addr/24" dev "${veth}a"
  $SUDO ip link set "${veth}a" up
  $SUDO ip netns exec "$ns" ip addr add "$target_host/24" dev "${veth}b"
  $SUDO ip netns exec "$ns" ip link set "${veth}b" up
  $SUDO ip netns exec "$ns" ip link set lo up
  ssh-keygen -q -t ecdsa -b 256 -N "" -C target -f "$work/target/ssh_host_ecdsa_key"
  touch "$work/target/authorized_keys"
  cat > "$work/target/sshd_config" <<EOF
ListenAddress $target_host:$target_port
HostKey $work/target/ssh_host_ecdsa_key
PidFile $work/target/sshd.pid
AuthorizedKeysFile $work/target/authorized_keys
StrictModes no
PubkeyAuthentication yes
PasswordAuthentication no
KbdInteractiveAuthentication no
UsePAM no
AllowUsers $target_user
EOF
  # sshd runs as the target account (the runner's user in CI); as root, it
  # needs its privilege separation directory.
  [ "$target_user" != root ] || mkdir -p /run/sshd
  $SUDO ip netns exec "$ns" ${SUDO:+sudo -u "$target_user"} "$sshd_bin" \
    -f "$work/target/sshd_config" -E "$work/target/sshd.log"
  for _ in $(seq 1 51); do [ -f "$work/target/sshd.pid" ] && break; sleep 0.1; done
  [ -f "$work/target/sshd.pid" ] \
    || die "sshd de la cible n'a pas démarré : $(cat "$work/target/sshd.log" 2>/dev/null)"
  wait_log agent.ssh_identity_ready agent
  # A terminal on the target: the line carries pty.
  "$bin" agent ssh-key --config "$work/agent/ostena.toml" --from "$agent_addr" --pty --line \
    > "$work/target/authorized_keys"

  printf '[[allow]]\nnetworks = ["10.79.0.0/24"]\nports = ["%s", "%s", "%s"]\n' \
    "$target_port" "$vnc_ports" "$console_port" \
    > "$work/policy.toml"
  core group policy e2e "$work/policy.toml" > /dev/null
  wait_log agent.policy_applied agent
  core resource add srv-e2e --host "$target_host" --port "$target_port" --group e2e \
    --host-key "$work/target/ssh_host_ecdsa_key.pub" > /dev/null
  core account add --resource srv-e2e "$target_user" > /dev/null
  for project in chromium firefox; do
    for slot in 4 5 7 8 10 34; do
      core right grant --user "e2e-$project-$slot" --resource srv-e2e --account "$target_user" \
        --days 1 --max-session-mins 30 > /dev/null
    done
  done
  # The same target, where a supervisor must watch (ADR-0045, section 7).
  core resource add srv-watch --host "$target_host" --port "$target_port" --group e2e \
    --host-key "$work/target/ssh_host_ecdsa_key.pub" > /dev/null
  core account add --resource srv-watch "$target_user" > /dev/null
  core supervision require --resource srv-watch > /dev/null
  for project in chromium firefox; do
    core right grant --user "e2e-$project-38" --resource srv-watch --account "$target_user" \
      --days 1 --max-session-mins 30 > /dev/null
  done
  # A resource of a group without any agent: listed in the catalogue, its
  # access refused (GTW-E003).
  core group add e2e-off > /dev/null
  core resource add srv-off --host 10.79.1.2 --port 22 --group e2e-off \
    --host-key "$work/target/ssh_host_ecdsa_key.pub" > /dev/null
  core account add --resource srv-off "$target_user" > /dev/null
  for project in chromium firefox; do
    core right grant --user "e2e-$project-5" --resource srv-off --account "$target_user" \
      --days 1 --max-session-mins 30 > /dev/null
  done
  # An RDP resource of the same group (ADR-0019): granted by a rule, its
  # desktop refused by the Debian agent, which does not serve RDP (GTW-E006).
  core resource add win-e2e --host 10.79.0.9 --group e2e --rdp-port 3389 \
    --rdp-name win-e2e.e2e.test > /dev/null
  core account add --resource win-e2e 'E2E\adm' > /dev/null
  for project in chromium firefox; do
    for slot in 14 21; do
      core rule create --user "e2e-$project-$slot" --account 'E2E\adm@win-e2e' --protocol rdp \
        --days 1 --max-session-mins 30 > /dev/null
    done
  done
  # Two rights to review for each browser, in a group of their own.
  for project in chromium firefox; do
    core account add --resource win-e2e "revue-$project" > /dev/null
    core account-group create "revue-$project" > /dev/null
    core account-group add "revue-$project" "revue-$project@win-e2e" > /dev/null
    for protocol in rdp ssh; do
      core rule create --user "e2e-$project-28" --account-group "revue-$project" \
        --protocol "$protocol" --days 30 --max-session-mins 30 > /dev/null
    done
  done
  # Asked for, it needs two approvals and a ticket (ADR-0039).
  core approval require --resource win-e2e --approvals 2 --ticket > /dev/null
  # A window closed now (an hour, six hours from now, UTC): the access is
  # listed, refused, and asked for (approval.spec.ts).
  closed_from="$(date -u -d '+6 hours' +%H)"
  closed_to="$(printf '%02d' $((10#$closed_from + 1)))"
  core schedule create e2e-closed --zone UTC --slot "*/$closed_from:00-$closed_to:00" > /dev/null
  for project in chromium firefox; do
    core rule create --user "e2e-$project-15" --account "$target_user@srv-e2e" --protocol ssh \
      --days 1 --max-session-mins 30 --schedule e2e-closed > /dev/null
    # The same, that opens at once in an emergency (emergency.spec.ts).
    core rule create --user "e2e-$project-29" --account "$target_user@srv-e2e" --protocol ssh \
      --days 1 --max-session-mins 30 --schedule e2e-closed --emergency-mins 30 > /dev/null
  done
  ssh_env=(OSTENA_E2E_SSH_RESOURCE=srv-e2e OSTENA_E2E_SSH_ACCOUNT="$target_user"
    OSTENA_E2E_WATCHED_RESOURCE=srv-watch)
  rdp_env=(OSTENA_E2E_RDP_RESOURCE=win-e2e)
  if [ "$vnc_target" = "1" ]; then
    # QEMU without disk: its BIOS writes on the standard VGA screen (720x400
    # in text mode), which the recording must show; a VNC server without
    # authentication (legacy type None, an accepted deviation of the
    # development mode, ADR-0029).
    $SUDO ip netns exec "$ns" ${SUDO:+sudo -u "$target_user"} "$qemu_bin" \
      -machine pc -accel tcg -nodefaults -vga std -display none -m 32 \
      -vnc "$target_host:$((vnc_port - 5900))" \
      -daemonize -pidfile "$work/target/qemu.pid" > "$work/target/qemu.log" 2>&1 \
      || die "QEMU n'a pas démarré : $(cat "$work/target/qemu.log" 2>/dev/null)"
    core resource add kvm-e2e --host "$target_host" --group e2e --vnc-port "$vnc_port" \
      --vnc-security legacy --vnc-legacy none --vnc-credentials none > /dev/null
    core account add --resource kvm-e2e console > /dev/null
    for project in chromium firefox; do
      for slot in 17 36; do
        core rule create --user "e2e-$project-$slot" --account console@kvm-e2e --protocol vnc \
          --days 1 --max-session-mins 30 > /dev/null
      done
    done
    vnc_env=(OSTENA_E2E_VNC_RESOURCE=kvm-e2e)
  fi
  # The web console (ADR-0030): TLS 1.3, its key pinned in the inventory,
  # HTTP Basic with the account admin, whose secret only the agent holds.
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 2 \
    -subj "/CN=console.e2e" -keyout "$work/target/console.key" -out "$work/target/console.pem" \
    2> /dev/null
  console_pin="$(openssl x509 -in "$work/target/console.pem" -pubkey -noout \
    | openssl pkey -pubin -outform der | sha256sum | cut -d' ' -f1)"
  mkdir -m 700 "$work/agent/web-accounts"
  console_secret="console e2e $RANDOM$RANDOM"
  printf '%s' "$console_secret" > "$work/agent/web-accounts/admin.cred"
  chmod 600 "$work/agent/web-accounts/admin.cred"
  cp "$work/agent/web-accounts/admin.cred" "$work/target/console.secret"
  chmod 644 "$work/target/console.key" "$work/target/console.secret"
  $SUDO ip netns exec "$ns" ${SUDO:+sudo -u "$target_user"} python3 "$repo/tests/portal/console.py" \
    "$target_host" "$console_port" "$work/target/console.pem" "$work/target/console.key" \
    admin "$work/target/console.secret" 2> "$work/console.log" &
  console_pid=$!
  core resource add bmc-e2e --host "$target_host" --port "$console_port" --group e2e \
    --web-origin "https://$target_host:$console_port" --web-spki-sha256 "$console_pin" \
    --web-path /ui --web-auth basic > /dev/null
  core account add --resource bmc-e2e admin > /dev/null
  # Read-only (no function): the console's form is refused (WPX-E003).
  for project in chromium firefox; do
    core rule create --user "e2e-$project-18" --account admin@bmc-e2e --protocol web \
      --days 1 --max-session-mins 30 > /dev/null
  done
  web_env=(OSTENA_E2E_WEB_RESOURCE=bmc-e2e)
  # Applications that trust Ostena (ADR-0047): the browser goes there by
  # itself, the test plays their servers. One account, then two.
  for app in wiki forge; do
    core federation add "$app-e2e" --group e2e --start-url "https://$app.example/" \
      --redirect-uri "https://$app.example/cb" --secret-out "$work/$app.secret" > "$work/$app.client"
    client_id="$(sed -n 's/^client_id\t//p' "$work/$app.client")"
    [ -n "$client_id" ] || die "client_id absent pour $app-e2e"
    printf '{"id":"%s","secret":"%s"}' "$client_id" "$(cat "$work/$app.secret")" > "$work/$app.json"
    chmod 600 "$work/$app.json"
  done
  # Another by SAML 2.0.
  core federation add-saml gallery-e2e --group e2e --start-url https://gallery.example/ \
    --entity-id https://gallery.example/saml --acs-url https://gallery.example/acs > /dev/null
  core account add --resource gallery-e2e lecteur > /dev/null
  for project in chromium firefox; do
    core rule create --user "e2e-$project-43" --account lecteur@gallery-e2e --protocol web \
      --allow write --allow upload --allow download --days 1 --max-session-mins 30 > /dev/null
  done
  for account in lecteur@wiki-e2e lecteur@forge-e2e auteur@forge-e2e; do
    core account add --resource "${account#*@}" "${account%@*}" > /dev/null
    for project in chromium firefox; do
      core rule create --user "e2e-$project-42" --account "$account" --protocol web \
        --allow write --allow upload --allow download --days 1 --max-session-mins 30 > /dev/null
    done
  done
  web_env+=("OSTENA_E2E_FEDERATED=$work")
  # The same console, without account, in the isolated browser (ADR-0013).
  if [ -n "$browser" ]; then
    core resource add iso-e2e --host "$target_host" --port "$console_port" --group e2e \
      --web-origin "https://$target_host:$console_port" --web-spki-sha256 "$console_pin" \
      --web-mode isolated --web-path /open/ --web-auth none > /dev/null
    core account add --resource iso-e2e operateur > /dev/null
    for project in chromium firefox; do
      core rule create --user "e2e-$project-40" --account operateur@iso-e2e --protocol web \
        --allow write --allow upload --allow download --allow clipboard --days 1 --max-session-mins 30 > /dev/null
    done
    web_env+=(OSTENA_E2E_ISOLATED_RESOURCE=iso-e2e "OSTENA_E2E_CONSOLE_LOG=$work/console.log")
  fi
  echo "agent : groupe e2e, cible $target_user@$target_host:$target_port (journal : $work/agent.log)"
fi

bench_env=()
if [ -n "$bench" ]; then
  [ "$ssh_target" = "1" ] || die "les bancs demandent l'agent (OSTENA_E2E_SSH=1)"
  # shellcheck source=tests/bench/portal-setup.sh
  . "$repo/tests/bench/portal-setup.sh"
fi

echo "core : $origin (journal : $work/core.log)"
status=0
(
  cd "$repo/portal/e2e"
  # The expiry and administration tests age a browser session in the
  # database of the core.
  psql_args="[\"psql\",\"-h\",\"$db_socket\",\"-U\",\"$db_user\",\"-d\",\"$db\"]"
  env OSTENA_E2E_ORIGIN="$origin" OSTENA_E2E_USERS="$users" OSTENA_E2E_RESULTS="$work/results" \
    OSTENA_E2E_PSQL="$psql_args" OSTENA_E2E_BIN="$bin" \
    "${ssh_env[@]}" "${rdp_env[@]}" "${vnc_env[@]}" "${web_env[@]}" "${bench_env[@]}" \
    npx --no-install playwright test "$@"
) || status=$?

# The browsers also report CSP violations to the core.
if grep -q web.csp_report "$work/core.log"; then
  grep web.csp_report "$work/core.log" >&2
  die "rapport CSP reçu par le core"
fi
[ "$status" -eq 0 ] || die "playwright : code $status"
if [ -n "$bench" ]; then
  echo "banc du portail : échantillons dans $bench"
  exit 0
fi

if [ "$ssh_target" = "1" ]; then
  # Same transcript as the native access: sealed by the core, with the
  # output of the command typed in the browser.
  grep -q transcript.sealed "$work/core.log" || die "aucun transcript scellé"
  # Encrypted at rest (ADR-0035): every transcript starts with the header of
  # the format and never holds the output in clear. The decrypted replay is
  # checked by the tests of the core (ssh_e2e).
  for cast in "$work/transcripts"/*.cast; do
    [ "$(head -c 8 "$cast")" = "OSTRECE1" ] || die "transcript non chiffré : $cast"
  done
  if grep -l 'ostena-e2e-42' "$work/transcripts"/*.cast > /dev/null 2>&1; then
    die "la sortie de la commande est en clair dans les transcripts"
  fi
  echo "transcripts scellés : $(grep -c transcript.sealed "$work/core.log")"
  # The journal of the web sessions (web-jsonl-v1): sealed, encrypted at
  # rest, and the secret of the account never in it nor in the logs.
  compgen -G "$work/transcripts/*.jsonl" > /dev/null || die "aucun journal web scellé"
  for journal in "$work/transcripts"/*.jsonl; do
    [ "$(head -c 8 "$journal")" = "OSTRECE1" ] || die "journal web non chiffré : $journal"
  done
  grep -q "^GET /ui" "$work/console.log" || die "la console n'a reçu aucune requête"
  if grep -rlF "$console_secret" "$work/core.log" "$work/agent.log" "$work/transcripts" > /dev/null; then
    die "le secret du compte web paraît dans un journal"
  fi
  rows=""
  for file in "$work"/results/latency-*.json; do
    [ -f "$file" ] || continue
    rows="$rows$(node -e 'const m = JSON.parse(require("fs").readFileSync(process.argv[1], "utf8"));
      console.log(`| ${m.browser} | ${m.samples} | ${m.p50_ms} ms | ${m.p99_ms} ms | ${m.max_ms} ms |`)' "$file")"$'\n'
  done
  if [ -n "$rows" ]; then
    table="| Navigateur | Frappes | p50 | p99 | max |"$'\n'"|---|---|---|---|---|"$'\n'"$rows"
    printf 'Latence frappe → écho dans le navigateur (cible locale) :\n%s' "$table"
    if [ -n "${GITHUB_STEP_SUMMARY:-}" ]; then
      printf '### Terminal SSH du portail : frappe → écho\n\n%s\n' "$table" >> "$GITHUB_STEP_SUMMARY"
    fi
  fi
fi
echo "portail de bout en bout : ok"
