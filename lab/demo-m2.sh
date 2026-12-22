#!/usr/bin/env bash
# Démonstration de bout en bout du jalon M2, dans le laboratoire
# (docs/plan-m2.md, ADR-0025, docs/exploitation/laboratoire.md).
#
# Sur l'hôte du laboratoire, une fois les machines prêtes (lab.yml) :
#   1. cérémonie de la racine et clés du core ;
#   2. PostgreSQL et core en mode production, sous deux comptes système
#      (service et migrations, ADR-0011), stockage WORM des enregistrements ;
#   3. agent Debian/Linux de l'hôte (groupe lab-ssh) : SSH natif et terminal
#      du portail vers un vrai sshd dans un espace de noms réseau ;
#   4. agent Windows installé par le MSI signé, sans intervention, sur la
#      passerelle gw2022 (Windows Server 2022, hors domaine) de la zone isolée : enrôlé
#      par jeton, il se connecte au core en dial-back (aucun flux entrant) ;
#   5. RDP sur cet agent : section [agent.rdp], royaume Kerberos du domaine,
#      secret du compte chiffré par DPAPI ; cible srv2022,
#      membres du domaine, certificats épinglés ;
#   6. inventaire et droits : alice (portail), bob (SSH natif) ;
#   7. SSH natif : `ostena login` (mot de passe et TOTP), puis
#      `ssh compte@ressource@bastion` ;
#   8. portail piloté par Playwright, filmé : terminal SSH, bureau RDP de
#      Windows Server 2022, rejeu de la session RDP enregistrée ;
#   9. enregistrements scellés, export de l'audit, `ostena audit verify`
#      hors ligne (code 0) ;
#  10. mesures (non bloquantes) dans results.md et measures.json.
#
# Le script s'arrête à la première étape non conforme et affiche les
# journaux (core, agents, agent Windows).
#
# Usage : lab/demo-m2.sh
#
# Variables :
#   LAB_JSON, LAB_WORK     point d'entrée et dossier du laboratoire (lab.yml)
#   OSTENA_SIGNED          dossier de l'artefact ostena-test-signed : binaire
#                          Linux `ostena` (avec le portail), MSI de l'agent,
#                          manifeste signé et clé publique de test
#   OSTENA_DEMO_DIR        dossier de travail (défaut : temporaire)
#   OSTENA_DEMO_OUT        résultats publiables : vidéo, captures, mesures,
#                          rapport de vérification (défaut : $OSTENA_DEMO_DIR/out) ;
#                          aucun secret (contrôlé à la fin)
#   OSTENA_DEMO_CHANNEL    canal Playwright (défaut : chrome si Google Chrome
#                          est installé, sinon Chromium de Playwright)
#   OSTENA_DEMO_DB_SOCKET, OSTENA_DEMO_DB_SUPERUSER  PostgreSQL 16 (défaut :
#                          /var/run/postgresql, postgres)
#
# Prérequis : root ou sudo, PostgreSQL 16, ip, sshd, ssh, jq, node et
# `npm ci` dans portal/e2e avec les navigateurs de Playwright.
#
# Codes de sortie : 0 démonstration réussie, 1 une étape a échoué.
set -euo pipefail

repo="$(cd "$(dirname "$0")/.." && pwd)"
lab="$repo/lab/providers/qemu-ci/lab.sh"
SUDO=""
[ "$(id -u)" -eq 0 ] || SUDO="sudo"
: "${LAB_JSON:?LAB_JSON (lab.yml)}"
: "${LAB_WORK:?LAB_WORK (lab.yml)}"
signed="$(cd "${OSTENA_SIGNED:?OSTENA_SIGNED : dossier de l\'artefact ostena-test-signed}" && pwd)"

step_no=0
step_title=""
t_start=$(date +%s)
step() {
  step_no=$((step_no + 1))
  step_title="$*"
  printf '\n\033[1m== %s. %s\033[0m (%s s)\n' "$step_no" "$*" "$(( $(date +%s) - t_start ))"
}
info() { printf '   %s\n' "$*"; }
ok() {
  printf '   \033[32mok\033[0m  %s\n' "$*"
  printf '| %s. %s | %s |\n' "$step_no" "$step_title" "$*" >> "$out/steps.md"
}
die() { printf '\n\033[31mÉCHEC\033[0m (étape %s, %s) %s\n' "$step_no" "$step_title" "$*" >&2; exit 1; }
# A measure: name, value, unit, objective (text), for results.md and
# measures.json.
measures=()
measure() {
  measures+=("$1|$2|$3|$4")
  info "mesure : $1 = $2 $3 (objectif : $4)"
}

work="${OSTENA_DEMO_DIR:-$(mktemp -d "${TMPDIR:-/tmp}/ostena-demo-m2.XXXXXX")}"
mkdir -p "$work"
chmod 700 "$work"
out="${OSTENA_DEMO_OUT:-$work/out}"
mkdir -p "$out"
: > "$out/steps.md"
ns="ostena-m2-$$"
db="ostena_demo_m2_$$"
pids=()
netns_made=""
db_made=""
accounts_made=()
core_dir=""
win_installed=""
db_socket="${OSTENA_DEMO_DB_SOCKET:-/var/run/postgresql}"
db_super="${OSTENA_DEMO_DB_SUPERUSER:-postgres}"
svc=ostena_m2
adm=ostena_m2_admin

as_user() {
  local account="$1"; shift
  if [ -z "$SUDO" ]; then runuser -u "$account" -- "$@"; else sudo -u "$account" -- "$@"; fi
}

# A PowerShell script on a machine of the lab (pull channel, lab.sh exec).
on_vm() {
  local vm="$1" script="$2"
  LAB_EXEC_TIMEOUT_S="${3:-600}" "$lab" exec "$vm" "$script"
}

win_logs() {
  cat > "$work/winlogs.ps1" <<'EOF'
$ErrorActionPreference = 'Continue'
foreach ($f in 'C:\ProgramData\Ostena\setup.log', 'C:\ProgramData\Ostena\state\agent.log') {
  if (Test-Path $f) { Write-Output "--- $f"; Get-Content $f -Tail 60 -Encoding UTF8 }
}
EOF
  on_vm gw2022 "$work/winlogs.ps1" 120 2>&1 || true
}

cleanup() {
  status=$?
  if [ "$status" -ne 0 ]; then
    for log in core agent; do
      if [ -f "$work/$log.log" ]; then
        printf '\n--- fin du journal %s ---\n' "$log" >&2
        tail -n 40 "$work/$log.log" >&2
      fi
    done
    if [ -n "$win_installed" ]; then
      printf '\n--- agent Windows (gw2022) ---\n' >&2
      win_logs >&2
    fi
  fi
  for pid in "${pids[@]}"; do kill "$pid" 2>/dev/null || true; done
  if [ -f "$work/target/sshd.pid" ]; then
    $SUDO kill "$(cat "$work/target/sshd.pid")" 2>/dev/null || true
  fi
  if [ -n "$netns_made" ]; then
    $SUDO ip link del ostena-m2a 2>/dev/null || true
    $SUDO ip netns del "$ns" 2>/dev/null || true
  fi
  [ -z "${core_dir:-}" ] || $SUDO pkill -f "^$core_dir/ostena " 2>/dev/null || true
  wait 2>/dev/null || true
  if [ -n "$db_made" ]; then
    as_user "$db_super" psql -h "$db_socket" -d postgres -q \
      -c "DROP DATABASE IF EXISTS \"$db\" WITH (FORCE)" 2>/dev/null || true
  fi
  for account in "${accounts_made[@]}"; do
    $SUDO userdel "$account" 2>/dev/null || true
  done
  [ -z "${core_dir:-}" ] || $SUDO chattr -R -i -a "$core_dir/transcripts" 2>/dev/null || true
  [ -z "${core_dir:-}" ] || $SUDO rm -rf "$core_dir"
  if [ -z "${OSTENA_DEMO_DIR:-}" ]; then rm -rf "$work"; fi
}
trap cleanup EXIT

wait_log() {
  local log="$1" needle="$2" seconds="${3:-30}" i
  for i in $(seq 1 $((seconds * 10))); do
    grep -q -- "$needle" "$log" 2>/dev/null && return 0
    sleep 0.1
  done
  die "« $needle » attendu dans $(basename "$log") (${seconds} s)"
}

# --- Outils et laboratoire ----------------------------------------------
for tool in ssh ssh-keygen psql jq node ip python3; do
  command -v "$tool" > /dev/null || die "outil absent : $tool"
done
sshd_bin="$(command -v sshd || echo /usr/sbin/sshd)"
[ -d "$repo/portal/e2e/node_modules/@playwright/test" ] || die "npm ci absent dans portal/e2e"
bin="$signed/ostena"
chmod +x "$bin"
ostena() { "$bin" "$@"; }
"$bin" core portal-manifest > /dev/null || die "ce binaire n'embarque pas le portail"
totp() { node "$repo/portal/e2e/tests/totp.mjs" "$@"; }
lab_get() { jq -r "$@" "$LAB_JSON"; }

host_dmz=$(lab_get '.host.addresses.dmz')
realm=$(lab_get '.domain.realm')
dc=$(lab_get '.domain.dc')
dc_fqdn=$(lab_get --arg m "$dc" '.machines[$m].fqdn')
dc_ip=$(lab_get '.domain.dc_ip')
rdp_account=$(lab_get '.accounts.domain[] | select(.user | endswith("\\ostena-admin")) | .user')
rdp_password=$(lab_get '.accounts.domain[] | select(.user | endswith("\\ostena-admin")) | .password')
rdp_targets=(srv2022)
tunnel_port=8443
enroll_port=8444
login_port=8445
web_port=8446
ssh_port=2222
origin="https://localhost:$web_port"

echo "Ostena, démonstration M2 : $("$bin" --version)"
echo "Laboratoire : domaine $(lab_get '.domain.fqdn'), passerelle gw2022 (zone isolée), cibles ${rdp_targets[*]}"

# --- 1. PKI ----------------------------------------------------------------
step "Signature des livrables, cérémonie de la racine et clés du core"
ostena release verify "$signed/ostena-release.manifest" --key "$signed/release-test.pub" > /dev/null \
  || die "manifeste signé invalide"
msi=$(find "$signed" -maxdepth 1 -name 'ostena-agent-*-x64.msi' | head -1)
[ -n "$msi" ] || die "MSI absent de $signed"
mkdir -p "$work/ceremony" "$work/credentials" "$work/agent"
chmod 700 "$work/credentials"
(
  cd "$work/ceremony"
  ostena ca root init --name "Ostena demo M2" --out media1 --out media2 > root-init.txt
  grep 'Dépositaire' root-init.txt | head -n 2 | sed 's/.*: //' > shares.txt
  echo >> shares.txt
  ostena ca key new --key-out "$work/credentials/server.key" --public-out server.pub > /dev/null
  # The portal (localhost), the agents (address of the host in the zone).
  ostena ca server sign --root media1 --public-key server.pub --name localhost --name 127.0.0.1 \
    --name "$host_dmz" --name "$(lab_get '.host.fqdn')" --out "$work/server.pem" < shares.txt > /dev/null 2>&1
  ostena ca key new --key-out "$work/credentials/issuing.key" --public-out issuing.pub > /dev/null
  ostena ca issuing sign --root media1 --public-key issuing.pub --name "Ostena demo M2 issuing" \
    --out "$work/issuing.pem" < shares.txt > /dev/null 2>&1
  cp media1/root.pem "$work/root.pem"
)
for key in grant audit user_ca host_ca; do
  ostena ca key new --key-out "$work/credentials/$key.key" --public-out "$work/$key.pub" > /dev/null
done
ostena ca key new-mac --out "$work/credentials/mac.key" > /dev/null
ostena ca key new-mac --out "$work/credentials/totp.key" > /dev/null
ostena ca key new-mac --out "$work/credentials/recording.key" > /dev/null
root_fp=$(python3 -c 'import base64,hashlib,re,sys
pem = open(sys.argv[1]).read()
der = base64.b64decode(re.search(r"-----BEGIN CERTIFICATE-----(.*?)-----END CERTIFICATE-----", pem, re.S).group(1))
print(hashlib.sha256(der).hexdigest())' "$work/root.pem")
cp "$work/audit.pub" "$out/audit.pub"
ok "manifeste vérifié ; racine $root_fp (2 parts sur 3) ; certificat du core pour localhost et $host_dmz"

# --- 2. Core -----------------------------------------------------------------
step "PostgreSQL et core en mode production (comptes service et migrations distincts)"
for account in "$svc" "$adm"; do
  if ! id "$account" > /dev/null 2>&1; then
    $SUDO useradd --system --no-create-home --shell /usr/sbin/nologin "$account"
    accounts_made+=("$account")
  fi
done
core_dir="$($SUDO mktemp -d "/tmp/ostena-m2-core.XXXXXX")"
$SUDO chmod 711 "$core_dir"
$SUDO install -m 0755 "$bin" "$core_dir/ostena"
cbin="$core_dir/ostena"
$SUDO install -m 0644 "$work/root.pem" "$work/server.pem" "$work/issuing.pem" "$core_dir/"
$SUDO install -d -o "$svc" -m 0700 "$core_dir/credentials" "$core_dir/transcripts"
$SUDO install -d -o "$svc" -m 0755 "$core_dir/exports"
$SUDO install -o "$svc" -m 0600 "$work"/credentials/*.key "$core_dir/credentials/"
$SUDO tee "$core_dir/core.toml" > /dev/null <<EOF
mode = "production"

[core]
tunnel_listen = "$host_dmz:$tunnel_port"
enrollment_listen = "$host_dmz:$enroll_port"
tls_root_ca = "$core_dir/root.pem"
tls_certificate = "$core_dir/server.pem"
tls_private_key = { credential = "server.key" }
issuing_certificate = "$core_dir/issuing.pem"
issuing_private_key = { credential = "issuing.key" }
grant_signing_key = { credential = "grant.key" }

[core.ssh]
user_ca_key = { credential = "user_ca.key" }
host_ca_key = { credential = "host_ca.key" }
command_mac_key = { credential = "mac.key" }
recording_key = { credential = "recording.key" }
transcripts_dir = "$core_dir/transcripts"

[core.login]
listen = "127.0.0.1:$login_port"
totp_key = { credential = "totp.key" }
ssh_hosts = ["bastion.demo"]
ssh_port = $ssh_port

[core.web]
listen = "127.0.0.1:$web_port"
origin = "$origin"

[core.audit]
signing_key = { credential = "audit.key" }
head_interval_secs = 1
heartbeat_secs = 60

[core.retention]   # durées de conservation (ADR-0033), obligatoires en production
recordings_days = 180
audit_days = 365
sessions_days = 365
accounts_days = 365

[core.database]
socket_dir = "$db_socket"
name = "$db"
user = "$svc"
migration_user = "$adm"
EOF
$SUDO chmod 0644 "$core_dir/core.toml"
core() {
  as_user "$svc" env CREDENTIALS_DIRECTORY="$core_dir/credentials" \
    "$cbin" core "$@" --config "$core_dir/core.toml"
}
as_user "$db_super" "$cbin" core db init --superuser "$db_super" --config "$core_dir/core.toml" > /dev/null
db_made=1
as_user "$adm" "$cbin" core migrate --config "$core_dir/core.toml" > /dev/null
$SUDO setpriv --reuid "$svc" --regid "$svc" --init-groups \
  --inh-caps=+linux_immutable --ambient-caps=+linux_immutable -- \
  env CREDENTIALS_DIRECTORY="$core_dir/credentials" \
  "$cbin" core run --config "$core_dir/core.toml" > "$work/core.log" 2>&1 &
pids+=($!)
wait_log "$work/core.log" web.listener_started
grep -q core.database_role_weak "$work/core.log" && die "séparation des rôles affaiblie"
ok "core en production : tunnel $host_dmz:$tunnel_port, portail $origin, enregistrements WORM"

# --- 3. Agent Linux et cible SSH ---------------------------------------------
step "Agent Linux de l'hôte (SSH natif et terminal du portail) et cible SSH"
ssh_group="$(cat /proc/sys/kernel/random/uuid)"
core group add lab-ssh --id "$ssh_group" --host-name bastion.demo > /dev/null
core agent token --group "$ssh_group" --out - > "$work/token-ssh"
chmod 600 "$work/token-ssh"
wait_log "$work/core.log" enroll.listener_opened
target_host=10.78.0.2
target_port=2022
agent_addr=10.78.0.1
target_user="$(id -un)"
cp "$work/root.pem" "$work/agent/root.pem"
cat > "$work/agent/ostena.toml" <<EOF
mode = "production"

[agent]
gateway_group = "$ssh_group"
core_address = "$host_dmz:$tunnel_port"
tls_certificate = "$work/agent/agent.crt"
tls_private_key = "$work/agent/agent.key"
tls_core_ca = "$work/agent/root.pem"
replay_journal = "$work/agent/replay.journal"
shutdown_grace_secs = 2
control_endpoint = "$work/agent/run/agent.sock"

[[agent.scope.allow]]
networks = ["10.78.0.0/24"]
ports = ["$target_port"]

[agent.ssh]
listen = ["127.0.0.1:$ssh_port"]
EOF
ostena agent enroll --timeout 10 --config "$work/agent/ostena.toml" --token-file "$work/token-ssh" > /dev/null
"$bin" agent run --config "$work/agent/ostena.toml" > "$work/agent.log" 2>&1 &
pids+=($!)
wait_log "$work/agent.log" agent.core_connected
$SUDO ip netns add "$ns"
netns_made=1
$SUDO ip link add ostena-m2a type veth peer name ostena-m2b
$SUDO ip link set ostena-m2b netns "$ns"
$SUDO ip addr add "$agent_addr/24" dev ostena-m2a
$SUDO ip link set ostena-m2a up
$SUDO ip netns exec "$ns" ip addr add "$target_host/24" dev ostena-m2b
$SUDO ip netns exec "$ns" ip link set ostena-m2b up
$SUDO ip netns exec "$ns" ip link set lo up
mkdir -p "$work/target"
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
[ "$target_user" != root ] || mkdir -p /run/sshd
$SUDO ip netns exec "$ns" ${SUDO:+sudo -u "$target_user"} "$sshd_bin" \
  -f "$work/target/sshd_config" -E "$work/target/sshd.log"
for _ in $(seq 1 50); do [ -f "$work/target/sshd.pid" ] && break; sleep 0.1; done
[ -f "$work/target/sshd.pid" ] || die "sshd de la cible n'a pas démarré"
wait_log "$work/agent.log" agent.ssh_identity_ready
# Commands and a terminal (pty) for the agent's key.
"$bin" agent ssh-key --config "$work/agent/ostena.toml" --from "$agent_addr" --pty --line \
  > "$work/target/authorized_keys"
ok "agent Linux connecté au core ; cible $target_user@$target_host:$target_port (netns)"

# --- 4. Agent Windows : MSI dans la zone isolée --------------------------------
step "Agent Windows : MSI silencieux sur gw2022 (Windows Server 2022, zone isolée), enrôlement, dial-back"
win_group="$(cat /proc/sys/kernel/random/uuid)"
core group add lab-win --id "$win_group" > /dev/null
core agent token --group "$win_group" --out - > "$work/token-win"
chmod 600 "$work/token-win"
files="$LAB_WORK/state/files"
mkdir -p "$files"
install -m 0644 "$msi" "$files/demo-agent.msi"
install -m 0644 "$work/root.pem" "$files/demo-root.pem"
# The token is a secret: served once, removed after the installation.
install -m 0644 "$work/token-win" "$files/demo-token.txt"
cat > "$work/msi.ps1" <<EOF
\$ErrorActionPreference = 'Stop'
\$ProgressPreference = 'SilentlyContinue'
\$base = 'http://$host_dmz:$(lab_get '.host.control_port')/files'
\$dir = Join-Path \$env:TEMP 'ostena-demo'
New-Item -ItemType Directory -Force \$dir | Out-Null
foreach (\$f in 'demo-agent.msi', 'demo-root.pem', 'demo-token.txt') {
  Invoke-WebRequest -UseBasicParsing -Uri "\$base/\$f" -OutFile (Join-Path \$dir \$f)
}
Write-Output "Windows : \$((Get-CimInstance Win32_OperatingSystem).Caption) \$([Environment]::OSVersion.Version)"
\$t0 = Get-Date
\$p = Start-Process -FilePath msiexec.exe -PassThru -ArgumentList @(
  '/i', (Join-Path \$dir 'demo-agent.msi'), '/qn', '/l*v', (Join-Path \$dir 'msi.log'),
  'COREADDRESS=$host_dmz:$tunnel_port', 'GATEWAYGROUP=$win_group',
  "ROOTCAFILE=\$(Join-Path \$dir 'demo-root.pem')", 'ROOTFINGERPRINT=$root_fp',
  "ENROLLTOKENFILE=\$(Join-Path \$dir 'demo-token.txt')")
\$null = \$p.Handle
if (-not \$p.WaitForExit(600000)) { \$p.Kill(); Write-Output 'msiexec : plus de 10 min'; exit 1 }
Remove-Item (Join-Path \$dir 'demo-token.txt') -Force
Write-Output "msiexec : code \$(\$p.ExitCode) en \$([int]((Get-Date) - \$t0).TotalSeconds) s"
if (\$p.ExitCode -ne 0) { exit \$p.ExitCode }
\$s = Get-Service OstenaAgent
Write-Output "service OstenaAgent : \$(\$s.Status), démarrage \$(\$s.StartType)"
\$listen = Get-NetTCPConnection -State Listen -ErrorAction SilentlyContinue |
  Where-Object { (Get-Process -Id \$_.OwningProcess -ErrorAction SilentlyContinue).Name -eq 'ostena' }
if (\$listen) { Write-Output "port en écoute de l'agent : \$(\$listen.LocalPort)"; exit 1 }
Write-Output "aucun port en écoute (dial-back)"
EOF
win_installed=1
t0=$(date +%s%N)
on_vm gw2022 "$work/msi.ps1" 900 | sed 's/^/      /' || die "installation du MSI"
rm -f "$files/demo-token.txt"
# The agent opens the tunnel itself: nothing enters the isolated zone.
for i in $(seq 1 120); do
  grep 'tunnel.agent_connected' "$work/core.log" | grep -q "$win_group" && break
  sleep 1
done
grep 'tunnel.agent_connected' "$work/core.log" | grep -q "$win_group" \
  || die "l'agent Windows ne s'est pas connecté au core en 120 s"
msi_ms=$(( ($(date +%s%N) - t0) / 1000000 ))
measure "installation MSI → agent Windows connecté (dial-back)" "$msi_ms" ms "—"
ok "MSI installé sans intervention, agent enrôlé et connecté en dial-back (groupe lab-win, ${msi_ms} ms)"

# --- 5. RDP sur l'agent Windows ------------------------------------------------
step "Agent Windows : RDP (Kerberos $realm, secret du compte chiffré par DPAPI)"
policy_win="$work/policy-win.toml"
{
  printf '[[allow]]\nlabel = "cibles RDP du domaine"\nnetworks = ['
  sep=""
  for t in "${rdp_targets[@]}"; do printf '%s"%s/32"' "$sep" "$(lab_get --arg m "$t" '.machines[$m].ip')"; sep=", "; done
  printf ']\nports = ["3389", "445"]\n\n[[allow]]\nlabel = "KDC du domaine"\nnetworks = ["%s/32"]\nports = ["88"]\n' "$dc_ip"
} > "$policy_win"
$SUDO install -m 0644 "$policy_win" "$core_dir/policy-win.toml"
core group policy lab-win "$core_dir/policy-win.toml" > /dev/null
cat > "$work/rdp.ps1" <<EOF
\$ErrorActionPreference = 'Stop'
try { [Console]::OutputEncoding = [Text.Encoding]::UTF8 } catch { }
\$exe = Join-Path \$env:ProgramFiles 'Ostena\ostena.exe'
\$config = 'C:\ProgramData\Ostena\ostena.toml'
Stop-Service OstenaAgent
Add-Content -Path \$config -Encoding UTF8 -Value @'

# Démonstration M2 (lab/demo-m2.sh) : plafond local du périmètre et RDP.
[[agent.scope.allow]]
networks = ["$(lab_get '.segments.lab.cidr')"]
ports = ["3389", "445", "88"]

[agent.rdp]
accounts_dir = 'C:\ProgramData\Ostena\rdp-accounts'

[[agent.rdp.kerberos]]
realm = "$realm"
kdcs = ["$dc_fqdn:88"]
'@
# Native commands write to stderr: their exit codes are checked instead.
\$ErrorActionPreference = 'Continue'
# The directory of the secrets: SYSTEM and the administrators, the
# service reads (rdp-secret set does not create it).
\$accounts = 'C:\ProgramData\Ostena\rdp-accounts'
New-Item -ItemType Directory -Force \$accounts | Out-Null
& icacls.exe \$accounts /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' 'NT SERVICE\OstenaAgent:(OI)(CI)RX' | Out-Null
if (\$LASTEXITCODE -ne 0) { Write-Output "icacls : code \$LASTEXITCODE"; exit 1 }
'$rdp_password' | & \$exe agent rdp-secret set --account '$rdp_account' --stdin --config \$config
if (\$LASTEXITCODE -ne 0) { exit \$LASTEXITCODE }
Start-Service OstenaAgent
for (\$i = 0; \$i -lt 90; \$i++) {
  \$status = & \$exe agent status --config \$config 2>&1 | Out-String
  if (\$status -match 'Core : connecté' -and \$status -match 'Politique du core : version') { break }
  Start-Sleep -Seconds 1
}
Write-Output \$status
if (\$status -notmatch 'Core : connecté') { exit 1 }
Select-String -Path 'C:\ProgramData\Ostena\state\agent.log' -Pattern 'agent.rdp_started' | Select-Object -Last 1 | ForEach-Object { \$_.Line }
EOF
on_vm gw2022 "$work/rdp.ps1" 300 | sed 's/^/      /' || die "configuration RDP de l'agent Windows"
rm -f "$work/rdp.ps1"
ok "agent Windows en production avec [agent.rdp], reconnecté ; politique : cibles 3389 et 445, KDC 88"

# Profiles of the account on the targets, as on targets their
# administrators already used (the first logon creates it, slowly).
for t in "${rdp_targets[@]}"; do
  bash "$repo/lab/rdp-profile.sh" "$t" "$rdp_account" "$rdp_password" | sed 's/^/      /' \
    || die "profil de $rdp_account sur $t"
done

# --- 6. Inventaire et droits ---------------------------------------------------
step "Inventaire et droits : alice (portail), bob (SSH natif)"
printf '[[allow]]\nnetworks = ["10.78.0.0/24"]\nports = ["%s"]\n' "$target_port" \
  | $SUDO tee "$core_dir/policy-ssh.toml" > /dev/null
core group policy lab-ssh "$core_dir/policy-ssh.toml" > /dev/null
wait_log "$work/agent.log" agent.policy_applied
$SUDO install -m 0644 "$work/target/ssh_host_ecdsa_key.pub" "$core_dir/target_host.pub"
core resource add srv-linux --host "$target_host" --port "$target_port" --group lab-ssh \
  --host-key "$core_dir/target_host.pub" > /dev/null
core account add --resource srv-linux "$target_user" > /dev/null
rdp_env=""
for t in "${rdp_targets[@]}"; do
  fqdn=$(lab_get --arg m "$t" '.machines[$m].fqdn')
  sha=$(lab_get --arg m "$t" '.machines[$m].rdp.certificate.sha256')
  core resource add "$t" --host "$fqdn" --group lab-win --rdp-port 3389 --rdp-name "$fqdn" \
    --rdp-certificate-sha256 "$sha" > /dev/null
  core account add --resource "$t" "$rdp_account" > /dev/null
  info "$t : $fqdn, certificat épinglé $sha, $(lab_get --arg m "$t" '.machines[$m].os')"
  rdp_env="$rdp_env $t=$rdp_account"
done
for u in alice bob; do
  core user add "$u" --display-name "Démonstration $u" > /dev/null
  password="$u : mot de passe de démonstration $RANDOM$RANDOM"
  printf '%s\n' "$password" | core user set-password "$u" --stdin > /dev/null
  secret="$(core user totp-enroll "$u" | sed -n 's/^ *clé : //p')"
  [ -n "$secret" ] || die "secret TOTP non affiché pour $u"
  totp "$secret" | core user totp-enroll "$u" --confirm --stdin > /dev/null
  printf '{"name":"%s","password":"%s","secret":"%s"}\n' "$u" "$password" "$secret" > "$work/$u.json"
  chmod 600 "$work/$u.json"
  core right grant --user "$u" --resource srv-linux --account "$target_user" --days 1 \
    --max-session-mins 30 > /dev/null
done
for t in "${rdp_targets[@]}"; do
  core rule create --user alice --account "$rdp_account@$t" --protocol rdp --days 1 \
    --max-session-mins 30 > /dev/null
done
ok "srv-linux (SSH), ${rdp_targets[*]} (RDP, $rdp_account) ; alice : SSH et RDP ; bob : SSH"

# --- 7. SSH natif -----------------------------------------------------------------
step "SSH natif : ostena login (mot de passe et TOTP), puis ssh $target_user@srv-linux@bastion.demo"
bob_password=$(jq -r .password "$work/bob.json")
bob_secret=$(jq -r .secret "$work/bob.json")
printf '%s\n%s\n' "$bob_password" "$(totp "$bob_secret" 1)" \
  | ostena login --core "127.0.0.1:$login_port" --root "$work/root.pem" --user bob \
      --dir "$work/bob" --stdin > /dev/null
wait_log "$work/core.log" login.succeeded
sed "s/^@cert-authority [^ ]* /@cert-authority bastion.demo /" "$work/bob/known_hosts" > "$work/known_hosts.demo"
cat > "$work/ssh_config" <<EOF
Host bastion.demo
    HostName 127.0.0.1
    HostKeyAlias bastion.demo
    UserKnownHostsFile $work/known_hosts.demo
    BatchMode yes
Include "$work/bob/ssh_config"
EOF
start=$(date +%s%N)
output="$(ssh -F "$work/ssh_config" "$target_user@srv-linux@bastion.demo" \
  'echo ostena-demo-m2-native; uname -n')" || die "session SSH native refusée"
native_ms=$(( ($(date +%s%N) - start) / 1000000 ))
printf '%s\n' "$output" | sed 's/^/      /'
printf '%s\n' "$output" | grep -q '^ostena-demo-m2-native$' || die "sortie inattendue"
wait_log "$work/core.log" access.ssh_granted
measure "SSH natif : connexion, session et commande" "$native_ms" ms "< 5 000 ms (établissement)"
ok "session SSH native par l'agent, ${native_ms} ms"

# --- 8. Portail ---------------------------------------------------------------------
step "Portail (Playwright, vidéo) : terminal SSH, bureaux RDP ${rdp_targets[*]}, rejeu"
channel="${OSTENA_DEMO_CHANNEL-}"
if [ -z "${OSTENA_DEMO_CHANNEL+x}" ] && command -v google-chrome > /dev/null; then channel=chrome; fi
info "navigateur : ${channel:-chromium de Playwright}"
pw=0
(
  cd "$repo/portal/e2e"
  env OSTENA_DEMO_ORIGIN="$origin" OSTENA_DEMO_USER="$work/alice.json" \
    OSTENA_DEMO_SSH="srv-linux $target_user" OSTENA_DEMO_RDP="${rdp_env# }" \
    OSTENA_DEMO_OUTPUT="$out" OSTENA_DEMO_CHANNEL="$channel" \
    npx --no-install playwright test --config demo.config.ts demo-m2
) || pw=$?
video=$(find "$out/playwright" -name '*.webm' 2>/dev/null | head -1)
[ -z "$video" ] || cp "$video" "$out/demo-m2.webm"
[ "$pw" -eq 0 ] || die "parcours du portail : playwright code $pw (vidéo : ${video:-absente})"
for t in "${rdp_targets[@]}"; do
  for k in open first_image; do
    v=$(jq -r --arg k "rdp_${t}_${k}_ms" '.[$k] // empty' "$out/portal-measures.json")
    [ -z "$v" ] || measure "RDP navigateur $t : clic → $([ $k = open ] && echo 'session ouverte' || echo 'première image')" "$v" ms "< 5 000 ms (établissement)"
  done
done
for t in "${rdp_targets[@]}"; do
  n=$(jq -r --arg k "rdp_${t}_key_to_image_samples" '.[$k] // empty' "$out/portal-measures.json")
  [ -z "$n" ] || for p in p50 p99; do
    measure "RDP navigateur $t : frappe → image suivante, $p ($n échantillons, aller-retour complet jusqu'à la cible)" \
      "$(jq -r --arg k "rdp_${t}_key_to_image_${p}_ms" '.[$k]' "$out/portal-measures.json")" ms "≤ 10 ms ajoutés (navigateur) : non isolés ici"
  done
done
for k in ssh_web_open_ms recording_sealed_after_close_ms; do
  v=$(jq -r --arg k "$k" '.[$k] // empty' "$out/portal-measures.json")
  [ -z "$v" ] || measure "portail : $k" "$v" ms "$([ $k = ssh_web_open_ms ] && echo '< 5 000 ms' || echo '—')"
done
ok "terminal SSH, bureaux RDP et rejeu dans le navigateur (vidéo demo-m2.webm)"

# --- 9. Audit ---------------------------------------------------------------------------
step "Enregistrements scellés, export de l'audit et vérification hors ligne"
for event in access.ssh_granted access.web_granted transcript.sealed recording.viewed; do
  grep -q "$event" "$work/core.log" || die "événement $event absent du journal du core"
done
# The end of an RDP recording is logged by the agent that recorded it.
cat > "$work/recording-ended.ps1" <<'EOF'
Select-String -Path 'C:\ProgramData\Ostena\state\agent.log' -Pattern '"rdp.recording_ended"' | ForEach-Object { $_.Line }
EOF
on_vm gw2022 "$work/recording-ended.ps1" 120 > "$work/rdp-recording-ended.log" 2>&1 || true
ended=$(grep -c '^{.*"rdp.recording_ended"' "$work/rdp-recording-ended.log" || true)
[ "$ended" -ge "${#rdp_targets[@]}" ] \
  || die "rdp.recording_ended : $ended dans le journal de l'agent Windows, ${#rdp_targets[@]} attendus"
mkv=$($SUDO find "$core_dir/transcripts" -name '*.mkv' | wc -l)
cast=$($SUDO find "$core_dir/transcripts" -name '*.cast' | wc -l)
[ "$mkv" -ge "${#rdp_targets[@]}" ] || die "$mkv enregistrement(s) RDP, ${#rdp_targets[@]} attendus"
core audit head > "$work/head-kept.txt"
fetch_transcripts() {
  mkdir -p "$1"
  $SUDO cp -r "$core_dir/transcripts/." "$1"
  $SUDO chown -R "$(id -u):$(id -g)" "$1"
}
code=1
for attempt in $(seq 1 20); do
  export_file="$work/audit-$attempt.ostaud"
  core audit export --out "$core_dir/exports/audit-$attempt.ostaud" > /dev/null
  $SUDO cat "$core_dir/exports/audit-$attempt.ostaud" > "$export_file"
  fetch_transcripts "$work/transcripts-$attempt"
  code=0
  ostena audit verify "$export_file" --key "$work/audit.pub" --head "$work/head-kept.txt" \
    --transcripts "$work/transcripts-$attempt" > "$out/audit-verify.txt" 2>&1 || code=$?
  [ "$code" -eq 0 ] && break
  sleep 0.5
done
sed 's/^/      /' "$out/audit-verify.txt"
[ "$code" -eq 0 ] || die "ostena audit verify : code $code"
ok "$cast transcript(s) SSH et $mkv enregistrement(s) RDP scellés ; chaîne et fichiers intacts (code 0)"

# --- 10. Mesures ----------------------------------------------------------------------------
step "Mesures (non bloquantes)"
cat > "$work/web-ended.ps1" <<'EOF'
Select-String -Path 'C:\ProgramData\Ostena\state\agent.log' -Pattern '"rdp.web_ended"' | ForEach-Object { $_.Line }
EOF
on_vm gw2022 "$work/web-ended.ps1" 120 > "$work/rdp-web-ended.log" 2>&1 || true
while IFS= read -r line; do
  v=$(printf '%s' "$line" | jq -r '[.fields // . | to_entries[] | select(.key | test("p99")) | .value][0] // empty' 2>/dev/null || true)
  [ -z "$v" ] || measure "RDP : latence de relais de l'agent Windows, p99 (rdp.web_ended)" "$v" "—" "≤ 5 ms (RDP passthrough)"
done < <(grep '^{' "$work/rdp-web-ended.log" || true)
cp "$work/rdp-web-ended.log" "$out/rdp-web-ended.jsonl"
# How long the target took at most to draw after an input: a slow
# keystroke of the portal is the target's if both agree (docs/bancs.md).
sed 's/rdp\.web_ended/rdp.session_ended/' "$work/web-ended.ps1" > "$work/session-ended.ps1"
on_vm gw2022 "$work/session-ended.ps1" 120 > "$out/rdp-session-ended.jsonl" 2>&1 || true
while IFS= read -r line; do
  v=$(printf '%s' "$line" | jq -r '(.fields // .).target_answer_max_ms // empty' 2>/dev/null || true)
  [ -z "$v" ] || measure "RDP : plus longue attente de la cible après une entrée (rdp.session_ended)" "$v" ms "— (la cible, pas le bastion)"
  v=$(printf '%s' "$line" | jq -r '(.fields // .).target_answers_slow // empty' 2>/dev/null || true)
  [ -z "$v" ] || measure "RDP : attentes de la cible de plus d'une seconde (rdp.session_ended)" "$v" "—" "— (la cible, pas le bastion)"
done < <(grep '^{' "$out/rdp-session-ended.jsonl" || true)
for t in "${rdp_targets[@]}"; do
  v=$(jq -r --arg k "rdp_${t}_key_to_image_slow" '.[$k] // empty' "$out/portal-measures.json")
  [ -z "$v" ] || measure "RDP navigateur $t : frappes de plus d'une seconde" "$v" "—" "— (docs/bancs.md)"
  v=$(jq -r --arg k "rdp_${t}_settled_key_to_image_slow" '.[$k] // empty' "$out/portal-measures.json")
  [ -z "$v" ] || measure "RDP navigateur $t, session ouverte depuis 30 s : frappes de plus d'une seconde" "$v" "—" "— (docs/bancs.md)"
done
{
  echo "## Démonstration M2 (lab/demo-m2.sh)"
  echo
  echo "Binaire : \`$("$bin" --version)\`. Agent Windows : MSI \`$(basename "$msi")\` sur gw2022 (Windows Server 2022, zone isolée)."
  echo
  echo "| Étape | Résultat |"
  echo "|---|---|"
  sed 's/`//g' "$out/steps.md"
  echo
  echo "### Mesures (non bloquantes)"
  echo
  echo "| Mesure | Valeur | Unité | Objectif |"
  echo "|---|---|---|---|"
  for m in "${measures[@]}"; do IFS='|' read -r a b c d <<< "$m"; echo "| $a | $b | $c | $d |"; done
} > "$out/results.md"
python3 - "$out/measures.json" "${measures[@]}" <<'EOF'
import json, sys
rows = [m.split("|", 3) for m in sys.argv[2:]]
json.dump([{"name": a, "value": b, "unit": c, "objective": d} for a, b, c, d in rows],
          open(sys.argv[1], "w"), ensure_ascii=False, indent=2)
EOF
ok "results.md, measures.json"

# Nothing published may hold a secret of the run.
for value in "$rdp_password" "$(jq -r .password "$work/alice.json")" "$bob_password" \
  "$(jq -r .secret "$work/alice.json")" "$bob_secret" $(jq -r '.accounts | .. | .password? // empty' "$LAB_JSON"); do
  if grep -rqF -- "$value" "$out"; then die "un secret de l'exécution apparaît dans $out"; fi
done

[ -z "${GITHUB_STEP_SUMMARY:-}" ] || cat "$out/results.md" >> "$GITHUB_STEP_SUMMARY"
printf '\n\033[1mDémonstration M2 réussie\033[0m en %s s. Résultats : %s\n' "$(( $(date +%s) - t_start ))" "$out"
