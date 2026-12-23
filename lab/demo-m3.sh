#!/usr/bin/env bash
# Démonstration de bout en bout du jalon M3 (docs/plan-m3.md, « Objectif » ;
# preuves : docs/demo-m3.md), dans le laboratoire (ADR-0025).
#
#   1. nœud tout-en-un installé hors ligne par les blocs de
#      docs/guide-installation.md, chronométré (tests/packaging/all-in-one.sh) ;
#   2. compléments du nœud : domaine des applications web, autorité d'écoute,
#      éditeur des fichiers .rdp, SIEM (certificats signés à la cérémonie) ;
#   3. hyperviseur (QEMU) : console VNC en VeNCrypt et, dessus, un pare-feu
#      OPNsense dont la console web est l'équipement réseau ;
#   4. agent Windows sur la passerelle gw2022 : MSI, RDP, porte directe et
#      RD Gateway ;
#   5. inventaire, droits, fenêtre horaire fermée, comptes (alice demande,
#      carole approuve) ;
#   6. bureau Windows Server 2022 dans le portail, puis son rejeu ;
#   7. RDP natif avec un client libre (FreeRDP) : mot de passe unique,
#      fichier .rdp direct, fichier .rdp par la RD Gateway ;
#   8. console VNC de l'hyperviseur et console web du pare-feu ;
#   9. demande hors fenêtre, approbation par un second compte, session
#      ouverte puis coupée à la fin de la plage (15 min, le minimum) ;
#  10. SIEM : copie complète et intègre (lab/siem-check.sh --activity --tamper) ;
#  11. enregistrements scellés et audit vérifiés hors ligne.
#
# L'installation (1 à 5) s'arrête au premier échec. Les parcours (6 à 11)
# sont joués tous, puis le script échoue si l'un d'eux a échoué.
#
# Usage : lab/demo-m3.sh
#
# Variables :
#   OSTENA_BUNDLE          bundle hors ligne (ostena-bundle-…-debian12-amd64.tar)
#   OSTENA_SIGNED          dossier de l'artefact ostena-test-signed
#   OSTENA_SIEM_COLLECTOR  binaire statique siem_collector (tests seulement)
#   LAB_JSON, LAB_WORK     laboratoire Windows (lab.yml)
#   OSTENA_DEMO_WINDOWS    0 : sans laboratoire Windows (préparation locale) :
#                          les étapes 4, 6 et 7 sont sautées, et dites non jouées
#   OSTENA_DEMO_FIREWALL   image du pare-feu (opnsense…nano….img), ou
#                          « console » : la console de tests/portal/console.py
#   OSTENA_DEMO_DIR, OSTENA_DEMO_OUT   travail et résultats publiables
#   OSTENA_DEMO_CHANNEL    canal Playwright (défaut : chrome s'il est installé)
#   OSTENA_DEMO_APPROVAL   0 : saute l'étape 9 (plus de 15 minutes)
#
# Prérequis : Docker, root ou sudo, qemu-system-x86, openssl, jq, python3,
# node et `npm ci` dans portal/e2e, tesseract-ocr, imagemagick ; avec
# Windows : freerdp3-x11, xvfb, xdotool, xclip.
#
# Codes de sortie : 0 démonstration réussie, 1 une étape a échoué.
set -euo pipefail

repo="$(cd "$(dirname "$0")/.." && pwd)"
lab="$repo/lab/providers/qemu-ci/lab.sh"
SUDO=""
[ "$(id -u)" -eq 0 ] || SUDO="sudo"
bundle="$(realpath "${OSTENA_BUNDLE:?OSTENA_BUNDLE : bundle hors ligne}")"
signed="$(cd "${OSTENA_SIGNED:?OSTENA_SIGNED : dossier de l\'artefact ostena-test-signed}" && pwd)"
collector="$(realpath "${OSTENA_SIEM_COLLECTOR:?OSTENA_SIEM_COLLECTOR : binaire siem_collector}")"
firewall="${OSTENA_DEMO_FIREWALL:?OSTENA_DEMO_FIREWALL : image du pare-feu, ou « console »}"
windows="${OSTENA_DEMO_WINDOWS:-1}"
approval="${OSTENA_DEMO_APPROVAL:-1}"
if [ "$windows" = 1 ]; then : "${LAB_JSON:?LAB_JSON (lab.yml)}" "${LAB_WORK:?LAB_WORK (lab.yml)}"; fi

work="${OSTENA_DEMO_DIR:-$(mktemp -d "${TMPDIR:-/tmp}/ostena-demo-m3.XXXXXX")}"
mkdir -p "$work"
chmod 700 "$work"
out="${OSTENA_DEMO_OUT:-$work/out}"
mkdir -p "$out/screenshots"
: > "$out/steps.md"

step_no=0
step_title=""
t_start=$(date +%s)
failures=()
measures=()
step() {
  step_no=$((step_no + 1))
  step_title="$*"
  printf '\n\033[1m== %s. %s\033[0m (%s s)\n' "$step_no" "$*" "$(( $(date +%s) - t_start ))"
}
info() { printf '   %s\n' "$*"; }
row() { printf '| %s. %s | %s |\n' "$step_no" "$step_title" "$*" >> "$out/steps.md"; }
ok() { printf '   \033[32mok\033[0m  %s\n' "$*"; row "$*"; }
failed() { printf '   \033[31mÉCHEC\033[0m  %s\n' "$*"; row "**ÉCHEC** : $*"; failures+=("$step_no. $step_title : $*"); }
skipped() { printf '   non joué : %s\n' "$*"; row "**non joué** : $*"; }
die() { printf '\n\033[31mÉCHEC\033[0m (étape %s, %s) %s\n' "$step_no" "$step_title" "$*" >&2; exit 1; }
measure() { measures+=("$1|$2|$3|$4"); info "mesure : $1 = $2 $3 (objectif : $4)"; }

SITE=10.30.0
name=bastion.exemple.lan
origin="https://$name:8446"
apps=ostena-apps.test
rdg=passerelle.exemple.lan
dmz_node=10.20.1.2
hv=192.168.1.254        # hypervisor: VNC consoles
fw=192.168.1.1          # firewall: web console (default LAN address of OPNsense)
vnc_port=5901
pids=()
AIO_NODE="" AIO_WS="" AIO_TARGET="" AIO_NETWORK="" AIO_VOLUME="" AIO_IMAGES=""
adm_net="ostena-m3-adm"
fw_ctr="ostena-m3-console"
siem_ctr="ostena-m3-siem"

on_vm() { LAB_EXEC_TIMEOUT_S="${3:-600}" "$lab" exec "$1" "$2"; }
node() { docker exec -i -w / "$AIO_NODE" bash -euo pipefail -c "$1"; }
core() { docker exec -i -w / "$AIO_NODE" runuser -u ostena_core -- ostena core "$@"; }
core_log() { docker exec "$AIO_NODE" journalctl -u ostena-core -o cat --no-pager; }
agent_log() { docker exec "$AIO_NODE" journalctl -u ostena-agent -o cat --no-pager; }
wait_for() { # <seconds> <what> <command...>
  local s="$1" what="$2" i; shift 2
  for i in $(seq 1 "$s"); do "$@" > /dev/null 2>&1 && return 0; sleep 1; done
  return 1
}
in_core_log() { core_log | grep -q -- "$1"; }
core_events() { core_log | grep -c -- "\"$1\"" || true; }

cleanup() {
  status=$?
  if [ -n "$AIO_NODE" ]; then
    core_log > "$work/core.log" 2>/dev/null || true
    agent_log > "$work/agent.log" 2>/dev/null || true
  fi
  if [ "$status" -ne 0 ]; then
    for log in core agent; do
      [ ! -f "$work/$log.log" ] || { printf '\n--- fin du journal %s ---\n' "$log"; tail -n 60 "$work/$log.log" | cut -c1-600; } >&2
    done
    if [ "$windows" = 1 ] && [ -f "$work/win-installed" ]; then
      cat > "$work/winlogs.ps1" <<'EOF'
foreach ($f in 'C:\ProgramData\Ostena\setup.log', 'C:\ProgramData\Ostena\state\agent.log') {
  if (Test-Path $f) { Write-Output "--- $f"; Get-Content $f -Tail 80 -Encoding UTF8 }
}
EOF
      on_vm gw2022 "$work/winlogs.ps1" 120 2>&1 | cut -c1-600 >&2 || true
    fi
  fi
  for pid in "${pids[@]}"; do $SUDO kill "$pid" 2>/dev/null || true; done
  [ ! -f "$work/hv.pid" ] || $SUDO kill "$($SUDO cat "$work/hv.pid")" 2>/dev/null || true
  sleep 1
  $SUDO ip link del ost-m3-fw 2>/dev/null || true
  $SUDO ip link del ost-m3-n 2>/dev/null || true
  $SUDO sed -i '/# ostena-demo-m3$/d' /etc/hosts 2>/dev/null || true
  if [ -n "$AIO_NODE" ] && [ "${OSTENA_DEMO_KEEP:-0}" != 1 ]; then
    docker rm -f "$AIO_NODE" "$AIO_WS" "$AIO_TARGET" "$siem_ctr" "$fw_ctr" > /dev/null 2>&1 || true
    docker network rm "$AIO_NETWORK" "$adm_net" > /dev/null 2>&1 || true
    docker volume rm "$AIO_VOLUME" > /dev/null 2>&1 || true
    # shellcheck disable=SC2086 # one image per word
    docker rmi $AIO_IMAGES > /dev/null 2>&1 || true
  fi
  [ -n "${OSTENA_DEMO_DIR:-}" ] || $SUDO rm -rf "$work"
}
trap cleanup EXIT

for tool in docker qemu-system-x86_64 openssl jq node python3 tesseract convert ip; do
  command -v "$tool" > /dev/null || die "outil absent : $tool"
done
[ -d "$repo/portal/e2e/node_modules/@playwright/test" ] || die "npm ci absent dans portal/e2e"
bin="$signed/ostena"
chmod +x "$bin"
channel="${OSTENA_DEMO_CHANNEL-}"
if [ -z "${OSTENA_DEMO_CHANNEL+x}" ] && command -v google-chrome > /dev/null; then channel=chrome; fi
echo "Ostena, démonstration M3 : $("$bin" --version)"

# --- 1. Nœud tout-en-un ---------------------------------------------------------
step "Nœud tout-en-un installé hors ligne selon docs/guide-installation.md"
AIO_NET=$SITE AIO_KEEP="$work/aio" bash "$repo/tests/packaging/all-in-one.sh" "$bundle" \
  > "$out/installation.txt" 2>&1 || { tail -n 80 "$out/installation.txt"; die "installation du nœud"; }
# shellcheck source=/dev/null
. "$work/aio/node.env"
cp "$work/aio/times.md" "$out/installation-times.md"
total=$(cat "$work/aio/total")
measure "installation du nœud tout-en-un (blocs du guide, hors ligne)" "$total" s "< 1 800 s"
ok "nœud Debian 12 sans réseau extérieur, mode production, installé en ${total} s ; première session SSH native ouverte"

# --- 2. Compléments du nœud -------------------------------------------------------
step "Compléments : applications web, écoute RDP native, fichiers .rdp signés, SIEM"
docker network create --internal --subnet 192.168.1.0/24 --gateway "$hv" "$adm_net" > /dev/null
docker network connect --ip 192.168.1.2 "$adm_net" "$AIO_NODE"
adm_if="br-$(docker network inspect -f '{{.Id}}' "$adm_net" | cut -c1-12)"
node '
cd /root/ostena-cles
for key in listener rdp-publisher; do ostena ca key new --key-out $key.key --public-out $key.pub > /dev/null; done
ostena ca key new-mac --out siem-pseudonym.key > /dev/null
cp listener.pub rdp-publisher.pub /root/transfert/'
mkdir -p "$work/xfer" "$work/siem"
move() { docker cp -q "$1" "$work/xfer/item"; docker cp -q "$work/xfer/item" "$2"; rm -f "$work/xfer/item"; }
for key in server listener rdp-publisher; do
  move "$AIO_NODE:/root/transfert/$key.pub" "$AIO_WS:/root/transfert/$key.pub"
done
sign() { docker exec -i -w /root/transfert "$AIO_WS" ostena ca "$@" < "$work/aio/shares" > /dev/null; }
root=/root/ceremonie/racine-a
sign server sign --root $root --public-key server.pub --name $name --name 127.0.0.1 --name "*.$apps" --out server-m3.pem
sign listener sign --root $root --public-key listener.pub --name "Ostena autorité d'écoute M3" --permit-dns exemple.lan --out listener.pem
sign rdp-publisher sign --root $root --public-key rdp-publisher.pub --name "Ostena fichiers RDP M3" --out rdp-publisher.pem
docker exec -w /root/transfert "$AIO_WS" ostena ca key new --key-out siem.key --public-out siem.pub > /dev/null
sign server sign --root $root --public-key siem.pub --name siem.exemple.lan --out siem.pem
for f in server-m3.pem listener.pem rdp-publisher.pem; do move "$AIO_WS:/root/transfert/$f" "$AIO_NODE:/root/transfert/$f"; done
docker cp -q "$AIO_WS:/root/transfert/root.pem" "$work/root.pem"
docker cp -q "$AIO_NODE:/root/transfert/audit.pub" "$work/audit.pub"
cp "$work/audit.pub" "$out/audit.pub"
for f in siem.pem siem.key; do docker cp -q "$AIO_WS:/root/transfert/$f" "$work/siem/$f"; done
install -m 0755 "$collector" "$work/siem/siem-collector"
chmod 755 "$work/siem"; chmod 644 "$work/siem/siem.pem" "$work/siem/siem.key"
# The collector stands for the SIEM of the customer (docs/exploitation/siem.md).
docker run -d --name "$siem_ctr" --network "$AIO_NETWORK" --ip "$SITE.40" --network-alias siem.exemple.lan \
  -v "$work/siem:/etc/siem:ro" debian:12 sh -c 'mkdir -p /var/lib/siem && exec /etc/siem/siem-collector \
    --listen 0.0.0.0:6514 --certificate /etc/siem/siem.pem --key /etc/siem/siem.key --out /var/lib/siem/received.syslog' > /dev/null
node '
cd /root/ostena-cles
install -m 0644 /root/transfert/server-m3.pem /etc/ostena/ca/server.pem
install -m 0644 /root/transfert/listener.pem /etc/ostena/ca/
cat /root/transfert/rdp-publisher.pem /root/transfert/root.pem > /etc/ostena/ca/rdp-publisher.pem
install -d /etc/systemd/system/ostena-core.service.d
echo "[Service]" > /etc/systemd/system/ostena-core.service.d/demo-m3.conf
for key in listener rdp-publisher siem-pseudonym; do
  systemd-creds encrypt --name=$key.key $key.key /etc/ostena/credentials/$key.key.cred
  chmod 600 /etc/ostena/credentials/$key.key.cred
  echo "LoadCredentialEncrypted=$key.key:/etc/ostena/credentials/$key.key.cred" >> /etc/systemd/system/ostena-core.service.d/demo-m3.conf
done
install -m 0600 siem-pseudonym.key /root/transfert/siem-pseudonym.key
shred -u ./*.key
sed -i "s|^origin = .*|&\napps_domain = \"'$apps'\"|; s|^signing_key = .*|&\nsiem_pseudonym_key = { credential = \"siem-pseudonym.key\" }\nhead_interval_secs = 5|" /etc/ostena/core.toml
cat >> /etc/ostena/core.toml <<EOF

[core.notice]
fr = "Laboratoire : vos sessions sont enregistrées pour la démonstration M3."
en = "Laboratory: your sessions are recorded for the M3 demonstration."

[core.rdp_native]
listener_certificate = "/etc/ostena/ca/listener.pem"
listener_private_key = { credential = "listener.key" }

[core.rdp_files]
publisher_certificate = "/etc/ostena/ca/rdp-publisher.pem"
publisher_private_key = { credential = "rdp-publisher.key" }
mode = "direct"
direct_port = 3390
gateway_port = 443
ttl_secs = 120

[[audit.outputs]]
kind = "syslog"
address = "siem.exemple.lan:6514"
transport = "tls"

[audit.outputs.tls]
ca = "/etc/ostena/ca/root.pem"
EOF
systemctl daemon-reload
systemctl restart ostena-core'
restart_core() { node 'systemctl restart ostena-core && systemctl is-active ostena-core' > /dev/null; }
wait_for 60 "agent" node "ostena agent status | grep -q '^Core : connecté'" || die "l'agent du nœud n'est pas revenu"
in_core_log core.database_role_weak && die "séparation des rôles affaiblie"
ok "certificats signés à la cérémonie, core redémarré en production ; collecteur SIEM en TLS"

# --- 3. Hyperviseur et pare-feu ------------------------------------------------------
step "Hyperviseur QEMU (console VNC VeNCrypt) et équipement réseau"
mkdir -p "$work/hv-tls"
# A certification authority of the hypervisor and its certificate: QEMU
# refuses a server certificate that is an authority.
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 2 -subj "/CN=Hyperviseur" \
  -keyout "$work/hv-ca.key" -out "$work/hv-tls/ca-cert.pem" 2> /dev/null
openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj "/CN=hyperviseur.exemple.lan" \
  -keyout "$work/hv-tls/server-key.pem" -out "$work/hv.csr" 2> /dev/null
openssl x509 -req -in "$work/hv.csr" -CA "$work/hv-tls/ca-cert.pem" -CAkey "$work/hv-ca.key" -days 2 -set_serial 1 \
  -extfile <(printf 'basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:hyperviseur.exemple.lan\n') \
  -out "$work/hv-tls/server-cert.pem" 2> /dev/null
vnc_sha=$(openssl x509 -in "$work/hv-tls/server-cert.pem" -outform der | sha256sum | cut -d' ' -f1)
accel=tcg
[ ! -w /dev/kvm ] || accel=kvm
qemu=(qemu-system-x86_64 -name pare-feu -machine "pc,accel=$accel" -vga std -display none
  -object "tls-creds-x509,id=tls0,dir=$work/hv-tls,endpoint=server,verify-peer=no"
  -vnc "$hv:$((vnc_port - 5900)),tls-creds=tls0" -daemonize -pidfile "$work/hv.pid")
fw_product=""
fw_auth=(--web-auth basic)
if [ "$firewall" = console ]; then
  fw_product="console web de test (tests/portal/console.py)"
  $SUDO "${qemu[@]}" -m 64 -nodefaults
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 2 -subj "/CN=console" \
    -keyout "$work/console.key" -out "$work/console.pem" 2> /dev/null
  fw_secret="console-demo"
  printf '%s' "$fw_secret" > "$work/console.secret"
  chmod 644 "$work/console.key" "$work/console.secret"
  docker run -d --name "$fw_ctr" --network "$adm_net" --ip "$fw" -v "$repo/tests/portal:/t:ro" \
    -v "$work/console.pem:/c/cert.pem:ro" -v "$work/console.key:/c/key.pem:ro" -v "$work/console.secret:/c/secret:ro" \
    "${OSTENA_DEMO_PYTHON_IMAGE:-python:3-slim}" python3 /t/console.py 0.0.0.0 443 /c/cert.pem /c/key.pem root /c/secret > /dev/null
else
  fw_product="OPNsense ($(basename "$firewall"))"
  # The factory password of root, on a network closed. Its login form holds
  # a hidden field whose name and value change at every display.
  fw_secret="opnsense"
  fw_auth=(--web-auth form --web-auth-param / --web-auth-param usernamefld --web-auth-param passwordfld
    --web-form-hidden-fields)
  $SUDO ip tuntap add dev ost-m3-fw mode tap
  $SUDO ip link set ost-m3-fw master "$adm_if" up
  qemu-img create -q -f qcow2 -b "$(realpath "$firewall")" -F raw "$work/firewall.qcow2" 8G
  cpu=(-cpu host)
  [ "$accel" = kvm ] || cpu=()
  # em0 is the LAN by default, em1 the WAN (unplugged network).
  $SUDO "${qemu[@]}" "${cpu[@]}" -smp 2 -m 2048 -drive "file=$work/firewall.qcow2,format=qcow2,if=ide,cache=unsafe" \
    -serial "file:$work/firewall.serial" \
    -netdev tap,id=lan,ifname=ost-m3-fw,script=no,downscript=no -device e1000,netdev=lan,mac=52:54:00:30:01:01 \
    -netdev user,id=wan,restrict=on -device e1000,netdev=wan,mac=52:54:00:30:01:02
fi
t0=$(date +%s)
fw_cert() { echo | timeout 5 openssl s_client -connect "$fw:443" 2> /dev/null | openssl x509 -outform pem > "$work/firewall.pem"; [ -s "$work/firewall.pem" ]; }
wait_for 600 "console web" fw_cert \
  || { $SUDO tail -c 3000 "$work/firewall.serial" 2>/dev/null || true; die "la console web du pare-feu ne répond pas"; }
fw_pin=$(openssl x509 -in "$work/firewall.pem" -pubkey -noout | openssl pkey -pubin -outform der | sha256sum | cut -d' ' -f1)
ok "console VNC de l'hyperviseur en VeNCrypt X.509 ; $fw_product répond sur https://$fw ($(( $(date +%s) - t0 )) s)"

node '
cat >> /etc/ostena/ostena.toml <<EOF

[[agent.scope.allow]]
networks = ["192.168.1.0/24"]
ports = ["443", "'$vnc_port'"]

[agent.vnc]
connect_timeout_secs = 10

[agent.web]
accounts_dir = "/etc/ostena/credentials/web-accounts"
EOF
# The secret of root@pare-feu, given to the agent only (docs/exploitation/agent-installation.md).
install -d -m 0700 /etc/ostena/credentials/web-accounts
install -d /etc/systemd/system/ostena-agent.service.d
printf "%s" "'"$fw_secret"'" | systemd-creds encrypt --name=rdp_root.cred - /etc/ostena/credentials/web-accounts/root.cred
printf "[Service]\nLoadCredentialEncrypted=rdp:/etc/ostena/credentials/web-accounts\n" > /etc/systemd/system/ostena-agent.service.d/demo-m3.conf
systemctl daemon-reload
printf "[[allow]]\nnetworks = [\"'$SITE'.0/24\"]\nports = [\"22\"]\n\n[[allow]]\nnetworks = [\"192.168.1.0/24\"]\nports = [\"443\", \"'$vnc_port'\"]\n" > /etc/ostena/politiques/noeud.toml
systemctl restart ostena-agent'
core group policy noeud /etc/ostena/politiques/noeud.toml > /dev/null
wait_for 60 "agent" node "ostena agent status | grep -q '^Core : connecté'" || die "l'agent du nœud n'est pas revenu"

# --- 4. Agent Windows --------------------------------------------------------------------
step "Agent Windows sur gw2022 : MSI, RDP, porte directe et RD Gateway"
if [ "$windows" = 1 ]; then
  lab_get() { jq -r "$@" "$LAB_JSON"; }
  realm=$(lab_get '.domain.realm')
  dc=$(lab_get '.domain.dc')
  dc_fqdn=$(lab_get --arg m "$dc" '.machines[$m].fqdn')
  dc_ip=$(lab_get '.domain.dc_ip')
  gw_ip=$(lab_get '.machines.gw2022.ip')
  rdp_target=srv2022
  target_ip=$(lab_get '.machines.srv2022.ip')
  rdp_account=$(lab_get '.accounts.domain[] | select(.user | endswith("\\ostena-admin")) | .user')
  rdp_password=$(lab_get '.accounts.domain[] | select(.user | endswith("\\ostena-admin")) | .password')
  # The node gets an interface in the zone of the gateway: the agent dials it.
  $SUDO ip link add ost-m3-n type veth peer name ost-m3-p
  $SUDO ip link set ost-m3-n master ost-dmz up
  $SUDO ip link set ost-m3-p netns "$(docker inspect -f '{{.State.Pid}}' "$AIO_NODE")"
  node "ip link set ost-m3-p name dmz0 && ip addr add $dmz_node/24 dev dmz0 && ip link set dmz0 up"
  # Frames between two ports of the bridge also cross the filters when
  # Docker has loaded br_netfilter: the agent to its core, and nothing else.
  $SUDO nft insert rule inet ostena_lab forward iifname "ost-dmz" oifname "ost-dmz" ip daddr "$dmz_node" meta l4proto '{ tcp, udp }' th dport 8443 accept
  # The administration zone (this host) to the two native listeners, and
  # nothing else: the zone stays closed otherwise (lab.sh smoke).
  $SUDO nft insert rule inet ostena_lab output oifname "ost-dmz" ip daddr "$gw_ip" tcp dport '{ 443, 3390 }' accept
  printf '%s %s # ostena-demo-m3\n' "$gw_ip" "$rdg" | $SUDO tee -a /etc/hosts > /dev/null
  win_group="$(cat /proc/sys/kernel/random/uuid)"
  core group add lab-win --id "$win_group" --host-name "$rdg" > /dev/null
  files="$LAB_WORK/state/files"
  mkdir -p "$files"
  msi=$(find "$signed" -maxdepth 1 -name 'ostena-agent-*-x64.msi' | head -1)
  [ -n "$msi" ] || die "MSI absent de $signed"
  (umask 077; core agent token --group "$win_group" --out - > "$work/token-win")
  install -m 0644 "$msi" "$files/demo-agent.msi"
  install -m 0644 "$work/root.pem" "$files/demo-root.pem"
  install -m 0644 "$work/token-win" "$files/demo-token.txt"
  root_fp=$(openssl x509 -in "$work/root.pem" -outform der | sha256sum | cut -d' ' -f1)
  cat > "$work/msi.ps1" <<EOF
\$ErrorActionPreference = 'Stop'
\$ProgressPreference = 'SilentlyContinue'
\$base = 'http://$(lab_get '.host.addresses.dmz'):$(lab_get '.host.control_port')/files'
\$dir = Join-Path \$env:TEMP 'ostena-demo'
New-Item -ItemType Directory -Force \$dir | Out-Null
foreach (\$f in 'demo-agent.msi', 'demo-root.pem', 'demo-token.txt') {
  Invoke-WebRequest -UseBasicParsing -Uri "\$base/\$f" -OutFile (Join-Path \$dir \$f)
}
Add-Content -Path "\$env:SystemRoot\System32\drivers\etc\hosts" -Value "\`r\`n$dmz_node $name"
\$p = Start-Process -FilePath msiexec.exe -PassThru -ArgumentList @(
  '/i', (Join-Path \$dir 'demo-agent.msi'), '/qn', '/l*v', (Join-Path \$dir 'msi.log'),
  'COREADDRESS=$name:8443', 'GATEWAYGROUP=$win_group',
  "ROOTCAFILE=\$(Join-Path \$dir 'demo-root.pem')", 'ROOTFINGERPRINT=$root_fp',
  "ENROLLTOKENFILE=\$(Join-Path \$dir 'demo-token.txt')")
\$null = \$p.Handle
if (-not \$p.WaitForExit(600000)) { \$p.Kill(); Write-Output 'msiexec : plus de 10 min'; exit 1 }
Remove-Item (Join-Path \$dir 'demo-token.txt') -Force
Write-Output "msiexec : code \$(\$p.ExitCode)"
if (\$p.ExitCode -ne 0) { exit \$p.ExitCode }
# The two native listeners, opened by the operator (ADR-0028): the MSI
# opens nothing.
New-NetFirewallRule -DisplayName 'Ostena RDP natif' -Direction Inbound -Protocol TCP -LocalPort 443,3390 -Action Allow | Out-Null
EOF
  touch "$work/win-installed"
  on_vm gw2022 "$work/msi.ps1" 900 | sed 's/^/      /' || die "installation du MSI"
  rm -f "$files/demo-token.txt" "$work/token-win"
  win_connected() { core_log | grep 'tunnel.agent_connected' | grep -q "$win_group"; }
  wait_for 120 "agent Windows" win_connected || die "l'agent Windows ne s'est pas connecté au core"
  node "cat > /etc/ostena/politiques/lab-win.toml <<EOF
[[allow]]
networks = [\"$target_ip/32\"]
ports = [\"3389\", \"445\"]

[[allow]]
networks = [\"$dc_ip/32\"]
ports = [\"88\"]
EOF"
  core group policy lab-win /etc/ostena/politiques/lab-win.toml > /dev/null
  cat > "$work/rdp.ps1" <<EOF
\$ErrorActionPreference = 'Stop'
try { [Console]::OutputEncoding = [Text.Encoding]::UTF8 } catch { }
\$exe = Join-Path \$env:ProgramFiles 'Ostena\ostena.exe'
\$config = 'C:\ProgramData\Ostena\ostena.toml'
Stop-Service OstenaAgent
Add-Content -Path \$config -Encoding UTF8 -Value @'

[[agent.scope.allow]]
networks = ["$(lab_get '.segments.lab.cidr')"]
ports = ["3389", "445", "88"]

[agent.rdp]
accounts_dir = 'C:\ProgramData\Ostena\rdp-accounts'

[[agent.rdp.kerberos]]
realm = "$realm"
kdcs = ["$dc_fqdn:88"]

[agent.rdp_native]
listen = ["$gw_ip:3390"]
names = ["$rdg"]

[agent.rd_gateway]
listen = ["$gw_ip:443"]
names = ["$rdg"]
'@
\$ErrorActionPreference = 'Continue'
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
Start-Sleep -Seconds 3
Get-NetTCPConnection -State Listen | Where-Object { (Get-Process -Id \$_.OwningProcess -ErrorAction SilentlyContinue).Name -eq 'ostena' } |
  ForEach-Object { Write-Output "écoute de l'agent : \$(\$_.LocalAddress):\$(\$_.LocalPort)" }
EOF
  on_vm gw2022 "$work/rdp.ps1" 300 | sed 's/^/      /' || die "configuration RDP de l'agent Windows"
  rm -f "$work/rdp.ps1"
  wait_for 60 "certificat d'écoute" in_core_log rdp.listener_certified || die "aucun certificat d'écoute émis (rdp.listener_certified)"
  bash "$repo/lab/rdp-profile.sh" "$rdp_target" "$rdp_account" "$rdp_password" | sed 's/^/      /' || die "profil de $rdp_account"
  ok "agent installé par le MSI, connecté au nœud ; écoutes $rdg:3390 (porte directe) et $rdg:443 (RD Gateway)"
else
  skipped "sans laboratoire Windows (OSTENA_DEMO_WINDOWS=0)"
fi

# --- 5. Inventaire et droits ----------------------------------------------------------------
step "Inventaire, droits, fenêtre fermée, comptes alice et carole"
node "ostena agent ssh-key --from $SITE.10 --pty --line > /root/transfert/agent-authorized_keys"
move "$AIO_NODE:/root/transfert/agent-authorized_keys" "$AIO_TARGET:/root/agent-authorized_keys"
docker exec "$AIO_TARGET" sh -c 'cat /root/agent-authorized_keys > /home/exploit/.ssh/authorized_keys'
core resource add hyperviseur --host "$hv" --group noeud --vnc-port "$vnc_port" --vnc-security vencrypt \
  --vnc-certificate-sha256 "$vnc_sha" --vnc-credentials none > /dev/null
core account add --resource hyperviseur console > /dev/null
core resource add pare-feu --host "$fw" --port 443 --group noeud --web-origin "https://$fw" \
  --web-spki-sha256 "$fw_pin" "${fw_auth[@]}" > /dev/null
core account add --resource pare-feu root > /dev/null
core resource display-name pare-feu "Pare-feu du site" > /dev/null
if [ "$windows" = 1 ]; then
  fqdn=$(lab_get '.machines.srv2022.fqdn')
  core resource add "$rdp_target" --host "$fqdn" --group lab-win --rdp-port 3389 --rdp-name "$fqdn" \
    --rdp-certificate-sha256 "$(lab_get '.machines.srv2022.rdp.certificate.sha256')" > /dev/null
  core account add --resource "$rdp_target" "$rdp_account" > /dev/null
fi
totp_code() { command node "$repo/portal/e2e/tests/totp.mjs" "$@"; }
secret_run() { docker exec -i -w / "$AIO_NODE" systemd-run --quiet --pipe --wait --uid=ostena_core \
  -p LoadCredentialEncrypted=totp.key:/etc/ostena/credentials/totp.key.cred /usr/bin/ostena core "$@"; }
for u in alice carole; do
  core user add "$u" --display-name "$(printf '%s' "$u" | sed 's/^./\U&/') Démo" > /dev/null
  password="$u : mot de passe de démonstration $RANDOM$RANDOM"
  printf '%s\n' "$password" | core user set-password "$u" --stdin > /dev/null
  secret="$(secret_run user totp-enroll "$u" < /dev/null | tr -d '\r' | sed -n 's/^ *clé : //p')"
  [ -n "$secret" ] || die "secret TOTP non affiché pour $u"
  totp_code "$secret" | secret_run user totp-enroll "$u" --confirm --stdin > /dev/null
  jq -n --arg n "$u" --arg p "$password" --arg s "$secret" '{name: $n, password: $p, secret: $s}' > "$work/$u.json"
  chmod 600 "$work/$u.json"
  # The step of the confirmation is used (portal/e2e/demo/common.ts).
  touch "$work/$u.json.step-$(($(date +%s) / 30))"
done
core user role-grant carole policy > /dev/null
rule() { core rule create --user alice --days 1 --max-session-mins 60 "$@" > /dev/null; }
rule --account console@hyperviseur --protocol vnc
rule --account root@pare-feu --protocol web --allow write
[ "$windows" = 0 ] || rule --account "$rdp_account@$rdp_target" --protocol rdp \
  --allow clipboard --allow drive-redirection --allow transfer
# Closed now: one hour, six hours from now. The access is listed, refused,
# and asked for.
from=$(date -u -d '+6 hours' +%H)
core schedule create astreinte --zone UTC --slot "*/$from:00-$(printf '%02d' $((10#$from + 1))):00" > /dev/null
rule --account exploit@srv-cible --protocol ssh --schedule astreinte
ok "alice : bureau, console VNC et console web ouverts, srv-cible fermé à cette heure ; carole : approbatrice (rôle policy)"

# --- Portail : lanceur Playwright ---------------------------------------------------------------
node_ip="$SITE.10"
journey() { # <spec> [VAR=value...]
  local spec="$1" code=0; shift
  (
    cd "$repo/portal/e2e"
    env OSTENA_DEMO_ORIGIN="$origin" OSTENA_DEMO_OUTPUT="$out" OSTENA_DEMO_CHANNEL="$channel" \
      OSTENA_DEMO_HOSTS="MAP $name $node_ip, MAP *.$apps $node_ip" OSTENA_DEMO_USER="$work/alice.json" "$@" \
      OSTENA_DEMO_RESULTS="$spec" npx --no-install playwright test --config demo.config.ts "$spec"
  ) || code=$?
  local n=0 video
  while IFS= read -r video; do
    n=$((n + 1))
    cp "$video" "$out/$spec$([ $n = 1 ] || echo "-$n").webm"
  done < <(find "$out/playwright-$spec" -name '*.webm' 2>/dev/null | sort)
  return "$code"
}
from_json() { # <file> <key> <label> <unit> <objective>
  local v
  v=$(jq -r --arg k "$2" '.[$k] // empty' "$out/$1.json" 2>/dev/null || true)
  [ -z "$v" ] || measure "$3" "$v" "$4" "$5"
}

# --- 9a. Approbation, en arrière-plan : la plage dure 15 minutes ------------------------------------
approval_pid=""
start_approval() {
  journey demo-m3-approval OSTENA_DEMO_APPROVER="$work/carole.json" OSTENA_DEMO_SSH="srv-cible exploit" \
    > "$work/approval.log" 2>&1 &
  approval_pid=$!
}

# --- 6. Bureau Windows dans le portail ------------------------------------------------------------------
step "Bureau Windows Server 2022 dans le portail : texte tapé, fenêtre, plein écran, rejeu"
target_file() { # <file>: its content on the target
  printf 'Get-Content -LiteralPath %s -ErrorAction SilentlyContinue\n' "'$1'" > "$work/read.ps1"
  on_vm "$rdp_target" "$work/read.ps1" 120 | tr -d '\r'
}
if [ "$windows" = 1 ]; then
  if journey demo-m3-desktop OSTENA_DEMO_RDP="$rdp_target=$rdp_account" OSTENA_DEMO_TYPED='C:\ostena-m3-portail.txt' \
    OSTENA_DEMO_PASTED='C:\ostena-m3-colle.txt'; then
    typed=$(target_file 'C:\ostena-m3-portail.txt')
    if [ "$typed" = "$(cat "$out/typed-expected.txt")" ]; then
      ok "session ouverte, texte tapé retrouvé tel quel dans un fichier de la cible, session fermée puis rejouée"
    else
      failed "texte tapé différent sur la cible : « $typed »"
    fi
    typed=$(target_file 'C:\ostena-m3-colle.txt')
    if [ "$typed" = "$(cat "$out/pasted-expected.txt")" ]; then
      ok "presse-papiers du navigateur : texte du poste collé sur la cible, texte de la cible reçu sur le poste"
    else
      failed "texte collé différent sur la cible : « $typed »"
    fi
  else
    failed "parcours du bureau (vidéo demo-m3-desktop.webm)"
  fi
  from_json portal-desktop first_image_ms "bureau dans le portail : clic → première image" ms "< 5 000 ms"
  from_json portal-desktop key_to_image_p50_ms "bureau dans le portail : frappe → image, p50, aller-retour jusqu'à la cible" ms "part du bastion non isolée ici"
  from_json portal-desktop key_to_image_p99_ms "bureau dans le portail : frappe → image, p99, aller-retour jusqu'à la cible" ms "part du bastion non isolée ici"
else
  skipped "sans laboratoire Windows"
fi

# --- 7. RDP natif -------------------------------------------------------------------------------------------
step "RDP natif avec FreeRDP : mot de passe unique, fichier .rdp, RD Gateway"
native() { # <door>
  local door="$1" typed
  if ! journey demo-m3-native OSTENA_DEMO_RDP="$rdp_target=$rdp_account" OSTENA_DEMO_DOOR="$door" \
    OSTENA_DEMO_NATIVE="$repo/lab/tools/native-rdp.sh" OSTENA_DEMO_NATIVE_HOST="$rdg:3390" \
    OSTENA_DEMO_TYPED="C:\\ostena-m3-$door.txt"; then
    failed "porte $door"
    return 0
  fi
  [ ! -f "$out/demo-m3-native.webm" ] || mv "$out/demo-m3-native.webm" "$out/demo-m3-native-$door-portail.webm"
  typed=$(target_file "C:\\ostena-m3-$door.txt")
  if [ "$typed" = "ostena-m3-$door" ]; then
    ok "porte $door : bureau affiché par FreeRDP, texte tapé retrouvé dans un fichier de la cible"
  else
    failed "porte $door : texte absent de la cible (« $typed »)"
  fi
  typed="$(target_file "C:\\ostena-m3-$door-depot.txt")/$(target_file "C:\\ostena-m3-$door-colle.txt")"
  if [ "$typed" = "depot-ostena-m3-$door/colle-ostena-m3-$door" ]; then
    ok "porte $door : fichier et texte copiés du poste vers la cible et de la cible vers le poste"
  else
    failed "porte $door : fichier ou texte du poste absent de la cible (« $typed »)"
  fi
  from_json "native-$door" first_image_ms "RDP natif, porte $door : client lancé → première image" ms "< 5 000 ms"
}
if [ "$windows" = 1 ]; then
  # The client verifies the certificates against the root, as a workstation
  # of the site (group policy or Intune).
  $SUDO install -m 0644 "$work/root.pem" /usr/local/share/ca-certificates/ostena-demo-m3.crt
  $SUDO update-ca-certificates > /dev/null 2>&1
  native rdp-direct
  native rdp-file
  node "sed -i 's/^mode = \"direct\"/mode = \"gateway\"/' /etc/ostena/core.toml"
  restart_core
  wait_for 90 "agents" node "ostena agent status | grep -q '^Core : connecté'" || die "l'agent du nœud n'est pas revenu"
  sleep 15
  native gateway
  $SUDO rm -f /usr/local/share/ca-certificates/ostena-demo-m3.crt
  $SUDO update-ca-certificates --fresh > /dev/null 2>&1
else
  skipped "sans laboratoire Windows"
fi

[ "$approval" = 0 ] || start_approval

# --- 8. VNC et console web -------------------------------------------------------------------------------------
step "Console VNC de l'hyperviseur, dans le portail"
if journey demo-m3-vnc OSTENA_DEMO_VNC="hyperviseur console" OSTENA_DEMO_FIREWALL="$([ "$firewall" = console ] && echo console || echo opnsense)"; then
  ok "écran de la machine affiché, clavier transmis, session fermée puis rejouée"
else
  failed "parcours VNC (vidéo demo-m3-vnc.webm)"
fi
from_json portal-vnc first_image_ms "console VNC dans le portail : clic → première image" ms "< 5 000 ms"

step "Console web de l'équipement réseau par le proxy : $fw_product"
if journey demo-m3-web OSTENA_DEMO_WEB="pare-feu root" OSTENA_DEMO_FIREWALL="$([ "$firewall" = console ] && echo console || echo opnsense)"; then
  ok "console ouverte déjà connectée, sans mot de passe saisi, sous une origine jetable ; journal des requêtes scellé"
else
  failed "parcours web (vidéo demo-m3-web.webm)"
fi

# --- 9. Approbation ------------------------------------------------------------------------------------------------
step "Demande hors fenêtre, approbation par un second compte, coupure à la fin de la plage"
if [ -n "$approval_pid" ]; then
  code=0
  wait "$approval_pid" || code=$?
  sed 's/^/      /' "$work/approval.log"
  if [ "$code" -eq 0 ]; then
    ok "refusé hors fenêtre, demandé par alice, approuvé par carole, session ouverte puis coupée à la fin de la plage"
  else
    failed "parcours d'approbation (vidéos demo-m3-approval*.webm)"
  fi
  from_json portal-approval cut_after_end_ms "coupure après la fin de la plage approuvée" ms "—"
else
  skipped "OSTENA_DEMO_APPROVAL=0"
fi

# --- 10. SIEM ----------------------------------------------------------------------------------------------------------
step "SIEM : événements de la démonstration reçus et prouvés (lab/siem-check.sh --activity --tamper)"
docker cp -q "$AIO_NODE:/root/transfert/siem-pseudonym.key" "$work/siem-pseudonym.key"
cat > "$work/siem-hooks.sh" <<EOF
# The all-in-one node of the demonstration, in place of the container lab.
core() { docker exec -i -w / "$AIO_NODE" runuser -u ostena_core -- ostena "\$@"; }
collector() { echo "$siem_ctr"; }
check() {
  docker run --rm --network none -v "\$tmp:/check:ro" -v "$bin:/usr/local/bin/ostena:ro" \
    -v "$AIO_VOLUME:/var/lib/ostena-core:ro" -v "$work/audit.pub:/var/lib/ceremony/audit.pub:ro" \
    -v "$work/siem-pseudonym.key:/etc/ostena/keys/siem-pseudonym.key:ro" debian:12 /usr/local/bin/ostena "\$@"
}
state=/var/lib/ostena-core
report_file="$out/siem-report.json"
EOF
if OSTENA_SIEM_HOOKS="$work/siem-hooks.sh" bash "$repo/lab/siem-check.sh" --activity --tamper --timeout 240 > "$out/siem-check.txt" 2>&1; then
  docker cp -q "$siem_ctr:/var/lib/siem/received.syslog" "$work/received.syslog"
  missing=""
  wanted=(access_request.created access_request.approved access.web_granted recording.viewed transcript.sealed)
  [ "$windows" = 0 ] || wanted+=(access.rdp_file_issued access.native_granted)
  [ "$approval" = 1 ] || wanted=("${wanted[@]:2}")
  for e in "${wanted[@]}"; do grep -qa "$e" "$work/received.syslog" || missing="$missing $e"; done
  if [ -z "$missing" ]; then
    ok "copie du collecteur complète et intègre, copie altérée refusée ; reçus : ${wanted[*]}"
  else
    failed "événements absents du SIEM :$missing"
  fi
else
  failed "lab/siem-check.sh"
fi
tail -n 25 "$out/siem-check.txt" | sed 's/^/      /'

# --- 11. Audit ----------------------------------------------------------------------------------------------------------------
step "Enregistrements scellés, export de l'audit et vérification hors ligne"
sleep 5
core audit head > "$work/head-kept.txt"
code=1
for attempt in $(seq 1 10); do
  core audit export --out "/var/lib/ostena-core/demo-$attempt.ostaud" > /dev/null
  rm -rf "$work/state"
  mkdir "$work/state"
  docker cp -q "$AIO_NODE:/var/lib/ostena-core/." "$work/state" 2> /dev/null || true
  code=0
  "$bin" audit verify "$work/state/demo-$attempt.ostaud" --key "$work/audit.pub" --head "$work/head-kept.txt" \
    --transcripts "$work/state/transcripts" > "$out/audit-verify.txt" 2>&1 || code=$?
  [ "$code" -ne 0 ] || break
  sleep 1
done
sed 's/^/      /' "$out/audit-verify.txt"
count() { find "$work/state/transcripts" -name "*.$1" | wc -l; }
if [ "$code" -eq 0 ]; then
  ok "chaîne et fichiers intacts (code 0) : $(count cast) transcripts SSH, $(count mkv) enregistrements RDP et VNC, $(count jsonl) journaux web"
else
  failed "ostena audit verify : code $code"
fi

# --- Résultats ----------------------------------------------------------------------------------------------------------------
{
  echo "## Démonstration M3 (lab/demo-m3.sh)"
  echo
  echo "Binaire : \`$("$bin" --version)\`. Équipement réseau : $fw_product. Client RDP natif : FreeRDP ; **\`mstsc\` n'est pas joué**."
  echo
  echo "| Étape | Résultat |"
  echo "|---|---|"
  cat "$out/steps.md"
  echo
  echo "| Mesure (non bloquante) | Valeur | Unité | Objectif |"
  echo "|---|---|---|---|"
  for m in "${measures[@]}"; do IFS='|' read -r a b c d <<< "$m"; echo "| $a | $b | $c | $d |"; done
} > "$out/results.md"
# Nothing published may hold a secret of the run.
secrets=("$(jq -r .password "$work/aio/admin.json")" "$(jq -r .secret "$work/aio/admin.json")")
for u in alice carole; do secrets+=("$(jq -r .password "$work/$u.json")" "$(jq -r .secret "$work/$u.json")"); done
if [ "$windows" = 1 ]; then
  while IFS= read -r v; do secrets+=("$v"); done < <(jq -r '.accounts | .. | .password? // empty' "$LAB_JSON")
fi
for value in "${secrets[@]}"; do
  if grep -rqF -- "$value" "$out"; then
    grep -rlF -- "$value" "$out" | xargs rm -f
    die "un secret de l'exécution paraissait dans les résultats (fichier retiré)"
  fi
done
[ -z "${GITHUB_STEP_SUMMARY:-}" ] || cat "$out/results.md" "$out/installation-times.md" >> "$GITHUB_STEP_SUMMARY"
echo
cat "$out/results.md"
if [ "${#failures[@]}" -gt 0 ]; then
  printf '\n\033[31mDémonstration M3 : %s échec(s)\033[0m\n' "${#failures[@]}" >&2
  printf ' - %s\n' "${failures[@]}" >&2
  exit 1
fi
printf '\n\033[1mDémonstration M3 réussie\033[0m en %s s. Résultats : %s\n' "$(( $(date +%s) - t_start ))" "$out"
