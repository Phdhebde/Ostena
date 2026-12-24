#!/usr/bin/env bash
# Ostena laboratory in containers (ADR-0027, docs/exploitation/docker.md).
#
#   lab.sh init [nom…]   PKI of the laboratory, keys of the core and
#                        configuration (once); the names are those the
#                        agents and the browsers use to reach the core
#                        (default: localhost 127.0.0.1)
#   lab.sh up            PostgreSQL, roles, schema, then the core
#   lab.sh admin <user>  a first user with the admin role: password and
#                        TOTP typed interactively
#   lab.sh siem-format <ocsf|cef>
#                        format of the events sent to the laboratory SIEM;
#                        the core is recreated and goes on where it was
#   lab.sh logs          logs of the core
#   lab.sh down          stops the containers (data kept)
#   lab.sh destroy       stops and deletes the containers and every volume
#
# Needs only docker (compose v2) and bash; the images ostena/core and
# ostena/postgres are built beforehand by build-image.sh. Files given back
# to the host (root certificate for the agents, public key of the audit,
# root shares) go to packaging/docker/run/, ignored by git.
#
#   OSTENA_LAB_MODE      mode of the core: development (default) or production
#   OSTENA_LAB_SIEM      1: with the laboratory SIEM (image ostena/siem-lab,
#                        build-image.sh siem): the core exports its audit
#                        to it, pseudonymized; checked by lab/siem-check.sh
#
# Laboratory only: keys in plain files, root of the PKI
# in a volume with its shares on the host. Production: see the
# documentation.
#
# Exit codes: 0 done, 1 failure, 2 usage.
set -euo pipefail

here="$(cd "$(dirname "$0")" && pwd)"
run="$here/run"
compose=(docker compose --project-directory "$here" -f "$here/compose.yaml")
die() { echo "lab: $*" >&2; exit 1; }
usage() { sed -n '4,18p' "$0" | sed 's/^# \{0,1\}//' >&2; exit 2; }

# A stopped container of the service tools, for docker cp in both ways.
tools_container() {
  local id
  id="$("${compose[@]}" --profile tools ps -a -q tools 2>/dev/null | head -n 1)"
  if [ -z "$id" ]; then
    "${compose[@]}" --profile tools create --no-recreate tools >/dev/null 2>&1
    id="$("${compose[@]}" --profile tools ps -a -q tools | head -n 1)"
  fi
  [ -n "$id" ] || die "conteneur tools introuvable"
  echo "$id"
}
# Copies a host file into the tools container, owned by root whatever the
# account running lab.sh (docker cp would keep the host uid: CFG-P006).
cp_in() {
  local ctr="$1" src="$2" dest_dir="$3"
  tar --owner=0 --group=0 --numeric-owner -C "$(dirname "$src")" -cf - "$(basename "$src")" \
    | docker cp -q - "$ctr:$dest_dir"
}
# ostena in the tools container, without network; standard input passed.
ostena_tool() { "${compose[@]}" --profile tools run --rm -T --no-deps tools "$@"; }

cmd_init() {
  local names=("$@")
  case "${OSTENA_LAB_MODE:-development}" in
    development|production) ;;
    *) die "OSTENA_LAB_MODE : development ou production" ;;
  esac
  [ ${#names[@]} -gt 0 ] || names=(localhost 127.0.0.1)
  local siem="${OSTENA_LAB_SIEM:-0}"
  case "$siem" in 0|1) ;; *) die "OSTENA_LAB_SIEM : 0 ou 1" ;; esac
  local images=("ostena/core:${OSTENA_TAG:-0.0.0}" "ostena/postgres:${OSTENA_POSTGRES_TAG:-16}")
  [ "$siem" = 0 ] || images+=("ostena/siem-lab:${OSTENA_SIEM_TAG:-lab}")
  for image in "${images[@]}"; do
    docker image inspect "$image" >/dev/null 2>&1 \
      || die "image absente : $image (packaging/docker/build-image.sh)"
  done
  mkdir -p "$run"
  chmod 700 "$run"
  [ ! -e "$run/root.pem" ] || die "laboratoire déjà initialisé ($run/root.pem) : lab.sh destroy pour repartir de zéro"
  local ctr
  ctr="$(tools_container)"

  echo "== Racine du laboratoire (2 parts sur 3)"
  ostena_tool ca root init --name "Ostena lab" --out media1 --out media2 > "$run/root-init.txt"
  chmod 600 "$run/root-init.txt"
  grep 'Dépositaire' "$run/root-init.txt" | head -n 2 | sed 's/.*: //' > "$run/shares.txt"
  echo >> "$run/shares.txt"
  chmod 600 "$run/shares.txt"
  grep 'Empreinte' "$run/root-init.txt"

  echo "== Certificats du core : ${names[*]}"
  local name_args=()
  for n in "${names[@]}"; do name_args+=(--name "$n"); done
  ostena_tool ca key new --key-out /etc/ostena/keys/server.key --public-out server.pub > /dev/null
  ostena_tool ca server sign --root media1 --public-key server.pub "${name_args[@]}" \
    --out /etc/ostena/keys/server.pem < "$run/shares.txt" > /dev/null
  ostena_tool ca key new --key-out /etc/ostena/keys/issuing.key --public-out issuing.pub > /dev/null
  ostena_tool ca issuing sign --root media1 --public-key issuing.pub --name "Ostena lab issuing" \
    --out /etc/ostena/keys/issuing.pem < "$run/shares.txt" > /dev/null

  echo "== Clés du core"
  for key in grant ssh-user-ca ssh-host-ca; do
    ostena_tool ca key new --key-out "/etc/ostena/keys/$key.key" --public-out "$key.pub" > /dev/null
  done
  for key in audit grant-hybrid; do
    ostena_tool ca key new --hybrid --key-out "/etc/ostena/keys/$key.key" --public-out "$key.pub" > /dev/null
  done
  ostena_tool ca key new-mac --out /etc/ostena/keys/ssh-command-mac.key > /dev/null
  ostena_tool ca key new-mac --out /etc/ostena/keys/totp.key > /dev/null
  ostena_tool ca key new-mac --out /etc/ostena/keys/recording.key > /dev/null

  # Public files out (agents, auditors, SSH clients); the root certificate
  # into the keys of the core.
  if [ "$siem" = 1 ]; then
    echo "== SIEM du laboratoire : certificat de siem, clé des pseudonymes"
    ostena_tool ca key new --key-out siem.key --public-out siem.pub > /dev/null
    ostena_tool ca server sign --root media1 --public-key siem.pub --name siem \
      --out siem.pem < "$run/shares.txt" > /dev/null
    ostena_tool ca key new-mac --out /etc/ostena/keys/siem-pseudonym.key > /dev/null
    # Certificate and key to the volume of the collector, owned by its uid.
    local tmp
    tmp="$(mktemp -d)"
    docker cp -q "$ctr:/var/lib/ostena/siem.pem" "$tmp/siem.pem"
    docker cp -q "$ctr:/var/lib/ostena/siem.key" "$tmp/siem.key"
    chmod 444 "$tmp/siem.pem"
    chmod 400 "$tmp/siem.key"
    tar --owner=10003 --group=10000 --numeric-owner -C "$tmp" -cf - siem.pem siem.key \
      | docker cp -q - "$ctr:/etc/siem"
    rm -rf "$tmp"
  fi

  docker cp -q "$ctr:/var/lib/ostena/media1/root.pem" "$run/root.pem"
  for pub in audit ssh-user-ca ssh-host-ca; do
    docker cp -q "$ctr:/var/lib/ostena/$pub.pub" "$run/$pub.pub"
  done
  chmod 644 "$run/root.pem"
  cp_in "$ctr" "$run/root.pem" /etc/ostena/keys/

  echo "== Configuration"
  local hosts="" origin_host="${names[0]}"
  for n in "${names[@]}"; do hosts+="\"$n\", "; done
  cat > "$run/ostena.toml" <<TOML
# Ostena laboratory in containers (packaging/docker/lab.sh).
mode = "${OSTENA_LAB_MODE:-development}"

[core]
tunnel_listen = "0.0.0.0:8443"
tls_root_ca = "/etc/ostena/keys/root.pem"
tls_certificate = "/etc/ostena/keys/server.pem"
tls_private_key = { file = "/etc/ostena/keys/server.key" }
issuing_certificate = "/etc/ostena/keys/issuing.pem"
issuing_private_key = { file = "/etc/ostena/keys/issuing.key" }
grant_signing_key = { file = "/etc/ostena/keys/grant.key" }
grant_hybrid_key = { file = "/etc/ostena/keys/grant-hybrid.key" }

[core.audit]
signing_key = { file = "/etc/ostena/keys/audit.key" }
$( [ "$siem" = 0 ] || echo 'siem_pseudonym_key = { file = "/etc/ostena/keys/siem-pseudonym.key" }' )

[core.retention]   # durées de conservation (ADR-0033), obligatoires en production
recordings_days = 180
audit_days = 365
sessions_days = 365
accounts_days = 365

[core.ssh]
user_ca_key = { file = "/etc/ostena/keys/ssh-user-ca.key" }
host_ca_key = { file = "/etc/ostena/keys/ssh-host-ca.key" }
command_mac_key = { file = "/etc/ostena/keys/ssh-command-mac.key" }
recording_key = { file = "/etc/ostena/keys/recording.key" }
transcripts_dir = "/var/lib/ostena/transcripts"

[core.login]
listen = "0.0.0.0:8445"
totp_key = { file = "/etc/ostena/keys/totp.key" }
ssh_hosts = [${hosts%, }]

[core.web]
listen = "0.0.0.0:8446"
origin = "https://$origin_host:${OSTENA_WEB_PORT:-8446}"

[core.database]
socket_dir = "/var/run/postgresql"
TOML
  if [ "$siem" = 1 ]; then
    cat >> "$run/ostena.toml" <<'TOML'

# Laboratory SIEM (lab/siem-check.sh): syslog over TLS, pseudonymized.
[[audit.outputs]]
kind = "syslog"
address = "siem:6514"
transport = "tls"
format = "ocsf"

[audit.outputs.tls]
ca = "/etc/ostena/keys/root.pem"
TOML
    touch "$run/siem.enabled"
  fi
  chmod 644 "$run/ostena.toml"
  cp_in "$ctr" "$run/ostena.toml" /etc/ostena/

  cat <<TXT

Laboratoire initialisé. Fichiers rendus dans $run :
  root.pem        racine du laboratoire : tls_core_ca des agents, et à faire
                  approuver par les navigateurs du portail
  audit.pub       clé publique de l'audit (ostena audit verify)
  ostena.toml     configuration du core (copiée dans le volume config)
  shares.txt      deux parts de la racine (laboratoire seulement)
Suite : $0 up
TXT
}

cmd_up() {
  # The collector first: the core exports to it from its start.
  [ ! -e "$run/siem.enabled" ] || "${compose[@]}" --profile siem up -d siem
  "${compose[@]}" up -d --wait postgres
  "${compose[@]}" up -d core
  local i
  for i in $(seq 1 60); do
    if "${compose[@]}" logs core 2>/dev/null | grep -q core.started; then
      echo "core démarré : portail $(sed -n 's/^origin = "\(.*\)"$/\1/p' "$run/ostena.toml" 2>/dev/null)/"
      return 0
    fi
    if [ "$("${compose[@]}" ps -a --format '{{.State}}' core 2>/dev/null)" = exited ]; then
      break
    fi
    sleep 1
  done
  "${compose[@]}" logs --tail 40 db-init migrate core >&2 || true
  die "le core n'a pas démarré"
}

# Changes the format of the export: the collector is the same, so the core
# resumes after the position it had reached.
cmd_siem_format() {
  local format="${1:-}"
  case "$format" in ocsf|cef) ;; *) usage ;; esac
  [ -e "$run/siem.enabled" ] || die "laboratoire sans SIEM : OSTENA_LAB_SIEM=1 $0 init"
  sed -i "s/^format = \"[a-z]*\"\$/format = \"$format\"/" "$run/ostena.toml"
  grep -q "^format = \"$format\"\$" "$run/ostena.toml" || die "ostena.toml sans format de SIEM"
  cp_in "$(tools_container)" "$run/ostena.toml" /etc/ostena/
  "${compose[@]}" rm -s -f core > /dev/null
  cmd_up
}

cmd_admin() {
  local user="${1:-}"
  [ -n "$user" ] || usage
  local tty=()
  [ -t 0 ] || tty=(-T)
  "${compose[@]}" exec "${tty[@]}" core ostena core user add --display-name "$user" "$user"
  "${compose[@]}" exec "${tty[@]}" core ostena core user role-grant "$user" admin
  "${compose[@]}" exec "${tty[@]}" core ostena core user set-password "$user"
  "${compose[@]}" exec "${tty[@]}" core ostena core user totp-enroll "$user"
  echo "Saisissez le code affiché par l'application d'authentification :"
  "${compose[@]}" exec "${tty[@]}" core ostena core user totp-enroll "$user" --confirm
}

[ $# -ge 1 ] || usage
command="$1"; shift
case "$command" in
  init) cmd_init "$@" ;;
  up) cmd_up ;;
  admin) cmd_admin "$@" ;;
  siem-format) cmd_siem_format "$@" ;;
  logs) "${compose[@]}" logs -f core ;;
  down) "${compose[@]}" --profile tools --profile siem down ;;
  destroy)
    "${compose[@]}" --profile tools --profile siem down --volumes
    rm -rf "$run"
    ;;
  *) usage ;;
esac
