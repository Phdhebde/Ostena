#!/usr/bin/env bash
# Steps of the test environment (compose.yaml at the root of the repository,
# ADR-0027), run inside the containers. Tests only: keys in plain files, the
# root of the PKI beside them.
#
#   test-lab setup                     PKI, keys and configuration of the core
#   test-lab provision                 gateway group, SSH target, agent token
#   test-lab agent                     the Linux gateway agent
#   test-lab target                    the SSH target
#   test-lab user <name> [role]        a user of the portal: password, TOTP
#                                      (role: admin by default, policy, audit
#                                      or supervisor)
#   test-lab windows-agent <DNS name> <network of the targets>
#                                      what a Windows agent needs to join
#
# Volumes: /etc/ostena (configuration, keys), /ceremony (root), /lab
# (exchanges between the containers), /out (files given to the host).
set -euo pipefail

host="${OSTENA_HOST:-localhost}"
# The name of the native SSH access: the core refuses localhost there.
ssh_name="$host"
[ "$host" != localhost ] || ssh_name=127.0.0.1
web_port="${OSTENA_WEB_PORT:-8446}"
keys=/etc/ostena/keys
group="test"
target=srv-test
account=testeur

die() { echo "ostena-test : $*" >&2; exit 1; }
as_ostena() { setpriv --reuid=10001 --regid=10000 --clear-groups --no-new-privs "$@"; }
core() { as_ostena ostena core "$@"; }
# The network of this container, that the agent and the target share.
network() { ip -4 route show dev eth0 scope link | awk 'NR == 1 { print $1 }'; }
address() { ip -4 -o addr show dev eth0 | awk 'NR == 1 { sub("/.*", "", $4); print $4 }'; }
fingerprint() { sed '/-----/d' "$1" | base64 -d | sha256sum | cut -d' ' -f1; }
wait_for() { # <seconds> <what> <command...>
  local left="$1" what="$2"; shift 2
  until "$@" > /dev/null 2>&1; do
    left=$((left - 1))
    [ "$left" -gt 0 ] || die "$what : toujours absent"
    sleep 1
  done
}

new_key() { ostena ca key new "$@" > /dev/null; }
# sign <kind> <key name> <options...>: a certificate from the root.
sign() {
  local kind="$1" name="$2"; shift 2
  rm -f "/ceremony/$name.pem"
  ostena ca "$kind" sign --root /ceremony/root-a --public-key "/ceremony/$name.pub" "$@" \
    --out "/ceremony/$name.pem" < /ceremony/shares > /dev/null
  install -m 0644 "/ceremony/$name.pem" "$keys/$name.pem"
}

cmd_setup() {
  umask 077
  [[ "$host" =~ ^[a-z0-9]([a-z0-9.-]*[a-z0-9])?$ && ! "$host" =~ ^[0-9.]+$ ]] \
    || die "OSTENA_HOST : un nom DNS en minuscules, pas une adresse ($host)"
  if [ ! -e /ceremony/done ]; then
    # Nothing kept from an interrupted preparation: no core has run on it.
    find /ceremony "$keys" -mindepth 1 -delete
    echo "== Racine de test et clés"
    ostena ca root init --name "Ostena test" --out /ceremony/root-a --out /ceremony/root-b \
      > /ceremony/root-init.txt
    { grep 'Dépositaire' /ceremony/root-init.txt | head -n 2 | sed 's/.*: //'; echo; } > /ceremony/shares
    local name
    for name in server issuing grant ssh-user-ca ssh-host-ca listener rdp-publisher; do
      new_key --key-out "$keys/$name.key" --public-out "/ceremony/$name.pub"
    done
    for name in audit grant-hybrid; do
      new_key --hybrid --key-out "$keys/$name.key" --public-out "/ceremony/$name.pub"
    done
    for name in ssh-command-mac totp recording; do
      ostena ca key new-mac --out "$keys/$name.key" > /dev/null
    done
    sign issuing issuing --name "Ostena test issuing"
    sign listener listener --name "Ostena test listeners"
    sign rdp-publisher rdp-publisher --name "Ostena test"
    install -m 0644 /ceremony/root-a/root.pem "$keys/root.pem"
    cat "$keys/root.pem" >> "$keys/rdp-publisher.pem"
    touch /ceremony/done
  fi

  # The name may change from one start to the next: the certificate and the
  # configuration follow it.
  echo "== Certificat et configuration pour $host"
  local names=(--name core --name 127.0.0.1 --name localhost)
  [ "$host" = localhost ] || names+=(--name "$host")
  sign server server "${names[@]}"
  cat > /etc/ostena/ostena.toml.new <<TOML
# Test environment (compose.yaml), written again at each start.
mode = "development"

[core]
tunnel_listen = "0.0.0.0:8443"
tls_root_ca = "$keys/root.pem"
tls_certificate = "$keys/server.pem"
tls_private_key = { file = "$keys/server.key" }
issuing_certificate = "$keys/issuing.pem"
issuing_private_key = { file = "$keys/issuing.key" }
grant_signing_key = { file = "$keys/grant.key" }
grant_hybrid_key = { file = "$keys/grant-hybrid.key" }

[core.audit]
signing_key = { file = "$keys/audit.key" }
# Sealed files would be immutable: docker compose down -v could not erase them.
worm = "disabled"

[core.retention]
recordings_days = 30
audit_days = 30
sessions_days = 30
accounts_days = 30

[core.ssh]
user_ca_key = { file = "$keys/ssh-user-ca.key" }
host_ca_key = { file = "$keys/ssh-host-ca.key" }
command_mac_key = { file = "$keys/ssh-command-mac.key" }
recording_key = { file = "$keys/recording.key" }
transcripts_dir = "/var/lib/ostena/transcripts"

# The native RDP doors of a Windows agent, and the .rdp files of the portal.
[core.rdp_native]
listener_certificate = "$keys/listener.pem"
listener_private_key = { file = "$keys/listener.key" }

[core.rdp_files]
publisher_certificate = "$keys/rdp-publisher.pem"
publisher_private_key = { file = "$keys/rdp-publisher.key" }
mode = "gateway"

[core.login]
listen = "0.0.0.0:8445"
totp_key = { file = "$keys/totp.key" }
ssh_hosts = ["$ssh_name"]
ssh_port = ${OSTENA_SSH_PORT:-2222}

[core.web]
listen = "0.0.0.0:8446"
origin = "https://$host:$web_port"

[core.notice]
fr = "Environnement de test : vos sessions sont enregistrées."
en = "Test environment: your sessions are recorded."

[core.database]
socket_dir = "/var/run/postgresql"
TOML
  chmod 0644 /etc/ostena/ostena.toml.new
  mv /etc/ostena/ostena.toml.new /etc/ostena/ostena.toml
  chown -R 10001:10000 "$keys"
  install -m 0644 "$keys/root.pem" /lab/root.pem
  install -m 0644 "$keys/root.pem" /ceremony/audit.pub /out/
}

cmd_provision() {
  wait_for 60 "core" bash -c 'exec 3<> /dev/tcp/core/8446'
  wait_for 30 "clé d'hôte de la cible" test -s /lab/target.pub
  if [ ! -e /lab/group-id ]; then
    cat /proc/sys/kernel/random/uuid > /lab/group-id.new
    core group add "$group" --id "$(cat /lab/group-id.new)"
    mv /lab/group-id.new /lab/group-id
  fi
  core group host-names "$group" --host-name "$ssh_name"
  # The subnet that Docker drew: it may change after `docker compose down`.
  printf '[[allow]]\nnetworks = ["%s"]\nports = ["22"]\n' "$(network)" > /tmp/policy.toml
  chmod 0644 /tmp/policy.toml
  core group policy "$group" /tmp/policy.toml
  if [ ! -e /lab/target-added ]; then
    core resource add "$target" --host "$target.ostena.test" --group "$group" --host-key /lab/target.pub
    core resource display-name --config /etc/ostena/ostena.toml "$target" "Serveur de test"
    core account add --resource "$target" "$account"
    touch /lab/target-added
  fi
  if [ ! -e /lab/agent-enrolled ]; then
    rm -f /lab/agent-token
    (umask 077; core agent token --group "$(cat /lab/group-id)" --out - > /lab/agent-token)
    chown 10001:10000 /lab/agent-token
  fi
}

cmd_agent() {
  local state=/var/lib/ostena-agent config=/etc/ostena/ostena.toml
  install -d -o 10001 -g 10000 -m 0700 "$state/run"
  cat > "$config" <<TOML
mode = "development"

[agent]
gateway_group = "$(cat /lab/group-id)"
core_address = "core:8443"
enrollment_address = "core:8444"
tls_certificate = "$state/agent.crt"
tls_private_key = "$state/agent.key"
tls_core_ca = "/lab/root.pem"
replay_journal = "$state/replay.journal"
control_endpoint = "$state/run/agent.sock"

[[agent.scope.allow]]
networks = ["$(network)"]
ports = ["22"]

[agent.ssh]
listen = ["0.0.0.0:2222"]
TOML
  if [ ! -e "$state/agent.crt" ]; then
    # The core opens the enrolment listener a few seconds after the token.
    wait_for 12 "enrôlement de l'agent" as_ostena ostena agent enroll --timeout 5 \
      --config "$config" --token-file /lab/agent-token
  fi
  touch /lab/agent-enrolled
  rm -f /lab/agent-token
  # The key of the agent on the target, once the service has made it, for the
  # address of this container.
  (
    until as_ostena ostena agent ssh-key --config "$config" --from "$(address)" --pty --line \
      > /lab/authorized_keys.new 2> /dev/null; do sleep 1; done
    chmod 0644 /lab/authorized_keys.new
    mv /lab/authorized_keys.new /lab/authorized_keys
  ) &
  exec setpriv --reuid=10001 --regid=10000 --clear-groups --no-new-privs \
    ostena agent run --config "$config"
}

cmd_target() {
  [ -e /lab/target_key ] || ssh-keygen -q -t ecdsa -b 256 -N "" -C "$target" -f /lab/target_key
  install -m 0600 /lab/target_key /etc/ssh/ssh_host_ecdsa_key
  install -m 0644 /lab/target_key.pub /lab/target.pub
  cat > /etc/ssh/sshd_config <<CONF
HostKey /etc/ssh/ssh_host_ecdsa_key
AuthorizedKeysFile /lab/authorized_keys
AllowUsers $account
PasswordAuthentication no
KbdInteractiveAuthentication no
PermitRootLogin no
Subsystem sftp internal-sftp
CONF
  exec /usr/sbin/sshd -D -e
}

cmd_user() {
  local name="${1:-}" role="${2:-admin}" out uri
  [ -n "$name" ] || die "usage : user <nom> [admin|policy|audit|supervisor]"
  # Run again after a typing error: only the password and the TOTP are redone.
  if ! core user list | awk -F'\t' -v n="$name" '$2 == n { found = 1 } END { exit !found }'; then
    core user add --display-name "$name" "$name"
    core user role-grant "$name" "$role"
    core right grant --user "$name" --resource "$target" --account "$account" --days 30
  fi
  core user set-password "$name"
  out="$(core user totp-enroll "$name")"
  uri="$(grep -o 'otpauth://[^ ]*' <<< "$out")"
  echo
  echo "Scannez ce code avec votre application d'authentification :"
  printf '%s' "$uri" | qrencode -t ANSIUTF8
  grep 'clé :' <<< "$out" | sed 's/^ */Ou saisissez la /'
  until core user totp-enroll "$name" --confirm; do echo "Code refusé, réessayez."; done
  echo
  echo "Compte prêt : https://$host:$web_port/"
}

cmd_windows_agent() {
  local name="${1:-}" targets="${2:-}" id
  [ -n "$name" ] && [ -n "$targets" ] \
    || die "usage : windows-agent <nom DNS de la passerelle> <réseau des cibles, 10.0.0.0/24>"
  local win="${name%%.*}"
  if [ ! -e "/lab/windows-$win" ]; then
    id="$(cat /proc/sys/kernel/random/uuid)"
    core group add "$win" --id "$id" --host-name "$name"
    echo "$id" > "/lab/windows-$win"
  fi
  id="$(cat "/lab/windows-$win")"
  printf '[[allow]]\nnetworks = ["%s"]\nports = ["3389", "445", "88"]\n' "$targets" > /tmp/policy.toml
  chmod 0644 /tmp/policy.toml
  core group policy "$win" /tmp/policy.toml
  rm -f /out/jeton.txt
  (umask 077; core agent token --group "$id" --ttl-mins 60 --out - > /out/jeton.txt)
  chown --reference=/out /out/jeton.txt
  cat <<TXT

Dans le dossier ostena-test : root.pem et jeton.txt (un seul usage, 60 minutes).
Copiez-les avec le MSI de l'agent sur $name, puis, en administrateur :

  msiexec /i ostena-agent-<version>-x64.msi /qn /l*v ostena-install.log COREADDRESS=$host:${OSTENA_TUNNEL_PORT:-8443} ENROLLMENTADDRESS=$host:${OSTENA_ENROLL_PORT:-8444} GATEWAYGROUP=$id ROOTCAFILE=%CD%\\root.pem ROOTFINGERPRINT=$(fingerprint /lab/root.pem) ENROLLTOKENFILE=%CD%\\jeton.txt

Groupe de passerelles à donner aux ressources RDP : $win
TXT
  [ "$host" != localhost ] \
    || echo "ATTENTION : OSTENA_HOST vaut localhost, une autre machine ne joindra pas le core." >&2
}

command="${1:-}"
[ $# -eq 0 ] || shift
case "$command" in
  setup) cmd_setup ;;
  provision) cmd_provision ;;
  agent) cmd_agent ;;
  target) cmd_target ;;
  user) cmd_user "$@" ;;
  windows-agent) cmd_windows_agent "$@" ;;
  *) sed -n '6,15p' "$0" | sed 's/^# \{0,1\}//' >&2; exit 2 ;;
esac
