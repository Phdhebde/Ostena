#!/usr/bin/env bash
# Steps of the test environment (compose.yaml at the root of the repository,
# ADR-0027), run inside the containers. Tests only: keys in plain files, the
# root of the PKI beside them.
#
#   test-lab setup                     PKI, keys and configuration of the core
#   test-lab provision                 gateway group, targets, web applications,
#                                      test accounts, agent token
#   test-lab vault                     the vault, opened at each start
#   test-lab vault-link                the vault in the configuration of the core
#   test-lab provision-vault           core and agent paired with the vault, the
#                                      accounts it keeps
#   test-lab unseal                    opens the vault again, sealed by hand
#   test-lab agent                     the Linux gateway agent
#   test-lab target                    the SSH target
#   test-lab directory                 the LDAPS directory
#   test-lab desktop                   the VNC target
#   test-lab bench                     the web applications of the project
#   test-lab user <name> [role]        a user of the portal: password, TOTP
#                                      (role: admin by default, policy, audit
#                                      or supervisor)
#   test-lab access <name>             every test destination to a user
#   test-lab code <name>               the code of a test account, now
#
# Volumes: /etc/ostena (configuration, keys), /ceremony (root), /lab
# (exchanges between the containers), /vault (the vault: configuration, state
# and shares), /out (files given to the host).
set -euo pipefail

# What the other machines and the clients of this one call the core.
host="${OSTENA_HOST:-localhost}"
# The portal and the web applications have names of their own: a browser
# takes every *.localhost for this machine, without DNS.
portal="${OSTENA_HOST:-ostena.localhost}"
apps_domain="${OSTENA_APPS_DOMAIN:-apps.localhost}"
direct="https://${OSTENA_DIRECT_HOST:-grafana.localhost}:${OSTENA_DIRECT_PORT:-8447}"
# The name of the native SSH access: the core refuses localhost there.
ssh_name="$host"
[ "$host" != localhost ] || ssh_name=127.0.0.1
web_port="${OSTENA_WEB_PORT:-8446}"
keys=/etc/ostena/keys
group="test"
target=srv-test
account=testeur
# Until the vault changes it, at once.
first_password=operateur-de-test
# VNC reads eight characters at most.
desktop_password=bureau-7
# The directory: the password of its service account, and of its people.
base=dc=ostena,dc=test
bind_password=lecture-de-test
people_password=annuaire-de-test
people=/lab/people.tsv
# What the others may know of the vault: its fingerprint, its SSH authority.
known=/lab/vault

die() { echo "ostena-test : $*" >&2; exit 1; }
as_ostena() { setpriv --reuid=10001 --regid=10000 --clear-groups --no-new-privs "$@"; }
core() { as_ostena ostena core "$@"; }
# The network of this container, that the agent and the target share.
network() { ip -4 route show dev eth0 scope link | awk 'NR == 1 { print $1 }'; }
address() { ip -4 -o addr show dev eth0 | awk 'NR == 1 { sub("/.*", "", $4); print $4 }'; }
# Docker makes ostena-test as root: on Linux, the owner of the repository could
# neither read the page of the accounts nor erase it. Docker Desktop has no
# owner to change.
give_out() { chown -R --reference=/host/compose.yaml /out 2> /dev/null || true; }
wait_for() { # <seconds> <what> <command...>
  local left="$1" what="$2"; shift 2
  until "$@" > /dev/null 2>&1; do
    left=$((left - 1))
    [ "$left" -gt 0 ] || die "$what : toujours absent"
    sleep 1
  done
}

# once <mark> <command...>: a step that a second start does not redo.
once() {
  local mark="/lab/$1"; shift
  # Not in a condition: bash would go on after a failed command.
  if [ ! -e "$mark" ]; then
    "$@"
    touch "$mark"
  fi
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
  local name
  umask 077
  [[ "$host" =~ ^[a-z0-9]([a-z0-9.-]*[a-z0-9])?$ && ! "$host" =~ ^[0-9.]+$ ]] \
    || die "OSTENA_HOST : un nom DNS en minuscules, pas une adresse ($host)"
  [ "$portal" != localhost ] \
    || die "OSTENA_HOST=localhost : retirez ce réglage, le portail est alors https://ostena.localhost:$web_port/"
  if [ ! -e /ceremony/done ]; then
    # Nothing kept from an interrupted preparation: no core has run on it.
    find /ceremony "$keys" -mindepth 1 -delete
    echo "== Racine de test et clés"
    ostena ca root init --name "Ostena test" --out /ceremony/root-a --out /ceremony/root-b \
      > /ceremony/root-init.txt
    { grep 'Dépositaire' /ceremony/root-init.txt | head -n 2 | sed 's/.*: //'; echo; } > /ceremony/shares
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

  # What came after the first version of this environment.
  for name in federation direct; do
    [ -e "$keys/$name.key" ] || new_key --key-out "$keys/$name.key" --public-out "/ceremony/$name.pub"
  done
  setup_apps

  # The name may change from one start to the next: the certificate and the
  # configuration follow it.
  echo "== Certificat et configuration pour $portal"
  local names=(--name core --name 127.0.0.1 --name localhost --name ostena.localhost --name "*.$apps_domain")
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
ssh_port = ${OSTENA_SSH_PORT:-2223}

[core.web]
listen = "0.0.0.0:8446"
origin = "https://$portal:$web_port"
apps_domain = "$apps_domain"
# Every browser of the Docker host has the address of the bridge, and each
# web application open holds up to six connections of its own.
connections_per_source = 256
max_connections = 1024

# Ostena, identity provider of the two Grafana that trust it.
[core.federation]
signing_key = { file = "$keys/federation.key" }
listen = "0.0.0.0:8449"
issuer = "https://core:8449"

$(vault_section)

# The directory of the company: annuaire/lea, or lea@ostena.test. The members
# of its group "exploitation" only.
[core.identity]
sync_interval_secs = 60

[[core.identity.ldap]]
name = "annuaire"
kind = "openldap"
servers = ["ldaps://annuaire.ostena.test"]
ca_bundle = "$keys/apps-ca.pem"
bind_dn = "cn=ostena,$base"
bind_password = { file = "$keys/directory.password" }
user_base = "ou=personnes,$base"
group_base = "ou=groupes,$base"
suffixes = ["ostena.test"]
groups = [{ directory = "cn=exploitation,ou=groupes,$base", group = "exploitation" }]

[core.notice]
fr = "Environnement de test : vos sessions sont enregistrées."
en = "Test environment: your sessions are recorded."

[core.database]
socket_dir = "/var/run/postgresql"
TOML
  chmod 0644 /etc/ostena/ostena.toml.new
  mv /etc/ostena/ostena.toml.new /etc/ostena/ostena.toml
  install -m 0644 /lab/apps/ca.pem "$keys/apps-ca.pem"
  printf '%s' "$bind_password" > "$keys/directory.password"
  chown -R 10001:10000 "$keys"
  install -m 0644 "$keys/root.pem" /lab/root.pem
  install -m 0644 "$keys/root.pem" /ceremony/audit.pub /out/
  give_out
}

# The vault of the core, once it has drawn its authority.
vault_section() {
  [ -s "$known/authority" ] || return 0
  cat <<TOML
[core.vault]
address = "vault:7443"
authority_fingerprint = "$(cat "$known/authority")"
state_dir = "/var/lib/ostena/vault"
# The screen "Mots de passe" of the portal.
checkout = true
TOML
}

# At the first start only: setup came before the vault.
cmd_vault_link() {
  local config=/etc/ostena/ostena.toml
  grep -q '^\[core.vault\]' "$config" && return
  cp "$config" "$config.new"
  { echo; vault_section; } >> "$config.new"
  chmod 0644 "$config.new"
  mv "$config.new" "$config"
}

vault() { ostena vault "$@" --config /vault/vault.toml; }
vault_state() { vault status --json 2> /dev/null | python3 -c 'import json, sys; print(json.load(sys.stdin)[sys.argv[1]] or "")' "$1" 2> /dev/null; }
address_of() { getent ahostsv4 "$1" | awk '{ print $1; exit }'; }

cmd_unseal() {
  local share
  [ "$(vault_state state)" != unsealed ] || { echo "Le coffre est déjà ouvert."; return; }
  while read -r share; do vault unseal --stdin <<< "$share" > /dev/null; done < <(head -n 3 /vault/shares)
  echo "Coffre ouvert."
}
cmd_vault_open() { [ -s "$known/ssh-ca.pub" ] && [ "$(vault_state state)" = unsealed ]; }

# vault_config <address of the core, or nothing>
vault_config() {
  cat > /vault/vault.toml.new <<TOML
# Test environment (compose.yaml), written again at each start.
mode = "development"

[vault]
listen = "$(address):7443"
control_socket = "/vault/run/control.sock"
state_dir = "/vault/state"

# The names of the accounts of the PostgreSQL image: a server of its own.
[vault.database]
name = "ostena"
user = "ostena"
migration_user = "ostena_admin"
TOML
  # The vault changes passwords only where it knows which addresses are the
  # bastion's, never to be joined.
  [ -z "$1" ] || cat >> /vault/vault.toml.new <<TOML

[vault.rotation]
retry_secs = 5

[[vault.scope.allow]]
networks = ["$(network)"]
ports = ["22"]

[[vault.scope.infrastructure]]
role = "core"
networks = ["$1"]
TOML
  chmod 0644 /vault/vault.toml.new
  mv /vault/vault.toml.new /vault/vault.toml
}

cmd_vault() {
  local core_at="" now pid=""
  install -d -o 10001 -g 10000 -m 0700 /vault/run /vault/state
  install -d -m 0755 "$known"
  rm -f /vault/run/control.sock
  core_at="$(address_of core || true)"
  vault_config "$core_at"
  setpriv --reuid=70 --regid=10000 --clear-groups ostena vault db init --config /vault/vault.toml
  setpriv --reuid=10002 --regid=10000 --clear-groups ostena vault migrate --config /vault/vault.toml
  trap '[ -z "$pid" ] || kill "$pid" 2> /dev/null; wait; exit 0' TERM INT
  while :; do
    # Not through as_ostena: the signals must reach the vault itself.
    setpriv --reuid=10001 --regid=10000 --clear-groups --no-new-privs ostena vault run --config /vault/vault.toml &
    pid=$!
    wait_for 30 "coffre" vault status
    if [ "$(vault_state state)" = uninitialised ]; then
      (umask 077; vault init > /vault/init.txt)
      sed -n 's/^part [0-9]* : //p' /vault/init.txt > /vault/shares.new
      [ "$(wc -l < /vault/shares.new)" = 5 ] || die "parts du coffre illisibles"
      chmod 0600 /vault/shares.new
      mv /vault/shares.new /vault/shares
    fi
    cmd_unseal
    vault_state authority > "$known/authority"
    vault ssh-ca > "$known/ssh-ca.pub"
    chmod 0644 "$known"/*
    # The core gets its address after the vault, and may get another one.
    while kill -0 "$pid" 2> /dev/null; do
      sleep 2 & wait $! || true
      now="$(address_of core || true)"
      if [ -n "$now" ] && [ "$now" != "$core_at" ]; then
        core_at="$now"
        vault_config "$core_at"
        kill "$pid"
        wait "$pid" || true
        continue 2
      fi
    done
    wait "$pid" || true
    die "le coffre s'est arrêté"
  done
}

# The certificates of the web applications: an authority of their own, that
# the agent trusts, and the one of the direct access, for browsers.
setup_apps() {
  local dir=/lab/apps app
  install -d -m 0755 "$dir"
  if [ ! -e "$dir/ca.pem" ]; then
    (
      cd "$dir"
      openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -noenc -days 3650 -sha256 \
        -subj "/CN=Applications de test" -addext "basicConstraints=critical,CA:TRUE" \
        -addext "keyUsage=critical,keyCertSign" -keyout ca.key -out ca.new
      for app in apps:ec:'*.ostena.test' old:rsa:console-ancienne.ostena.test; do
        IFS=: read -r app kind san <<< "$app"
        local new=(-newkey rsa:2048)
        [ "$kind" = rsa ] || new=(-newkey ec -pkeyopt ec_paramgen_curve:P-256)
        openssl req -x509 -CA ca.new -CAkey ca.key "${new[@]}" -noenc -days 3650 -sha256 -subj "/CN=$app" \
          -addext "basicConstraints=critical,CA:FALSE" -addext "extendedKeyUsage=serverAuth" \
          -addext "subjectAltName=DNS:$san" -keyout "$app.key" -out "$app.pem"
      done
      printf 'automate:%s\n' "$(openssl passwd -apr1 node-red-de-test)" > htpasswd
      chmod 0644 ./*.pem ca.new htpasswd
      rm ca.key
      mv ca.new ca.pem
    )
  fi
  # The accounts that the agent plays, one file each (agent.web.accounts_dir).
  install -d -o 10001 -g 10000 -m 0700 /lab/web-accounts
  printf 'editeur' > /lab/web-accounts/grafana-editeur.cred
  printf 'lecteur' > /lab/web-accounts/grafana-lecteur.cred
  printf 'gitea-de-test' > /lab/web-accounts/demo.cred
  printf 'node-red-de-test' > /lab/web-accounts/automate.cred
  chown 10001:10000 /lab/web-accounts/*
  sign server direct --name "$(sed 's|https://||; s|:.*||' <<< "$direct")"
  install -m 0644 "$keys/direct.pem" "$dir/direct.pem"
  install -m 0600 "$keys/direct.key" "$dir/direct.key"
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
  # Left alone otherwise: it may have been changed in the portal.
  printf '[[allow]]\nnetworks = ["%s"]\nports = ["22", "443", "5900", "8443"]\n' "$(network)" > /tmp/policy.toml
  chmod 0644 /tmp/policy.toml
  if ! cmp -s /tmp/policy.toml /lab/policy.toml; then
    core group policy "$group" /tmp/policy.toml
    cp /tmp/policy.toml /lab/policy.toml
  fi
  if [ ! -e /lab/target-added ]; then
    core resource add "$target" --host "$target.ostena.test" --group "$group" --host-key /lab/target.pub
    core resource display-name --config /etc/ostena/ostena.toml "$target" "Serveur de test"
    core account add --resource "$target" "$account"
    touch /lab/target-added
  fi
  provision_apps
  provision_people
  if [ ! -e /lab/agent-enrolled ]; then
    rm -f /lab/agent-token
    (umask 077; core agent token --group "$(cat /lab/group-id)" --out - > /lab/agent-token)
    chown 10001:10000 /lab/agent-token
  fi
}

# app <name> <display name> <host[:port]> <accounts> <options of resource add...>
app() {
  local name="$1" shown="$2" where="$3" accounts="$4" port=443 one; shift 4
  [[ "$where" != *:* ]] || port="${where#*:}"
  core resource add "$name" --host "${where%:*}" --port "$port" --group "$group" --web-origin "https://$where" "$@"
  core resource display-name --config /etc/ostena/ostena.toml "$name" "$shown"
  for one in $accounts; do core account add --resource "$name" "$one"; done
}
# trusting <name> <options of federation add...>: its client_id and secret,
# where its container reads them.
trusting() {
  local name="$1" out; shift
  rm -f "/lab/federation/$name.secret"
  out="$(core federation add "$name" "$@" --secret-out "/lab/federation/$name.secret" \
    --attribute 'preferred_username={user.name}' --attribute 'name={user.display_name}' \
    --attribute 'email={user.name}@ostena.test' --attribute role=Editor)"
  grep -oE '[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}' <<< "$out" | head -n 1 | tr -d '\n' > "/lab/federation/$name.id"
  chmod 0644 "/lab/federation/$name".*
}

add_apps() {
  # Shown by the proxy of the agent, in the browser of the person.
  app grafana "Grafana (compte par en-tête)" grafana.ostena.test "grafana-editeur grafana-lecteur" \
    --web-auth header --web-auth-param X-WEBAUTH-USER --web-auth-param ''
  app gitea "Gitea (formulaire de connexion)" gitea.ostena.test demo \
    --web-auth form --web-auth-param /user/login --web-auth-param user_name --web-auth-param password \
    --web-form-hidden-fields
  app node-red "Node-RED (mot de passe HTTP)" node-red.ostena.test automate --web-auth basic
  app banc "Banc d'essai (proxy)" banc.ostena.test visiteur --web-origin https://banc-api.ostena.test
  # In the isolated browser of the agent: only pictures reach the person.
  app banc-isole "Banc d'essai (navigateur isolé)" banc.ostena.test visiteur \
    --web-origin https://banc-api.ostena.test --web-mode isolated
  app node-red-isole "Node-RED (navigateur isolé)" node-red-isole.ostena.test visiteur --web-mode isolated
  app console-ancienne "Console ancienne, TLS 1.2 (navigateur isolé)" console-ancienne.ostena.test:8443 visiteur \
    --web-mode isolated --web-tls12
  app banc-surveille "Banc d'essai sous surveillance (superviseur exigé)" banc.ostena.test visiteur \
    --web-origin https://banc-api.ostena.test --web-mode isolated
  core supervision require --resource banc-surveille
}
add_trusting_apps() {
  install -d -o 10001 -g 10000 -m 0755 /lab/federation
  app grafana-sso "Grafana (connexion par Ostena, proxy)" grafana-sso.ostena.test equipe
  trusting grafana-sso --through-agent --redirect-uri https://grafana-sso.ostena.test/login/generic_oauth
  trusting grafana-direct --group "$group" --start-url "$direct/login/generic_oauth" \
    --redirect-uri "$direct/login/generic_oauth"
  core resource display-name --config /etc/ostena/ostena.toml grafana-direct "Grafana (connexion par Ostena, accès direct)"
  core account add --resource grafana-direct equipe
}
group_apps() {
  local one
  core account-group create applications
  for one in grafana-editeur@grafana grafana-lecteur@grafana demo@gitea automate@node-red visiteur@banc \
    visiteur@banc-isole visiteur@node-red-isole visiteur@console-ancienne visiteur@banc-surveille \
    equipe@grafana-sso equipe@grafana-direct; do
    core account-group add applications "$one"
  done
  core account-group create applications-lecture
  for one in grafana-lecteur@grafana demo@gitea automate@node-red visiteur@banc visiteur@banc-isole \
    visiteur@node-red-isole; do
    core account-group add applications-lecture "$one"
  done
}
seed_gitea() {
  local url=https://gitea.ostena.test/api/v1
  wait_for 120 "Gitea" curl -sf --cacert /lab/apps/ca.pem "$url/version"
  curl -sSf --cacert /lab/apps/ca.pem -u demo:gitea-de-test -H 'Content-Type: application/json' \
    -d '{"name":"essai","description":"Dépôt de test","auto_init":true,"default_branch":"main"}' "$url/user/repos" > /dev/null
}
provision_apps() {
  echo "== Applications web"
  once apps-added add_apps > /dev/null
  once apps-trusting add_trusting_apps > /dev/null
  once apps-grouped group_apps > /dev/null
  once gitea-seeded seed_gitea
}

user_exists() { core user list | awk -F'\t' -v n="$1" '$2 == n { found = 1 } END { exit !found }'; }
full_access() {
  core right grant --user "$1" --resource "$target" --account "$account" --days 365 --allow transfer
  [ ! -e "$known/accounts" ] || vault_access "$1"
  [ ! -e "$known/desktop" ] || desktop_access "$1"
  web_access "$1"
}
web_access() {
  core rule create --user "$1" --account-group applications --protocol web --days 365 --max-session-mins 480 \
    --allow write --allow upload --allow download --allow clipboard
}
# person <name> <displayed name> <what for> <access> [role]
person() {
  local name="$1" shown="$2" purpose="$3" access="$4" role="${5:-}" password out uri
  if user_exists "$name"; then
    echo "Le compte $name existe déjà : laissé tel quel, sans page de codes."
    return
  fi
  password="essai-$(python3 -c 'import secrets; print("-".join(secrets.token_hex(2) for _ in range(4)))')"
  core user add --display-name "$shown" "$name" > /dev/null
  core user set-password --stdin "$name" <<< "$password"
  out="$(core user totp-enroll "$name")"
  uri="$(grep -o 'otpauth://[^ ]*' <<< "$out")"
  core user totp-enroll "$name" --confirm --stdin <<< "$(code_of "$uri")"
  [ -z "$role" ] || core user role-grant "$name" "$role"
  case "$access" in
    full) full_access "$name" ;;
    read)
      core rule create --user "$name" --account-group applications-lecture --protocol web --days 365 ;;
  esac
  (umask 077; printf '%s\t%s\t%s\t%s\n' "$name" "$password" "$uri" "$purpose" >> "$people")
}
# Léa exists in the directory only; the core learns her from there.
add_directory_people() {
  local out uri
  core rule create --user-group exploitation --account-group applications --protocol web --days 365 --max-session-mins 480 \
    --allow write > /dev/null
  wait_for 90 "Léa, de l'annuaire" user_exists annuaire/lea
  out="$(core user totp-enroll annuaire/lea)"
  uri="$(grep -o 'otpauth://[^ ]*' <<< "$out")"
  core user totp-enroll annuaire/lea --confirm --stdin <<< "$(code_of "$uri")"
  (umask 077; printf '%s\t%s\t%s\t%s\n' lea@ostena.test "$people_password" "$uri" \
    "Son compte vient de l'annuaire de l'entreprise (LDAPS) : applications web, par son groupe." >> "$people")
}
code_of() { python3 /opt/ostena-test/accounts.py code "$(sed 's/.*[?&]secret=//; s/&.*//' <<< "$1")"; }
provision_people() {
  echo "== Comptes de test"
  once person-alice person alice "Alice Martin" "Administre : utilisateurs, droits, passerelles, destinations. A aussi accès à tout." full admin
  once person-paul person paul "Paul Leroy" "Accorde ou refuse les demandes d'accès, gère les droits." none policy
  once person-bob person bob "Bob Petit" "Relit le journal et les enregistrements." none audit
  once person-sam person sam "Sam Dubois" "Surveille les sessions en cours, écrit, coupe." none supervisor
  once person-chloe person chloe "Chloé Bernard" "Utilisatrice : tous les accès, avec fichiers et presse-papiers." full
  once person-david person david "David Moreau" "Utilisateur en lecture seule : applications web, sans écrire ni transférer." read
  once person-emma person emma "Emma Roux" "Utilisatrice sans aucun droit. Demandes, Nouvelle demande, autre destination : machine srv-test, compte testeur, Terminal. Paul l'accorde." none
  once person-lea add_directory_people
  if [ -s "$people" ]; then
    (umask 077; python3 /opt/ostena-test/accounts.py page "$people" "https://$portal:$web_port/" > /out/comptes.html)
    give_out
  fi
}

resource_id() { core resource list | awk -F'\t' -v n="$1" '$2 == n { print $1; exit }'; }
# What the vault believes, it is told by its administrator: here, by us.
cmd_provision_vault() {
  local out id print gid host_key sheet
  gid="$(cat /lab/group-id)"
  wait_for 60 "coffre prêt à changer les mots de passe" vault_rotates
  if [ ! -e "$known/core-paired" ]; then
    echo "== Le core et le coffre"
    out="$(vault peer token --role core --label core | head -n 1 | core vault pair --stdin --replace)"
    id="$(grep -oE 'peer confirm [^ ]+' <<< "$out" | cut -d' ' -f3)"
    print="$(grep -oE 'fingerprint [0-9a-f]{64}' <<< "$out" | cut -d' ' -f2)"
    vault peer confirm "$id" --fingerprint "$print" > /dev/null
    touch "$known/core-paired"
  fi
  wait_for 60 "enrôlement de l'agent" test -e /lab/agent-enrolled
  id="$(core agent list | grep -oE '[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}' | head -n 1)"
  if [ ! -e "$known/agent-paired" ]; then
    echo "== La passerelle et le coffre"
    (umask 077; vault peer token --role agent --agent "$id" --group "$gid" --label agent | head -n 1 > "$known/agent-token.new")
    chown 10001:10000 "$known/agent-token.new"
    mv "$known/agent-token.new" "$known/agent-token"
    wait_for 60 "agent appairé au coffre" test -e "$known/agent-paired"
  fi
  vault peer addresses "$id" "$(network)" > /dev/null
  once vault/accounts add_vault_accounts > /dev/null
  once vault/desktop add_desktop > /dev/null
  echo "== Coffre prêt"
}
vault_rotates() { grep -q '^\[vault.rotation\]' /vault/vault.toml && cmd_vault_open; }

add_vault_accounts() {
  local gid host_key sheet name
  echo "== Comptes gardés par le coffre"
  gid="$(cat /lab/group-id)"
  host_key="$(ssh-keygen -lf /lab/target.pub | awk '{ print $2 }')"
  # A certificate for each session, no password at all.
  core account add --resource "$target" exploit
  vault secret put --type ssh-certificate --resource "$(resource_id "$target")" --group "$gid" --account exploit \
    --destination "$target.ostena.test:22,ssh-host-key=$host_key" --label "srv-test, certificat" > /dev/null
  core account source exploit vault --resource "$target"
  # A password that nobody knows, changed after each session, and that Paul
  # may let someone see.
  app console-serveur "Console de srv-test (mot de passe du coffre)" console-serveur.ostena.test operateur --web-auth basic
  sheet="$(vault secret put --resource "$(resource_id console-serveur)" --group "$gid" --account operateur \
    --destination console-serveur.ostena.test:443,pki-name=console-serveur.ostena.test \
    --label "srv-test, console" --stdin <<< "$first_password")"
  core account source operateur vault --resource console-serveur
  vault rotation set "$sheet" --after-session --linux "$target.ostena.test:22,ssh-host-key=$host_key" \
    --linux-user ostena-rotation > /dev/null
  vault checkout allow "$sheet" --minutes 5 > /dev/null
  vault rotation run "$sheet" --wait 60
  core account-group add applications operateur@console-serveur
  for name in alice chloe; do ! user_exists "$name" || vault_access "$name"; done
}
add_desktop() {
  core resource add bureau --host bureau.ostena.test --group "$group" --vnc-port 5900 --vnc-name bureau.ostena.test
  core resource display-name --config /etc/ostena/ostena.toml bureau "Bureau Linux (écran distant)"
  core account add --resource bureau bureau
  vault secret put --resource "$(resource_id bureau)" --group "$(cat /lab/group-id)" --account bureau \
    --destination bureau.ostena.test:5900,pki-name=bureau.ostena.test --label "bureau, VNC" --stdin <<< "$desktop_password"
  core account source bureau vault --resource bureau
  core account-group create bureaux
  core account-group add bureaux bureau@bureau
  for name in alice chloe; do ! user_exists "$name" || desktop_access "$name"; done
}
desktop_access() {
  core rule create --user "$1" --account-group bureaux --protocol vnc --days 365 --max-session-mins 480 --allow clipboard
}
vault_access() { core right grant --user "$1" --resource "$target" --account exploit --days 365 --allow transfer; }

cmd_access() {
  [ -n "${1:-}" ] || die "usage : access <nom>"
  user_exists "$1" || die "compte inconnu : $1"
  web_access "$1"
}

cmd_code() {
  local uri
  uri="$(awk -F'\t' -v n="${1:-}" '$1 == n { print $3 }' "$people" 2> /dev/null)"
  [ -n "$uri" ] || die "usage : code <compte de ostena-test/comptes.html>"
  code_of "$uri"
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
ports = ["22", "443", "5900", "8443"]

[agent.vault]
address = "vault:7443"
authority_fingerprint = "$(cat "$known/authority")"

# Never a target.
[[agent.infrastructure]]
role = "vault"
addresses = ["$(address_of vault)"]

# A web application counts for 15 minutes after its tab is closed: with the
# default (8), opening every one of them in turn would be refused.
[agent.sessions]
max_sessions_per_user = 64

[agent.ssh]
listen = ["0.0.0.0:2222"]

[agent.web]
ca_bundle = "/lab/apps/ca.pem"
accounts_dir = "/lab/web-accounts"
secret_storage = "plain"

[agent.web.isolated]

[agent.vnc]
pki_ca_bundle = "/lab/apps/ca.pem"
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
  # Its token for the vault comes later, from provision-vault.
  (
    while [ ! -e "$known/agent-paired" ]; do
      if [ -s "$known/agent-token" ] \
        && as_ostena ostena agent vault-enroll --config "$config" --stdin < "$known/agent-token"; then
        touch "$known/agent-paired"
        rm -f "$known/agent-token"
      fi
      sleep 1
    done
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
TrustedUserCAKeys $known/ssh-ca.pub
AuthorizedPrincipalsFile /etc/ssh/principals/%u
AllowUsers $account exploit operateur ostena-rotation
PasswordAuthentication no
KbdInteractiveAuthentication no
PermitRootLogin no
Subsystem sftp internal-sftp

# The vault proves each new password by opening the account with it.
Match User operateur
    PasswordAuthentication yes
CONF
  echo exploit > /etc/ssh/principals/exploit
  echo ostena-rotation > /etc/ssh/principals/ostena-rotation
  local kept=/var/lib/srv-test/operateur now
  chmod 0700 /var/lib/srv-test
  if [ -s "$kept" ]; then
    usermod --password "$(cat "$kept")" operateur
  else
    chpasswd <<< "operateur:$first_password"
  fi
  # The container may be made again: its accounts would be those of the image,
  # and the vault would find a password it does not know.
  (
    umask 077
    while :; do
      now="$(awk -F: '$1 == "operateur" { print $2 }' /etc/shadow)"
      [ "$now" = "$(cat "$kept" 2> /dev/null)" ] || { printf '%s' "$now" > "$kept.new"; mv "$kept.new" "$kept"; }
      sleep 1
    done
  ) &
  python3 -W ignore /opt/ostena-test/server-console.py &
  exec /usr/sbin/sshd -D -e
}

cmd_directory() {
  local name
  install -o openldap -g openldap -m 0600 /lab/apps/apps.key /etc/ldap/server.key
  cat > /etc/ldap/slapd.conf <<CONF
include /etc/ldap/schema/core.schema
include /etc/ldap/schema/cosine.schema
include /etc/ldap/schema/inetorgperson.schema
modulepath /usr/lib/ldap
moduleload back_mdb
TLSCertificateFile /lab/apps/apps.pem
TLSCertificateKeyFile /etc/ldap/server.key
TLSProtocolMin 3.4
database mdb
suffix "$base"
rootdn "cn=admin,$base"
rootpw $(slappasswd -s "$bind_password")
directory /var/lib/ldap
access to attrs=userPassword by anonymous auth by * none
access to * by dn.exact="cn=ostena,$base" read by * none
CONF
  if [ ! -e /var/lib/ldap/data.mdb ]; then
    {
      printf 'dn: %s\nobjectClass: organization\nobjectClass: dcObject\no: Entreprise de test\ndc: ostena\n\n' "$base"
      printf 'dn: cn=ostena,%s\nobjectClass: organizationalRole\nobjectClass: simpleSecurityObject\ncn: ostena\nuserPassword: %s\n\n' \
        "$base" "$(slappasswd -s "$bind_password")"
      for name in personnes groupes; do
        printf 'dn: ou=%s,%s\nobjectClass: organizationalUnit\nou: %s\n\n' "$name" "$base" "$name"
      done
      for name in lea:Garnier hugo:Lambert; do
        printf 'dn: uid=%s,ou=personnes,%s\nobjectClass: inetOrgPerson\nuid: %s\ncn: %s %s\nsn: %s\nmail: %s@ostena.test\nuserPassword: %s\n\n' \
          "${name%:*}" "$base" "${name%:*}" "$(sed 's/^lea$/Léa/; s/^hugo$/Hugo/' <<< "${name%:*}")" "${name#*:}" \
          "${name#*:}" "${name%:*}" "$(slappasswd -s "$people_password")"
      done
      printf 'dn: cn=exploitation,ou=groupes,%s\nobjectClass: groupOfNames\ncn: exploitation\nmember: uid=lea,ou=personnes,%s\n' \
        "$base" "$base"
    } > /tmp/people.ldif
    slapadd -f /etc/ldap/slapd.conf -l /tmp/people.ldif
  fi
  chown -R openldap:openldap /var/lib/ldap
  exec slapd -d none -h ldaps:/// -f /etc/ldap/slapd.conf -u openldap -g openldap
}

cmd_desktop() {
  local home=/home/testeur
  install -d -o testeur -g testeur -m 0700 "$home/.vnc" "$home/.icewm"
  vncpasswd -f <<< "$desktop_password" > "$home/.vnc/passwd"
  install -m 0600 /lab/apps/apps.key "$home/.vnc/key.pem"
  printf '%s\n' 'prog "Terminal" xterm xterm' 'prog "Fichiers" folder pcmanfm' 'prog "Texte" editor mousepad' \
    'prog "Calculatrice" calc galculator' | tee "$home/.icewm/toolbar" > "$home/.icewm/menu"
  printf 'Bienvenue sur le bureau de test d%sOstena.\n\nVotre session est enregistrée : elle se revoit dans le portail.\n' "'" \
    > "$home/bienvenue.txt"
  chown -R testeur:testeur "$home"
  rm -f /tmp/.X1-lock /tmp/.X11-unix/X1
  # shellcheck disable=SC2016
  exec setpriv --reuid=testeur --regid=testeur --clear-groups --no-new-privs env HOME="$home" USER=testeur DISPLAY=:1 bash -c '
    Xvnc :1 -rfbport 5900 -geometry 1440x900 -depth 24 -desktop bureau -SecurityTypes X509Vnc \
      -X509Cert /lab/apps/apps.pem -X509Key "$HOME/.vnc/key.pem" -PasswordFile "$HOME/.vnc/passwd" -AlwaysShared &
    server=$!
    until [ -S /tmp/.X11-unix/X1 ]; do sleep 0.2; done
    cd
    icewm-session &
    sleep 2
    mousepad bienvenue.txt &
    xterm -geometry 90x24+520+260 &
    wait "$server"'
}

cmd_user() {
  local name="${1:-}" role="${2:-admin}" out uri
  [ -n "$name" ] || die "usage : user <nom> [admin|policy|audit|supervisor]"
  # Run again after a typing error: only the password and the TOTP are redone.
  if ! user_exists "$name"; then
    core user add --display-name "$name" "$name"
    core user role-grant "$name" "$role"
    full_access "$name"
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
  echo "Compte prêt : https://$portal:$web_port/"
}

command="${1:-}"
[ $# -eq 0 ] || shift
case "$command" in
  setup) cmd_setup ;;
  provision) cmd_provision ;;
  agent) cmd_agent ;;
  vault) cmd_vault ;;
  vault-open) cmd_vault_open ;;
  vault-link) cmd_vault_link ;;
  provision-vault) cmd_provision_vault ;;
  unseal) cmd_unseal ;;
  target) cmd_target ;;
  directory) cmd_directory ;;
  desktop) cmd_desktop ;;
  bench) exec setpriv --reuid=65534 --regid=65534 --clear-groups --no-new-privs python3 -u /opt/ostena-test/bench.py ;;
  user) cmd_user "$@" ;;
  access) cmd_access "$@" ;;
  code) cmd_code "$@" ;;
  *) sed -n '6,24p' "$0" | sed 's/^# \{0,1\}//' >&2; exit 2 ;;
esac
