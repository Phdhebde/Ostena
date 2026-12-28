<!-- source: 89e1dd78c65b -->
# Installation guide: offline all-in-one node

This guide installs an Ostena **all-in-one node**: the core, its PostgreSQL database and a Debian gateway agent on **a single Debian 12 machine**, **without any network access** during the installation, from the offline *bundle*. It ends with an SSH session opened through the bastion to a target. The choices are described in [ADR-0032](adr/0032-installation-tout-en-un.md).

The whole path takes **less than 30 minutes**. The CI proves it at every change: the `all-in-one` job runs the blocks of the French version of this guide, exactly as they are written, on a Debian 12 cut off from the network, times each step and fails beyond 30 minutes (see "What the CI verifies"). The commands are the same in both languages.

The node runs in **production mode**: keys in encrypted systemd credentials, PostgreSQL reached only through its Unix socket with `peer` authentication, two separate system accounts for the service and the migrations, transcripts immutable once sealed. For a core alone, several agents, or the detailed options, see [installing the core](exploitation/core-installation.md) and [installing the agents](exploitation/agent-installation.md).

The [appliance](exploitation/appliance.md) delivers this same node with its hardened system: once it is installed, take this guide from step 1, without steps 2 and 3 except for the publication key.

The messages of the `ostena` command are in French, and so are the variable names in the blocks: some blocks read these messages, so copy them as they are.

## What you need

| Item | Detail |
|---|---|
| **Node** | Debian 12 (bookworm) amd64 installed, without a graphical environment, with systemd; 2 vCPUs, 4 GiB of memory, 20 GiB of disk. `/var/lib/ostena-core` and `/var/lib/postgresql` on an encrypted volume (LUKS2), ext4, XFS or Btrfs file system ([encryption at rest](exploitation/core-installation.md#chiffrement-au-repos-et-sauvegardes)). A TPM 2.0 is recommended: it binds the credentials to the machine. |
| **Ceremony machine** | The isolated machine of the [root key ceremony](exploitation/ceremonie-racine.md), with the `ostena` binary; two encrypted removable media, three custodians and a witness. |
| **Bundle** | `ostena-bundle-<version>-debian12-amd64.tar`, with its `.tar.sha256`, `.update`, `.manifest` and `.manifest.sig` files, and the public key of the project, `publication.pub`, on a transfer medium ([ADR-0017](adr/0017-signature-des-livrables.md)). |
| **Fingerprint of the publication key** | 64 hexadecimal digits, obtained **through a channel other** than the bundle ([publication key](exploitation/cle-de-publication.md)). |
| **Target** | An SSH server (OpenSSH, ECDSA P-256 host key) reachable from the node, with an operations account. |
| **Administrator's machine** | Linux, OpenSSH 9.x client. |

The bundle contains the packages `ostena` (the binary), `ostena-core`, `ostena-agent`, PostgreSQL 16 (PGDG repository, since Debian 12 only provides version 15) and all their dependencies. It is built with `cargo xtask offline-bundle` (see "Building the bundle").

The following blocks are run **as root**. Each block on the node reads again the file of variables written at step 1, so you can resume in a new shell. The blocks that ask for input (password, shares of the root, TOTP code) read it without echo when it is a secret.

| Step | Machine | Indicative time |
|---|---|---|
| 1 to 4. Variables, bundle, packages, PostgreSQL | node | 5 min |
| 5. Keys of the core | node | 1 min |
| 6 and 7. Root and certificates | ceremony machine | 10 min |
| 8 to 12. Certificates, credentials, configuration, database, start | node | 5 min |
| 13. First administrator | node | 2 min |
| 14. Agent | node | 2 min |
| 15 and 16. Target | node, target | 3 min |
| 17. First session | administrator's machine | 2 min |

## 1. Site variables

Replace the values with those of your site: the DNS name of the node (the one administrators and remote agents will type), its address as seen from the targets, the network of the targets and the name of the first administrator.

```bash
cat > /root/ostena-installation.env <<'EOF'
NOM_BASTION=bastion.exemple.lan
ADRESSE_NOEUD=10.20.0.10
RESEAU_CIBLES=10.20.0.0/24
ADMIN=admin1
EOF
chmod 600 /root/ostena-installation.env
```

## 2. Bundle

**Before the transfer**, on a machine that already has a trusted `ostena` binary, verify the signature:

```bash
ostena release verify ostena-bundle-<version>-debian12-amd64.manifest --key publication.pub
```

Without such a machine, the first installation rests only on the `.tar.sha256` fingerprint, to be compared with the one the project publishes: a binary does not prove its own origin. Then copy all the files to `/root`.

```bash
. /root/ostena-installation.env
cd /root
sha256sum -c ostena-bundle-*-debian12-amd64.tar.sha256
install -d -m 0755 /opt/ostena-bundle
tar -xf ostena-bundle-*-debian12-amd64.tar -C /opt/ostena-bundle --strip-components=1 --no-same-owner
(cd /opt/ostena-bundle && sha256sum --quiet -c SHA256SUMS)
echo "deb [trusted=yes] file:/opt/ostena-bundle ./" > /etc/apt/sources.list.d/ostena-bundle.list
```

The local repository is marked `trusted=yes` because APT cannot read the signature of the project: its integrity comes from the fingerprint verified above, which covers `SHA256SUMS`, hence each package and the index. Step 3 removes this source: nothing is left that APT would trust without checking.

## 3. Packages

APT reads only the repository of the bundle here: nothing is asked of the network.

```bash
. /root/ostena-installation.env
apt_bundle() {
  apt-get -o Dir::Etc::sourcelist=/etc/apt/sources.list.d/ostena-bundle.list \
    -o Dir::Etc::sourceparts=- "$@"
}
apt_bundle update
# The PostgreSQL instance created by the package takes this locale: UTF-8.
export LC_ALL=C.UTF-8
DEBIAN_FRONTEND=noninteractive apt_bundle install -y --no-install-recommends ostena-core ostena-agent
rm /etc/apt/sources.list.d/ostena-bundle.list
ostena --version
psql --version
```

The `ostena-core` package creates the system accounts `ostena_core` (the service) and `ostena_admin` (the migrations); `ostena-agent` creates `ostena` (the agent). Nothing starts yet. PostgreSQL 16 creates its `16/main` instance and starts.

### Publication key

Now pin the key that will sign the updates: this machine will accept no other. The command asks for the fingerprint; type the one from the other channel, **not** the one from a file copied along with the bundle. The bundle is then verified with this key and unpacked again, with its manifest: this is the copy that a rollback would use.

```bash
cd /root
ostena update key add publication.pub
ostena update key list
rm -rf /opt/ostena-bundle
ostena update open ostena-bundle-*-debian12-amd64.manifest --to /opt/ostena-bundle
```

If the bundle is refused here, **the machine has to be reinstalled**: its packages do not come from the project.

## 4. PostgreSQL: Unix socket and `peer` only

No TCP listener; only the superuser and the two accounts of the core get in, each under its own system account.

```bash
. /root/ostena-installation.env
echo "listen_addresses = ''" > /etc/postgresql/16/main/conf.d/ostena.conf
cat > /etc/postgresql/16/main/pg_hba.conf <<'EOF'
# TYPE  DATABASE  USER          METHOD
local   all       postgres      peer
local   ostena    ostena_core   peer
local   ostena    ostena_admin  peer
EOF
systemctl restart postgresql@16-main
runuser -u postgres -- psql -tAc 'SHOW listen_addresses' | grep -qx ''
runuser -u postgres -- psql -tAc 'SHOW server_encoding' | grep -qx UTF8
```

## 5. Keys of the core

The private keys are drawn on the node and do not leave it. Only the two public keys to certify go to the ceremony, along with `audit.pub` for the auditors.

```bash
. /root/ostena-installation.env
install -d -m 0700 /root/ostena-cles /root/transfert
cd /root/ostena-cles
for key in server issuing grant ssh-user-ca ssh-host-ca; do
  ostena ca key new --key-out "$key.key" --public-out "$key.pub" > /dev/null
done
for key in audit grant-hybrid; do
  ostena ca key new --hybrid --key-out "$key.key" --public-out "$key.pub" > /dev/null
done
for key in ssh-command-mac totp recording; do
  ostena ca key new-mac --out "$key.key" > /dev/null
done
cp server.pub issuing.pub audit.pub /root/transfert/
ls /root/transfert
```

**Escrow**: now copy `recording.key` to the escrow medium, outside the bastion, under seal: losing it means losing every recording ([ADR-0035](adr/0035-chiffrement-des-enregistrements.md)). Hand `audit.pub` over to the auditors.

Take `server.pub` and `issuing.pub` to the ceremony machine (transfer medium).

## 6. Root (ceremony machine)

Follow the [root key ceremony](exploitation/ceremonie-racine.md): officiant, three custodians, witness, written record. The binary of the isolated machine comes from the bundle (package `ostena`, the binary alone).

On the isolated machine, with the two media of the root mounted (here `/root/ceremonie/racine-a` and `racine-b`):

```bash
dpkg -i /root/debs/ostena_*_amd64.deb > /dev/null
install -d -m 0700 /root/ceremonie
cd /root/ceremonie
ostena ca root init --name "Ostena racine $(date +%Y)" --out racine-a --out racine-b
```

Each custodian copies down their own share, and only theirs. The witness copies the **SHA-256 fingerprint of the root certificate** into the record.

## 7. Certificates of the core (ceremony machine)

Two custodians each enter their share, one per line, then an empty line; once for the issuing CA:

```bash
cd /root/transfert
ostena ca issuing sign --root /root/ceremonie/racine-a \
  --public-key issuing.pub --name "Ostena CA émettrice $(date +%Y)" --out issuing.pem
```

then for the server certificate, in the name of the node and for `127.0.0.1`, the address by which the agent of the node reaches the core:

```bash
NOM_BASTION=bastion.exemple.lan
cd /root/transfert
ostena ca server sign --root /root/ceremonie/racine-a \
  --public-key server.pub --name "$NOM_BASTION" --name 127.0.0.1 --out server.pem
cp /root/ceremonie/racine-a/root.pem .
```

Bring `root.pem`, `issuing.pem` and `server.pem` back to the node; give `root.pem` to the administrators. The media of the root go back under seal.

## 8. Certificates on the node

Enter the fingerprint of the root read from the record: the block compares it with the certificate brought back and keeps it for the agent.

```bash
. /root/ostena-installation.env
read -rp "Empreinte SHA-256 de la racine (procès-verbal) : " EMPREINTE
calculee=$(sed '/-----/d' /root/transfert/root.pem | base64 -d | sha256sum | cut -d' ' -f1)
[ "$(echo "$EMPREINTE" | tr -d ': ' | tr 'A-F' 'a-f')" = "$calculee" ] \
  || { echo "ERREUR : racine différente du procès-verbal" >&2; exit 1; }
echo "EMPREINTE_RACINE=$calculee" >> /root/ostena-installation.env
install -m 0644 /root/transfert/root.pem /root/transfert/issuing.pem /root/transfert/server.pem /etc/ostena/ca/
```

## 9. Encrypted credentials

Each key is encrypted by `systemd-creds`, bound to the TPM 2.0 when there is one (and to the key of the host), then erased. Only systemd decrypts it, when the service starts, into a directory that only the service account can read.

> Node in a container (systemd as PID 1, laboratory): systemd mounts this directory in a separate mount namespace, then moves it under `/run/credentials`, which reaches the system only if `/` propagates mounts. systemd makes `/` shared when a machine starts, not in a container. Make it shared before starting systemd (`mount --make-rshared /`, as the CI does), otherwise the core fails with `CORE-E006 … Permission denied` (empty credentials directory).

```bash
. /root/ostena-installation.env
cd /root/ostena-cles
for key in server issuing grant grant-hybrid audit ssh-user-ca ssh-host-ca ssh-command-mac totp recording; do
  systemd-creds encrypt --name="$key.key" "$key.key" "/etc/ostena/credentials/$key.key.cred"
done
chmod 600 /etc/ostena/credentials/*.cred
shred -u ./*.key
# The key of the grants with a double signature, in a separate file: the unit of
# the package stays valid for an installation that does not have it yet.
install -d /etc/systemd/system/ostena-core.service.d
cat > /etc/systemd/system/ostena-core.service.d/grant-hybrid.conf <<'CONF'
[Service]
LoadCredentialEncrypted=grant-hybrid.key:/etc/ostena/credentials/grant-hybrid.key.cred
CONF
systemctl daemon-reload
ls /etc/ostena/credentials
```

## 10. Configuration

```bash
. /root/ostena-installation.env
sed "s/bastion\.exemple\.lan/$NOM_BASTION/g" /usr/share/ostena/core.toml.example > /etc/ostena/core.toml
chmod 0644 /etc/ostena/core.toml
grep -E '^(mode|ssh_hosts|origin)' /etc/ostena/core.toml
```

`/etc/ostena/core.toml` contains no secret. The `ostena core …` commands use it by default. Customise the information notice (`[core.notice]`) before opening to users; as long as it is missing, the core warns at each start (`CFG-W001`). Also check the four durations of `[core.retention]` (recordings, sessions, audit chain, disabled accounts): the example carries the suggested values, the choice belongs to your organisation ([retention and purge](exploitation/core-installation.md#conservation-et-purge)). An update may ask for new ones: see "Updating", step 3.

## 11. Database

The roles and the database under the PostgreSQL superuser, the schema under the migrations account ([ADR-0011](adr/0011-socle-du-core-et-postgresql.md)):

```bash
. /root/ostena-installation.env
cd /
runuser -u postgres -- ostena core db init
runuser -u ostena_admin -- ostena core migrate
```

## 12. Starting the core

```bash
. /root/ostena-installation.env
systemctl enable --now ostena-core
systemctl is-active ostena-core
journalctl -u ostena-core -o cat | grep -E 'core.database_connected|core.started' | cut -c1-200
```

`core.database_connected` must show `peer` and `ostena_app`; no `core.database_role_weak`.

## 13. First administrator

The account receives the `admin` role (portal and API), a password and a TOTP. Do the enrolment with the person present: the block displays the TOTP secret only once, to be entered in their authenticator application, then asks for the code it displays.

```bash
. /root/ostena-installation.env
cd /
runuser -u ostena_core -- ostena core user add "$ADMIN" --display-name "$ADMIN"
runuser -u ostena_core -- ostena core user role-grant "$ADMIN" admin
read -rsp "Mot de passe de $ADMIN (12 caractères au moins) : " MDP; echo
printf '%s\n' "$MDP" | runuser -u ostena_core -- ostena core user set-password "$ADMIN" --stdin
unset MDP
systemd-run --quiet --pipe --wait --uid=ostena_core \
  -p LoadCredentialEncrypted=totp.key:/etc/ostena/credentials/totp.key.cred \
  /usr/bin/ostena core user totp-enroll "$ADMIN" < /dev/null
```

```bash
. /root/ostena-installation.env
read -rp "Code affiché par l'application : " CODE
printf '%s\n' "$CODE" | systemd-run --quiet --pipe --wait --uid=ostena_core \
  -p LoadCredentialEncrypted=totp.key:/etc/ostena/credentials/totp.key.cred \
  /usr/bin/ostena core user totp-enroll "$ADMIN" --confirm --stdin
runuser -u ostena_core -- ostena core user list
```

## 14. Agent of the node

A gateway group, a one-time enrolment token, then the agent: it reaches the core through `127.0.0.1`, verifies the root by its fingerprint, enrols and starts its hardened service ([ADR-0024](adr/0024-paquets-de-l-agent.md)). Its SSH server (port 2222) and its scope ceiling are then added: the network of the targets, port 22.

```bash
. /root/ostena-installation.env
cd /
GROUPE_ID=$(cat /proc/sys/kernel/random/uuid)
echo "GROUPE_ID=$GROUPE_ID" >> /root/ostena-installation.env
runuser -u ostena_core -- ostena core group add noeud --id "$GROUPE_ID" --host-name "$NOM_BASTION"
(umask 077; runuser -u ostena_core -- ostena core agent token --group "$GROUPE_ID" --out - > /root/transfert/jeton.txt)
# The core opens the enrolment listener (8444/UDP) within the next few seconds.
for i in $(seq 1 30); do
  journalctl -u ostena-core -o cat | grep -q enroll.listener_opened && break
  sleep 1
done
ostena agent setup --core-address 127.0.0.1:8443 --gateway-group "$GROUPE_ID" \
  --root-ca /etc/ostena/ca/root.pem --root-fingerprint "$EMPREINTE_RACINE" \
  --token-file /root/transfert/jeton.txt
shred -u /root/transfert/jeton.txt
cat >> /etc/ostena/ostena.toml <<EOF

# Local ceiling: the policy pushed by the core cannot widen it.
[[agent.scope.allow]]
networks = ["$RESEAU_CIBLES"]
ports = ["22"]

[agent.ssh]
listen = ["0.0.0.0:2222"]
EOF
systemctl restart ostena-agent
for i in $(seq 1 30); do
  ostena agent status 2>/dev/null | grep -q '^Core : connecté' && break
  sleep 1
done
ostena agent status
```

## 15. Target

Copy the public host key of the target (`/etc/ssh/ssh_host_ecdsa_key.pub`) to the node, as `/root/transfert/cible.pub`.

Then declare the policy of the group, the resource, its account and the right of the administrator (30 days, sessions of 60 minutes at most); the block writes the `authorized_keys` line of the agent.

```bash
. /root/ostena-installation.env
CIBLE=srv-cible
CIBLE_ADRESSE=10.20.0.20
CIBLE_COMPTE=exploit
cd /
install -d -m 0755 /etc/ostena/politiques /etc/ostena/cibles
printf '[[allow]]\nnetworks = ["%s"]\nports = ["22"]\n' "$RESEAU_CIBLES" > /etc/ostena/politiques/noeud.toml
install -m 0644 /root/transfert/cible.pub "/etc/ostena/cibles/$CIBLE.pub"
runuser -u ostena_core -- ostena core group policy noeud /etc/ostena/politiques/noeud.toml
runuser -u ostena_core -- ostena core resource add "$CIBLE" --host "$CIBLE_ADRESSE" --group noeud \
  --host-key "/etc/ostena/cibles/$CIBLE.pub"
runuser -u ostena_core -- ostena core account add --resource "$CIBLE" "$CIBLE_COMPTE"
runuser -u ostena_core -- ostena core right grant --user "$ADMIN" --resource "$CIBLE" \
  --account "$CIBLE_COMPTE" --days 30
for i in $(seq 1 30); do
  ostena agent ssh-key --from "$ADRESSE_NOEUD" --line > /root/transfert/agent-authorized_keys 2>/dev/null && break
  sleep 1
done
cat /root/transfert/agent-authorized_keys
```

## 16. Key of the agent on the target

Take the file `/root/transfert/agent-authorized_keys` from the node to the target, as `/root/agent-authorized_keys`. On the target, add the line to the operations account. It limits the key to the address of the node and grants no forwarding.

```bash
CIBLE_COMPTE=exploit
home=$(getent passwd "$CIBLE_COMPTE" | cut -d: -f6)
install -d -m 0700 -o "$CIBLE_COMPTE" -g "$CIBLE_COMPTE" "$home/.ssh"
cat /root/agent-authorized_keys >> "$home/.ssh/authorized_keys"
chown "$CIBLE_COMPTE:" "$home/.ssh/authorized_keys"
chmod 600 "$home/.ssh/authorized_keys"
```

## 17. First session (administrator's machine)

Install the `ostena` package from the bundle (the binary alone, no service), then log in: password and TOTP code ([administrator's machine](exploitation/connexion-administrateur.md)).

```bash
NOM_BASTION=bastion.exemple.lan
ADMIN=admin1
dpkg -i /root/debs-poste/ostena_*_amd64.deb > /dev/null
read -rsp "Mot de passe de $ADMIN : " MDP; echo
read -rp "Code TOTP : " CODE
printf '%s\n%s\n' "$MDP" "$CODE" \
  | ostena login --core "$NOM_BASTION:8445" --root /root/root.pem --user "$ADMIN" --stdin --install-include
unset MDP
```

```bash
NOM_BASTION=bastion.exemple.lan
ssh -n exploit@srv-cible@"$NOM_BASTION" 'echo "session ouverte sur $(uname -n) en tant que $(id -un)"'
```

The session goes through the agent of the node, which opens it to the target with its own key; the core writes the encrypted transcript and seals it in the audit chain (`access.ssh_granted`, `access.session_opened`, `transcript.sealed`). The portal is at `https://<name of the node>:8446/`, once the browser trusts `root.pem`.

## Checks

- `systemctl is-active ostena-core ostena-agent postgresql@16-main`: `active` three times.
- `ss -ltnp`: PostgreSQL listens on no TCP port; the core listens on 8443 (TCP and UDP), 8445 and 8446; the agent on 2222 only. In the firewall, open these ports only to the administration machines and remote agents (8444/UDP during an enrolment).
- `journalctl -u ostena-core -o cat | grep transcript.sealed` after the first session.
- `runuser -u ostena_core -- ostena core audit head`: the latest signed head, to keep outside the bastion ([verifying the audit](exploitation/audit-verification.md)).

## Updating

**For a pair of nodes**, the order is in [Updating the pair](exploitation/paire-de-noeuds.md#mettre-à-jour-la-paire); the blocks below are only parts of it.

An update is also done **without a network**, from the **signed** bundle of the new version. Nothing is installed before its signature, its version and each of its files have been verified with the key pinned on the machine ([possible refusals](#refusals-of-an-update)). The CI plays it at every change, with the blocks below exactly as they are written: an earlier version installed by its own guide, real data, the update, then the rollback (see "What the CI verifies").

**Plan for an interruption.** The core stops while the packages are replaced and the schema is migrated, then the agent restarts: sessions **in progress are cut** (their recording stops at the cut and may be sealed as "incomplete", warning `AUD-W006` of `ostena-verify`; a session opened at the very moment of the cut, which the agent could not start, has none: `AUD-W007`, then `AUD-E019`), new ones are refused. In the CI, on an almost empty node (4 cores, three migrations to run), a machine opening SSH sessions one after another spends **1.4 to 1.8 s** unable to open one, and 1.3 to 1.8 s during the rollback. A larger database makes the migration longer: announce a few minutes.

### 1. Backup

With the service running. The block keeps in `/root/ostena-maj` what the rollback needs: the installed version, the version of the schema, the configurations, an export of the database, and the latest signed head of the audit chain.

```bash
rm -rf /root/ostena-maj
install -d -m 0700 /root/ostena-maj
cd /
dpkg-query -W -f '${Version}\n' ostena > /root/ostena-maj/version
runuser -u postgres -- psql -d ostena -tAc 'SELECT max(version) FROM _sqlx_migrations WHERE success' > /root/ostena-maj/schema
cp -p /etc/ostena/core.toml /etc/ostena/ostena.toml /root/ostena-maj/
runuser -u ostena_core -- ostena core audit head > /root/ostena-maj/tete-audit
(umask 077; runuser -u postgres -- pg_dump --format=custom ostena > /root/ostena-maj/ostena.dump)
sha256sum /opt/ostena-bundle/SHA256SUMS > /root/ostena-maj/precedent.sha256
echo "version $(cat /root/ostena-maj/version), schéma $(cat /root/ostena-maj/schema)"
```

Copy `tete-audit` **outside the node**: after the update it will prove that no earlier event has disappeared. The export contains the accounts and their encrypted factors: it is protected like the database, and erased once the update is accepted. The transcripts and recordings (`/var/lib/ostena-core`) and the credentials are touched neither by the update nor by the rollback; their backup follows [the usual rules](exploitation/core-installation.md#chiffrement-au-repos-et-sauvegardes).

### 2. New bundle

Copy the `.tar`, `.update`, `.manifest` and `.manifest.sig` files of the new bundle to `/root/ostena-maj`.

**First update with the double signature only**: a version earlier than 1.0 cannot verify the double signature (ECDSA P-256 and ML-DSA-65), and has no pinned key in that format. Copy `publication.pub` too. The block asks for two fingerprints, **obtained through a channel other than the bundle**: that of the `.tar` archive, verified with the `sha256sum` of Debian before anything in it is run, then that of the publication key. A key pinned in the old format is removed. If the key is already pinned and the installed version can read it, the block does nothing; after going back to an earlier version, it asks only for the fingerprint of the archive.

```bash
cd /root/ostena-maj
EPINGLEE=non
grep -qs '^ostena-release-key-v2:' /etc/ostena/release-keys/*.pub && EPINGLEE=oui
if [ "$EPINGLEE" = non ] || ! ostena update key list > /dev/null 2>&1; then
  read -r -p "Empreinte SHA-256 de l'archive .tar : " ARCHIVE
  LUE=$(sha256sum < "$(ls ostena-bundle-*-debian12-amd64.tar)" | cut -d' ' -f1)
  [ "$LUE" = "$ARCHIVE" ] || { echo "ERREUR : l'archive reçue a pour empreinte $LUE" >&2; exit 1; }
  rm -rf /opt/ostena-controle
  install -d -m 0755 /opt/ostena-controle
  tar -xOf ostena-bundle-*-debian12-amd64.tar --wildcards '*/debs/ostena_*_amd64.deb' > ostena.deb
  dpkg-deb -x ostena.deb /opt/ostena-controle
fi
if [ "$EPINGLEE" = non ]; then
  read -r -p "Empreinte SHA-256 de la clé de publication : " EMPREINTE
  for ANCIENNE in $(grep -ls '^ostena-release-key-v1:' /etc/ostena/release-keys/*.pub || true); do rm "$ANCIENNE"; done
  /opt/ostena-controle/usr/bin/ostena update key add publication.pub --fingerprint "$EMPREINTE"
fi
```

The verified bundle is opened next to the previous one, which is kept for the rollback. The new binary is also extracted separately, to check the configuration without installing anything.

```bash
cd /root/ostena-maj
OSTENA=ostena
ostena update key list > /dev/null 2>&1 || OSTENA=/opt/ostena-controle/usr/bin/ostena
rm -rf /opt/ostena-bundle.nouveau
"$OSTENA" update open ostena-bundle-*-debian12-amd64.manifest --to /opt/ostena-bundle.nouveau
rm -rf /opt/ostena-controle
install -d -m 0755 /opt/ostena-controle
dpkg-deb -x /opt/ostena-bundle.nouveau/debs/ostena_*_amd64.deb /opt/ostena-controle
```

### 3. Configuration of the new version

Fields that have become mandatory are added **before** installing, in a copy: the old binary refuses a field it does not know, the new one refuses a configuration that lacks one.

| Updating from a version | To add |
|---|---|
| without `[core.retention]` | the whole section, with its four durations ([retention and purge](exploitation/core-installation.md#conservation-et-purge)) |
| without `accounts_days` (before 2026-12-22) | `accounts_days`, how long an account is kept after it is disabled: 365 days suggested, from 1 to 3650; your organisation chooses |

```bash
ACCOUNTS_DAYS=365
cp -p /etc/ostena/core.toml /etc/ostena/core.toml.nouveau
grep -q '^accounts_days' /etc/ostena/core.toml.nouveau \
  || sed -i "/^\[core\.retention\]/a accounts_days = $ACCOUNTS_DAYS" /etc/ostena/core.toml.nouveau
diff /etc/ostena/core.toml /etc/ostena/core.toml.nouveau || true
```

Then check the copy with the new binary, without changing anything:

```bash
cd /
CONTROLE=$(runuser -u ostena_admin -- /opt/ostena-controle/usr/bin/ostena core migrate --check \
  --config /etc/ostena/core.toml.nouveau 2>&1) && CONTROLE="aucune migration en attente"
echo "$CONTROLE"
grep -q 'migrations\? en attente' <<< "$CONTROLE" \
  || { echo "ERREUR : configuration refusée par la nouvelle version, ne pas continuer" >&2; exit 1; }
```

Only expected answer: `migrations en attente : […]` (migrations pending), or none. Any other, `CFG-…` for example, is corrected in `core.toml.nouveau` before going on; the running service has seen nothing.

### 4. Installation

`ostena update apt` verifies once more the signature and every file of the unpacked bundle, then runs `apt-get` on that repository alone. An `ostena-bundle.list` source left by an earlier version is removed.

The interruption starts here. The `ostena-core` package stops the service, the new binary migrates the schema under `ostena_admin`, then the service restarts; the agent restarts on the new binary. PostgreSQL and the Debian libraries that the bundle brings in a more recent version are updated at the same time: this is how their security fixes arrive.

```bash
rm -rf /opt/ostena-bundle.precedent
mv /opt/ostena-bundle /opt/ostena-bundle.precedent
mv /opt/ostena-bundle.nouveau /opt/ostena-bundle
mv /etc/ostena/core.toml.nouveau /etc/ostena/core.toml
rm -f /etc/apt/sources.list.d/ostena-bundle.list
/opt/ostena-controle/usr/bin/ostena update apt /opt/ostena-bundle -- \
  upgrade -y --with-new-pkgs --no-install-recommends
dpkg-query -W ostena ostena-core ostena-agent
```

If the installation stops on `CFG-P034` or another configuration error (step 3 forgotten), the core stays stopped and the database has not changed: correct `/etc/ostena/core.toml`, then finish with `dpkg --configure -a`.

### 5. Checks

```bash
cd /
for i in $(seq 1 60); do
  ostena agent status 2>/dev/null | grep -q '^Core : connecté' && break
  sleep 1
done
systemctl is-active ostena-core ostena-agent postgresql@16-main
ostena agent status | grep '^Core : connecté'
runuser -u ostena_admin -- ostena core migrate --check
install -m 0644 /root/transfert/audit.pub /opt/ostena-controle/audit.pub
runuser -u ostena_core -- ostena core audit verify --key /opt/ostena-controle/audit.pub || [ $? -eq 2 ]
rm -rf /opt/ostena-controle
```

The audit verification must report "0 erreur(s)" (0 errors) and an intact chain. The warning `AUD-W001` (exit code 2) is normal: the last records are waiting for the next signed head.

Open an SSH session from an administrator's machine, then [verify the audit](exploitation/audit-verification.md) outside the node, with the head kept at step 1. The certificates of current logins (`ostena login`) remain valid.

### Rollback

It brings back the old version **without losing data**, including what was written since the update, except what the old version does not know about (for example the display name of a resource). The new binary, the only one that knows the reverse migrations, first brings the schema back; the old bundle is then reinstalled. PostgreSQL and the Debian libraries stay in their corrected version. The agent stops before the core: left running, it would wait 30 s (`agent.shutdown_grace_secs`) for a core that no longer receives the end of its sessions. The interruption stays within a few seconds; the CI refuses more than 15 s.

A version older than the installed one is refused (`UPD-E007`) unless `--allow-rollback` is given with a reason, written to `/var/lib/ostena-update/history.jsonl` and to the system journal. Replace `MOTIF`. If the previous bundle dates from before the double signature, the block compares it with the fingerprint kept at step 1.

```bash
MOTIF="retour arrière demandé par l'exploitant"
VERSION=$(cat /root/ostena-maj/version)
cd /
systemctl stop ostena-agent   # first: it reports the end of the current sessions to the core
systemctl stop ostena-core
runuser -u ostena_admin -- ostena core migrate --revert-to "$(cat /root/ostena-maj/schema)"
cp -p /root/ostena-maj/core.toml /root/ostena-maj/ostena.toml /etc/ostena/
mv /opt/ostena-bundle /opt/ostena-bundle.nouveau
mv /opt/ostena-bundle.precedent /opt/ostena-bundle
PAQUETS=(install -y --no-install-recommends --allow-downgrades
  "ostena=$VERSION" "ostena-core=$VERSION" "ostena-agent=$VERSION")
for PAQUET in ostena-appliance ostena-appliance-boot; do   # appliance only
  if dpkg-query -W "$PAQUET" > /dev/null 2>&1; then PAQUETS+=("$PAQUET=$VERSION"); fi
done
if grep -qs '^ostena-release-signature-v2:' /opt/ostena-bundle/ostena-release.manifest.sig; then
  ostena update apt /opt/ostena-bundle --allow-rollback "$MOTIF" -- "${PAQUETS[@]}"
else
  sha256sum -c /root/ostena-maj/precedent.sha256
  (cd /opt/ostena-bundle && sha256sum --quiet -c SHA256SUMS)
  logger -t ostena-update "retour à $VERSION, bundle sans double signature : $MOTIF" || true
  echo "deb [trusted=yes] file:/opt/ostena-bundle ./" > /run/ostena-retour.list
  SOURCE=(-o Dir::Etc::sourcelist=/run/ostena-retour.list -o Dir::Etc::sourceparts=-)
  apt-get "${SOURCE[@]}" update
  DEBIAN_FRONTEND=noninteractive apt-get "${SOURCE[@]}" "${PAQUETS[@]}"
  rm /run/ostena-retour.list
fi
for i in $(seq 1 60); do
  ostena agent status 2>/dev/null | grep -q '^Core : connecté' && break
  sleep 1
done
systemctl is-active ostena-core ostena-agent
ostena agent status | grep '^Core : connecté'
```

The rollback is written in the audit chain (`core.migration_reverted`). The export of the database is of use only if the database itself is lost: restoring it erases everything that followed, and the audit chain would no longer contain the heads signed since.

### Refusals of an update

`ostena update` refuses before installing anything. Each refusal carries a code and goes to the system journal (`update.refused`); what is pinned, opened, installed or rolled back is kept in `/var/lib/ostena-update/history.jsonl`.

| Code | Cause | What to do |
|---|---|---|
| `UPD-E001` | no key pinned | block "First update with the double signature" |
| `UPD-E002` | key file unreadable, modified, or in the old format (`ostena-release-key-v1`, ECDSA alone) | old format: delete it from `/etc/ostena/release-keys` and pin the hybrid key; otherwise copy `publication.pub` again; if the pinned file is at fault, treat it as an incident |
| `UPD-E003` | **test key** on a production machine | this bundle is not a version of the project: do not install it |
| `UPD-E004` | manifest or signature altered, truncated, missing, or signed by another key (the `REL-E…` code follows) | copy again from the original; if `REL-E003` persists: the key has changed ([rotation](exploitation/cle-de-publication.md#rotation)), or the bundle is a fake |
| `UPD-E005` | description of the version unreadable | bundle built by another tool |
| `UPD-E006` | archive or unpacked file missing, truncated, modified or unexpected | copy again, or unpack again |
| `UPD-E007` | version older than the installed one | check the bundle; if you want to roll back: block above |
| `UPD-E008` | impossible to unpack, or directory already there | disk space, or delete the directory |
| `UPD-E009` | key, bundle or parent directory writable by an account other than root | correct the permissions, find out who may have written, unpack again |
| `UPD-E010` | fingerprint or approval of the key refused | compare with the written record; do not pin |
| `UPD-E011` | reading, writing or a tool failed | the message says which |
| `UPD-E012` | handover of the service from one node to the other refused | [pair of nodes](exploitation/paire-de-noeuds.md#mettre-à-jour-la-paire) |

## Uninstalling

`apt-get remove ostena-core ostena-agent ostena` stops and removes the services. `apt-get purge` also removes the configuration and the identity of the agent, but **never** the database, the transcripts and recordings (`/var/lib/ostena-core`, immutable once sealed), the credentials or the configuration of the core: these are audit evidence and what reads it. Deleting them is a decision of the operator, after the audit has been exported and verified and according to the retention periods: `chattr -R -i -a /var/lib/ostena-core`, then deletion, `DROP DATABASE ostena` and the `ostena_*` roles, destruction of the credentials.

## Building the bundle

On a connected build machine, or one linked to an internal mirror:

```bash
packaging/debian/build-deb.sh target/x86_64-unknown-linux-musl/release/ostena out/deb
cargo xtask offline-bundle --debs out/deb
# internal mirror: --mirror debian=https://miroir/debian --mirror debian-security=https://miroir/debian-security \
#                  --mirror pgdg=https://miroir/pgdg ; no network, with a filled cache: --offline
```

The Debian and PostgreSQL packages are pinned by `packaging/bundle/debian12-amd64.lock` (size and SHA-256 of each); a package that differs is refused. Two builds give the same archive, byte for byte. The bundle is **not signed** at this stage: signing is done separately, on the machine that holds the key ([signing a version](exploitation/cle-de-publication.md#signer-une-version)). The lock file is updated with `packaging/bundle/resolve.sh` (security fix of PostgreSQL or Debian), through a PR.

## What the CI verifies

The `all-in-one` job (script `tests/packaging/all-in-one.sh`):

1. builds the bundle twice from the packages of the CI and compares the archives;
2. prepares three Debian 12 containers on an **internal Docker network, without a gateway**: the node (systemd as PID 1, no APT source), the target (OpenSSH) and a machine that plays both the ceremony machine and the administrator's machine; checks that the node cannot reach the outside;
3. runs, in order, each block of the French guide marked `aio:` on the machine it names, and each copy marked `aio-copy:`; the inputs (shares, fingerprint, password, TOTP codes) are given on standard input;
4. times each step, publishes the table in the summary of the job, and **fails if the total exceeds 30 minutes**;
5. checks the SSH session (output of the command, account on the target) and `transcript.sealed` in the journal of the core.

The jobs sign their bundle themselves with a key drawn for the run, then lost (`tests/packaging/sign-bundle.sh`). It is declared as a publication key, so as to play this guide in production mode; no other machine pins it.

The `all-in-one-update` job (script `tests/packaging/all-in-one-update.sh`):

1. installs, by its own guide and on the same machines without a network, an **earlier version**: the commit of `main` named by `tests/packaging/previous-commit`, rebuilt from its sources, whose schema has fewer migrations; adds to it a second account, a role, a time window, a rule and a recorded SSH session;
2. checks that a bundle that is altered, truncated, signed by another key, signed by a test key or older is refused without installing anything, then runs the blocks marked `maj:` exactly as they are written, while a machine opens SSH sessions one after another: the interruption published is what that machine sees; checks along the way that the new version refuses the configuration without `accounts_days`;
3. compares every row of every table before and after, checks the schema reached, verifies outside the node the audit export with the head kept before the update and all the transcripts, replays the earlier recording through the portal, opens a new SSH session;
4. runs the block marked `maj-retour:` and gathers the same evidence again, with what was written in the meantime;
5. does the update again while forgetting step 3: it stops without changing the database, and is completed by `dpkg --configure -a` once the configuration is corrected.

This job covers neither a loaded node (a large database makes the migration longer), nor a PostgreSQL fix (both versions have the same one), nor a Windows or remote agent.
