# Guide d'installation : nœud tout-en-un hors ligne

Ce guide installe un **nœud tout-en-un** Ostena : le core, sa base PostgreSQL et un agent passerelle Debian sur **une seule machine Debian 12**, **sans aucun accès réseau** pendant l'installation, depuis le *bundle* hors ligne. Il se termine par une session SSH ouverte par le bastion vers une cible. Les choix sont décrits dans l'[ADR-0032](adr/0032-installation-tout-en-un.md).

Le parcours se fait en **moins de 30 minutes**. La CI le prouve à chaque modification : le job `all-in-one` exécute les blocs de ce guide, tels qu'ils sont écrits, sur un Debian 12 privé de réseau, chronomètre chaque étape et échoue au-delà de 30 minutes (voir « Ce que vérifie la CI »).

Le nœud tourne en **mode production** : clés en credentials systemd chiffrés, PostgreSQL joint par son seul socket Unix avec l'authentification `peer`, deux comptes système distincts pour le service et les migrations, transcripts immuables une fois scellés. Pour un core seul, plusieurs agents, ou les options détaillées, voir [l'installation du core](exploitation/core-installation.md) et [l'installation des agents](exploitation/agent-installation.md).

## Ce qu'il faut

| Élément | Détail |
|---|---|
| **Nœud** | Debian 12 (bookworm) amd64 installé, sans environnement graphique, avec systemd ; 2 vCPU, 4 Gio de mémoire, 20 Gio de disque. `/var/lib/ostena-core` et `/var/lib/postgresql` sur un volume chiffré (LUKS2), système de fichiers ext4, XFS ou Btrfs ([chiffrement au repos](exploitation/core-installation.md#chiffrement-au-repos-et-sauvegardes)). Un TPM 2.0 est recommandé : il lie les credentials à la machine. |
| **Poste de cérémonie** | Le poste isolé de la [cérémonie de la racine](exploitation/ceremonie-racine.md), avec le binaire `ostena` ; deux supports amovibles chiffrés, trois dépositaires et un témoin. |
| **Bundle** | `ostena-bundle-<version>-debian12-amd64.tar` et son empreinte `.tar.sha256`, sur un support de transfert. L'empreinte se vérifie contre le manifeste signé de la version ([ADR-0017](adr/0017-signature-des-livrables.md)). |
| **Cible** | Un serveur SSH (OpenSSH, clé d'hôte ECDSA P-256) joignable depuis le nœud, avec un compte d'exploitation. |
| **Poste d'administrateur** | Linux, client OpenSSH 9.x. |

Le bundle contient les paquets `ostena` (le binaire), `ostena-core`, `ostena-agent`, PostgreSQL 16 (dépôt PGDG, Debian 12 ne fournissant que la version 15) et toutes leurs dépendances. Il se construit avec `cargo xtask offline-bundle` (voir « Construire le bundle »).

Les blocs suivants s'exécutent **en root**. Chaque bloc du nœud relit le fichier de variables écrit à l'étape 1 : on peut donc le reprendre dans un nouveau shell. Les blocs qui demandent une saisie (mot de passe, parts de la racine, code TOTP) la lisent sans écho quand c'est un secret.

| Étape | Machine | Durée indicative |
|---|---|---|
| 1 à 4. Variables, bundle, paquets, PostgreSQL | nœud | 5 min |
| 5. Clés du core | nœud | 1 min |
| 6 et 7. Racine et certificats | poste de cérémonie | 10 min |
| 8 à 12. Certificats, credentials, configuration, base, démarrage | nœud | 5 min |
| 13. Premier administrateur | nœud | 2 min |
| 14. Agent | nœud | 2 min |
| 15 et 16. Cible | nœud, cible | 3 min |
| 17. Première session | poste d'administrateur | 2 min |

## 1. Variables du site

Remplacez les valeurs par celles du site : le nom DNS du nœud (celui que taperont les administrateurs et les agents distants), son adresse vue des cibles, le réseau des cibles et le nom du premier administrateur.

<!-- aio: node variables -->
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

Copiez le bundle et son empreinte dans `/root`. L'empreinte `.tar.sha256` doit être celle du manifeste signé de la version : `ostena release verify` la vérifie sur un poste connecté avec la clé publique du projet, avant le transfert.

<!-- aio: node bundle -->
```bash
. /root/ostena-installation.env
cd /root
sha256sum -c ostena-bundle-*-debian12-amd64.tar.sha256
install -d -m 0755 /opt/ostena-bundle
tar -xf ostena-bundle-*-debian12-amd64.tar -C /opt/ostena-bundle --strip-components=1 --no-same-owner
(cd /opt/ostena-bundle && sha256sum --quiet -c SHA256SUMS)
echo "deb [trusted=yes] file:/opt/ostena-bundle ./" > /etc/apt/sources.list.d/ostena-bundle.list
```

Le dépôt local est marqué `trusted=yes` parce qu'il n'a pas de signature APT : son intégrité vient de l'empreinte vérifiée ci-dessus, qui couvre `SHA256SUMS`, donc chaque paquet et l'index.

## 3. Paquets

APT ne lit ici que le dépôt du bundle : rien n'est demandé au réseau.

<!-- aio: node paquets -->
```bash
. /root/ostena-installation.env
apt_bundle() {
  apt-get -o Dir::Etc::sourcelist=/etc/apt/sources.list.d/ostena-bundle.list \
    -o Dir::Etc::sourceparts=- "$@"
}
apt_bundle update
# L'instance PostgreSQL créée par le paquet prend cette locale : UTF-8.
export LC_ALL=C.UTF-8
DEBIAN_FRONTEND=noninteractive apt_bundle install -y --no-install-recommends ostena-core ostena-agent
ostena --version
psql --version
```

Le paquet `ostena-core` crée les comptes système `ostena_core` (le service) et `ostena_admin` (les migrations) ; `ostena-agent` crée `ostena` (l'agent). Rien ne démarre encore. PostgreSQL 16 crée son instance `16/main` et démarre.

## 4. PostgreSQL : socket Unix et `peer` seulement

Aucun écouteur TCP ; seuls le superutilisateur et les deux comptes du core entrent, chacun sous son compte système.

<!-- aio: node postgresql -->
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

## 5. Clés du core

Les clés privées sont tirées sur le nœud et n'en sortent pas. Seules les deux clés publiques à certifier partent vers la cérémonie, avec `audit.pub` pour les auditeurs.

<!-- aio: node cles -->
```bash
. /root/ostena-installation.env
install -d -m 0700 /root/ostena-cles /root/transfert
cd /root/ostena-cles
for key in server issuing grant audit ssh-user-ca ssh-host-ca; do
  ostena ca key new --key-out "$key.key" --public-out "$key.pub" > /dev/null
done
for key in ssh-command-mac totp recording; do
  ostena ca key new-mac --out "$key.key" > /dev/null
done
cp server.pub issuing.pub audit.pub /root/transfert/
ls /root/transfert
```

**Séquestre** : copiez maintenant `recording.key` sur le support de séquestre, hors du bastion, sous scellé : la perdre, c'est perdre tous les enregistrements ([ADR-0035](adr/0035-chiffrement-des-enregistrements.md)). Remettez `audit.pub` aux auditeurs.

Portez `server.pub` et `issuing.pub` au poste de cérémonie (support de transfert).

<!-- aio-copy: node:/root/transfert/server.pub ceremonie:/root/transfert/server.pub -->
<!-- aio-copy: node:/root/transfert/issuing.pub ceremonie:/root/transfert/issuing.pub -->

## 6. Racine (poste de cérémonie)

Suivez la [cérémonie de la racine](exploitation/ceremonie-racine.md) : officiant, trois dépositaires, témoin, procès-verbal. Le binaire du poste isolé vient du bundle (paquet `ostena`, le binaire seul) :

<!-- aio-copy: node:/opt/ostena-bundle/debs ceremonie:/root/debs -->

Sur le poste isolé, les deux supports de la racine montés (ici `/root/ceremonie/racine-a` et `racine-b`) :

<!-- aio: ceremonie racine -->
```bash
dpkg -i /root/debs/ostena_*_amd64.deb > /dev/null
install -d -m 0700 /root/ceremonie
cd /root/ceremonie
ostena ca root init --name "Ostena racine $(date +%Y)" --out racine-a --out racine-b
```

Chaque dépositaire recopie sa part, et seulement la sienne. Le témoin recopie l'**empreinte SHA-256 du certificat racine** au procès-verbal.

## 7. Certificats du core (poste de cérémonie)

Deux dépositaires saisissent chacun leur part, une par ligne, puis une ligne vide ; une fois pour la CA émettrice :

<!-- aio: ceremonie issuing -->
```bash
cd /root/transfert
ostena ca issuing sign --root /root/ceremonie/racine-a \
  --public-key issuing.pub --name "Ostena CA émettrice $(date +%Y)" --out issuing.pem
```

puis pour le certificat serveur, au nom du nœud et à `127.0.0.1`, adresse par laquelle l'agent du nœud joint le core :

<!-- aio: ceremonie serveur -->
```bash
NOM_BASTION=bastion.exemple.lan
cd /root/transfert
ostena ca server sign --root /root/ceremonie/racine-a \
  --public-key server.pub --name "$NOM_BASTION" --name 127.0.0.1 --out server.pem
cp /root/ceremonie/racine-a/root.pem .
```

Rapportez `root.pem`, `issuing.pem` et `server.pem` sur le nœud ; remettez `root.pem` aux administrateurs. Les supports de la racine retournent sous scellés.

<!-- aio-copy: ceremonie:/root/transfert/root.pem node:/root/transfert/root.pem -->
<!-- aio-copy: ceremonie:/root/transfert/issuing.pem node:/root/transfert/issuing.pem -->
<!-- aio-copy: ceremonie:/root/transfert/server.pem node:/root/transfert/server.pem -->
<!-- aio-copy: ceremonie:/root/transfert/root.pem poste:/root/root.pem -->

## 8. Certificats sur le nœud

Saisissez l'empreinte de la racine lue au procès-verbal : le bloc la compare au certificat rapporté et la garde pour l'agent.

<!-- aio: node certificats -->
```bash
. /root/ostena-installation.env
read -rp "Empreinte SHA-256 de la racine (procès-verbal) : " EMPREINTE
calculee=$(sed '/-----/d' /root/transfert/root.pem | base64 -d | sha256sum | cut -d' ' -f1)
[ "$(echo "$EMPREINTE" | tr -d ': ' | tr 'A-F' 'a-f')" = "$calculee" ] \
  || { echo "ERREUR : racine différente du procès-verbal" >&2; exit 1; }
echo "EMPREINTE_RACINE=$calculee" >> /root/ostena-installation.env
install -m 0644 /root/transfert/root.pem /root/transfert/issuing.pem /root/transfert/server.pem /etc/ostena/ca/
```

## 9. Credentials chiffrés

Chaque clé est chiffrée par `systemd-creds`, liée au TPM 2.0 quand il existe (et à la clé de l'hôte), puis effacée. Seul systemd la déchiffre, au démarrage du service, dans un dossier que le compte du service est seul à lire.

> Nœud dans un conteneur (systemd en PID 1, laboratoire) : systemd monte ce dossier dans un espace de montage à part puis le déplace sous `/run/credentials`, ce qui ne parvient au système que si `/` propage les montages. systemd rend `/` partagé au démarrage d'une machine, pas dans un conteneur. Rendez-le partagé avant de lancer systemd (`mount --make-rshared /`, comme le fait la CI), sinon le core échoue sur `CORE-E006 … Permission denied` (dossier des credentials vide).

<!-- aio: node credentials -->
```bash
. /root/ostena-installation.env
cd /root/ostena-cles
for key in server issuing grant audit ssh-user-ca ssh-host-ca ssh-command-mac totp recording; do
  systemd-creds encrypt --name="$key.key" "$key.key" "/etc/ostena/credentials/$key.key.cred"
done
chmod 600 /etc/ostena/credentials/*.cred
shred -u ./*.key
ls /etc/ostena/credentials
```

## 10. Configuration

<!-- aio: node configuration -->
```bash
. /root/ostena-installation.env
sed "s/bastion\.exemple\.lan/$NOM_BASTION/g" /usr/share/ostena/core.toml.example > /etc/ostena/core.toml
chmod 0644 /etc/ostena/core.toml
grep -E '^(mode|ssh_hosts|origin)' /etc/ostena/core.toml
```

`/etc/ostena/core.toml` ne contient aucun secret. Les commandes `ostena core …` le prennent par défaut. Personnalisez la mention d'information (`[core.notice]`) avant l'ouverture aux utilisateurs ; tant qu'elle manque, le core avertit à chaque démarrage (`CFG-W001`). Vérifiez aussi les quatre durées de `[core.retention]` (enregistrements, sessions, chaîne d'audit, comptes désactivés) : l'exemple reprend les valeurs suggérées, le choix revient à votre organisation ([conservation et purge](exploitation/core-installation.md#conservation-et-purge)). À une mise à jour depuis une version sans `accounts_days`, ajoutez ce champ avant `ostena core migrate`.

## 11. Base de données

Les rôles et la base sous le superutilisateur de PostgreSQL, le schéma sous le compte des migrations ([ADR-0011](adr/0011-socle-du-core-et-postgresql.md)) :

<!-- aio: node base -->
```bash
. /root/ostena-installation.env
cd /
runuser -u postgres -- ostena core db init
runuser -u ostena_admin -- ostena core migrate
```

## 12. Démarrage du core

<!-- aio: node demarrage -->
```bash
. /root/ostena-installation.env
systemctl enable --now ostena-core
systemctl is-active ostena-core
journalctl -u ostena-core -o cat | grep -E 'core.database_connected|core.started' | cut -c1-200
```

`core.database_connected` doit montrer `peer` et `ostena_app` ; aucun `core.database_role_weak`.

## 13. Premier administrateur

Le compte reçoit le rôle `admin` (portail et API), un mot de passe et un TOTP. Faites l'enrôlement en présence de la personne : le bloc affiche une seule fois le secret TOTP, à saisir dans son application d'authentification, puis demande le code qu'elle affiche.

<!-- aio: node administrateur -->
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

<!-- aio: node totp -->
```bash
. /root/ostena-installation.env
read -rp "Code affiché par l'application : " CODE
printf '%s\n' "$CODE" | systemd-run --quiet --pipe --wait --uid=ostena_core \
  -p LoadCredentialEncrypted=totp.key:/etc/ostena/credentials/totp.key.cred \
  /usr/bin/ostena core user totp-enroll "$ADMIN" --confirm --stdin
runuser -u ostena_core -- ostena core user list
```

## 14. Agent du nœud

Un groupe de passerelles, un jeton d'enrôlement à usage unique, puis l'agent : il joint le core par `127.0.0.1`, vérifie la racine par son empreinte, s'enrôle et démarre son service durci ([ADR-0024](adr/0024-paquets-de-l-agent.md)). On lui ajoute ensuite son serveur SSH (port 2222) et son plafond de périmètre : le réseau des cibles, port 22.

<!-- aio: node agent -->
```bash
. /root/ostena-installation.env
cd /
GROUPE_ID=$(cat /proc/sys/kernel/random/uuid)
echo "GROUPE_ID=$GROUPE_ID" >> /root/ostena-installation.env
runuser -u ostena_core -- ostena core group add noeud --id "$GROUPE_ID" --host-name "$NOM_BASTION"
(umask 077; runuser -u ostena_core -- ostena core agent token --group "$GROUPE_ID" --out - > /root/transfert/jeton.txt)
# Le core ouvre l'écoute d'enrôlement (8444/UDP) dans les secondes qui suivent.
for i in $(seq 1 30); do
  journalctl -u ostena-core -o cat | grep -q enroll.listener_opened && break
  sleep 1
done
ostena agent setup --core-address 127.0.0.1:8443 --gateway-group "$GROUPE_ID" \
  --root-ca /etc/ostena/ca/root.pem --root-fingerprint "$EMPREINTE_RACINE" \
  --token-file /root/transfert/jeton.txt
shred -u /root/transfert/jeton.txt
cat >> /etc/ostena/ostena.toml <<EOF

# Plafond local : la politique poussée par le core ne peut pas l'élargir.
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

## 15. Cible

Copiez la clé d'hôte publique de la cible (`/etc/ssh/ssh_host_ecdsa_key.pub`) sur le nœud, dans `/root/transfert/cible.pub`.

<!-- aio-copy: cible:/etc/ssh/ssh_host_ecdsa_key.pub node:/root/transfert/cible.pub -->

Puis déclarez la politique du groupe, la ressource, son compte et le droit de l'administrateur (30 jours, sessions de 60 minutes au plus) ; le bloc écrit la ligne `authorized_keys` de l'agent.

<!-- aio: node cible -->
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

<!-- aio-copy: node:/root/transfert/agent-authorized_keys cible:/root/agent-authorized_keys -->

## 16. Clé de l'agent sur la cible

Sur la cible, ajoutez la ligne au compte d'exploitation. Elle limite la clé à l'adresse du nœud et n'accorde aucune redirection.

<!-- aio: cible cle-agent -->
```bash
CIBLE_COMPTE=exploit
home=$(getent passwd "$CIBLE_COMPTE" | cut -d: -f6)
install -d -m 0700 -o "$CIBLE_COMPTE" -g "$CIBLE_COMPTE" "$home/.ssh"
cat /root/agent-authorized_keys >> "$home/.ssh/authorized_keys"
chown "$CIBLE_COMPTE:" "$home/.ssh/authorized_keys"
chmod 600 "$home/.ssh/authorized_keys"
```

## 17. Première session (poste d'administrateur)

Installez le paquet `ostena` du bundle (le binaire seul, aucun service), puis connectez-vous : mot de passe et code TOTP ([poste d'administrateur](exploitation/connexion-administrateur.md)).

<!-- aio-copy: node:/opt/ostena-bundle/debs poste:/root/debs-poste -->

<!-- aio: poste login -->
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

<!-- aio: poste session -->
```bash
NOM_BASTION=bastion.exemple.lan
ssh -n exploit@srv-cible@"$NOM_BASTION" 'echo "session ouverte sur $(uname -n) en tant que $(id -un)"'
```

La session passe par l'agent du nœud, qui l'ouvre vers la cible avec sa propre clé ; le core écrit le transcript chiffré et le scelle dans la chaîne d'audit (`access.ssh_granted`, `access.session_opened`, `transcript.sealed`). Le portail est à `https://<nom du nœud>:8446/`, une fois `root.pem` approuvé par le navigateur.

## Vérifications

- `systemctl is-active ostena-core ostena-agent postgresql@16-main` : trois fois `active`.
- `ss -ltnp` : PostgreSQL n'écoute sur aucun port TCP ; le core écoute sur 8443 (TCP et UDP), 8445 et 8446 ; l'agent sur 2222 seulement. Ouvrez au pare-feu ces ports aux seuls postes d'administration et agents distants (8444/UDP pendant un enrôlement).
- `journalctl -u ostena-core -o cat | grep transcript.sealed` après la première session.
- `runuser -u ostena_core -- ostena core audit head` : la dernière tête signée, à conserver hors du bastion ([vérification de l'audit](exploitation/audit-verification.md)).

## Mise à jour

Copiez le nouveau bundle, refaites les étapes 2 et 3. Le paquet `ostena-core` arrête le service, migre le schéma sous `ostena_admin`, puis le redémarre ; l'agent redémarre sur le nouveau binaire.

## Désinstallation

`apt-get remove ostena-core ostena-agent ostena` arrête et retire les services. `apt-get purge` retire aussi la configuration et l'identité de l'agent, mais **jamais** la base, les transcripts et enregistrements (`/var/lib/ostena-core`, immuables une fois scellés), les credentials ni la configuration du core : ce sont des preuves d'audit et ce qui les lit. Leur suppression est une décision de l'exploitant, après l'export et la vérification de l'audit et selon les durées de conservation : `chattr -R -i -a /var/lib/ostena-core`, puis suppression, `DROP DATABASE ostena` et des rôles `ostena_*`, destruction des credentials.

## Construire le bundle

Sur un poste de construction connecté, ou relié à un miroir interne :

```bash
packaging/debian/build-deb.sh target/x86_64-unknown-linux-musl/release/ostena out/deb
cargo xtask offline-bundle --debs out/deb
# miroir interne : --mirror debian=https://miroir/debian --mirror debian-security=https://miroir/debian-security \
#                  --mirror pgdg=https://miroir/pgdg ; sans réseau, avec un cache rempli : --offline
```

Les paquets Debian et PostgreSQL sont épinglés par `packaging/bundle/debian12-amd64.lock` (taille et SHA-256 de chacun) ; un paquet qui diffère est refusé. Deux constructions donnent la même archive, octet pour octet. Le verrou se met à jour avec `packaging/bundle/resolve.sh` (correctif de sécurité de PostgreSQL ou de Debian), par une PR.

## Ce que vérifie la CI

Le job `all-in-one` (script `tests/packaging/all-in-one.sh`) :

1. construit le bundle deux fois depuis les paquets de la CI et compare les archives ;
2. prépare trois conteneurs Debian 12 sur un réseau Docker **interne, sans passerelle** : le nœud (systemd en PID 1, sans source APT), la cible (OpenSSH) et un poste qui joue le poste de cérémonie et le poste d'administrateur ; vérifie que le nœud ne joint pas l'extérieur ;
3. exécute, dans l'ordre, chaque bloc de ce guide marqué `aio:` sur la machine qu'il désigne, et chaque copie marquée `aio-copy:` ; les saisies (parts, empreinte, mot de passe, codes TOTP) sont fournies sur l'entrée standard ;
4. chronomètre chaque étape, publie le tableau dans le résumé du job, et **échoue si le total dépasse 30 minutes** ;
5. vérifie la session SSH (sortie de la commande, compte de la cible) et `transcript.sealed` au journal du core.
