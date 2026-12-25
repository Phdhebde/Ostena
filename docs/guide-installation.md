# Guide d'installation : nœud tout-en-un hors ligne

Ce guide installe un **nœud tout-en-un** Ostena : le core, sa base PostgreSQL et un agent passerelle Debian sur **une seule machine Debian 12**, **sans aucun accès réseau** pendant l'installation, depuis le *bundle* hors ligne. Il se termine par une session SSH ouverte par le bastion vers une cible. Les choix sont décrits dans l'[ADR-0032](adr/0032-installation-tout-en-un.md).

Le parcours se fait en **moins de 30 minutes**. La CI le prouve à chaque modification : le job `all-in-one` exécute les blocs de ce guide, tels qu'ils sont écrits, sur un Debian 12 privé de réseau, chronomètre chaque étape et échoue au-delà de 30 minutes (voir « Ce que vérifie la CI »).

Le nœud tourne en **mode production** : clés en credentials systemd chiffrés, PostgreSQL joint par son seul socket Unix avec l'authentification `peer`, deux comptes système distincts pour le service et les migrations, transcripts immuables une fois scellés. Pour un core seul, plusieurs agents, ou les options détaillées, voir [l'installation du core](exploitation/core-installation.md) et [l'installation des agents](exploitation/agent-installation.md).

L'[appliance](exploitation/appliance.md) livre ce même nœud avec son système durci : après son installation, reprenez ce guide à l'étape 1, sans les étapes 2 et 3 sauf la clé de publication.

## Ce qu'il faut

| Élément | Détail |
|---|---|
| **Nœud** | Debian 12 (bookworm) amd64 installé, sans environnement graphique, avec systemd ; 2 vCPU, 4 Gio de mémoire, 20 Gio de disque. `/var/lib/ostena-core` et `/var/lib/postgresql` sur un volume chiffré (LUKS2), système de fichiers ext4, XFS ou Btrfs ([chiffrement au repos](exploitation/core-installation.md#chiffrement-au-repos-et-sauvegardes)). Un TPM 2.0 est recommandé : il lie les credentials à la machine. |
| **Poste de cérémonie** | Le poste isolé de la [cérémonie de la racine](exploitation/ceremonie-racine.md), avec le binaire `ostena` ; deux supports amovibles chiffrés, trois dépositaires et un témoin. |
| **Bundle** | `ostena-bundle-<version>-debian12-amd64.tar`, avec ses fichiers `.tar.sha256`, `.update`, `.manifest` et `.manifest.sig`, et la clé publique du projet `publication.pub`, sur un support de transfert ([ADR-0017](adr/0017-signature-des-livrables.md)). |
| **Empreinte de la clé de publication** | 64 chiffres hexadécimaux, obtenus **par un autre canal** que le bundle ([clé de publication](exploitation/cle-de-publication.md)). |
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

**Avant le transfert**, sur une machine qui a déjà un binaire `ostena` de confiance, vérifiez la signature :

```bash
ostena release verify ostena-bundle-<version>-debian12-amd64.manifest --key publication.pub
```

Sans une telle machine, la première installation ne repose que sur l'empreinte `.tar.sha256`, à comparer à celle que publie le projet : un binaire ne prouve pas sa propre origine. Copiez ensuite tous les fichiers dans `/root`.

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

Le dépôt local est marqué `trusted=yes` parce qu'APT ne sait pas lire la signature du projet : son intégrité vient de l'empreinte vérifiée ci-dessus, qui couvre `SHA256SUMS`, donc chaque paquet et l'index. L'étape 3 retire cette source : rien ne reste qu'APT croirait sans contrôle.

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
rm /etc/apt/sources.list.d/ostena-bundle.list
ostena --version
psql --version
```

Le paquet `ostena-core` crée les comptes système `ostena_core` (le service) et `ostena_admin` (les migrations) ; `ostena-agent` crée `ostena` (l'agent). Rien ne démarre encore. PostgreSQL 16 crée son instance `16/main` et démarre.

### Clé de publication

Épinglez maintenant la clé qui signera les mises à jour : cette machine n'en acceptera aucune autre. La commande demande l'empreinte ; tapez celle de l'autre canal, **pas** celle d'un fichier copié avec le bundle. Le bundle est ensuite vérifié avec cette clé et déballé de nouveau, avec son manifeste : c'est cette copie que reprendrait un retour arrière.

<!-- aio: node cle -->
```bash
cd /root
ostena update key add publication.pub
ostena update key list
rm -rf /opt/ostena-bundle
ostena update open ostena-bundle-*-debian12-amd64.manifest --to /opt/ostena-bundle
```

Si le bundle est refusé ici, **la machine est à réinstaller** : ses paquets ne viennent pas du projet.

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
for key in server issuing grant grant-hybrid audit ssh-user-ca ssh-host-ca ssh-command-mac totp recording; do
  systemd-creds encrypt --name="$key.key" "$key.key" "/etc/ostena/credentials/$key.key.cred"
done
chmod 600 /etc/ostena/credentials/*.cred
shred -u ./*.key
# La clé des grants en double signature, dans un fichier à part : l'unité du
# paquet reste valable pour une installation qui ne l'a pas encore.
install -d /etc/systemd/system/ostena-core.service.d
cat > /etc/systemd/system/ostena-core.service.d/grant-hybrid.conf <<'CONF'
[Service]
LoadCredentialEncrypted=grant-hybrid.key:/etc/ostena/credentials/grant-hybrid.key.cred
CONF
systemctl daemon-reload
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

`/etc/ostena/core.toml` ne contient aucun secret. Les commandes `ostena core …` le prennent par défaut. Personnalisez la mention d'information (`[core.notice]`) avant l'ouverture aux utilisateurs ; tant qu'elle manque, le core avertit à chaque démarrage (`CFG-W001`). Vérifiez aussi les quatre durées de `[core.retention]` (enregistrements, sessions, chaîne d'audit, comptes désactivés) : l'exemple reprend les valeurs suggérées, le choix revient à votre organisation ([conservation et purge](exploitation/core-installation.md#conservation-et-purge)). Une mise à jour peut en demander de nouvelles : voir « Mise à jour », étape 3.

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

**Pour une paire de nœuds**, l'ordre est dans [Mettre à jour la paire](exploitation/paire-de-noeuds.md#mettre-à-jour-la-paire) ; les blocs ci-dessous n'en sont que des morceaux.

Une mise à jour se fait elle aussi **sans réseau**, depuis le bundle **signé** de la nouvelle version. Rien n'est installé avant que sa signature, sa version et chacun de ses fichiers aient été vérifiés avec la clé épinglée sur la machine ([refus possibles](#refus-dune-mise-à-jour)). La CI la joue à chaque modification, blocs ci-dessous tels qu'ils sont écrits : une version antérieure installée par son propre guide, des données réelles, la mise à jour, puis le retour arrière (voir « Ce que vérifie la CI »).

**Prévoyez une coupure.** Le core s'arrête pendant que les paquets se remplacent et que le schéma est migré, puis l'agent redémarre : les sessions **en cours sont coupées** (leur enregistrement s'arrête à la coupure et peut être scellé « incomplet », avertissement `AUD-W006` de `ostena-verify` ; une session ouverte à l'instant même de la coupure, que l'agent n'a pas pu commencer, n'en a pas : `AUD-W007`, puis `AUD-E019`), les nouvelles sont refusées. En CI, sur un nœud presque vide (4 cœurs, trois migrations à passer), un poste qui ouvre des sessions SSH à la suite reste **1,4 à 1,8 s** sans pouvoir en ouvrir une, et 1,3 à 1,8 s au retour arrière. Une base plus grosse allonge la migration : annoncez quelques minutes.

### 1. Sauvegarde

Service en marche. Le bloc garde dans `/root/ostena-maj` ce que demande le retour arrière : la version installée, celle du schéma, les configurations, un export de la base, et la dernière tête signée de la chaîne d'audit.

<!-- maj: node sauvegarde -->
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

Copiez `tete-audit` **hors du nœud** : elle prouvera après la mise à jour qu'aucun événement antérieur n'a disparu. L'export contient les comptes et leurs facteurs chiffrés : il se protège comme la base, et s'efface une fois la mise à jour acceptée. Les transcripts et enregistrements (`/var/lib/ostena-core`) et les credentials ne sont touchés ni par la mise à jour ni par le retour arrière ; leur sauvegarde suit [les règles habituelles](exploitation/core-installation.md#chiffrement-au-repos-et-sauvegardes).

### 2. Nouveau bundle

Copiez dans `/root/ostena-maj` les fichiers `.tar`, `.update`, `.manifest` et `.manifest.sig` du nouveau bundle.

**Première mise à jour en double signature seulement** : une version antérieure à la 1.0 ne sait pas vérifier la double signature (ECDSA P-256 et ML-DSA-65), et n'a pas de clé épinglée de ce format. Copiez aussi `publication.pub`. Le bloc demande deux empreintes, **obtenues par un autre canal que le bundle** : celle de l'archive `.tar`, vérifiée avec le `sha256sum` de Debian avant que rien n'en soit lancé, puis celle de la clé de publication. Une clé épinglée dans l'ancien format est retirée. Si la clé est déjà épinglée et que la version installée sait la lire, le bloc ne fait rien ; après un retour à une version antérieure, il ne demande que l'empreinte de l'archive.

<!-- maj: node cle -->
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

Le bundle vérifié s'ouvre à côté du précédent, que l'on garde pour le retour arrière. Le nouveau binaire est aussi extrait à part, pour contrôler la configuration sans rien installer.

<!-- maj: node bundle -->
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

### 3. Configuration de la nouvelle version

Les champs devenus obligatoires s'ajoutent **avant** d'installer, dans une copie : l'ancien binaire refuse un champ qu'il ne connaît pas, le nouveau refuse la configuration à laquelle il en manque un.

| Mise à jour depuis une version | À ajouter |
|---|---|
| sans `[core.retention]` | la section entière, avec ses quatre durées ([conservation et purge](exploitation/core-installation.md#conservation-et-purge)) |
| sans `accounts_days` (avant le 2026-12-22) | `accounts_days`, durée de conservation d'un compte après sa désactivation : 365 jours suggérés, de 1 à 3650 ; votre organisation la choisit |

<!-- maj: node configuration -->
```bash
ACCOUNTS_DAYS=365
cp -p /etc/ostena/core.toml /etc/ostena/core.toml.nouveau
grep -q '^accounts_days' /etc/ostena/core.toml.nouveau \
  || sed -i "/^\[core\.retention\]/a accounts_days = $ACCOUNTS_DAYS" /etc/ostena/core.toml.nouveau
diff /etc/ostena/core.toml /etc/ostena/core.toml.nouveau || true
```

Contrôlez ensuite la copie avec le nouveau binaire, sans rien changer :

<!-- maj: node controle -->
```bash
cd /
CONTROLE=$(runuser -u ostena_admin -- /opt/ostena-controle/usr/bin/ostena core migrate --check \
  --config /etc/ostena/core.toml.nouveau 2>&1) && CONTROLE="aucune migration en attente"
echo "$CONTROLE"
grep -q 'migrations\? en attente' <<< "$CONTROLE" \
  || { echo "ERREUR : configuration refusée par la nouvelle version, ne pas continuer" >&2; exit 1; }
```

Seule réponse attendue : `migrations en attente : […]` (ou aucune). Toute autre, `CFG-…` par exemple, se corrige dans `core.toml.nouveau` avant de continuer ; le service en place n'a rien vu.

### 4. Installation

`ostena update apt` vérifie de nouveau la signature et chaque fichier du bundle déballé, puis lance `apt-get` sur ce seul dépôt. Une source `ostena-bundle.list` laissée par une version antérieure est retirée.

Ici commence la coupure. Le paquet `ostena-core` arrête le service, le nouveau binaire migre le schéma sous `ostena_admin`, puis le service redémarre ; l'agent redémarre sur le nouveau binaire. PostgreSQL et les bibliothèques de Debian que le bundle apporte dans une version plus récente sont mis à jour en même temps : c'est ainsi qu'arrivent leurs correctifs de sécurité.

<!-- maj: node installation -->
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

Si l'installation s'arrête sur `CFG-P034` ou une autre erreur de configuration (étape 3 oubliée), le core reste arrêté et la base n'a pas changé : corrigez `/etc/ostena/core.toml`, puis terminez par `dpkg --configure -a`.

### 5. Vérifications

<!-- maj: node verifications -->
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

La vérification de l'audit doit annoncer « 0 erreur(s) » et une chaîne intacte. L'avertissement `AUD-W001` (code 2) est normal : les derniers enregistrements attendent la tête signée suivante.

Ouvrez une session SSH depuis un poste d'administrateur, puis [vérifiez l'audit](exploitation/audit-verification.md) hors du nœud, avec la tête gardée à l'étape 1. Les certificats des connexions en cours (`ostena login`) restent valables.

### Retour arrière

Il ramène l'ancienne version **sans perdre les données**, y compris ce qui a été écrit depuis la mise à jour, hors ce que l'ancienne version ne connaît pas (par exemple un nom d'affichage de ressource). Le nouveau binaire, seul à connaître les migrations inverses, ramène d'abord le schéma ; l'ancien bundle est ensuite réinstallé. PostgreSQL et les bibliothèques de Debian restent dans leur version corrigée. L'agent s'arrête avant le core : laissé en marche, il attendrait 30 s (`agent.shutdown_grace_secs`) un core qui ne reçoit plus la fin de ses sessions. La coupure reste de quelques secondes ; la CI refuse plus de 15 s.

Une version plus ancienne que l'installée est refusée (`UPD-E007`) sauf `--allow-rollback` avec un motif, écrit dans `/var/lib/ostena-update/history.jsonl` et au journal du système. Remplacez `MOTIF`. Si le bundle précédent date d'avant la double signature, le bloc le compare à l'empreinte gardée à l'étape 1.

<!-- maj-retour: node retour -->
```bash
MOTIF="retour arrière demandé par l'exploitant"
VERSION=$(cat /root/ostena-maj/version)
cd /
systemctl stop ostena-agent   # d'abord : il rend au core la fin des sessions en cours
systemctl stop ostena-core
runuser -u ostena_admin -- ostena core migrate --revert-to "$(cat /root/ostena-maj/schema)"
cp -p /root/ostena-maj/core.toml /root/ostena-maj/ostena.toml /etc/ostena/
mv /opt/ostena-bundle /opt/ostena-bundle.nouveau
mv /opt/ostena-bundle.precedent /opt/ostena-bundle
PAQUETS=(install -y --no-install-recommends --allow-downgrades
  "ostena=$VERSION" "ostena-core=$VERSION" "ostena-agent=$VERSION")
for PAQUET in ostena-appliance ostena-appliance-boot; do   # appliance seulement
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

Le retour est écrit dans la chaîne d'audit (`core.migration_reverted`). L'export de la base ne sert que si la base elle-même est perdue : le restaurer efface tout ce qui a suivi, et la chaîne d'audit ne contiendrait plus les têtes signées depuis.

### Refus d'une mise à jour

`ostena update` refuse avant d'installer quoi que ce soit. Chaque refus porte un code et va au journal du système (`update.refused`) ; ce qui est épinglé, ouvert, installé ou ramené en arrière est gardé dans `/var/lib/ostena-update/history.jsonl`.

| Code | Cause | À faire |
|---|---|---|
| `UPD-E001` | aucune clé épinglée | bloc « première mise à jour en double signature » |
| `UPD-E002` | fichier de clé illisible, modifié, ou de l'ancien format (`ostena-release-key-v1`, ECDSA seul) | ancien format : supprimez-le de `/etc/ostena/release-keys` et épinglez la clé hybride ; sinon recopiez `publication.pub` ; si le fichier épinglé est en cause, traitez-le comme un incident |
| `UPD-E003` | **clé de test** sur une machine de production | ce bundle n'est pas une version du projet : ne l'installez pas |
| `UPD-E004` | manifeste ou signature altéré, tronqué, absent, ou signé par une autre clé (le code `REL-E…` suit) | recopiez depuis l'original ; `REL-E003` persistant : la clé a changé ([rotation](exploitation/cle-de-publication.md#rotation)), ou le bundle est un faux |
| `UPD-E005` | description de la version illisible | bundle construit par un autre outil |
| `UPD-E006` | archive ou fichier déballé absent, tronqué, modifié ou en trop | recopiez, ou déballez de nouveau |
| `UPD-E007` | version plus ancienne que l'installée | vérifiez le bundle ; retour arrière voulu : bloc ci-dessus |
| `UPD-E008` | déballage impossible, ou dossier déjà présent | place disque, ou supprimez le dossier |
| `UPD-E009` | clé, bundle ou dossier parent modifiable par un autre compte que root | corrigez les droits, cherchez qui a pu écrire, déballez de nouveau |
| `UPD-E010` | empreinte ou approbation de la clé refusée | comparez avec le procès-verbal ; n'épinglez pas |
| `UPD-E011` | lecture, écriture ou outil en échec | le message dit lequel |
| `UPD-E012` | passage du service d'un nœud à l'autre refusé | [paire de nœuds](exploitation/paire-de-noeuds.md#mettre-à-jour-la-paire) |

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

Les paquets Debian et PostgreSQL sont épinglés par `packaging/bundle/debian12-amd64.lock` (taille et SHA-256 de chacun) ; un paquet qui diffère est refusé. Deux constructions donnent la même archive, octet pour octet. Le bundle n'est **pas signé** à ce stade : la signature se fait à part, sur le poste qui détient la clé ([signer une version](exploitation/cle-de-publication.md#signer-une-version)). Le verrou se met à jour avec `packaging/bundle/resolve.sh` (correctif de sécurité de PostgreSQL ou de Debian), par une PR.

## Ce que vérifie la CI

Le job `all-in-one` (script `tests/packaging/all-in-one.sh`) :

1. construit le bundle deux fois depuis les paquets de la CI et compare les archives ;
2. prépare trois conteneurs Debian 12 sur un réseau Docker **interne, sans passerelle** : le nœud (systemd en PID 1, sans source APT), la cible (OpenSSH) et un poste qui joue le poste de cérémonie et le poste d'administrateur ; vérifie que le nœud ne joint pas l'extérieur ;
3. exécute, dans l'ordre, chaque bloc de ce guide marqué `aio:` sur la machine qu'il désigne, et chaque copie marquée `aio-copy:` ; les saisies (parts, empreinte, mot de passe, codes TOTP) sont fournies sur l'entrée standard ;
4. chronomètre chaque étape, publie le tableau dans le résumé du job, et **échoue si le total dépasse 30 minutes** ;
5. vérifie la session SSH (sortie de la commande, compte de la cible) et `transcript.sealed` au journal du core.

Les jobs signent eux-mêmes leur bundle avec une clé tirée pour l'exécution, puis perdue (`tests/packaging/sign-bundle.sh`). Elle est déclarée de publication, pour jouer ce guide en mode production ; aucune autre machine ne l'épingle.

Le job `all-in-one-update` (script `tests/packaging/all-in-one-update.sh`) :

1. installe, par son propre guide et sur les mêmes machines sans réseau, une **version antérieure** : le commit de `main` nommé par `tests/packaging/previous-commit`, reconstruit depuis ses sources, dont le schéma a moins de migrations ; y ajoute un second compte, un rôle, une plage horaire, une règle et une session SSH enregistrée ;
2. vérifie qu'un bundle altéré, tronqué, signé par une autre clé, signé par une clé de test ou plus ancien est refusé sans rien installer, puis exécute les blocs marqués `maj:` tels qu'ils sont écrits, pendant qu'un poste ouvre des sessions SSH à la suite : la coupure publiée est ce que ce poste voit ; vérifie au passage que la nouvelle version refuse la configuration sans `accounts_days` ;
3. compare chaque ligne de chaque table avant et après, vérifie le schéma atteint, vérifie hors du nœud l'export de l'audit avec la tête gardée avant la mise à jour et tous les transcripts, relit par le portail l'enregistrement antérieur, ouvre une nouvelle session SSH ;
4. exécute le bloc marqué `maj-retour:` et refait les mêmes preuves, avec ce qui a été écrit entre-temps ;
5. refait la mise à jour en oubliant l'étape 3 : elle s'arrête sans changer la base, et se termine par `dpkg --configure -a` une fois la configuration corrigée.

Ce job ne couvre ni un nœud chargé (une grosse base allonge la migration), ni un correctif de PostgreSQL (les deux versions ont le même), ni un agent Windows ou distant.
