# ADR-0027 : Images conteneurs du core et de PostgreSQL

- **Statut** : Proposé
- **Date** : 2026-12-01

## Contexte

L'installation de référence du core est native : binaire unique, unité systemd, PostgreSQL 16 local, clés en credentials systemd liés au TPM ([ADR-0011](0011-socle-du-core-et-postgresql.md), [installation du core](../exploitation/core-installation.md)). Elle demande un Debian ou un Ubuntu dédié et une demi-journée de préparation. Deux publics veulent plus court :

- les contributeurs et les évaluateurs, qui montent et détruisent un laboratoire plusieurs fois par jour ;
- les RSSI et les équipes d'exploitation dont le socle standard est déjà Docker ou Podman, et qui veulent évaluer Ostena, ou l'exploiter, sans installer un serveur de plus.

Contraintes à tenir, sans les affaiblir pour les conteneurs :

- **PostgreSQL par le socket Unix et `peer` seulement** : TCP est refusé en production (`CFG-P014`), et le core vérifie que le serveur l'a authentifié par `peer` (`CORE-E003`). Deux comptes système distincts, service et migrations (`CORE-E014`).
- **Fichiers scellés immuables** (`core.audit.worm = "required"`, [ADR-0012](0012-chaine-d-audit-du-core.md)) : le service doit détenir `CAP_LINUX_IMMUTABLE`, sa seule capacité. Docker ne donne aucune capacité *ambiante* à un compte non root : `cap_add` seul ne suffit pas.
- **Clés privées** : credential systemd recommandé, fichier en clair toléré jusqu'au 2027-04-30 (`CFG-P012`).
- **Hors ligne** : aucune image ni aucun paquet tiré du réseau pour construire l'image du core ; empreinte minimale ; build reproductible et artefact signable ([ADR-0017](0017-signature-des-livrables.md)).
- **L'agent reste natif** : il joue l'authentification Windows (Kerberos, CredSSP, DPAPI, sessions WTS) sur un Windows Server ou un Debian dédié à un groupe de cibles. Il n'a pas d'image.

## Décision

### Deux images, construites par le projet

1. **`ostena/core`**, `FROM scratch` : le binaire musl statique de la version publiée (portail embarqué), et rien d'autre. Ni shell, ni gestionnaire de paquets, ni libc. Le système de fichiers de l'image est une seule archive construite par `packaging/docker/build-image.sh` (propriétaires, modes et dates exacts) :
   - `/usr/local/bin/ostena`, root `0555`, capacité de fichier `cap_linux_immutable=p` ;
   - `/etc/passwd` et `/etc/group` : `ostena` (10001), `ostena_admin` (10002), groupe `ostena_db` (10000) ;
   - `/etc/ostena` root `0755` (configuration, montée en lecture seule), `/etc/ostena/keys` et `/var/lib/ostena` au compte `ostena` en `0700` : un volume nommé monté là prend ces droits à sa création.
   - L'image tourne sous `10001:10000`. Elle pèse 7 Mio compressée.
2. **`ostena/postgres`** : l'image officielle `postgres:16-alpine`, **épinglée par empreinte**, plus une couche : les mêmes comptes avec les mêmes uid, un `pg_hba.conf` à trois lignes `local … peer`, aucun écouteur TCP (`listen_addresses = ''`), le socket en `0770` au groupe `ostena_db`, un point d'entrée de 40 lignes qui refuse root. Reconstruire PostgreSQL nous-mêmes ne réduirait pas la surface et nous ferait porter ses correctifs de sécurité : on ne garde de l'image officielle que le serveur, et on retire ses scripts d'initialisation (mot de passe, lignes `host`).

L'image du core se construit **à partir du binaire publié**, pas depuis les sources dans un `Dockerfile` : le binaire est celui que la CI construit, mesure et signe, et la construction de l'image ne tire rien du réseau (`--network none`, base `scratch`). Les deux images sont **reproductibles** : dates ramenées à `SOURCE_DATE_EPOCH` (date du dernier commit), archive triée, aucune date dans `/etc/shadow`. Deux constructions donnent la même archive OCI, octet pour octet ; la CI le vérifie.

### PostgreSQL : le socket partagé par un volume, `peer` conservé

Le socket de PostgreSQL vit dans un volume (`pg-socket`) monté dans le conteneur PostgreSQL et dans ceux du core. Le noyau donne au serveur l'uid du client (`SO_PEERCRED`) ; le serveur le traduit en nom dans **son** `/etc/passwd`, d'où les uid identiques dans les deux images. Résultat vérifié : `system_user = peer:ostena`, `CORE-E003` satisfait en mode production, et un uid 10002 qui se présente comme `ostena` est refusé. Le conteneur PostgreSQL n'a **aucun réseau** (`network_mode: none`). Aucune exception à `CFG-P014` n'est nécessaire.

`ostena core db init` tourne sous l'uid 70 (`postgres` de l'image), `ostena core migrate` sous 10002, le service sous 10001 : la séparation des rôles de l'ADR-0011 est la même qu'en natif.

### `CAP_LINUX_IMMUTABLE` : une capacité de fichier, levée au moment du besoin

Le binaire de l'image porte la capacité **permise, non effective** (`=p`). Un conteneur qui la garde dans son ensemble limite (`cap_drop: [ALL]`, `cap_add: [LINUX_IMMUTABLE]`) et tourne sans `no-new-privileges` la reçoit dans son ensemble permis à `execve`. `ostena-platform::worm` la rend effective, **sur le seul thread** qui pose `+a` ou `+i`, juste avant l'appel (`capget`/`capset`). Sans effectif, un conteneur sans cette capacité lance toujours le binaire (une capacité `=ep` le ferait refuser par le noyau) ; le core refuse alors de démarrer avec `worm = "required"` (`REC-E006`), comme en natif. Les autres conteneurs (outils, `db init`, migrations) tournent avec `no-new-privileges`, qui annule la capacité de fichier.

Sous systemd, rien ne change : la capacité ambiante est déjà effective, et l'appel est sans effet.

### Clés : fichiers en conteneur, credentials systemd quand le conteneur est piloté par systemd

- **Laboratoire** (`compose.yaml`, `lab.sh`) : clés en fichiers `0600` au compte `ostena`, dans un volume ; `CFG-P012`, journalisé à chaque démarrage.
- **Production en conteneur, recommandé** : un conteneur piloté par systemd (Podman Quadlet, ou une unité qui lance `docker run`) reçoit les clés par `LoadCredentialEncrypted=` liés au TPM de l'hôte. Le dossier `$CREDENTIALS_DIRECTORY` de l'unité est monté en lecture seule dans le conteneur, et `CREDENTIALS_DIRECTORY` y pointe : la configuration garde `{ credential = "…" }`. Les clés restent chiffrées au repos, comme en natif.
- **Production en conteneur, toléré** : secrets Docker ou fichiers sur l'hôte, `{ file = "…" }`, `CFG-P012` jusqu'au 2027-04-30, puis refus. Définir `CREDENTIALS_DIRECTORY` à la main vers des fichiers en clair contournerait ce garde-fou : la documentation l'interdit, et le core ne peut pas le distinguer (pas plus qu'en natif).

### Ce que fournit le dépôt

- `packaging/docker/build-image.sh` : `core <binaire musl>` et `postgres`, chargées localement ou exportées en archive OCI (`--oci`), à transporter en environnement isolé (`docker load`).
- `packaging/docker/compose.yaml` et `lab.sh` : laboratoire complet en quatre commandes (construction, `init`, `up`, `admin`). La cérémonie de la racine y est simulée dans un volume ; en production, elle reste hors ligne et hors conteneur.
- Un job CI `docker` : construit les deux images deux fois et compare les archives OCI, signe l'archive du core avec la clé de test éphémère de l'ADR-0017, monte le laboratoire, démarre le core en mode production et vérifie le portail.
- **Publication** (décision du mainteneur du 2026-12-01) : sur le registre du dépôt, `ghcr.io/phdhebde/ostena-core` et `ghcr.io/phdhebde/ostena-postgres`, par le job `docker-publish`. Seulement depuis `main` et les étiquettes de version `v*`, jamais depuis `dev` ni une PR, et seulement si toute la CI est verte (`ci-ok`). Les archives poussées sont celles que le job `docker` a construites deux fois, comparées et signées : `skopeo` les copie telles quelles, et le job vérifie que le registre garde la même empreinte. Étiquettes : `main` et `sha-<commit>` depuis `main` ; `<version>`, `sha-<commit>` et `latest` depuis une étiquette `v<version>`, qui doit égaler la version du binaire.
- **Signature** : tant que la clé de publication du projet n'existe pas (ADR-0017, lot L15), le manifeste des archives est signé par la clé de test éphémère de la CI, qui prouve l'intégrité de l'artefact, pas son origine. L'origine se vérifie par la reproductibilité : l'empreinte publiée est celle qu'on obtient en reconstruisant l'image à partir du binaire signé. La clé de publication signera aussi le manifeste des images.

### Environnement de test avec un agent (amendement du 2026-12-26)

Le laboratoire ci-dessus demande bash, un binaire et un agent installé ailleurs : trop pour qui veut seulement essayer. `compose.yaml`, à la racine du dépôt, monte aussi un **agent Linux** et un **serveur SSH** de test, avec les seules commandes `docker compose`, sous Windows comme sous Linux.

- C'est une exception à « l'agent reste natif », **pour les essais seulement** : mode `development`, aucune image d'agent publiée. L'image d'outils (`packaging/docker/test/`) est construite sur le poste, à partir d'Ubuntu et du binaire de l'image du core ; elle prépare la PKI et la base, et porte l'agent et la cible.
- `ostena/core` et `ostena/postgres` y sont celles du registre, sans changement : `peer` seul, PostgreSQL sans réseau. Le stockage immuable y est désactivé (`core.audit.worm = "disabled"`, `CFG-P024`) : `docker compose down -v` ne pourrait pas effacer des fichiers scellés.
- Un agent Windows, nécessaire pour RDP, se raccorde à cet environnement depuis sa propre machine.
- Le job `docker` joue le parcours documenté avec `tests/docker/test-env.py`, jusqu'à une vraie session SSH enregistrée.

**Applications web et comptes (amendement du 2026-12-27).** Un essai doit montrer chaque mode web et chaque rôle sans rien préparer.

- Sont ajoutés des applications tierces, tirées de leur registre et jamais redistribuées par le projet (Grafana, Gitea, Node-RED, nginx), un banc d'essai écrit pour le projet, et le navigateur isolé de l'agent (Chromium de Debian, construit sur le poste). Ce conteneur n'a aucun réseau, mais ses profils seccomp et AppArmor sont levés : Chromium en a besoin pour son propre bac à sable. Pour les essais seulement ; en service, le navigateur isolé s'installe par le paquet de l'agent.
- Sept comptes sont créés avec un mot de passe tiré au hasard, écrits avec leur secret TOTP dans `ostena-test/comptes.html`. C'est contraire à tout usage réel, et c'est le but : passer d'un rôle à l'autre sans sept téléphones.
- Le portail et les applications prennent des noms en `.localhost`, que les navigateurs résolvent sans DNS ; `core.web.apps_domain` admet donc `<nom>.localhost`. Ces noms ne quittent jamais le poste.
- Un agent s'ajoute par l'assistant du portail (ADR-0053), qui remplace la commande `lab windows-agent`. Le SSH natif du Compose est publié sur 2223, pour laisser 2222 à un agent installé sur le même poste.
- Le job `docker` ouvre chaque application dans un vrai navigateur (`tests/docker/web-apps.mjs`).

**Coffre, bureau et annuaire (même jour).** L'essai doit montrer le produit entier.

- Le coffre (ADR-0038) a son conteneur et son serveur PostgreSQL : jamais la base ni la configuration du core. L'image PostgreSQL ne change pas ; le service et les migrations du coffre y prennent les noms `ostena` et `ostena_admin`.
- Il s'initialise et s'ouvre seul, avec ses parts dans son volume, et une étape du Compose fait les validations d'un administrateur (appairages, fiches). C'est contraire à son modèle de menace, et réservé à cet essai ; `mode = "development"`, seul à tolérer l'espace d'échange de Docker Desktop.
- La rotation exige de connaître l'adresse du core, que Docker choisit après le démarrage du coffre : l'étape `vault` réécrit alors la configuration et relance le service.
- Un bureau Linux par VNC (VeNCrypt, TLS 1.3) et un annuaire OpenLDAP (LDAPS) sont construits sur le poste à partir de l'image de base. Le RDP reste à un agent Windows.

## Conséquences

- Un laboratoire complet démarre en moins de deux minutes sur une machine qui n'a que Docker, sans affaiblir `peer`, le WORM ni la séparation des rôles PostgreSQL. Le core tourne en mode production en conteneur.
- L'installation native reste la voie de référence et la seule décrite pour l'agent.
- Ports publiés par Docker : derrière la traduction d'adresses du pont, le core voit l'adresse du pont pour les connexions locales ; les limites par source et le lien de la session web à la source s'appliquent alors à cette adresse. Pour les postes distants, Docker conserve l'adresse source. Un frontal qui termine TLS est exclu (TLS hybride et liaison à la source).
- Le stockage WORM suppose que le volume `state` repose sur un système de fichiers qui accepte `+a`/`+i` (ext4, XFS, Btrfs) : pas Docker rootless, ni un volume réseau qui ne les gère pas (`REC-E006`).
- `ostena/postgres` suit l'image officielle : chaque mise à jour mineure de PostgreSQL change l'empreinte épinglée dans `packaging/docker/postgres/Dockerfile`, par une PR.
- Le 2027-04-30, le laboratoire en mode production et le job CI échoueront sur `CFG-P012` tant que la production en conteneur n'aura pas de chemin credentials outillé et testé (Quadlet). C'est voulu : la date est un garde-fou, pas une échéance à repousser en silence.
- Une seule architecture (x86_64) tant que la CI ne publie pas le binaire aarch64.
