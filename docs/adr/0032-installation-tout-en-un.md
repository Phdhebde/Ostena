# ADR-0032 : Installation tout-en-un hors ligne

- **Statut** : Accepté
- **Date** : 2026-12-22

## Contexte

La démonstration du jalon M3 commence par l'installation d'un **nœud tout-en-un** en moins de 30 minutes, depuis la documentation : le core, sa base PostgreSQL et un agent passerelle Debian sur la même machine Debian 12. Jusqu'ici :

- l'agent a son `.deb` ([ADR-0024](0024-paquets-de-l-agent.md)), mais le core s'installe à la main, en une demi-journée ([installation du core](../exploitation/core-installation.md)), ou en conteneurs ([ADR-0027](0027-images-conteneurs-du-core.md)) ;
- l'agent et un core installé selon la documentation se disputeraient le compte `ostena`, `/etc/ostena/ostena.toml` et `/var/lib/ostena`. Un même compte pour les deux donnerait à l'agent l'accès aux credentials déchiffrés du core et à la base par `peer` : ce n'est pas acceptable, même sur un nœud de démonstration ;
- Debian 12 ne fournit que PostgreSQL 15, et le core exige la version 16 (`system_user`, contrôle `CORE-E003`) ;
- l'installation doit se faire **sans réseau** : un site sensible n'a ni miroir Debian ni accès au dépôt de PostgreSQL ;
- la durée de 30 minutes doit être prouvée, pas affirmée, et la documentation ne doit pas dériver de ce qui est testé.

## Décision

### Trois paquets

`packaging/debian/build-deb.sh` construit, toujours avec `dpkg-deb` seul et de façon reproductible :

| Paquet | Contenu | Dépendances |
|---|---|---|
| `ostena` | `/usr/bin/ostena`, le binaire statique ; aucun script | — |
| `ostena-agent` | scripts de l'ADR-0024 (compte `ostena`, service installé par `ostena agent setup`) | `ostena (= version)`, `systemd (>= 252)`, `passwd` |
| `ostena-core` | unité `ostena-core.service`, `/usr/share/ostena/core.toml.example`, comptes système | `ostena (= version)`, `systemd (>= 252)`, `passwd`, `postgresql-16 \| postgresql (>= 16)` |

Depuis la PR 12d du jalon M4, un quatrième, `ostena-witness`, porte la machine témoin d'une paire (unités et comptes seulement, incompatible avec `ostena-core`, [ADR-0041](0041-haute-disponibilite.md)). Il n'est pas dans le bundle tout-en-un.

Le binaire passe dans un paquet commun, comme l'annonçait l'ADR-0024 ; `ostena` déclare `Replaces`/`Breaks: ostena-agent (<< version)` pour la mise à jour d'un ancien paquet de l'agent qui contenait le binaire. Le poste d'administrateur et le poste de cérémonie n'installent que `ostena`.

### Le core sous ses propres comptes et ses propres chemins

| | Agent (inchangé) | Core (paquet) |
|---|---|---|
| Compte du service | `ostena` | `ostena_core` |
| Compte des migrations | — | `ostena_admin` |
| Configuration | `/etc/ostena/ostena.toml` (root:ostena 0640) | `/etc/ostena/core.toml` (root 0644, aucun secret) |
| Certificats | `/etc/ostena/root.pem` | `/etc/ostena/ca/` |
| Clés | `/var/lib/ostena` | `/etc/ostena/credentials/*.cred` (root 0700), credentials systemd |
| État | `/var/lib/ostena` | `/var/lib/ostena-core` (transcripts, enregistrements) |

`ostena_core` est le rôle de connexion du service dans `[core.database] user` ; les rôles `ostena_owner` et `ostena_app` de l'ADR-0011 ne changent pas. Les commandes `ostena core …` prennent par défaut `/etc/ostena/core.toml` s'il existe, sinon `/etc/ostena/ostena.toml` : une installation manuelle existante ne change pas.

L'unité du paquet reprend celle de la documentation, durcie comme celle de l'agent (`ProtectSystem=strict`, `PrivateDevices`, filtre `@system-service`, familles d'adresses, `MemoryDenyWriteExecute`…), avec `CAP_LINUX_IMMUTABLE` pour seule capacité (WORM, ADR-0012). Elle charge par `LoadCredentialEncrypted=` les neuf clés de la configuration d'exemple ; une clé de plus (SIEM, écoute RDP, éditeur `.rdp`) s'ajoute par un *drop-in*. Les clés sont chiffrées par `systemd-creds` (clé `auto` : TPM 2.0 et clé de l'hôte quand le TPM existe, clé de l'hôte sinon), puis effacées.

Scripts du paquet :

- `postinst` crée les deux comptes et les dossiers, ne démarre rien sur une première installation (le core n'est pas configuré) ; sur une mise à jour d'un core activé, il **migre le schéma** sous `ostena_admin` puis redémarre le service, que `prerm` avait arrêté (le core ne migre jamais lui-même, ADR-0011) ;
- `prerm` arrête et désactive le service à la suppression ;
- `postrm purge` ne supprime **ni la base, ni `/var/lib/ostena-core`, ni les credentials, ni la configuration** : ce sont des preuves d'audit et ce qui permet de les lire. Leur suppression est une décision de l'exploitant, documentée.

La configuration de PostgreSQL (aucun écouteur TCP, `pg_hba.conf` à trois lignes `local … peer`) reste une étape explicite du guide plutôt qu'un script de paquet qui réécrirait les fichiers d'un autre paquet.

### Le bundle hors ligne : un dépôt APT plat, épinglé

`cargo xtask offline-bundle` produit `ostena-bundle-<version>-debian12-amd64.tar` :

- les trois paquets Ostena et **toute la fermeture des dépendances** de PostgreSQL 16 (dépôt PGDG pour PostgreSQL, Debian 12 pour le reste), pas seulement ce qui manque à une image de référence : si la machine du site a une bibliothèque plus ancienne que celle qu'exige PostgreSQL, APT la met à jour depuis le bundle ; si elle a déjà les paquets, APT n'installe rien de plus ;
- un index `Packages` écrit par xtask (champs de contrôle lus par `dpkg-deb -f`, chemin, taille, SHA-256), et `SHA256SUMS` ;
- archive reproductible (noms triés, propriétaire root, dates à `SOURCE_DATE_EPOCH`) ; la CI construit deux fois et compare.

Les paquets tiers sont épinglés par `packaging/bundle/debian12-amd64.lock` : origine, chemin dans l'archive, taille et SHA-256, tels que les donnent les index signés de Debian et du PGDG au moment de la résolution (`packaging/bundle/resolve.sh`, dans un conteneur Debian 12 dont l'empreinte est notée, clé du PGDG vérifiée par son empreinte). xtask refuse tout fichier qui diffère du verrou. Les sources sont essayées dans l'ordre : miroirs donnés par `--mirror` (un miroir interne du site), puis `deb.debian.org` et `snapshot.debian.org` à la date du verrou, `apt.postgresql.org` et `apt-archive.postgresql.org`, qui gardent les anciennes versions. Un cache (`target/bundle-cache`) permet de reconstruire sans réseau (`--offline`). Mettre à jour PostgreSQL ou un paquet Debian, c'est relancer `resolve.sh` et relire le verrou dans une PR.

Sur le nœud, le bundle est un dépôt `file:` marqué `[trusted=yes]` : il n'a pas de signature APT. Son intégrité vient de l'empreinte de l'archive, vérifiée contre le manifeste signé de la version ([ADR-0017](0017-signature-des-livrables.md)), qui couvre `SHA256SUMS`, donc chaque paquet et l'index. `apt-get` ne lit que ce dépôt (`Dir::Etc::sourcelist`), aucune requête réseau n'est tentée. Un dépôt APT signé viendra avec la clé de publication du projet (lot L15).

### Un guide exécutable et chronométré

`docs/guide-installation.md` est écrit pour l'exploitant, en blocs à copier. Chaque bloc porte un marqueur invisible `<!-- aio: <machine> <étape> -->` (nœud, poste de cérémonie, cible, poste d'administrateur), chaque transfert de fichier `<!-- aio-copy: … -->`. Le job CI `all-in-one` (`tests/packaging/all-in-one.sh`) :

- prépare trois conteneurs Debian 12 sur un réseau Docker **interne** (aucune route vers l'extérieur) : le nœud a systemd en PID 1, aucune source APT, et la CI vérifie qu'il ne joint rien au-dehors ; son `/` est rendu partagé (`mount --make-rshared /`) avant le démarrage de systemd, comme systemd le fait lui-même sur une machine : sans cela, les credentials montés par systemd n'atteignent pas le service ;
- exécute les blocs **tels qu'ils sont écrits**, dans l'ordre, et fournit les saisies (parts de la racine, empreinte, mot de passe, codes TOTP) sur l'entrée standard ; les blocs lisent leurs saisies par `read`, sans écho pour les secrets, ce qui sert aussi l'exploitant ;
- chronomètre chaque étape et **échoue au-delà de 30 minutes** au total ;
- vérifie qu'une session `ssh compte@ressource@bastion` passe par l'agent du nœud jusqu'à la cible, que `transcript.sealed` est au journal du core, que PostgreSQL n'écoute sur aucun port TCP et que les trois services sont actifs.

Le chronomètre mesure les commandes ; le temps humain (lecture, saisie, cérémonie) est estimé dans le guide, étape par étape. La cérémonie de la racine y reste sur un poste distinct du nœud, comme en production.

## Conséquences

- Un site sans réseau installe un nœud de production en suivant une page, et ce que dit la page est ce que la CI exécute : un bloc qui ne marche plus fait échouer `ci-ok`.
- Le job dépend des archives Debian et PGDG pour remplir son cache, la première fois pour un verrou donné ; ensuite, le cache de la CI suffit.
- Les paquets PostgreSQL du bundle ne reçoivent de correctifs qu'avec un nouveau bundle : l'exploitant suit les avis de sécurité de PostgreSQL et de Debian et installe le bundle suivant (« Mise à jour » du guide, jouée en CI par le job `all-in-one-update` avec le retour arrière). Le bundle est donc publié avec chaque version et à chaque correctif de sécurité de ces paquets.
- `trusted=yes` sur le dépôt local tant que le dépôt n'est pas signé : la vérification de l'empreinte de l'archive est une étape obligatoire du guide, pas une option.
- L'installation manuelle du core (`/etc/ostena/ostena.toml`, compte `ostena`) reste décrite et fonctionne ; le compte `ostena` y est incompatible avec un agent sur la même machine, ce que précise la documentation.
- Une seule architecture (amd64) et une seule distribution (Debian 12) pour le bundle ; Debian 13 fournit PostgreSQL 17 et n'a besoin que des trois paquets Ostena.
- Les données du core ne sont jamais supprimées par `apt-get purge` : désinstaller complètement demande des commandes explicites.

## Amendement du 2026-12-24 : bundle signé, mise à jour d'une paire (M4, PR 22)

- **Le dépôt n'est plus laissé en `trusted=yes`.** L'installation retire la source dès les paquets posés, épingle la clé de publication, vérifie et déballe de nouveau le bundle avec son manifeste. Toute mise à jour passe par `ostena update open` puis `ostena update apt` ([ADR-0017, amendement](0017-signature-des-livrables.md)), qui remplacent la vérification de `SHA256SUMS` à la main. Un dépôt signé au sens d'APT (OpenPGP) est écarté, pour les raisons données là.
- `cargo xtask offline-bundle` écrit aussi `<bundle>.update`. Il ne signe pas : xtask ne tient aucune clé.
- **Première mise à jour signée** : un binaire sans `ostena update` vérifie le manifeste avec `ostena release verify` et une clé dont l'empreinte est contrôlée par `sha256sum` ; le nouveau binaire n'est lancé qu'après.
- **Retour à un bundle d'avant la signature** : comparé à l'empreinte de son `SHA256SUMS`, gardée à la sauvegarde. Ce chemin disparaîtra avec la dernière version non signée.
- **`postinst` sur une paire** : le schéma n'est pas migré sur une réplique, ni quand PostgreSQL est arrêté sur une machine qui a `[pair]`. L'actif migre, la réplication le porte.
- **Mise à jour d'une paire sans témoin** : `ostena update pair cede`, `take`, `follow`. `ostena core pair promote` exige une machine éteinte, parce qu'il ne peut pas savoir ce que l'actif a acquitté en dernier ; ici l'actif, encore debout, le dit. Il pose `standby.signal` **avant** de s'arrêter, donc ne peut plus redevenir primaire de lui-même, et donne un bon `<base>:<ligne de temps>:<position du dernier enregistrement>`. L'autre nœud n'est promu que s'il a rejoué cette position. Aucune copie de la base, aucune extinction. La promotion est dans la chaîne (`core.pair_solo`, raison `handover`).
- Preuves en CI : `all-in-one-update` joue les refus puis la mise à jour et le retour, avec les paquets ; `core-db` joue le passage du service avec de vrais PostgreSQL et de vrais cores, sous charge, aller et retour, schéma en retard compris. **Les paquets sur une vraie paire de machines ne sont pas joués ensemble.**
