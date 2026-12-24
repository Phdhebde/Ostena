# Plan du jalon M4 : bêta v0.8

Ce document découpe le jalon M4 en PR, avec leurs dépendances et ce qui peut avancer en parallèle. Il est tenu à jour à chaque PR fusionnée : la colonne « État » fait foi. M3 est dans `main` depuis le 2026-12-23 (#208), démonstration rejouée en entier sur Windows Server 2022 ([plan M3](plan-m3.md), [dossier de preuves](demo-m3.md)).

## Objectif

**Démonstration.** Ajout du coffre-fort sur une machine séparée à une plateforme en service, sans couper une session ; session SSH avec un certificat éphémère émis par le coffre ; mot de passe d'un compte Active Directory changé après la session ; demande approuvée par deux personnes avec un numéro de ticket ; perte d'un nœud core sans coupure de session ; ferme RDS avec Connection Broker.

**Critères de sortie.**

1. **Coffre-fort (L12).** Installé sur une plateforme déjà en service, sans réinstallation ni interruption. Il refuse un grant déjà consommé, un grant d'une autre zone, un compte différent de celui du grant et une passerelle non enrôlée. Il n'ouvre aucune connexion vers le bastion.
2. **Passerelle compromise.** Avec un accès root simulé sur une passerelle, seuls les secrets de ses sessions actives sont exposables (essai ciblé, rapport dans `docs/securite/`).
3. **Accès dans le temps (L11b).** F-07 et F-08 vérifiées. La réponse à « qui avait le droit à cet instant ? » est identique à celle que l'on reconstitue depuis le journal d'audit.
4. **Haute disponibilité (NF-04).** Perte brutale d'un nœud core : aucune session en cours interrompue, aucun enregistrement d'audit acquitté perdu, une seule chaîne d'audit sans fourche.
5. **Ferme RDS (L13a).** La session aboutit sur l'hôte désigné par le Broker, sans nouvelle licence émise à chaque connexion.
6. **Sauvegarde et mise à jour (L15, en partie).** Restauration rejouée en CI ; manifeste de mise à jour altéré ou mal signé refusé.
7. Les bancs de M3 restent dans leurs seuils ; aucune vulnérabilité critique ou haute ouverte ; preuves dans `docs/demo-m4.md`.

Hors du code, à la charge du mainteneur du projet : l'essai de `mstsc` (avant tout pilote), les retours du pilote, la prise de contact avec un CESTI et un prestataire PASSI, et la cérémonie de la clé de publication réelle.

## Ce que l'existant impose

Relevé sur `dev` le 2026-12-23, avant d'écrire le découpage.

| Constat | Conséquence pour M4 |
|---|---|
| ML-DSA est stable dans `aws-lc-rs` depuis la version 1.18 ; le dépôt utilise la 1.19.0. Le bloquant noté par l'[ADR-0009](adr/0009-choix-cryptographiques.md) est levé pour cette bibliothèque | La double signature ECDSA P-256 + ML-DSA-65 du coffre se fait sans fonction instable ; l'ADR-0009 est à amender (PR 2). Les certificats hybrides restent hors de portée de rustls |
| Les secrets des comptes cibles sont des fichiers chiffrés sur chaque agent ([ADR-0019](adr/0019-driver-rdp-et-passthrough-navigateur.md)), et les agents ont leurs propres clés SSH vers les cibles ([ADR-0010](adr/0010-acces-ssh-natif.md)) | Le coffre remplace ces deux mécanismes compte par compte ; sans coffre, ils restent tels quels |
| Le journal d'audit n'a qu'un écrivain à la fois, par verrou de la base ([ADR-0012](adr/0012-chaine-d-audit-du-core.md)) | Deux cores sur la même base n'ont pas à se coordonner pour écrire ; la signature des têtes et les files du core, elles, doivent être revues |
| L'agent ne connaît qu'une adresse de core (`core_address`) | Une liste d'adresses, avec bascule (PR 12) |
| En production, le core ne parle à PostgreSQL que par le socket local ([ADR-0011](adr/0011-socle-du-core-et-postgresql.md)) | Deux nœuds actifs sur une seule base demanderaient une liaison réseau à la base. À trancher dans l'ADR-0041 |
| Une session SSH native survit 60 s à la perte du core, mais sa reprise n'est acceptée que par le **même** core, qui a le fichier ouvert ([ADR-0016](adr/0016-transcripts-des-sessions.md)) | La reprise par l'autre core demande un enregistrement en segments, chacun scellé (PR 13) |
| Une session du **portail** passe par le core et meurt avec sa liaison ([ADR-0023](adr/0023-enregistrement-des-sessions-rdp.md)) | Le critère 4 n'est pas tenu pour le navigateur sans travail propre (PR 14) : c'est le premier risque du jalon |
| Une demande d'accès ne porte que sur les fonctions SSH : on ne peut demander ni le presse-papiers ni les lecteurs d'un bureau RDP ou VNC | Repris par la PR 3, avec les écrans du portail |
| Une redirection demandée par une cible RDP est refusée (`RDP-E013`) | La PR 6 la suit vers un membre déclaré, sous contrôle de périmètre ; la PR 6b déclare les membres |
| La réévaluation et la coupure en cours de session sont faites depuis M3 ([ADR-0031](adr/0031-fenetres-horaires-et-approbation.md)) | L11b se réduit aux approbations multiples, aux tickets, à l'historique, à SCIM et à la recertification |

**Patroni écarté.** C'est la solution habituelle de bascule de PostgreSQL, mais elle est écrite en Python, exclu en production par les règles du projet, et demande un magasin distribué en plus. L'ADR-0041 compare `pg_auto_failover` (C, extension de PostgreSQL, un témoin sur une troisième machine) à une bascule par une commande de l'exploitant, après un essai de l'un et de l'autre. Pas de consensus maison.

## Règles de travail

Celles de M3, avec ce que M3 a appris :

- Une PR courte par ligne du tableau, base `dev`, scindée en `a`, `b`… si elle grossit. Fusion dans `dev` quand `ci-ok` est vert. `dev` va dans `main` avec l'accord du mainteneur du projet.
- Trois PR au plus avancent en même temps, et jamais deux qui touchent les mêmes points de conflit : liste des événements d'audit, messages de contrôle du tunnel, OpenAPI, cache `.sqlx`.
- Migrations du core : prochain numéro libre 0034, attribué une PR à la fois. Le coffre a sa propre base et sa propre suite de migrations.
- Numéros d'ADR réservés : 0036 pseudonymes de l'audit (réservé depuis M3), 0038 coffre-fort, 0039 approbations multiples, tickets et accès d'urgence, 0040 historique des droits, recertification et SCIM, 0041 haute disponibilité, 0042 fermes RDS, 0043 sauvegarde.
- Tout nouvel analyseur de données réseau (redirection RDP, SCIM, protocole du coffre) arrive avec ses tests de propriétés et sa cible de fuzz.
- Le coffre ne dépend pas de `ostena-core`, et le core ne dépend pas du coffre : ils partagent les formats, pas le code métier.

## Découpage

### Vague 1 : ADR et socles indépendants

| PR | Nom | Lot | Contenu | ADR | Dépend de | État |
|----|-----|-----|---------|-----|-----------|------|
| 1 | `vault-adr` | L12 | Modèle de menace du coffre ; appairage ; libération d'un secret liée au grant ; enveloppe pour les agents d'une zone isolée, relayée par le core sans qu'il puisse la lire ; descellement (Shamir 3 sur 5, TPM 2.0 en option) ; qui joint les cibles pour la rotation. L'appairage respecte la règle « le coffre n'appelle jamais le bastion » : c'est le core qui se connecte. | 0038 | — | fusionné |
| 2 | `hybrid-crypto` | L12 | Dans `ostena-crypto` : enveloppe hybride P-256 + ML-KEM-768 vers AES-256-GCM, double signature ECDSA P-256 + ML-DSA-65, identifiant de suite sur chaque objet ; vecteurs de test, cibles de fuzz, mesure d'empreinte. | 0009 (amendement) | — | fusionné ; empreinte à mesurer quand le coffre liera le code (PR 7) |
| 3 | `multi-approval` | L11 | Règle demandant une ou deux approbations par des personnes différentes, jamais le demandeur ; numéro de ticket exigible, au format vérifié ; demandes portant aussi sur les fonctions des bureaux RDP et VNC ; écrans du portail. | 0039 | — | fusionné |
| 4 | `policy-history` | L11 | Historique des droits et commande « qui avait le droit à cet instant ? », comparée en test à une reconstitution depuis l'audit. | 0040 | — | fusionné |
| 5 | `ha-adr` | L15 | Essai des deux bascules de PostgreSQL, isolement de l'ancien primaire, adresse des nœuds, clés partagées par les deux cores ; ADR. | 0041 | — | fusionné |
| 6 | `rds-redirection` | L13 | Décodage de la PDU de redirection et de l'information de répartition ; nouvelle connexion vers l'hôte désigné, refusé s'il sort du périmètre ou n'est pas un membre déclaré de la ferme. | 0042 | — | fusionné (driver seul) |
| 6b | `rds-farm-inventory` | L13 | Ferme et membres dans l'inventaire du core, message du tunnel, commandes ; hôte final dans l'audit (ADR-0042, section 7). | 0042 | 3, 6 | fusionné |

### Vague 2 : coffre, accès dans le temps, deux nœuds

| PR | Nom | Lot | Contenu | ADR | Dépend de | État |
|----|-----|-----|---------|-----|-----------|------|
| 7a | `vault-core` | L12 | Crate `ostena-vault` et rôle du binaire : base PostgreSQL propre, initialisation et descellement, clés maîtresses et leur rotation, fiches de secrets chiffrées avant écriture, commandes `ostena vault`. Production refusée jusqu'à la PR 7b. Descellement par TPM pas encore là. | 0038 | 1, 2 | fusionné |
| 7b | `vault-journal` | L12 | Journal scellé propre au coffre (chaîne, clé de signature sous la clé maîtresse, actes accordants et protecteurs), exporté par `ostena vault audit export` et vérifié hors ligne par `ostena audit verify` ; refus du mode production levé. | 0038 | 7a | fusionné |
| 8 | `vault-pairing` | L12 | Appairage par jeton à usage unique et empreinte, certificats du coffre et des agents, révocation. | 0038 | 7b | fusionné |
| 9a | `vault-release` | L12 | Libération pour une session RDP ou VNC sur présentation du grant, directe ou relayée par le core ; les quatre refus du critère 1 ; `ostena audit reconcile` rapproche les deux journaux. RDP à essayer sur une vraie cible (PR 24, 25). | 0038 | 8 | fusionné |
| 9b | `vault-release-web` | L12 | La même libération pour les applications web. | 0038 | 9a | en revue |
| 10 | `vault-ssh-certificates` | L12 | Certificats SSH de 5 minutes émis par le coffre pour la session, à la place de la clé permanente de l'agent. | 0038 | 8 | livré, remplacement de l'autorité compris |
| 11 | `vault-rotation` | L12 | Rotation planifiée et après session : comptes Active Directory (LDAPS), comptes Linux (SSH) ; reprise après une rotation interrompue, sans jamais perdre le dernier mot de passe valide. | 0038 | 9 | en revue ; pas essayé sur un vrai Active Directory |
| 12a | `pair-relay` | L15 | Relais de réplication entre les deux nœuds, section `[pair]`, certificats de paire, commandes `ostena core pair init`, `status` et `solo`, transfert des clés. Aucune bascule encore. | 0041 | 5 | fusionné |
| 12b | `core-two-nodes` | L15 | Core actif ou passif, barrière d'activation, mandat, arrêt à la perte du rôle. Commandes `ostena core pair promote` et `rejoin`. Fini et essayé sans témoin. | 0041 | 12a | fusionné |
| 12c | `agent-addresses` | L15 | Listes d'adresses de l'agent et d'`ostena login`, mandat gardé par l'agent, versions des messages du tunnel. | 0041 | 12b | fusionné |
| 12d | `pair-witness` | L15 | Bascule automatique par un témoin, isolée dans un seul module et remplaçable ; laboratoire à trois nœuds, partitions réseau en CI. | 0041 | 12b | en revue ; coupure du seul lien entre nœuds : écritures en pause |
| 13a | `recording-copies` | L15 | Enregistrements copiés sur les deux nœuds avant l'accusé ; rattrapage et purge des deux côtés. | 0041 | 12b | en revue ; core passif arrêté : sessions coupées après leur grâce, sauf `solo` |
| 13b | `recording-handover` | L15 | Enregistrement repris par l'autre core en un nouveau segment, chaque segment scellé, rejeu et `ostena audit verify` sur l'ensemble. | 0016 (amendement), 0041 | 13a | en revue |
| 13c | `desktop-grace` | L15 | Grâce et contre-pression pour RDP et VNC natifs, qui n'en ont aucune aujourd'hui. | 0041 | 13b | en revue ; vrai Windows et vraies machines non essayés |
| 14a à 14c | `web-session-handover` | L15 | Session du portail gardée par l'agent pendant la bascule et retrouvée par le navigateur : terminal, puis bureaux, puis applications web. | 0041 | 12c, 13c | livré ; reprise d'un bureau RDP pas encore essayée sur une paire |
| 15 | `break-glass` | L11 | Accès d'urgence auto-approuvé avec motif, alerte immédiate au SIEM et revue obligatoire ensuite ; vérification du ticket par un webhook sortant, sous contrôle de périmètre. | 0039 | 3 | fusionné |
| 16 | `scim` | L11 | SCIM 2.0 entrant : arrivée, changement et départ ; un départ coupe les sessions en moins d'une minute. | 0040 | — | fusionné |
| 17 | `recertification` | L11 | Campagnes périodiques, droit non confirmé expiré, droits dormants signalés puis suspendus ; écrans du portail. | 0040 | 4 | fusionné |
| 18 | `rds-licences` | L13 | Licence d'accès conservée et présentée à la connexion suivante, par ferme ; ferme du laboratoire (Broker, deux hôtes, serveur de licences). | 0042 | 6b | en revue ; ferme du laboratoire à faire, aucun essai avec un vrai serveur de licences |

### Vague 3 : exploitation, sécurité, démonstration

| PR | Nom | Lot | Contenu | ADR | Dépend de | État |
|----|-----|-----|---------|-----|-----------|------|
| 19 | `vault-checkout` | L12 | Affichage d'un mot de passe sous approbation, suivi d'une rotation ; écrans du coffre dans le portail. | 0038 | 3, 11 | en revue ; commande sur le poste reportée |
| 20 | `vault-package` | L12 | Paquet du coffre, ajout hors ligne à un nœud en service, joué et chronométré en CI ; guide d'installation et d'exploitation. | 0038 | 9 | en revue ; ajout sans coupure prouvé pour SSH, par une seconde passerelle |
| 21 | `backup` | L15 | Sauvegarde chiffrée du core et du coffre, restauration rejouée en CI, contrôle de la chaîne d'audit après restauration. | 0043 | 7b, 12 | en revue ; clés, enregistrements et configurations restent à sauvegarder à part |
| 22 | `signed-updates` | L15 | Dépôt du bundle signé, contrôle du manifeste avant toute mise à jour, refus d'un manifeste altéré ; mise à jour d'une paire de nœuds. La clé réelle attend sa cérémonie. | 0017, 0032 (amendements) | 12 | en revue ; clé réelle et paquets sur une vraie paire à venir |
| 23 | `audit-pseudonyms` | RGPD | Ligne R9 du [plan M3](plan-m3.md) : identifiant stable seul dans la chaîne, noms résolus à l'affichage. | 0036 | 4 | en revue ; les enregistrements d'avant la migration 45 gardent leurs noms jusqu'au retrait de leur époque |
| 24 | `m4-pentest` | L16 | Grille écrite d'avance : coffre, passerelle compromise, bascule, SCIM, webhook ; corrections ; rapport. | — | 9 à 17 | livré : [rapport](securite/rapport-test-intrusion-m4.md) |
| 25 | `m4-demo` | — | `lab/demo-m4.sh`, `docs/demo-m4.md`, matrice de traçabilité, bancs repassés ; puis `dev` dans `main`. | — | toutes | en cours : [dossier](demo-m4.md) |

## Parallélisme

```text
Coffre :  1 vault-adr ─┐
          2 crypto ────┴─ 7 core ─ 8 pairing ─┬─ 9 release ─ 11 rotation ─ 19 checkout ─┐
                                              └─ 10 ssh-certificates    20 package ────┤
Accès :   3 multi-approval ─ 15 break-glass                                            ├─ 24 pentest ─ 25 démo
          4 policy-history ─ 17 recertification ; 16 scim ; 23 pseudonymes             │
Nœuds :   5 ha-adr ─ 12 two-nodes ─ 13 recording ─ 14 web-session ; 21 backup, 22 updates ┤
RDS :     6 redirection ─ 18 licences ─────────────────────────────────────────────────┘
```

Une file par sujet, trois files actives au plus. La file RDS est la plus courte et passe dans les creux des autres.

## Laboratoire

S'y ajoutent une machine pour le coffre, un second nœud core, un témoin (ADR-0041), et une ferme RDS (Broker, deux hôtes, serveur de licences) sur Windows Server 2022 en évaluation. La ferme ne tient pas forcément avec le reste sur un exécuteur de la CI : elle aura alors son propre job, à la demande. Les règles du pare-feu du laboratoire prouvent que le coffre n'appelle jamais le bastion.

## Repris de M3 hors découpage

`ssh -tt` sans variable `TERM`, refusé en M3 (`SSH-E017`), est accepté : le type de terminal vide est relayé tel quel et enregistré comme `dumb`. Les exigences encore partielles de M3 sont listées dans son [dossier](demo-m3.md) ; la PR 25 repart de cette liste.

## Reporté après M4

| Sujet | Vers | Raison |
|---|---|---|
| RemoteApp, RD Gateway amont, Entra ID, Windows LAPS | M5 | seconde moitié de L13, prévue ainsi |
| Appliance durcie, essai de 8 h à pleine charge | M5 | suite de L15 |
| Têtes d'audit et grants en double signature | M5 | prévu en v1.0 ; un grant hybride n'entre pas dans le champ mot de passe RDP (ADR-0009) |
| Module matériel PKCS#11, rotation des équipements réseau et des bases de données, lecture de coffres existants | M5 | rien pour les éprouver sur un vrai matériel ou produit aujourd'hui |
| Connecteurs ITSM dédiés | M5 | le webhook générique couvre M4 |
| API gRPC publique | sans date | M4 reste en REST seulement, qui couvre les mêmes opérations ; gRPC ajouterait une surface d'attaque et des dépendances. Report réversible, pas un abandon : F-14 reste partielle sur ce point, et le sujet se rouvre dès qu'un utilisateur ou le mainteneur du projet le demande |

## Risques

| Risque | Réponse |
|---|---|
| Sessions du portail coupées à la perte d'un core (PR 14 plus difficile que prévu) | Levé pour le terminal, les bureaux VNC et les applications web, joués sur une vraie paire. Reste un bureau RDP avec un vrai Windows, écrit dans le dossier |
| Deux primaires PostgreSQL après une coupure réseau, donc deux chaînes d'audit | Isolement de l'ancien primaire exigé par l'ADR-0041 ; essai de partition réseau en CI ; en cas de doute, le nœud s'arrête |
| Avenir incertain de `pg_auto_failover`, et troisième machine à fournir par l'exploitant | Outil isolé dans la PR 12d et remplaçable ; mode manuel à deux machines livré dans tous les cas (ADR-0041, section 3). Choix révisable |
| Assemblages cryptographiques propres au projet (enveloppe hybride) | Construction publiée, vecteurs de test, fuzzing, revue dans la PR 24, puis audit externe avant la v1.0 |
| Rotation interrompue : mot de passe changé sur la cible, pas dans le coffre | Nouveau secret écrit avant le changement, ancien gardé jusqu'à la vérification ; pannes injectées en test |
| Empreinte du binaire unique | Mesurée à chaque PR du coffre ; le coffre n'est jamais chargé par un agent |
