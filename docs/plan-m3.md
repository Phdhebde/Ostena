# Plan du jalon M3 : MVP pilote

Ce document découpe le jalon M3 en PR, avec leurs dépendances et ce qui peut avancer en parallèle. Il est tenu à jour à chaque PR fusionnée : la colonne « État » fait foi. Il reprend le lot RGPD écrit avant le lancement (section « Lot RGPD » plus bas).

## Objectif

**Démonstration.** Installation d'un nœud tout-en-un en moins de 30 min depuis la documentation ; `mstsc` par fichier `.rdp` et par RD Gateway ; VNC vers un hyperviseur ; console d'équipement réseau par le proxy web ; demande d'accès hors fenêtre, approbation par un second compte, session ouverte puis coupée à la fin de la fenêtre ; événements reçus dans le SIEM du laboratoire.

**Critères de sortie.**

1. Exigences F-01 à F-07, F-09, F-14 et NF-01, NF-02, NF-03, NF-06, NF-07, NF-08 vérifiées (matrice de traçabilité, § 8 de la stratégie de tests), avec leurs preuves dans `docs/demo-m3.md`.
2. Bancs : SSH ≤ 3 ms, RDP passthrough ≤ 5 ms, navigateur ≤ 10 ms de latence ajoutée p99 ; connexion < 5 s p95.
3. Test d'intrusion interne sans vulnérabilité critique ouverte.
4. Guide d'installation et guide utilisateur publiés dans `docs/`.
5. Lot RGPD terminé (critère de sortie du lot, plus bas).
6. Lots L8 (VNC), L9 (applications web par proxy isolé, mode 1), L10 (RDP natif : serveur RDP, RD Gateway, fichiers `.rdp`) et L11a (fenêtres horaires, approbation simple) terminés.

Hors du code, et donc hors de ce plan : le site pilote et son interlocuteur côté exploitation (mainteneur du projet).

Reports de M2 repris ici : RDPDR et `REG-RDP-01` (avec le RDP natif), rejeu SSH dans le portail, enregistrements de plus de 256 Mio dans le lecteur, p99 frappe → image isolé à 3,9 s inexpliqué (avec les bancs), Windows Server 2016 dans le laboratoire. AVC444 reste après M3, sauf si les bancs ou le pilote l'exigent. RemoteFX progressif devait attendre aussi : la démonstration a montré que Windows Server 2022 s'en sert de temps en temps même quand H.264 est négocié, et que le bureau du portail gardait alors des trous ; il est décodé depuis le 2026-12-22 ([ADR-0019](adr/0019-driver-rdp-et-passthrough-navigateur.md)).

## Règles de travail

Les mêmes qu'en M2 :

- Une PR par ligne du tableau, branche `m3/<nom>`, base `dev`. Les PR trop grosses sont scindées en `a`, `b`…
- Chaque choix structurant a son ADR, écrit dans la PR qui l'introduit. Numéros réservés : 0028 RDP natif et RD Gateway, 0029 VNC, 0030 proxy des applications web (suite de l'ADR-0013), 0031 fenêtres horaires et approbation, 0032 installation tout-en-un, 0033 conservation et purge, 0034 époques de la chaîne d'audit, 0035 chiffrement des enregistrements, 0036 pseudonymes de l'audit (si R9 entre dans M3).
- Décisions du lancement (2026-12-07) : proxy web en M3 et navigateur isolé en v1 ; authentification VNC (DES) et ARD admises vers les cibles, confinées à `ostena-crypto::legacy_vnc`, déclarées par cible et journalisées ; décisions RGPD dans le lot plus bas.
- Toute nouvelle crate protocolaire (`ostena-rfb`, `ostena-tsgu`, `ostena-webproxy`) arrive avec ses tests de propriétés et ses cibles de fuzz, et ne dépend ni de la base ni de l'API.
- Les PR sont fusionnées dans `dev` quand `ci-ok` est vert. `dev` est fusionnée dans `main` (commit de fusion, sans squash) une fois tous les critères de sortie vérifiés dans `docs/demo-m3.md`, avec l'accord du mainteneur du projet.
- Trois PR au plus compilent en même temps (4 cœurs).

## Découpage

### Vague 1 : ADR et socles indépendants

| PR | Branche | Lot | Contenu | ADR | Dépend de | État |
|----|---------|-----|---------|-----|-----------|------|
| 1 | `m3/rdp-native-adr` | L10 | ADR du RDP natif : où écoutent le serveur RDP et la RD Gateway (agent Windows, zone d'administration), CredSSP terminé à la passerelle, grant dans le champ mot de passe ou jeton RD Gateway, fichiers `.rdp` à usage unique signés, `utilisateur#cible` sur 3389, enregistrement par le même flux que le portail (ADR-0019, ADR-0023), RDPDR soumis aux droits. | 0028 | — | fait (#141) |
| 2 | `m3/vnc-client` | L8 | Crate `ostena-rfb` : client vers les cibles RFB 3.3 à 3.8, authentification VNC, VeNCrypt, ARD ; encodages raw, CopyRect, Tight, ZRLE ; cibles de fuzz ; tests contre le serveur VNC de QEMU dans la CI. ADR du VNC (écoute native, client web, enregistrement). | 0029 | — | fait (#144) |
| 3 | `m3/webproxy-core` | L9 | Crate `ostena-webproxy` : sous-domaine par session, magasin de cookies côté bastion, réécriture des en-têtes et redirections, WebSocket, corps en flux, épinglage TLS des équipements, anti-SSRF par `ostena-scope` (redirections, DNS rebinding) ; cibles de fuzz. ADR du proxy, qui amende l'ADR-0013 : proxy en M3, navigateur isolé en v1 (décision du mainteneur du projet, 2026-12-07). | 0030 | — | fait (#142, #143) |
| 4 | `m3/time-windows` | L11 | Fenêtres horaires récurrentes au fuseau de la cible, dates de validité, durée maximale de session dans le PDP ; coupure d'une session en cours dans les 30 s après avertissement ; tests de propriétés (changements d'heure, 29 février, fenêtres à cheval sur minuit). ADR des fenêtres et de l'approbation. | 0031 | — | fait (#145, #148) |
| R1 | `m3/privacy-notice` | RGPD | Voir le lot RGPD. | — | — | fait (#146) |
| R2 | `m3/unknown-login-hmac` | RGPD | Voir le lot RGPD. | 0016 | — | fait (#147) |

### Vague 2 : protocoles natifs, proxy, approbation, données personnelles

| PR | Branche | Lot | Contenu | ADR | Dépend de | État |
|----|---------|-----|---------|-----|-----------|------|
| 5 | `m3/approval` | L11 | Demande d'accès motivée hors fenêtre ou hors droit, approbation simple par un second compte (jamais le demandeur), expiration automatique, notification dans le portail ; événements d'audit ; écrans du portail ; E2E. | 0031 | 4 | fait (#151, #153) |
| 6 | `m3/vnc-native-web` | L8 | Écoute RFB 3.8 + VeNCrypt (TLS 1.3, mot de passe à usage unique = grant) sur l'agent ; client VNC web dans le portail sur `ostena-frame` ; enregistrement (décodage, encodage H.264 basse cadence) ; TigerVNC viewer en CI ; latence ≤ 8 ms p99. | 0029 | 2 | fait (#154, #160, #162, #165, #166, #167) |
| 7 | `m3/webproxy-portal` | L9 | Applications web dans l'inventaire et le PDP (lecture seule, chemins autorisés, téléchargement et téléversement séparés), authentification vers l'application (formulaire, Basic, en-tête ; NTLM et Kerberos si le temps le permet), journal `web-jsonl-v1` sans corps, lancement depuis le portail ; consoles du laboratoire. | 0030 | 3 | fait (#157, #171, #173, #175) |
| 8 | `m3/rdp-native-server` | L10 | Serveur RDP sur l'agent Windows (IronRDP serveur) : TLS + CredSSP terminés à la passerelle, relais EGFX sans réencodage, `utilisateur#cible`, `.rdp` signés émis par le portail ; RDPDR soumis aux droits, `REG-RDP-01` ; cibles de fuzz X.224, MCS, CredSSP côté serveur ; `mstsc` et `xfreerdp` en CI. | 0028 | 1 | fait (#150, #155, #156, #163, #169) |
| 9 | `m3/rd-gateway` | L10 | Crate `ostena-tsgu` : RD Gateway MS-TSGU (HTTP et WebSocket), jeton court ; cibles de fuzz ; `mstsc` par la RD Gateway en CI. | 0028 | 1, 8 | fait (#159, #174) |
| R3, R4, R5, R6, R8 | voir le lot | RGPD | Voir le lot RGPD, selon les décisions du lancement. | | | fait (voir le lot) |

### Vague 3 : installation, performances, sécurité, documentation, démonstration

| PR | Branche | Lot | Contenu | ADR | Dépend de | État |
|----|---------|-----|---------|-----|-----------|------|
| 10 | `m3/all-in-one` | L15 (part) | Nœud tout-en-un (core, PostgreSQL, agent Debian) installé hors ligne depuis les paquets en moins de 30 min, chronométré en CI ; `docs/guide-installation.md`. | 0032 | 6, 7, 8 | fait (#179) |
| 11 | `m3/benchmarks` | — | Bancs NF-01 et NF-02 en CI pour les quatre accès (SSH, RDP passthrough, VNC, navigateur) avec seuils bloquants ; explication du p99 frappe → image de M2. | — | 6, 8 | fait (#189) : [bancs](bancs.md) |
| 12 | `m3/siem-lab` | L6 | SIEM du laboratoire (récepteur syslog TLS) : les événements OCSF et les têtes de chaîne y arrivent et sont vérifiés par la démo. | — | 5 | fait (#181, #190) |
| 13 | `m3/pentest` | L16 | Test d'intrusion interne (portail, API, tunnel, écoutes natives, proxy web) selon une grille écrite d'avance ; corrections ; rapport dans `docs/securite/`. | — | 5 à 9 | fait (#187, corrections #182) : [rapport](securite/rapport-test-intrusion-m3.md) |
| 14 | `m3/user-guide` | — | Guide utilisateur (portail, clients natifs, demandes d'accès) ; rejeu SSH dans le portail ; lecteur au-delà de 256 Mio. | — | 5 à 9 | fait (#178, #182, #183) |
| 15 | `m3/demo` | — | `lab/demo-m3.sh`, job CI avec vidéo, `docs/demo-m3.md` et matrice de traçabilité ; puis fusion de `dev` dans `main`. | — | toutes | fait (#192) : [dossier de preuves](demo-m3.md) ; `mstsc` non joué ; la fusion dans `main` reste au mainteneur |
| R7 | voir le lot | RGPD | Voir le lot RGPD. | | | fait (voir le lot) |

### Finition : manques du dossier de preuves

Demandée par le mainteneur du projet le 2026-12-23, avant le jalon M4.

| PR | Branche | Exigence | Contenu | État |
|----|---------|----------|---------|------|
| 16 | `m3/transfer-size-limit` | F-05 | Taille maximale par fichier d'un droit ou d'une règle, signée dans le grant et tenue par l'agent (SFTP, `scp`, web, lecteurs RDP) ; migration 32. | fait (#201) |
| 17 | `m3/desktop-functions` | F-05 | Presse-papiers et lecteurs accordables en RDP et VNC ; migration 33 ; droits et grant faits (#203) ; rien ne passe contre un vrai Windows, à corriger. | en cours |
| 18 | — | F-09 | Empreinte SHA-256 des fichiers SFTP et `scp` dans les transcripts. | fait (#200) |
| 19 | — | F-14 | Export SIEM au format CEF, prouvé par `verify-siem`. | fait (#198) |
| 20 | — | NF-03 | Connexion automatique aux consoles dont le formulaire porte un champ caché changeant (OPNsense). | fait (#197) |
| 21 | — | NF-01, NF-02 | Bureaux du portail mesurés de bout en bout et en charge. | fait (#202) : [bancs](bancs.md) |
| 22 | — | NF-07 | Construction et mise à jour hors ligne, en CI. | fait (#199) |

**Reporté au jalon M4** : approbation par plusieurs personnes et numéro de ticket (lot L11b), API gRPC publique. **Reste au mainteneur du projet** : l'essai de `mstsc` par les trois portes, avant tout pilote.

## Parallélisme

```text
Vague 1 :  1 rdp-native-adr ── 8 rdp-native-server ── 9 rd-gateway ─┐
           2 vnc-client ─────── 6 vnc-native-web ───────────────────┤
           3 webproxy-core ──── 7 webproxy-portal ──────────────────┼── 10 all-in-one
           4 time-windows ───── 5 approval ── 12 siem-lab           ├── 11 benchmarks
           R1, R2               R3 ── R4 ── (R9)                    ├── 13 pentest, 14 guides
                                R5, R6, R8 ── R7                    └── 15 démo
```

## Laboratoire

Le laboratoire de M2 (ADR-0025) s'étend : un hyperviseur imbriqué n'est pas nécessaire pour le VNC, le serveur VNC de QEMU sert de cible, avec x11vnc et TigerVNC en conteneur. Une console d'équipement réseau libre (OPNsense) et une application à page unique avec WebSocket servent de cibles au proxy web ; une image FortiGate demande un compte chez l'éditeur et ne peut pas être téléchargée par la CI. Le SIEM du laboratoire est un récepteur syslog TLS en conteneur.

## Lot RGPD : protection des données dès la conception et par défaut

### Pourquoi

Un bastion qui enregistre les sessions des administrateurs est un dispositif de contrôle de leur activité. Le produit ne peut pas être « conforme » à la place de l'organisation qui le déploie (le responsable de traitement), mais il doit lui permettre de l'être et l'y pousser par défaut (RGPD, art. 25). Une évaluation de la branche `dev` du 2026-12-01 confronte Ostena au RGPD (art. 5, 13, 15, 17, 25, 30, 32, 35), aux recommandations de la CNIL (journalisation, surveillance des salariés, sécurité des données) et au Code du travail (L1121-1, L1222-4, L2312-38).

Déjà en place, à garder : modèle de données réduit (ni courriel ni téléphone), aucune entrée clavier, souris ou tactile enregistrée en RDP ([ADR-0023](adr/0023-enregistrement-des-sessions-rdp.md) § 4), commandes SSH en HMAC seulement ([ADR-0016](adr/0016-transcripts-des-sessions.md)), rôle `audit` séparé ([ADR-0022](adr/0022-pdp-et-roles-d-administration.md)), consultation des enregistrements réservée et tracée (`recording.viewed`), flux SSO purgés après une heure.

### Écarts

| Écart | Constat | Preuve |
|---|---|---|
| E1 | Aucune durée de conservation, aucune purge : transcripts et enregistrements jamais supprimés, chaîne d'audit en ajout seul sans rotation, tables de sessions jamais purgées | [audit-verification.md](exploitation/audit-verification.md) (« Rétention »), [ADR-0012](adr/0012-chaine-d-audit-du-core.md) (ajout seul) |
| E2 | Information incomplète des personnes enregistrées : le bureau RDP du portail annonce une session « journalisée » alors que l'écran est enregistré ; aucune mention sur la page de connexion ; aucune bannière en SSH natif | `portal/src/locales/fr.ts` (`desktop.open`) |
| E3 | Enregistrements et transcripts non chiffrés au repos sur le core | ADR-0016, ADR-0023 |
| E4 | Identifiant inconnu écrit en clair dans la chaîne d'audit (souvent un mot de passe tapé dans le mauvais champ) | `crates/ostena-core/src/authn.rs`, `refusal_event` |
| E5 | Pas d'export des données d'une personne (droit d'accès, art. 15) | `ostena core audit export` exporte toute la chaîne |
| E6 | Noms et noms d'affichage en clair dans la chaîne immuable | champs `name`, `display_name` |
| E7 | Aucune documentation de conformité pour l'exploitant : inventaire des données, fiche de registre, modèle d'AIPD, texte d'information, note pour le CSE | aucune occurrence dans `docs/` |
| E8 | Consultation de l'enregistrement d'autrui sans motif | ADR-0023 § 7 |
| E9 | Export SIEM : conservation hors du produit, champs nominatifs | ADR-0012, lot L6 |

### Découpage

| PR | Branche | Écart | Contenu | ADR | Dépend de | État |
|----|---------|-------|---------|-----|-----------|------|
| R1 | `m3/privacy-notice` | E2 | Message exact du bureau RDP (« l'écran est enregistré ») ; mention d'information configurable (`[core.notice]`, FR/EN) sur la page de connexion et en bannière SSH native (`SSH_MSG_USERAUTH_BANNER`) ; avertissement au démarrage en production si le texte modèle n'est pas personnalisé. | — | — | fait (#146) |
| R2 | `m3/unknown-login-hmac` | E4 | Pour un nom inconnu, `login.refused` ne porte que la longueur et un HMAC sous une clé du core, comme les commandes SSH. | 0016 (amendement) | — | fait (#147) |
| R3 | `m3/retention` | E1 | `[core.retention]` (`recordings_days`, `audit_days`, `sessions_days`) ; purge des tables opérationnelles ; purge des enregistrements échus scellée par `recording.purged`, reconnue par `ostena audit verify --transcripts` ; gel pour contentieux, avec motif, journalisé. | à numéroter | — | fait (#152) |
| R4 | `m3/audit-epochs` | E1 | Époques de la chaîne d'audit : clôture par une tête signée et horodatée, export, retrait en bloc sous le compte propriétaire de la base (le rôle du service reste sans `DELETE`), époque suivante liée à la tête de clôture. Reprend le point « Troncature sous la dernière tête » de [points-a-trancher.md](points-a-trancher.md). | à numéroter | R3 | fait (#164) |
| R5 | `m3/recording-encryption` | E3 | Chiffrement AES-256-GCM par morceaux de chaque enregistrement (`ostena-crypto`), clé par enregistrement enveloppée par une clé du core (systemd-creds lié au TPM) ; sceau sur le chiffré, vérification sans la clé ; effacement cryptographique. Mesure de l'empreinte et de la latence. | à numéroter | — | fait (#158, #161) |
| R6 | `m3/user-export` | E5 | `ostena core user export <nom>` : fiche, rôles, droits, sessions, événements de la personne, liste des enregistrements avec empreintes ; export tracé (`user.data_exported`), réservé au rôle `audit`. | — | R3 | fait (#168) |
| R7 | `m3/privacy-docs` | E7, E9 | `docs/conformite/` : inventaire des données (champ, finalité, durée par défaut, destinataires), fiche de registre (art. 30), modèle d'AIPD au format de l'outil PIA de la CNIL, texte modèle d'information, note pour le CSE, réglages recommandés ; conservation dans le SIEM. | — | R1, R3, R5 | fait (#177) |
| R8 | `m3/replay-reason` | E8, E9 | Motif obligatoire pour rejouer la session d'un autre, écrit dans `recording.viewed` ; export SIEM pseudonymisé en option. | — | — | fait (#170, #172) |
| R10 | `m3/privacy-gaps` | E1, E2 | Écarts trouvés par R7 : purge des demandes d'accès terminées ; texte modèle complété (adresse du poste, VNC, applications web) ; mention d'information par la RD Gateway (message de consentement) ; ce que RDP direct et VNC natif ne permettent pas est documenté. La suppression des comptes est l'objet de R11. | 0033, 0028 (amendements) | R3, R7 | fait (#188) |
| R11 | `m3/account-erasure` | E1 | Effacement des comptes : `accounts_days` obligatoire dans `[core.retention]` ; facteurs supprimés à la désactivation (72 heures après quand l'annuaire ne fait que se taire) ; compte effacé à l'échéance ou par `ostena core user erase`, réduit à son UUID tant que des sessions gardées le désignent ; `user.erased`, `user.factors_erased`, `CFG-W002` ; migration 31. | 0033 (amendement) | R3, R10 | fait (#193) |
| R12 | `m3/native-notice` | E2 | Mention d'information affichée par le portail avant un grant RDP natif (`rdp-direct`, `rdp-file`). VNC natif : grant par l'API seule, aucun écran à compléter. | — | R10 | fait (#194) |
| R9 | `m3/audit-pseudonyms` (après M3) | E6 | Identifiant stable seul dans la chaîne, noms résolus depuis une table modifiable à l'affichage et à l'export ; table jointe à l'export, signée à part. | à numéroter | R4 | après M3 (décision du 2026-12-07) |

### Décisions à prendre au lancement du jalon

Tranchées par le mainteneur du projet le 2026-12-07 :

- **Durées de conservation** : en production, le core refuse de démarrer tant que `[core.retention]` n'est pas renseignée ; la documentation suggère 6 mois pour les enregistrements et 1 an pour le journal (R3).
- **Chiffrement des enregistrements** : consigne de volume chiffré (LUKS) pour `/var/lib/ostena` et la base, et sauvegardes chiffrées, dès maintenant dans la documentation d'exploitation ; R5 livrée avant toute installation chez un pilote.
- **Pseudonymisation de la chaîne d'audit** : R9 après M3, sauf demande d'un pilote ; les époques de R4 permettent de retirer les noms avec l'époque échue.

### Critère de sortie

Un déploiement en mode production ne conserve aucune donnée personnelle sans durée choisie, informe les personnes enregistrées sur chaque canal (portail, SSH natif, RDP natif quand il existe), chiffre les enregistrements au repos, et livre à l'exploitant le dossier `docs/conformite/` pour son registre et son AIPD.
