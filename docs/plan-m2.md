# Plan du jalon M2 : alpha interne

Ce document découpe le jalon M2 en PR, avec leurs dépendances et ce qui peut avancer en parallèle. Il est tenu à jour à chaque PR fusionnée : la colonne « État » fait foi.

## Objectif

**Démonstration.** Depuis le portail, connexion RDP en navigateur à Windows Server 2022 membre d'un domaine (2016 retiré de la démo le 2026-12-01, support affiché inchangé) ; connexion SSH native et web ; agent Windows en mode dial-back dans une zone isolée du laboratoire ; rejeu de la session RDP enregistrée.

**Critères de sortie.**

1. Lots L2 (agent passerelle), L3 (core v0, tous les modes d'authentification : LDAPS, OIDC, SAML, WebAuthn, TOTP, Kerberos SPNEGO, RADIUS, device flow) et L4 (SSH natif et web) terminés.
2. Lots L5 (RDP par navigateur), L6 (audit scellé) et L7 (portail) au niveau « fonctionnel » : critères de performance mesurés, pas encore tous tenus.
3. Installation de l'agent validée sur la matrice Windows Server 2016+ et Debian 12+.
4. Tests de non-régression nommés (`REG-RDP-*`, `REG-SEC-*`, `REG-PERF-*`) en place et verts.
5. 72 h cumulées de fuzzing sans plantage sur `ostena-frame`, SSH et chaque analyseur RDP côté client.

Reports de M1 repris ici : rôles séparés de la base, transcripts en stockage WORM, repli TCP/TLS du tunnel. La clé de publication réelle reste au lot L15.

## Règles de travail

- Une PR par ligne du tableau, branche `m2/<nom>`, base `dev`. Les PR trop grosses sont scindées en `a`, `b`…
- Chaque choix structurant a son ADR, écrit dans la PR qui l'introduit (numéros réservés ci-dessous).
- `dev` est fusionnée dans `main` (commit de fusion, sans squash) une fois tous les critères de sortie vérifiés dans `docs/demo-m2.md`.

## Découpage

### Vague 1 : socles indépendants (en parallèle)

| PR | Branche | Lot | Contenu | ADR | Dépend de | État |
|----|---------|-----|---------|-----|-----------|------|
| 1 | `m2/session` | L2 | Crate `ostena-session` : gestionnaire de sessions (quotas atomiques, identifiants en double refusés, inactivité et durée maximale, observateurs), trait `Driver` ; le relais SSH passe dessus. `REG-SEC-06`. | 0018 | — | fait (#54) |
| 2 | `m2/tunnel-fallback` | L2 | Reconnexion automatique avec grâce pour les sessions SSH, repli TLS 1.3 sur TCP avec multiplexeur maison (mode `auto` : QUIC puis TCP après 1 s), `tunnel.fallback`. | 0008 (fin) | — | fait (#55, #56, #67) |
| 3 | `m2/db-roles` | L3, L6 | Rôles PostgreSQL séparés (propriétaire DDL, application DML, audit en insertion seule) ; test qui vérifie l'absence d'`UPDATE`/`DELETE` sur les tables d'événements ; test de migration N-1 → N → N-1. | 0011 (amendement) | — | fait (#53) |
| 4 | `m2/ssh-transfers` | L4 | `scp`, `sftp`, `rsync` soumis aux droits de transfert ; forwarding et `ProxyJump` refusés sans droit, tentative journalisée ; `ostena config ssh` ; contrôle `ssh-audit` en CI ; `REG-SEC-03`, `REG-SEC-05`. | 0010 (fin) | — | fait (#57, #63, #72) |
| 5 | `m2/rdp-adr` | L5 | ADR du driver RDP : IronRDP + sspi-rs (licences, empreinte), CredSSP Kerberos joué par l'agent, épinglage du certificat de la cible, refus du repli NTLM en production, Restricted Admin, passthrough EGFX, cibles de test en CI. | 0019 | — | fait (#52) |
| 6 | `m2/web-adr` | L7 | ADR du portail et de la passerelle web : chaîne de build hors ligne du portail, session navigateur (cookie, TOTP puis WebAuthn), WebSocket portant `ostena-frame`, CSP stricte, routes REST et OpenAPI. | 0020 | — | fait (#51) |
| 21 | `m2/lab` | — | Laboratoire décrit en code, sans hyperviseur fourni : machines virtuelles QEMU/KVM dans les exécuteurs Linux de GitHub, Windows Server 2016 et 2022 en version d'évaluation installées sans intervention depuis les ISO de Microsoft, contrôleur de domaine AD, zone isolée sans flux entrant pour l'agent Windows ; mêmes scripts déployables plus tard sur Proxmox ou Hyper-V. | 0025 | — | fait (#61) |

### Vague 2 : protocoles et identités

| PR | Branche | Lot | Contenu | ADR | Dépend de | État |
|----|---------|-----|---------|-----|-----------|------|
| 7 | `m2/rdp-driver` | L5 | Crate `ostena-rdp` : séquence de connexion durcie côté agent, réponses Auto-Detect, profil MCS mémorisé par cible, licences RDS de base ; cibles de fuzz X.224, MCS/GCC, TSRequest, licences ; `REG-SEC-01`, `REG-SEC-02`, `REG-RDP-03`, `REG-RDP-04`, `REG-RDP-06`, `REG-PERF-01`. | 0019 | 1, 5 | fait (#58, #62, #65 ; correctifs #75, #76, #88, ADR-0026) |
| 8 | `m2/web-gateway` | L3, L7 | API REST du core (OpenAPI, test qui énumère les routes et vérifie le refus sans jeton), session navigateur, WebSocket `ostena-frame` du navigateur jusqu'à l'agent par le tunnel. | 0020 | 1, 6 | fait (#59, #60, #68, #74, #78, #81, #84, #85, #86) |
| 9 | `m2/identities-ldaps` | L3 | Sources LDAPS multiples (AD multi-forêts, OpenLDAP), groupes imbriqués, bascule entre serveurs, identités `source/identifiant`, refus du clair et de StartTLS ; coupure en moins de 60 s d'un compte désactivé. | 0021 | 3 | fait (#69, #70, #71) |
| 10 | `m2/pdp` | L3 | PDP v0 compilé en mémoire (groupe × groupe de comptes × protocole × fonctions), invalidation, banc < 1 ms p99 pour 10 000 autorisations et 50 000 ressources ; rôles d'administration séparés (politiques, audit). | 0022 | 3 | fait (#73, #77, #90) |
| 11 | `m2/audit-l6` | L6 | Stockage en ajout seul des transcripts et enregistrements (WORM fichier), export syslog TLS RFC 5425 en OCSF, file locale chiffrée sur l'agent quand le core est injoignable, horodatage RFC 3161 des têtes. | 0012 (suite) | 3 | fait (#79, #80, #82, #83) |

**État au 2026-11-28** : vagues 1 et 2 terminées et fusionnées dans `dev`. En plus du plan, le constat de sécurité RDP du 2026-11-26 a donné l'ADR-0026 (fermeture des sessions Windows des cibles, canal de gestion par nom DNS vérifié, Kerberos, signature SMB exigée ; pas de RDP depuis un agent Debian en M2). La vague 3 n'est pas commencée.

**État au 2026-11-30** : vague 3 fusionnée dans `dev`, sauf la PR 13d en cours. Décisions du 2026-11-30 : écart RSA pour le SSO (CFG-P025), Kerberos AES-SHA1 admis pour le portail (CFG-P027), driver RDP lié au seul agent Windows, secrets des comptes RDP chiffrés au repos sur l'agent (ADR-0019), RDPDR reporté après M2. Tant que la PR 13d n'est pas fusionnée, les sessions RDP du portail ne sont pas enregistrées : RDP par le portail ne doit pas être mis en production. La vague 4 (19, 20) attend le feu vert du mainteneur du projet.

### Vague 3 : navigateur, enregistrement, portail

| PR | Branche | Lot | Contenu | ADR | Dépend de | État |
|----|---------|-----|---------|-----|-----------|------|
| 12 | `m2/web-ssh` | L4 | Client SSH web (xterm.js) sur `ostena-frame`, même transcript que le SSH natif. | 0006, 0020 | 8 | fusionnée (#93, #97) |
| 13 | `m2/rdp-egfx` | L5 | Passthrough EGFX vers le navigateur et décodage WebCodecs, repli tuiles, entrées clavier et souris prioritaires ; `REG-RDP-02` ; cibles de fuzz EGFX, DRDYNVC ; banc de latence navigateur. | 0019 | 7, 8 | fait (13a agent #95, 13b navigateur #101 ; 13c raccordement agent, core et portail #110, #112, #113, RDP lié au seul agent Windows) ; 13d (enregistrement des sessions RDP du portail dans l'agent) fait (#117) ; acquittement des trames (#133) et repli tuiles ClearCodec, Planar, cache de surfaces (#134) faits pendant la démo ; RemoteFX progressif et AVC444 restent à faire |
| 14 | `m2/rdp-recording` | L5, L6 | Enregistrement MKV du flux H.264 tel quel, scellé par la chaîne d'audit, lecteur dans le portail ; `REG-RDP-07`. | 0023 | 11, 13 | fait (14a #106 : format, capture par l'agent, fuzz ; 14b #109 : core, vérification, route REST et lecteur du portail, migration 0014) ; rejeu SSH dans le portail et enregistrements de plus de 256 Mio dans le lecteur : après M2 |
| 15 | `m2/identities-sso` | L3 | Plusieurs fournisseurs OIDC (code + PKCE) et SAML 2.0 simultanés (SAML initié par l'IdP désactivé par défaut, déconnexion propagée), WebAuthn/FIDO2, second facteur exigé si la source n'atteste pas d'une authentification forte. | 0021 | 8, 9 | fait (#92, #96 OIDC, #98 SAML, #103 requêtes SAML signées, #105 WebAuthn, #114 ré-authentification auprès du fournisseur, #115 portail ; migrations 0012 et 0015) ; écart RSA admis (CFG-P025) |
| 15b | `m2/identities-kerberos` | L3 | Kerberos SPNEGO (plusieurs royaumes), RADIUS, *device flow* pour la CLI. | 0021 | 8, 9, 21 | fait (#94 Kerberos, #99 RADIUS, #104 *device flow*, #108 Kerberos AES-SHA1, migration 0013) ; AES-SHA1 admis, RC4 et DES refusés (CFG-P027) |
| 16 | `m2/portal-v0` | L7 | Portail Svelte embarqué : connexion, catalogue des cibles autorisées, lancement en 2 clics (RDP et SSH), sessions et rejeu, administration minimale de l'inventaire ; thèmes clair et sombre, français et anglais ; E2E Playwright, aucune requête externe, axe. | 0020 | 8 (puis 12, 13, 14) | fait (16a #100 : catalogue, sessions, langues, E2E ; 16b #102 : administration de l'inventaire) |
| 17 | `m2/rdp-channels` | L5 | Presse-papiers et RDPDR soumis aux droits ; `REG-RDP-01`, `REG-RDP-05` ; cibles de fuzz CLIPRDR, RDPDR. | 0019 | 7 | 17a presse-papiers fait (#107) ; RDPDR reporté après M2 avec le RDP natif, `REG-RDP-01` sort des critères M2 (décision du 2026-11-30) |

**État au 2026-12-02** : vague 3 et vague 4 fusionnées dans `dev` ; démonstration M2 verte au laboratoire (Windows Server 2022, Kerberos, enregistrement et rejeu). Écarts aux critères de sortie : la campagne de fuzzing de 72 h (critère 5) a tourné après la fusion dans `main`, du 2026-12-02 au 2026-12-06, sans plantage ; Windows Server 2016 est retiré de la démo et des tests du laboratoire (critère 3 validé sur 2022, 2025 et Debian 12, 13). Décision du 2026-12-02 : `ironrdp-graphics` admis dans le WebAssembly du portail, sans code cryptographique dans le `.wasm` (contrôle dans `cargo xtask portal`, ADR-0019 et ADR-0009).

### Vague 4 : installation, campagne et démonstration

| PR | Branche | Lot | Contenu | ADR | Dépend de | État |
|----|---------|-----|---------|-----|-----------|------|
| 18 | `m2/packaging` | L2 | MSI (installation silencieuse, paramètres en ligne de commande, déployable par GPO) et `.deb` signés avec la clé de test ; matrice d'installation en CI (Windows Server 2022 et 2025, Debian 12 et 13) ; aucun port en écoute en dial-back (scan) ; IPC refusé à un non-administrateur. | 0024 | 2 | fait (#64) |
| 19 | `m2/fuzz-campaign` | — | Workflow de campagne : 72 h cumulées par cible (corpus repris d'un run à l'autre), rapport par cible ; plantages ajoutés au corpus de régression. | — | 7, 13, 17 | fait (#120) ; campagne de 72 h tenue sans plantage (exécution 46972110519) ; voir [la campagne de fuzzing](exploitation/campagne-fuzz.md) |
| 20 | `m2/demo` | — | `lab/demo-m2.sh`, job CI, `docs/demo-m2.md` avec les critères de sortie et leurs preuves ; puis fusion de `dev` dans `main`. | — | toutes | fait (#127, avec #121, #126, #129, #130, #131, #133, #134, #135) : démo verte, exécution 46925407163, preuves dans [docs/demo-m2.md](demo-m2.md) ; fusion de `dev` dans `main` soumise au mainteneur |

## Parallélisme

```text
Vague 1 :  1 session ─┬─────────────┐
           2 tunnel ──┼── 18 packaging
           3 db-roles ┼── 9 ldaps ── 15 sso
           │          ├── 10 pdp
           │          └── 11 audit ─────────┐
           4 ssh-transfers                  │
           5 rdp-adr ── 7 rdp-driver ─┬── 13 egfx ── 14 recording
           6 web-adr ── 8 gateway ────┤        └──── 17 channels
                              ├── 12 web-ssh
                              └── 16 portail
           21 lab ─────────────── 15b kerberos      19 fuzz-campaign ── 20 démo
```

Trois PR au plus avancent en même temps : la compilation de l'espace de travail est le goulot.

## Laboratoire

Aucun hyperviseur n'est disponible : le laboratoire est décrit en code (`lab/`, PR 21) et tourne dans la CI. Les exécuteurs Linux de GitHub exposent KVM ; un job y démarre des machines virtuelles QEMU : un contrôleur de domaine AD, Windows Server 2016 et 2022 membres du domaine, et l'agent Windows dans un segment isolé qui n'accepte aucun flux entrant et sort seulement vers le core. Les systèmes sont installés sans intervention depuis les ISO d'évaluation de Microsoft (180 jours) ; aucune image Windows n'est publiée ni conservée en artefact.

Conséquences pour la démonstration :

- elle est jouée par un job CI déclenché à la demande et chaque semaine ; Playwright pilote le portail et enregistre une vidéo de la connexion RDP, de la session SSH web et du rejeu, publiée avec le rapport du job ;
- les tests RDP de chaque PR restent rapides : serveur de test d'IronRDP et cible Windows réelle hors domaine sur les exécuteurs Windows de GitHub ; le laboratoire complet tourne chaque nuit ;
- la matrice d'installation de l'agent couvre Windows Server 2016 et 2022 dans le laboratoire, 2022 et 2025 sur les exécuteurs Windows, Debian 12 et 13 en machines virtuelles ou conteneurs ;
- le jour où un hyperviseur existe, les mêmes scripts le visent.
