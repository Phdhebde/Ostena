# Plan du jalon M5 : version 1.0

Ce document découpe le jalon M5 en PR, avec leurs dépendances et ce qui peut avancer en parallèle. Il est tenu à jour à chaque PR fusionnée : la colonne « État » fait foi. Le code de M4 est terminé dans `dev` ([plan M4](plan-m4.md), [dossier de preuves](demo-m4.md)).

## Objectif

**Démonstration.** Sur une appliance durcie : une application publiée (RemoteApp) ouverte seule, un poste Windows 11 joint à Entra ID atteint par un compte LAPS puis par l'authentification RDS AAD, une session observée puis coupée par un superviseur, une commande retrouvée dans un an d'historique, une mise à jour hors ligne signée puis un retour arrière.

**Critères de sortie.**

1. **Supervision et recherche (L14, F-10, F-11).** Un superviseur rejoint une session RDP en moins de 2 s et la coupe en moins de 1 s. Une recherche sur 100 millions d'événements répond en moins de 1 s au p95.
2. **Applications web (L17, F-04, F-15).** Les trois modes sont livrés : proxy, SSO fédéré, navigateur isolé. Une application fédérée n'est accessible que par Ostena. Rien d'une session de navigateur isolé ne subsiste après sa fermeture.
3. **Windows (L13b, F-13).** RemoteApp dans `mstsc` et dans le navigateur ; RD Gateway amont ; poste Entra ID par RDS AAD Auth quand Entra est joignable, par compte LAPS sinon.
4. **Post-quantique.** Têtes d'audit, livrables et grants en double signature ECDSA P-256 + ML-DSA-65, là où le protocole le permet ; un objet d'une suite antérieure reste lisible.
5. **Appliance (L15).** Image durcie installée en moins de 30 minutes ; mise à jour N vers N+1 puis retour, sans perte de données.
6. **Charge (NF-05).** 500 sessions RDP et 5 000 sessions SSH sur une passerelle de 16 vCPU, tenues 8 h ; 50 sessions sur un tout-en-un de 2 vCPU et 3 Go, tenues 8 h.
7. Exigences F-01 à F-15 et NF-01 à NF-08 vérifiées ; ce qui n'a pas été joué est écrit « non joué ». Gel fonctionnel, branche LTS 1.0.

Hors du code, à la charge du mainteneur du projet : essai de `mstsc`, accès à un vrai Active Directory, à une vraie ferme RDS et à un locataire Entra ID avec Intune, machine de 16 vCPU pour la charge, cérémonie de la clé de publication, politique de support long terme.

## Ce que l'existant impose

Relevé sur `dev` le 2026-12-24.

| Constat | Conséquence pour M5 |
|---|---|
| La signature hybride existe (`ostena-crypto::hybrid`), sans aucun appelant ; ses bloquants sont levés | Les têtes d'audit passent les premières (PR 1) : une tête doit rester vérifiable des années |
| Une clé publique hybride fait 2 025 octets, un champ d'audit 256 au plus | La clé annoncée dans la chaîne est découpée ; ni le format des enregistrements ni la base des clés ne changent (ADR-0044) |
| Un grant hybride (environ 3,5 Kio) n'entre pas dans le champ mot de passe RDP, limité à 512 octets ([ADR-0009](adr/0009-choix-cryptographiques.md)) | Double signature sur les chemins sans cette limite ; la porte RDP directe demande une décision propre (PR 4) |
| Les mises à jour signées, leur refus et le retour arrière sont faits (M4, PR 22) ; le manifeste est en ECDSA seul ([ADR-0017](adr/0017-signature-des-livrables.md)) | Reste le manifeste en double signature (PR 3), **avant** la cérémonie de la clé réelle |
| Les enregistrements arrivent au core pendant la session ([ADR-0016](adr/0016-transcripts-des-sessions.md), [ADR-0023](adr/0023-enregistrement-des-sessions-rdp.md)) | L'observation peut lire ce flux sans rien ajouter sur l'agent ; à vérifier : une surface H.264 ne se dessine qu'à partir d'une image clé |
| Une coupure en cours de session existe ([ADR-0031](adr/0031-fenetres-horaires-et-approbation.md)) ; aucun rôle ne peut la demander sur la session d'un autre | La PR 5 ajoute le rôle de superviseur, l'ordre et son audit |
| Le navigateur isolé est conçu ([ADR-0013](adr/0013-applications-web-et-navigateur-isole.md)), pas écrit ; le core refuse une application qui le demande | Un prototype du bac à sable d'abord (PR 9) : c'est le premier risque technique du jalon |
| Aucune image d'appliance ; le tout-en-un s'installe par paquets ([ADR-0032](adr/0032-installation-tout-en-un.md)) | L'appliance se construit à partir des mêmes paquets (PR 16), sans second chemin d'installation |

## Règles de travail

Celles de M4 : une PR courte par ligne, base `dev`, fusion quand `ci-ok` est vert, `dev` dans `main` avec l'accord du mainteneur du projet, trois PR au plus en même temps, jamais deux sur les mêmes points de conflit. Tant que M4 n'est pas dans `main`, **rien de M5 n'entre dans `dev`**.

- Migrations du core : 0047 prise par la PR 1, 0048 par la PR 4, 0049 par la PR 5, 0050 par la PR 11, 0051 par la PR 10, 0052 par la PR 15a, 0053 par la PR 14, 0054 par la PR 13b, 0055 par la PR 15d, 0056 par la PR 15c, 0057 par la PR 12a, 0058 par la PR 12b, prochain numéro libre 0059, attribué une PR à la fois.
- Numéros d'ADR réservés : 0044 signatures durables hybrides, 0045 supervision en direct, 0046 recherche, 0047 Ostena fournisseur d'identité, 0048 RemoteApp, 0049 RD Gateway amont, Entra ID et LAPS, 0050 appliance, 0051 métriques.
- Tout nouvel analyseur de données réseau (RAIL, assertions, CONNECT, CDP) arrive avec ses tests de propriétés et sa cible de fuzz.

## Découpage

### Vague 1 : signatures durables, supervision, prototypes

| PR | Nom | Lot | Contenu | ADR | Dépend de | État |
|----|-----|-----|---------|-----|-----------|------|
| 1 | `hybrid-audit-heads` | PQ | Tête d'audit v2 en double signature ; clé hybride annoncée dans la chaîne ; pas de retour à une tête classique ; `ostena audit verify`, SIEM et sauvegarde lisent les deux versions. | 0044 | — | fusionnée (#224) |
| 2 | `hybrid-vault-heads` | PQ | La même chose pour la chaîne du coffre, avec passage de l'ancienne clé à la nouvelle. | 0044 | 1 | fusionnée (#225) |
| 3 | `hybrid-release` | PQ | Manifeste v2 en double signature, clé de publication hybride, approbation de clé. | 0017 (amendement), 0044 | — | fusionnée (#226) |
| 4 | `hybrid-grants` | PQ | Grant v3 en double signature pour SSH, le portail et le coffre ; décision pour la porte RDP directe ; mesure du coût. | 0004 (amendement), 0044 | 1 | fusionnée (#227) |
| 5 | `live-control` | L14 | Rôle de superviseur ; sessions en cours ; coupure et message à l'utilisateur ; audit de chaque acte. | 0045 | — | fusionnée (#228) |
| 6 | `live-watch` | L14 | Observation d'un terminal, d'un bureau VNC et d'un bureau RDP par le flux de l'enregistrement ; la personne observée est prévenue. | 0045 | 5 | fusionnée (#229) |
| 7 | `search-adr` | L14 | Essai de la recherche plein texte de PostgreSQL et d'un index embarqué (`tantivy`) sur 100 millions d'événements : temps, disque, mémoire, dépendances ; ADR. | 0046 | — | écrite |
| 8 | `federation-adr` | L17 | Ostena fournisseur d'identité : OIDC et SAML, assertion liée à un grant, clés, algorithmes ; ADR. | 0047 | — | fusionnée ; deux écarts acceptés le 2026-12-25 |
| 9 | `web-isolation-probe` | L17 | Prototype du bac à sable de Chromium : espaces de noms, cgroup, CDP par descripteurs ; empreinte mesurée. | 0013 (amendement) | — | prototype concluant |

### Vague 2 : web avancé, Windows avancé, recherche

| PR | Nom | Lot | Contenu | ADR | Dépend de | État |
|----|-----|-----|---------|-----|-----------|------|
| 10 | `co-session` | L14 | Session à quatre yeux : le superviseur doit être présent, sa sortie suspend la session. | 0045 | 6 | fusionnée (#232) |
| 11 | `search` | L14 | Index des commandes SSH, titres de fenêtres et requêtes web ; droits, purge et effacement suivis ; page de recherche et rejeu à l'instant trouvé. Titres de fenêtres avec la ligne 14. | 0046 | 7 | fusionnée (#231) |
| 12a | `oidc-provider` | L17 | Fournisseur OIDC : code avec PKCE, assertion sur présentation d'un grant, compte applicatif de la politique. | 0047 | 8 | fusionnée (#241) |
| 12b | `saml-provider` | L17 | Fournisseur SAML 2.0, mêmes règles. | 0047 | 12a | fusionnée (#242) |
| 12c | `agent-assertion` | L17 | L'assertion portée par l'agent, pour les applications ouvertes par le proxy ou le navigateur isolé : elle n'atteint jamais le navigateur (configuration recommandée). | 0047 | 12b | fusionnée (#243) |
| 13a | `isolated-browser` | L17 | Service d'isolement, proxy de périmètre, affichage et entrées dans le portail. | 0013 | 9 | fusionnée (#236) |
| 13b | `isolated-browser-recording` | L17 | Enregistrement de l'écran avec les requêtes, relecture, recherche et surveillance en direct. | 0013 | 13a | fusionnée (#237) |
| 13c | `isolated-browser-files` | L17 | Presse-papiers, envoi, téléchargement, impression ; preuve que rien ne subsiste. | 0013 | 13b | fusionnée (#238) |
| 14 | `remote-app` | L13 | RemoteApp ([MS-RDPERP]) vers la cible et dans les deux portes, native et navigateur. | 0048 | — | fusionnée (#235) |
| 15a | `laps` | L13 | Lecture d'un mot de passe Windows LAPS dans l'annuaire, à la place du secret local. | 0049 | — | fusionnée (#233) |
| 15b | `upstream-gateway` | L13 | Client RD Gateway vers une passerelle existante du client. | 0049 | — | fusionnée (#234) |
| 15d | `target-ends-sessions` | L13 | Fermeture des sessions Windows par la cible, là où l'agent ne le peut pas (LAPS, RD Gateway amont, Entra ID) ; attente imposée par le core. | 0026 | 15a, 15b | fusionnée (#240) |
| 15c | `rds-aad-auth` | L13 | Authentification RDS AAD vers un poste Entra ID. | 0049 | 15d | fusionnée (#240) |

### Vague 3 : appliance, charge, démonstration

| PR | Nom | Lot | Contenu | ADR | Dépend de | État |
|----|-----|-----|---------|-----|-----------|------|
| 16 | `appliance` | L15 | Image Debian durcie : démarrage sécurisé, LUKS et TPM, contrôle d'accès obligatoire, console limitée ; construite hors ligne et de façon reproductible. | 0050 | — | en relecture |
| 17 | `metrics` | L15 | Métriques Prometheus en lecture seule, sans nom de personne. | 0051 | — | fusionnée (#239) |
| 18 | `load-8h` | L15 | Banc de charge de 8 h, passerelle et tout-en-un ; correction de ce qu'il montre. | — | — | en relecture : 5 000 sessions SSH tenues, 8 h et RDP non mesurés ([bancs](bancs.md), section 8) |
| 19 | `offline-docs` | L15 | Documentation embarquée dans le portail ; durcissement Windows et Intune. | — | 15c, 16 | en relecture (partie Entra ID avec la 15c) |
| 20 | `m5-pentest` | L16 | Grille écrite d'avance : supervision, fédération, navigateur isolé, appliance ; corrections ; rapport. | — | 1 à 17 | en relecture : [rapport](securite/rapport-test-intrusion-m5.md) |
| 21 | `m5-demo` | — | `lab/demo-m5.sh`, `docs/demo-m5.md`, matrice complète, gel fonctionnel, branche LTS. | — | toutes | en relecture : [dossier de preuves](demo-m5.md) |

L'OCR reste optionnel et part en dernier : il ne porte aucun critère de sortie.

## Risques

| Risque | Réponse |
|---|---|
| Bac à sable de Chromium impossible sans affaiblir le service | Prototype en vague 1, avant tout code d'intégration ; sans résultat, le mode 3 est signalé comme non tenu, pas contourné |
| Rien pour éprouver Entra ID, Intune, un vrai Broker ou un vrai serveur RemoteApp | Tests contre des vecteurs publics et des cibles de test, dits comme tels ; un critère non joué n'est pas déclaré tenu |
| Double signature sur la porte RDP directe | Le champ de 512 octets est une limite du protocole ; la porte reste en ECDSA P-256, grant de 60 s, si aucune autre voie ne tient |
| Banc de 16 vCPU pendant 8 h hors de portée de la CI | Extrapolation refusée comme preuve ; le banc tourne sur une machine fournie, ou l'exigence reste « non mesurée » |
| Largeur du jalon | Les vagues se ferment une à une ; ce qui glisse est nommé et présenté au mainteneur du projet |
