# ADR-0020 : Portail web et passerelle navigateur

- **Statut** : Accepté pour les sections 2 (serveur web du core ; la WebSocket `ostena-ws` avec la PR 8b), 3 (session navigateur) et 4 (passerelle navigateur : parcours, rôle du core dans le relais, contre-pression côté core et tunnel), livrées par les PR 8a et 8b, pour la section 1 (chaîne de build du portail), livrée par la PR 8c (1/4 et 2/4), et pour les trois arbitrages rendus par le responsable du projet le 2026-11-26 (amendement de l'ADR-0009). Dans la section 4, le WebAssembly est accepté avec la PR 8c (3/4) ; le SSH web et la boucle d'envoi sur `bufferedAmount` sont acceptés avec la PR 12 ; la table des scancodes reste proposée (PR 13). Dans la section 6, les E2E Playwright et axe sont acceptés avec la PR 8c (4/4) pour le parcours de connexion, et avec la PR 12 pour le terminal SSH, ainsi que le test des contrastes ; ils le sont avec la PR 16a pour le catalogue, le lancement, les sessions, l'expiration, la révocation, la seconde langue et le clavier seul, et avec la PR 16b pour l'administration de l'inventaire ; le RDP suit avec la PR 13. La section 5 (langues, thèmes, accessibilité) est acceptée avec la PR 16a, sauf la préférence de langue enregistrée sur le core, remplacée par une préférence locale (écart consigné dans « Mise en œuvre de la PR 16 »).
- **Date** : 2026-11-26
- **Révision** : 2026-11-26, PR 8a : arbitrages consignés, détails de mise en œuvre (« Mise en œuvre de la PR 8a »)
- **Révision** : 2026-11-26, PR 8b (1/3) : crate `ostena-ws` et module `ostena-crypto::websocket` (« Mise en œuvre de la PR 8b »)
- **Révision** : 2026-11-26, PR 8b (2/3) : `POST /api/v1/access`, flux navigateur du tunnel côté agent, code `GTW-E006`
- **Révision** : 2026-11-27, PR 8b (3/3) : WebSocket `/api/v1/gateway`, relais du core, événements `gateway.*`, balayage des sessions inactives, latence mesurée ; section 4 acceptée ; le grant présenté est vérifié par sa signature ECDSA (arbitrage du 2026-11-27)
- **Révision** : 2026-11-27, PR 8c (1/4) : `portal/` minimal, `cargo xtask portal`, vendorisation npm, contrôles du lockfile et des licences, budget, double construction hors ligne en CI (« Mise en œuvre de la PR 8c »)
- **Révision** : 2026-11-27, PR 8c (2/4) : embarquement par `build.rs`, `GET /` sert le portail, `ostena core portal-manifest`, `check-release` ; section 1 acceptée
- **Révision** : 2026-11-27, PR 8c (3/4) : `ostena-web-client` et son outil de liaison `tools/wasm-bindgen` (écart : la bibliothèque de `wasm-bindgen-cli` plutôt que l'outil publié) ; le WebAssembly de la section 4 accepté
- **Révision** : 2026-11-27, PR 8c (4/4) : premier E2E Playwright (connexion, client WebAssembly, déconnexion, refus, thèmes ; zéro requête externe, zéro violation de CSP, axe), job `portal-e2e` ; la section 6 acceptée pour ce parcours
- **Révision** : 2026-11-30, PR 12 : terminal SSH du portail (trames v2 d'`ostena-frame`, xterm.js et sa cale CSP, JetBrains Mono, terminal de l'agent, même transcript), E2E avec un agent et une cible, test des contrastes (« Mise en œuvre de la PR 12 »)
- **Révision** : 2026-12-22, jalon M3 (PR 14a) : sessions de tous les utilisateurs pour le rôle audit (`GET /api/v1/audit/access-sessions`, page « Sessions (audit) »), rejeu des transcripts SSH (ADR-0016, ADR-0023)
- **Révision** : 2026-11-30, PR 16a : catalogue (`GET /api/v1/catalog`, tiré du PDP) et sessions de l'utilisateur (`GET /api/v1/access-sessions`), lancement en deux clics depuis le catalogue, français et anglais, choix du thème, E2E du catalogue, du lancement, de la seconde langue, du clavier seul, de l'expiration et de la révocation (« Mise en œuvre de la PR 16 ») ; section 5 acceptée, sauf la préférence de langue enregistrée sur le core (écart ci-dessous)
- **Révision** : 2026-12-22, refonte du parcours ([ADR-0037](0037-parcours-du-portail-et-noms-affiches.md)) : les pages, les libellés et les vues décrits ci-dessous sont ceux de la première version ; l'ADR-0037 donne leur correspondance. Le terminal, les bureaux et les relectures sont toujours sombres (section 5, écart au « même rang » des thèmes, qui reste la règle partout ailleurs)
- **Révision** : 2026-11-30, PR 16b : administration minimale de l'inventaire (`/api/v1/admin/…`, rôle `admin`, changements audités avec le canal `web`, authentification récente pour ce qui accorde), vue « Administration » du portail et son E2E (« Mise en œuvre de la PR 16 »)
- **Révision** : 2026-12-24, jalon M4, PR 14a à 14c ([ADR-0041](0041-haute-disponibilite.md#état-après-la-pr-14)) : reprise d'une session du portail par un ticket à usage unique, codes `GTW-E008` à `GTW-E010` et `APP-E006`, fermetures 4001, 4004 et 4005, événement `gateway.resumed` (« Mise en œuvre de la PR 14 du jalon M4 »)
- **Révision** : 2026-12-25, Ostena fournisseur d'identité (jalon M5, ligne 12a, [ADR-0047](0047-ostena-fournisseur-d-identite.md)) : routes publiques `/.well-known/openid-configuration` et `/api/v1/federation/oidc/…` ; routes du portail `GET`, `POST` et `DELETE /api/v1/federation/requests/{id}`, authentifiées par la session ; page « Entrer dans une application » ; `start_url` au catalogue ; SAML (ligne 12b) : `/api/v1/federation/saml/{sso,metadata,metadata-rsa}`, publiques, et `GET /api/v1/federation/requests/{id}/response`, page qui poste la réponse avec sa propre politique de contenu
- **Révision** : 2026-12-26 : champ facultatif `field` des refus (`WEB-E006`, `CORE-E012`), refus de l'agent rendus après le `101` (fermeture 4004), code `GTW-E011`, « Administration » dans la navigation du rôle `admin`
- **Révision** : 2026-12-30 (version 1.1) : budget total porté de 400 à 440 Ko, pour les pages d'administration des alertes, de la découverte et des exigences d'accord. Elles ne se chargent qu'à leur ouverture : le seuil de la page de connexion reste à 150 Ko, et c'est lui qui borne ce qu'attend un utilisateur

## Contexte

Le jalon M2 livre le portail : connexion, catalogue des cibles autorisées, lancement d'une session SSH ou RDP dans le navigateur en deux clics, rejeu, administration minimale de l'inventaire (plan M2, PR 8, 12, 13, 14 et 16). C'est la première interface web du produit et le premier chemin où un navigateur porte une session jusqu'à une cible.

Ce qui existe déjà :
- l'API du core est servie par hyper 1, en HTTP/1.1 seul, derrière la configuration TLS d'`ostena-crypto` (ADR-0015). Elle n'a que deux routes, `POST /v1/login` et `POST /v1/logout`, pour `ostena login` ;
- l'authentification par mot de passe et TOTP, le verrouillage des comptes, la limite par source et les sessions de connexion révocables (ADR-0009, amendement du 2026-11-25 ; ADR-0010) ;
- le framing entre la passerelle et le navigateur (`ostena-frame`, ADR-0006), `no_std`, déjà construit en CI pour `wasm32-unknown-unknown`. Il fixe aussi le contrat de la WebSocket : grant jamais dans l'URL, `Origin` vérifiée ;
- le grant v2 (ADR-0004), émis par le core, enregistré par son jti et consommé une seule fois au `session_request` de l'agent (ADR-0014).

Contraintes :
- **hors ligne** au build comme à l'exécution (ADR-0002) ; Node est exclu en production (CLAUDE.md) ;
- **budget** : bundle compressé de moins de 400 Ko hors client WebAssembly (plan d'implémentation, L7) ;
- **latence** : 10 ms ajoutées au p99 côté navigateur ; une entrée n'attend jamais une image (ADR-0006) ;
- **sécurité** : CSP stricte sans `'unsafe-inline'`, aucun appel externe ; le poste d'administration est l'actif le plus exposé ;
- **accessibilité** RGAA 4.1 niveau AA sur les parcours principaux ; charte graphique Ostena (palette bordeaux, thèmes clair et sombre de même rang, Inter et JetBrains Mono embarquées) ;
- **dépendances** : licences de la liste de CLAUDE.md, cryptographie seulement dans `ostena-crypto`, `cargo deny` strict (`deny.toml` refuse `sha1` et `rand` hors de leurs exceptions).

### Mesures (2026-11-26, spike non fusionné)

Application Svelte représentative (connexion, catalogue, i18n, thèmes, terminal chargé à la demande), construite par Vite, Node 22, Linux x86-64 :

| Élément | Brut | gzip -9 | brotli 11 |
|---|---|---|---|
| Application et runtime Svelte 5.59 | 53,5 Ko | 20,6 Ko | 18,6 Ko |
| CSS de l'application | 0,7 Ko | 0,4 Ko | 0,3 Ko |
| xterm.js 6.0 et `addon-fit` (morceau chargé à l'ouverture d'un terminal) | 336,7 Ko | 83,8 Ko | 71,0 Ko |
| Inter variable, sous-ensemble latin (woff2) | 48,3 Ko | — | 48,3 Ko |
| JetBrains Mono 400, sous-ensemble latin (woff2) | 21,2 Ko | — | 21,2 Ko |
| **Total** | | | **≈ 160 Ko**, 40 % du budget |

- **Reproductibilité** : deux constructions successives dans des dossiers propres donnent des fichiers identiques octet pour octet (SHA-256).
- **Arbre npm** : 40 paquets installés sur Linux x86-64, dont 2 binaires de plateforme (72 entrées dans le lockfile, variantes des autres plateformes comprises), tous avec une intégrité SHA-512. Aucun script d'installation n'est nécessaire : tout se construit avec `--ignore-scripts`. Licences des 72 entrées : MIT (54), MPL-2.0 (12, `lightningcss` et ses binaires), Apache-2.0 (3), ISC, BSD-3-Clause, 0BSD. Deux outils sont des binaires natifs précompilés : `rolldown` (21 Mo) et `lightningcss` (9,6 Mo).
- **CSP stricte** (`style-src 'self'`, Trusted Types exigés) dans Chrome sans affichage :
  - Svelte 5 crée sa propre politique Trusted Types (`svelte-trusted-html`) : `require-trusted-types-for 'script'` fonctionne sans changement ;
  - le rendu DOM de xterm.js 6 crée trois éléments `<style>` : la CSP en bloque huit applications, les couleurs du terminal sont perdues ;
  - avec une cale d'une trentaine de lignes (plus bas), il n'y a plus aucune violation, et les couleurs comme le changement de thème à chaud fonctionnent.
- **WebAssembly** : un crate qui expose `ostena-frame` par wasm-bindgen compile sous `#![forbid(unsafe_code)]`. Une ABI brute (`#[unsafe(no_mangle)]`) est refusée par ce même attribut.

## Décision

### 1. Chaîne de build du portail

**Node au build seulement.** Le portail (`portal/`) est une SPA Svelte 5 + TypeScript strict, construite par Vite. Node, npm et les paquets ne servent qu'à la construction ; le binaire `ostena` n'embarque que des fichiers statiques.

**Dépendances npm figées.**
- `package.json` déclare des versions exactes (pas de `^` ni de `~`). `package-lock.json` (format 3) est versionné, et seul `npm ci` est utilisé.
- Chaque entrée du lockfile porte une intégrité SHA-512 et une adresse sur `registry.npmjs.org`. Les dépendances git, par URL ou par chemin sont refusées. Un contrôle d'`xtask` vérifie ces règles sur le lockfile.
- `--ignore-scripts` est toujours passé, et `.npmrc` le fixe aussi (`ignore-scripts=true`) : aucun code d'un paquet ne s'exécute à l'installation.
- **Séparation de ce qui part dans le bundle** : les paquets qui finissent dans le navigateur (`svelte`, `@xterm/*`, les polices) sont des `dependencies`, les outils des `devDependencies`. `npm sbom --omit dev --sbom-format cyclonedx` donne ainsi exactement les composants livrés, joints à la SBOM du binaire (ADR-0002).
- **Licences** : la liste de CLAUDE.md, contrôlée par `xtask` sur le champ `license` du lockfile, avec 0BSD (famille BSD). Pour les polices seulement : OFL-1.1, voir « Points à arbitrer ».
- **Version de Node** épinglée (`.node-version`, contrôlée par `xtask`), montée par une PR dédiée comme la toolchain Rust.

**Vendorisation.** `cargo xtask vendor` produit aussi `vendor/npm/`, un cache npm hors ligne (archives `.tgz` adressées par leur intégrité), à côté de `vendor/` pour Cargo, et pour les seules plateformes de construction (Linux x86-64 glibc). La construction isolée se fait par `npm ci --offline --ignore-scripts --cache vendor/npm`. npm refuse toute archive dont l'empreinte diffère du lockfile. Un miroir local du registre reste possible chez un client, mais ce n'est pas la voie de référence : il ajoute un service à exploiter, sans rien apporter de plus que l'intégrité du lockfile.

**Alternatives écartées** :
- versionner `node_modules` ou `portal/dist` : des dizaines de Mo de binaires natifs ou de JavaScript minifié dans un dépôt public, illisibles en revue ;
- remplacer Vite par un empaqueteur sans binaire natif (Rollup en WebAssembly) : plus lent, moins répandu avec Svelte, pour un gain limité puisque les binaires natifs sont épinglés par leur intégrité. On le reconsidérera si l'analyse de la chaîne d'approvisionnement l'exige ;
- une interface en Rust compilée en WebAssembly : bundle plus lourd, écosystème d'accessibilité plus pauvre ; CLAUDE.md fixe Svelte.

**Construction et intégration au binaire.**
1. `cargo xtask portal` lance `npm ci` puis `vite build`, sans carte de source (*source map*), compresse chaque fichier en brotli (qualité 11, par le module `zlib` de Node : aucune dépendance de plus) et écrit `portal/dist/manifest.json` : chemin, type, taille, SHA-256 de chaque fichier, et SHA-256 du manifeste lui-même.
2. Le `build.rs` d'`ostena-core` lit `portal/dist/` s'il existe et génère une table statique (`include_bytes!` des versions brute et brotli, type, ETag tiré du manifeste). Il ne fait aucune cryptographie et n'a aucune dépendance. Sans `portal/dist/`, la table est vide : le développement Rust reste possible sans Node, l'API fonctionne, et la racine du portail répond `503` avec le code `WEB-E008`.
3. `xtask check-release` refuse un binaire sans portail. `ostena core portal-manifest` affiche l'empreinte du manifeste embarqué : un évaluateur peut reconstruire le portail depuis les sources et comparer.
4. **Reproductibilité vérifiée en CI** : le portail est construit deux fois, dans deux dossiers propres, et les manifestes doivent être identiques. La signature des livrables (ADR-0017) couvre le binaire, donc le portail qu'il contient.

**Budget.** `xtask portal` échoue si la somme des fichiers compressés (brotli, polices comprises, hors `.wasm`) dépasse 440 Ko (400 Ko jusqu'à la version 1.1), ou si ce que charge la page de connexion dépasse 150 Ko. La CI affiche les deux valeurs à chaque PR. Le client WebAssembly a son propre suivi, sans seuil bloquant au jalon M2.

### 2. Serveur web du core

**Rester sur hyper.** L'API REST et le portail sont servis par hyper 1, comme l'API de connexion. axum n'est pas adopté. CLAUDE.md l'annonçait, et l'ADR-0015 l'avait seulement échelonné ; les raisons de l'abandonner :
- **Énumération des routes.** Le test de sécurité central (plus bas) doit parcourir toutes les routes. Le routeur d'axum ne les expose pas : il faudrait les déclarer une seconde fois, et rien ne garantirait que les deux listes concordent. Une table statique de routes est à la fois le routeur et la liste que le test parcourt.
- **WebSocket.** La fonctionnalité `ws` d'axum tire `tokio-tungstenite`, `sha1` et `rand`, que `deny.toml` refuse hors de leurs exceptions. Il faudrait de toute façon une WebSocket à nous.
- **Empreinte.** 9 crates et 0,15 Mio de plus mesurés (ADR-0015), pour un routeur que la table remplace en environ 150 lignes, et des extracteurs que des fonctions de deux lignes remplacent (corps borné, JSON strict, session).
- Les licences n'auraient pas été un obstacle : axum et ses dépendances sont sous MIT.

**Routeur.** Une table `ROUTES: &[Route]` : méthode, motif de chemin (segments fixes et paramètres typés, sans joker), accès (`Public`, `Session`, `Role(…)`), fonction. Elle est figée à la compilation. Un chemin `/api/…` inconnu reçoit `401` sans session, comme une route existante, et `404` seulement avec une session : un anonyme ne peut pas découvrir les routes.

**Écouteur.** Un écouteur `core.web`, distinct de l'écouteur de connexion. Leurs clients et leurs bornes diffèrent :
- HTTP/1.1 seul, ALPN `http/1.1` ;
- connexions persistantes, en-têtes bornés comme à l'ADR-0015, corps JSON de 64 Kio au plus ;
- plafond global de connexions et plafond par source : chaque WebSocket tient une connexion ;
- limite des tentatives de connexion et verrouillage partagés avec l'écouteur de `ostena login` : le même compteur par source, le même compteur par compte ;
- jamais de compression des réponses de l'API (attaques de type BREACH). Seuls les fichiers statiques sont servis précompressés.

Le certificat est celui du core, signé par la racine Ostena, que l'administrateur distribue aux postes (GPO). Le client peut aussi fournir un certificat de sa propre PKI pour le nom du portail (`core.web.certificate`). Ce second certificat viendra après la PR 8a ; elle sert le certificat du core. Les groupes TLS sont `SecP256r1MLKEM768` puis `X25519MLKEM768`, le repli classique seulement par une option refusée en production (ADR-0009, amendement du 2026-11-26).

**OpenAPI écrite à la main.** `crates/ostena-core/api/openapi.json` (OpenAPI 3.1) est le contrat de l'API, relu en revue comme un document. Il n'est pas généré par des macros (utoipa) : la génération ajoute des macros procédurales et leurs dépendances, et décrit le code tel qu'il est plutôt que le contrat voulu.
- Pour que le document reste fidèle au code, des tests (PR 8) vérifient que :
  - chaque route de la table est décrite, avec la même méthode et la même exigence d'authentification (`security`), et que le document ne décrit aucune route absente de la table ;
  - chaque schéma porte des exemples, et chaque exemple passe par le type Rust strict correspondant (`deny_unknown_fields`) puis se réencode à l'identique.
- Le document est embarqué et servi à `GET /api/v1/openapi.json`, aux sessions authentifiées seulement.
- Les types TypeScript du portail en sont générés au build (`openapi-typescript`, MIT, outil de build seulement).

**Test d'énumération des routes** (PR 8, puis étendu à chaque route ajoutée). Pour chaque route de la table :
- sans cookie, puis avec un cookie inconnu, expiré ou révoqué : `401` `WEB-E001`, et aucun effet en base ;
- route d'un rôle, avec la session d'un utilisateur sans ce rôle : `403` `WEB-E004` ;
- méthode qui modifie l'état, avec une session valide mais une `Origin` absente ou étrangère, ou `Sec-Fetch-Site: cross-site` : `403` `WEB-E002` ou `WEB-E003` ;
- chaque réponse, y compris d'erreur, porte les en-têtes de sécurité ci-dessous.

Le test énumère la table elle-même : une route ajoutée sans test reste couverte. Les routes `Public` sont une liste fermée, vérifiée par le test : la racine du portail et ses fichiers, `POST /api/v1/session` (connexion), `POST /api/v1/session/negotiate` (connexion Kerberos, ADR-0021, amendement du 2026-11-30), `GET /api/v1/health` (`204`, sans corps) et `POST /api/v1/csp-report` (8 Kio au plus, débit limité). Les routes des sources fédérées s'y ajoutent (ADR-0021, amendement du 2026-11-30) : liste des fournisseurs, début et retour des connexions OIDC et SAML, déconnexions propagées.

**WebSocket à nous.** Un crate `ostena-ws` (RFC 6455, côté serveur) : poignée de main sur la requête hyper (`upgrade`), trames masquées exigées du client, extensions jamais négociées (pas de `permessage-deflate`), messages texte refusés, message de 32 Kio au plus. Le crate est sans dépendance, `#![forbid(unsafe_code)]`, avec des tests de propriétés et une cible de fuzz `ws_frame`. Le RD Gateway (`ostena-tsgu`, transport WebSocket) le réutilisera. La poignée de main calcule `Sec-WebSocket-Accept` par SHA-1 (RFC 6455, § 4.2.2), par le seul module `ostena-crypto::websocket` (ADR-0009, amendement du 2026-11-26).

### 3. Session navigateur

**Connexion.**
- `POST /api/v1/session` porte le nom, le mot de passe et le code TOTP en une seule requête. Il n'y a pas d'état « à moitié authentifié ». Le même authentificateur que pour `ostena login` décide (ADR-0010) : dérivation factice pour un nom inconnu, verrouillage, pas TOTP jamais accepté deux fois.
- Le succès ouvre une **session de connexion** du même registre que celles d'`ostena login`, de type `web` et sans certificat. Sa révocation (administrateur, déconnexion, désactivation du compte) coupe aussi les sessions de la passerelle ouvertes avec elle, comme pour SSH.
- Le refus ne dit jamais pourquoi (`AUTH-E001`) ; la cause est dans l'audit.

**WebAuthn ensuite** (PR 15) :
- ES256 seul (algorithme COSE −7, vérifié par `ostena-crypto`) ;
- `userVerification: "required"`, attestation `none` par défaut, RP ID égal à l'hôte de `core.web.origin` ;
- compteur de signature qui recule : refus audité ;
- la connexion se fait alors en deux temps (mot de passe, puis assertion), avec un défi lié à un cookie de pré-authentification de 2 minutes ;
- le TOTP reste un repli, qu'un réglage peut interdire.

L'analyseur des données d'authentificateur a sa cible de fuzz.

**Cookie de session.**
- `__Host-ostena_session` : `Secure`, `HttpOnly`, `SameSite=Strict`, `Path=/`, sans `Domain`, sans `Expires` ni `Max-Age`. Le préfixe `__Host-` impose les trois premiers attributs au navigateur.
- La valeur est un nombre aléatoire de 256 bits tiré par `ostena-crypto`. La base ne garde que son SHA-256 : une fuite de la base ne donne pas de session utilisable.
- Durée de vie absolue : celle de la session de connexion, `core.web.session_max_hours`, 8 h par défaut et au plus, comme pour `ostena login`.
- Inactivité : `core.web.idle_minutes`, 15 min par défaut, de 5 à 60 min. Les requêtes de fond du portail (rafraîchissement d'une liste) portent `X-Ostena-Background: 1` et ne repoussent pas l'échéance. Une session de passerelle où l'utilisateur tape compte comme une activité.
- L'échéance réelle est toujours côté serveur. Un navigateur qui restaure ses cookies au redémarrage ne prolonge rien.
- **Rotation** : la session et son identifiant ne naissent qu'à l'authentification réussie (pas de fixation de session possible), et une nouvelle valeur est émise à chaque nouvelle authentification (ré-authentification pour une action sensible, ajout d'une clé WebAuthn). Il n'y a pas de rotation périodique : ce serait une course entre requêtes concurrentes pour un gain faible, puisque le cookie est `HttpOnly`, court et révocable.
- **Liaison à la source** : la session est liée à la source qui l'a ouverte, au sens de l'ADR-0015 (adresse IPv4, ou préfixe /64 en IPv6). Une requête d'une autre source révoque la session (`web_session.source_changed`). La désactiver (`core.web.bind_source = false`) est un affaiblissement journalisé, refusé en mode production. Le guide d'exploitation demande de publier le nom du portail dans une seule famille d'adresses : un navigateur en double pile peut sinon changer de famille d'une connexion à l'autre.
- **Ré-authentification** : les actions sensibles (administration des droits, de l'inventaire, des utilisateurs) exigent une authentification de moins de 5 minutes, sinon `401` `WEB-E007` et le portail redemande les facteurs.
- **Déconnexion** : `DELETE /api/v1/session` révoque la session, efface le cookie et répond `Clear-Site-Data: "cookies", "storage"`.

**CSRF.** Pas de jeton synchroniseur. Les quatre défenses suivantes suffisent et se vérifient par test :
- `SameSite=Strict` ;
- pour toute méthode autre que `GET` et `HEAD`, `Origin` exactement égale à `core.web.origin` ;
- `Sec-Fetch-Site` égal à `same-origin` quand il est présent ;
- `Content-Type: application/json` exigé, ce qui force une requête préliminaire CORS depuis une autre origine. Le core ne répond jamais aux requêtes CORS.

Les `GET` n'ont jamais d'effet. La connexion elle-même vérifie `Origin`, contre la connexion forcée (*login CSRF*).

Les exemptions de ces contrôles sont une liste fermée, vérifiée par le test de la table : `POST /api/v1/csp-report` (sans effet) et, pour les sources fédérées (ADR-0021), les messages que le fournisseur envoie lui-même ou fait poster par sa page, signés et à usage unique : `POST /api/v1/sso/oidc/backchannel-logout`, `POST /api/v1/sso/saml/acs` et `POST /api/v1/sso/saml/slo`. Le retour OIDC (`GET /api/v1/sso/oidc/callback`) est la seule route `GET` qui a un effet : le fournisseur y renvoie le navigateur par une navigation. Une connexion forcée par ces routes est déjouée par le flux lié au navigateur (ADR-0021) : une réponse qui ne répond pas à la demande de ce navigateur est refusée.

**CSP**, identique sur toutes les réponses :

```text
default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self';
img-src 'self'; font-src 'self'; connect-src 'self'; worker-src 'self';
manifest-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none';
require-trusted-types-for 'script'; trusted-types svelte-trusted-html;
report-to csp
```

- **Aucun `'unsafe-inline'` ni `'unsafe-eval'`**. `'wasm-unsafe-eval'` n'autorise que la compilation de WebAssembly, pas l'évaluation de JavaScript : le client WebAssembly en a besoin.
- Aucun script en ligne, y compris pour appliquer le thème avant le premier affichage : un petit script externe, `theme.js`, est chargé de façon bloquante dans `<head>`.
- Les rapports de violation vont à `/api/v1/csp-report`, et sont journalisés avec un débit limité (pas dans la chaîne d'audit : n'importe qui peut en envoyer).
- Le rejeu des enregistrements (PR 14) pourra demander `media-src 'self' blob:`. Tout ajout à cette politique passe par une révision de cet ADR et par le test E2E de la CSP.

**xterm.js sous la CSP.** Le rendu DOM de xterm.js crée des éléments `<style>` et les remplit par `textContent`. Une cale du portail (`withConstructableStyles`, une trentaine de lignes) entoure `term.open()` : pendant cet appel seulement, `document.createElement('style')` rend un `<template>` inerte dont `textContent` alimente une feuille de style construite (`CSSStyleSheet`, ajoutée à `document.adoptedStyleSheets`), que la CSP permet. Aucun `<style>` en ligne n'atteint le DOM. Le spike le vérifie : zéro violation, rendu et thème corrects. Une contribution en amont, pour que xterm.js utilise directement les feuilles construites, sera proposée ; la cale disparaîtra si elle est acceptée.

**En-têtes de sécurité**, sur toutes les réponses :

| En-tête | Valeur |
|---|---|
| `Strict-Transport-Security` | `max-age=63072000; includeSubDomains` (pas de `preload` : noms internes) |
| `X-Content-Type-Options` | `nosniff` |
| `Referrer-Policy` | `no-referrer` |
| `Cross-Origin-Opener-Policy` | `same-origin` |
| `Cross-Origin-Embedder-Policy` | `require-corp` |
| `Cross-Origin-Resource-Policy` | `same-origin` |
| `Origin-Agent-Cluster` | `?1` |
| `X-Frame-Options` | `DENY` (navigateurs anciens ; `frame-ancestors` fait foi) |
| `Permissions-Policy` | tout refusé (`camera=(), microphone=(), geolocation=(), usb=(), …`), sauf `clipboard-read=(self), clipboard-write=(self), fullscreen=(self), keyboard-map=(self), publickey-credentials-create=(self), publickey-credentials-get=(self)` (WebAuthn, ADR-0021) |
| `Cache-Control` | `no-store` pour l'API et `index.html` ; `public, max-age=31536000, immutable` pour les fichiers nommés par leur empreinte |

Aucun en-tête `Server`. Les journaux du core n'écrivent jamais `Cookie`, `Set-Cookie` ni `Sec-WebSocket-Protocol`.

### 4. Passerelle navigateur

**Parcours.**
1. Le portail demande l'accès : `POST /api/v1/access` (ressource, compte, protocole). Le core décide comme pour SSH (ADR-0014) et émet un grant v2 :
   - audience : le groupe de l'agent ;
   - TTL : 60 s ;
   - liaison : la session de connexion web et le compte (ADR-0004).

   Le grant est enregistré par son jti et renvoyé au portail.
2. Le portail ouvre `wss://<origine>/api/v1/gateway` avec deux sous-protocoles : `ostena-frame.v1` et `ostena-grant.<grant en base64url>` (246 caractères, ou 4 668 en double signature, valides dans un jeton de sous-protocole). **Le grant ne passe jamais dans l'URL** (ADR-0006).
3. Avant d'accepter la poignée de main, le core vérifie, dans cet ordre :
   - `Origin` exactement égale à `core.web.origin` ;
   - le cookie de session : valide, et de la même source ;
   - la présence du sous-protocole `ostena-frame.v1` ;
   - le grant : sa signature ECDSA P-256 (ostena-grant, pour le groupe qu'il désigne), puis sa ligne du registre : émis pour **cette** session de connexion, non expiré, jamais présenté. La signature couvre tous les octets du grant : aucune comparaison d'octets n'est faite (arbitrage du 2026-11-27, qui remplace la comparaison en temps constant prévue ici).

   Le grant est alors marqué « présenté », de façon atomique : une seconde WebSocket avec le même grant est refusée (`GTW-E001`). La réponse `101` ne sélectionne que `ostena-frame.v1`, jamais le sous-protocole du grant.
4. Le core ouvre un flux du tunnel vers un agent connecté du groupe d'audience et lui transmet le grant. L'agent suit alors le chemin commun (ADR-0008, ADR-0014) :
   - il vérifie le grant et consomme son jti localement ;
   - il envoie `session_request` ; le core consomme le jti pour tout le groupe et relit les droits ;
   - il reçoit `session_params`, applique le contrôle de périmètre et ouvre le driver vers la cible.
5. Les trames `ostena-frame` circulent ensuite, un message WebSocket binaire par trame (décodage en mode message), du navigateur au core puis à l'agent, et en retour.

Un grant volé dans le navigateur ne sert à rien sans le cookie `HttpOnly` de la même session et la même source. Il ne sert qu'une fois, et pendant 60 s.

**Rôle du core dans le relais.** Le core est le premier à recevoir les données hostiles du navigateur :
- il décode chaque trame (sens `ToGateway`, bornes, séquence consécutive) et ferme la session au premier refus ;
- il relaie les octets **sans les modifier** : les numéros de séquence restent de bout en bout entre le navigateur et l'agent, et la reprise de session de l'ADR-0006 reste possible ;
- dans l'autre sens, il vérifie seulement l'en-tête ;
- l'agent revalide tout, avec sa propre instance d'`ostena-frame`.

**Contre-pression.**
- **Navigateur → cible** : l'ordonnanceur d'`ostena-frame` (priorité stricte contrôle > entrées > audit > masse, fusion des mouvements de souris) tourne dans le navigateur. Il ne confie une trame à `WebSocket.send` que si `bufferedAmount` est sous un seuil (64 Kio) : une fois remise au navigateur, une trame ne peut plus être doublée. Les envois en masse (presse-papiers, fichiers) sont fragmentés à 4 Kio. Une entrée n'attend donc jamais plus qu'un fragment.
- **Cible → navigateur** : chaque session a une file bornée dans le core (64 trames ou 1 Mio). Quand elle est pleine, le core cesse de lire le flux du tunnel. Le contrôle de flux QUIC remonte jusqu'à l'agent, qui ralentit sa source : il retarde l'acquittement des images EGFX pour RDP, il ne lit plus le canal SSH (dont la fenêtre se ferme). Aucune trame n'est jetée en silence, car la séquence casserait. Un navigateur qui ne lit plus rien pendant 30 s voit sa session fermée (`GTW-E004`, code WebSocket 4003).
- **Tunnel** : le flux d'une session interactive a une priorité QUIC plus haute que les transcripts et les transferts en masse (ADR-0008) : un dépôt de fichier sur une session ne retarde pas les frappes d'une autre.
- **Navigateur** : les entrées sont capturées sur le fil principal et envoyées sans attendre. Le décodage de l'affichage (WebCodecs, PR 13) ne se fait jamais sur ce chemin : il est fait dans un *worker*, sur un `OffscreenCanvas`. La topologie exacte est fixée par le banc de latence de la PR 13.

**Ce qui est en WebAssembly** (`ostena-web-client`, Rust, `#![forbid(unsafe_code)]`, wasm-bindgen sans `js-sys` ni `web-sys`) :
- l'encodage et le décodage des trames, la négociation, le contrôle des séquences, le réassemblage et l'ordonnanceur : le même code qu'à la passerelle, sans divergence possible (ADR-0006) ;
- la table de correspondance entre `KeyboardEvent.code` et les scancodes ;
- pour RDP (PR 13), l'analyse des commandes EGFX et le repli de décodage des tuiles.

wasm-bindgen compile sous `forbid(unsafe_code)`, contrairement à une ABI brute qui exigerait une exception à la règle (mesuré). Son outil `wasm-bindgen-cli` est épinglé à la même version exacte que le crate, construit depuis les sources vendorisées (`cargo install --offline --locked`) et contrôlé par `cargo deny` avec son propre lockfile. Ce n'est qu'un outil de build.

**Ce qui reste en TypeScript** : l'interface, les appels REST, l'ouverture de la WebSocket et ses événements, xterm.js, WebCodecs et les canevas, les API du presse-papiers et des fichiers, l'i18n et les thèmes. Rien qui touche à l'authentification ou aux droits n'est décidé dans le navigateur : le core et l'agent décident.

**SSH web (PR 12).**
- xterm.js 6 (MIT), avec `addon-fit`. Ses paquets entrent au lockfile avec leur licence, et son morceau ne se charge qu'à l'ouverture d'un terminal (71 Ko brotli).
- Les trames v1 de l'ADR-0006 ne portent pas de terminal : les trames clavier sont des scancodes, alors que xterm.js produit du texte, collages et saisie IME compris. La **version 2** d'`ostena-frame`, négociée selon l'ADR-0006 sans toucher à l'en-tête, ajoute :

  | Code | Type | Sens | Charge maximale | Classe |
  |---|---|---|---|---|
  | `0x13` | Entrée de terminal : octets UTF-8 (fragmentable) | navigateur → passerelle | 1 Kio par fragment | entrées |
  | `0x23` | Sortie de terminal : octets (fragmentable) | passerelle → navigateur | 16 Kio | masse |
  | `0x24` | Taille du terminal : colonnes, lignes (fusionnée comme `0x22`) | navigateur → passerelle | 4 o | entrées |

  L'ADR-0006 les inscrit (révision du 2026-11-30), avec leurs codes de refus et les raisons de fermeture d'une session terminal.
- Côté agent, le même driver client SSH que pour l'accès natif écrit **le même transcript** (ADR-0016). Seul l'avant change : des trames reçues par le tunnel au lieu du serveur SSH de l'agent.

### 5. Internationalisation, thèmes, accessibilité

**Internationalisation.**
- Français et anglais dès la PR 16. Les catalogues sont des objets TypeScript typés : le français est la référence, et l'anglais doit avoir exactement les mêmes clés, sinon la compilation échoue.
- Pas de bibliothèque d'i18n : `Intl.PluralRules`, `Intl.DateTimeFormat` et `Intl.RelativeTimeFormat` sont dans le navigateur.
- La langue vient de la préférence de l'utilisateur (enregistrée sur le core), sinon du navigateur ; `<html lang>` suit.
- L'API renvoie des codes stables (`WEB-E…`, `GTW-E…`, `AUTH-E…`), que le portail traduit en affichant aussi le code. Il n'affiche jamais un texte libre du serveur.

**Thèmes.**
- Les jetons de couleur de la charte deviennent des propriétés CSS. Le thème clair et le thème sombre sont de même rang : le système (`prefers-color-scheme`) décide par défaut, et l'utilisateur peut imposer l'un ou l'autre (préférence locale, appliquée par `theme.js` avant l'affichage).
- `color-scheme` est déclaré pour les contrôles natifs.
- Les 16 couleurs ANSI du terminal sont déclinées pour chaque thème, avec un contraste d'au moins 4,5:1 sur le fond.
- Le symbole et les logos sont les SVG de la charte, servis comme fichiers.
- Inter et JetBrains Mono sont embarquées en woff2, sous-ensemble latin (qui couvre le français) ; JetBrains Mono est chargée avant l'ouverture d'un terminal pour que xterm.js mesure la bonne police.

**Accessibilité (RGAA 4.1 AA)**, sur les parcours connexion, catalogue, lancement, session, rejeu et administration minimale :
- composants natifs d'abord (`<button>`, `<form>`, `<table>`), repères (`<header>`, `<nav>`, `<main>`), lien d'évitement, focus toujours visible ;
- erreurs annoncées (`role="alert"`) et liées à leur champ ;
- un état n'est jamais porté par la couleur seule (charte, § 3) ; `prefers-reduced-motion` est respecté ;
- **piège au clavier** (critère 12.9) : une session RDP capture le clavier. Un raccourci documenté (Ctrl+Alt+Maj+F12, configurable) rend le focus au portail, et il est annoncé à l'ouverture de la session ;
- terminal : le mode lecteur d'écran de xterm.js (`screenReaderMode`) s'active par une préférence de l'utilisateur ;
- l'image d'un bureau distant n'est pas accessible par nature. Le contenu de la cible est hors du périmètre de conformité du portail, mais tout ce qui l'entoure doit l'être ;
- une déclaration d'accessibilité est publiée avec la v1.

### 6. Tests

**E2E Playwright** (`@playwright/test`, Apache-2.0), sur Chromium et Firefox en CI. Ils tournent contre le **vrai binaire** `ostena` (rôle core, PostgreSQL), un agent et une cible SSH de test, comme la démonstration M1.
- Parcours : connexion (mot de passe et TOTP), catalogue, lancement en deux clics, terminal SSH, déconnexion, expiration, révocation qui coupe la session ouverte.
- **Aucune requête externe, vérifiée de trois façons** :
  - chaque contexte intercepte toutes les requêtes (`context.route('**/*')`), refuse et consigne toute requête vers une autre origine que le portail, WebSocket comprise ; le test échoue s'il y en a une ;
  - Chromium est lancé avec `--host-resolver-rules="MAP * ~NOTFOUND, EXCLUDE <hôte du portail>"`, si bien qu'une résolution de nom imprévue échoue aussi ;
  - un contrôle statique de `portal/dist` refuse toute URL absolue, à l'exception d'une liste fermée : les espaces de noms XML, et les liens vers la documentation des erreurs de Svelte, qui ne sont que du texte dans les messages d'erreur.
- **CSP** : un écouteur `securitypolicyviolation` doit compter zéro violation à la fin de chaque test, et le core ne doit avoir reçu aucun rapport. La console ne doit avoir aucune erreur.
- Les navigateurs de Playwright sont téléchargés par la CI (connectée) et mis en cache. Les E2E ne font pas partie de la construction hors ligne.

**axe** (`@axe-core/playwright`, MPL-2.0) sur chaque page des parcours, dans les deux thèmes et les deux langues : zéro violation des règles `wcag2a`, `wcag2aa`, `wcag21a`, `wcag21aa`. Les mêmes parcours sont aussi rejoués au clavier seul.

**Contrastes.** Un test unitaire (`node --test`, sans dépendance) calcule le contraste de chaque couple texte/fond de la charte et des couleurs ANSI du terminal, dans les deux thèmes, et exige 4,5:1.

**Revue manuelle** RGAA à chaque version, sur une grille tenue dans `docs/` : l'automatique ne couvre qu'une partie des critères.

**Côté Rust** : le test d'énumération des routes, les tests de cohérence de l'OpenAPI, les tests de propriétés et la cible de fuzz d'`ostena-ws`, les tests du cookie (attributs, liaison, inactivité, rotation, révocation) et de la CSRF.

**Côté navigateur** : la construction d'`ostena-web-client` pour `wasm32-unknown-unknown` en CI, et ses tests en Rust natif. Le code est le même ; seule la liaison wasm-bindgen est propre au navigateur.

### 7. Découpage

La PR 8 est trop grosse pour une seule revue : elle est scindée.

| PR | Contenu |
|---|---|
| **8a** `m2/web-gateway-a` | Écouteur `core.web`, table de routes, session navigateur (mot de passe et TOTP, cookie, liaison, inactivité, ré-authentification), CSRF, en-têtes et CSP, `openapi.json` et ses tests, test d'énumération des routes, codes `WEB-E…`, événements, réglages et leurs refus en production. |
| **8b** `m2/web-gateway-b` | Crate `ostena-ws` et sa cible de fuzz, `POST /api/v1/access`, WebSocket `/api/v1/gateway` authentifiée par le grant, relais core ↔ tunnel ↔ agent avec contre-pression, codes `GTW-E…`. Testé de bout en bout par un client WebSocket en Rust. |
| **8c** `m2/web-gateway-c` | `portal/` minimal (page de connexion), `cargo xtask portal`, vendorisation npm, contrôles du lockfile et des licences, embarquement par `build.rs`, `ostena core portal-manifest`, budget, double construction en CI, `ostena-web-client` (wasm-bindgen autour d'`ostena-frame`), premier E2E Playwright : connexion, zéro requête externe, zéro violation de CSP, axe. |
| **12** `m2/web-ssh` | Trames v2 d'`ostena-frame` (révision de l'ADR-0006), xterm.js et sa cale CSP, driver SSH de l'agent alimenté par le tunnel, même transcript, E2E du terminal. |
| **16** `m2/portal-v0` | Catalogue, lancement en deux clics, sessions et rejeu, administration minimale de l'inventaire, i18n complète, thèmes, raccourci de sortie du clavier, axe et tests au clavier sur tous les parcours, test des contrastes. |

Les PR 13 (affichage RDP par WebCodecs) et 14 (lecteur des enregistrements) s'appuient sur 8b, 8c et 16 sans changer ces décisions, sauf l'ajout éventuel de `media-src` à la CSP.

### Codes et événements

Les codes sont réservés ici ; leur texte exact est fixé par la PR qui les introduit.

| Code | HTTP | Refus |
|---|---|---|
| `WEB-E001` | 401 | session absente, inconnue, expirée ou révoquée |
| `WEB-E002` | 403 | `Origin` absente ou étrangère |
| `WEB-E003` | 403 | requête intersite (`Sec-Fetch-Site`, type de contenu) |
| `WEB-E004` | 403 | rôle insuffisant |
| `WEB-E005` | 404 | route inconnue (avec une session seulement) |
| `WEB-E006` | 400, 413 | corps invalide ou trop grand ; `field` nomme le champ en cause, s'il y en a un, et le portail dit comment le corriger |
| `WEB-E007` | 401 | ré-authentification exigée |
| `WEB-E008` | 503 | portail absent du binaire |
| `WEB-E009` | 401 | second facteur exigé : session ouverte par une source fédérée, en attente (ADR-0021) |
| `WEB-E010` | 401 | ticket Kerberos attendu, avec `WWW-Authenticate: Negotiate` (ADR-0021) |
| `WEB-E011` | 403 | authentification récente exigée d'une session ouverte par une source d'identité : aucun facteur local à redemander : second facteur (`POST /api/v1/session/second-factor`, TOTP ou WebAuthn) ou ré-authentification auprès de la source (`POST /api/v1/sso/reauthenticate`, ADR-0021) |
| `WEB-E012` | 422 | enregistrement non servi au lecteur : plus de 4 Mio demandés sans `from` (le lecteur lit par fenêtres), ou différent de son sceau (ADR-0023) |
| `WEB-E013` | 400 | rejeu de la session d'un autre utilisateur sans motif (`reason`, ADR-0023, plan M3, R8) |
| `WEB-E014` | 503 | trop de lectures d'enregistrements en cours, à réessayer (ADR-0023, § 7) |
| `GTW-E001` | 403 | grant absent, inconnu, expiré, déjà présenté ou émis pour une autre session |
| `GTW-E002` | 400 | sous-protocole `ostena-frame.v1` absent, ou poignée de main WebSocket invalide |
| `GTW-E003` | 503 | aucun agent du groupe joignable |
| `GTW-E004` | — | navigateur trop lent (fermeture 4003) |
| `GTW-E005` | — | message WebSocket invalide : texte (fermeture 1003), trop grand (1009), trame refusée (1002), raison de fermeture hors UTF-8 (1007) |
| `GTW-E006` | — | protocole non servi dans le navigateur par l'agent (refus de l'agent sur le flux navigateur ; le grant est consommé ; fermeture 4004) |
| `GTW-E008` | — | reprise refusée : ticket inconnu, déjà utilisé, ou d'une autre session de connexion (fermeture 4004) |
| `GTW-E009` | — | reprise refusée : la session est terminée (fermeture 4004) |
| `GTW-E010` | — | reprise impossible pour l'instant, la page réessaie (fermeture 4005) |
| `GTW-E011` | — | l'agent a refusé d'ouvrir la session, pour une cause que seuls l'audit et son journal donnent (fermeture 4004) |
| `APP-E006` | 503 | application web : la session change de core, réessayer (`Retry-After: 2`) |
| `APP-E007` | 502 | application web : l'agent a fermé la session avant d'avoir rien servi, pour une cause que seuls l'audit et son journal donnent |

**Événements** :
- connexion : `login.succeeded`, `login.refused` et `login.locked`, avec le champ `channel` (`cli` ou `web`) ;
- session : `web_session.expired`, `web_session.source_changed`, `web_session.reauthenticated` ; `login_session.revoked` comme aujourd'hui ;
- refus : `web.origin_refused` et `web.csrf_refused`, journalisés avec un débit limité ;
- accès : `access.web_granted` (accordant, jti, agent choisi), `access.web_refused` (au mieux, code et cause) ;
- passerelle : `gateway.opened` (accordant, jti, agent), `gateway.refused`, `gateway.closed` (cause, octets dans chaque sens) ; `gateway.resumed` (accordant, session reprise, agent).

### Mise en œuvre de la PR 8a

**Routes.** La table compte dix routes :

| Méthode et chemin | Accès | Particularités |
|---|---|---|
| `GET /` | public | `503` `WEB-E008` tant que le portail n'est pas embarqué (PR 8c) |
| `GET /api/v1/health` | public | `204` ; `503` si les écritures attendent l'autre nœud d'une paire (ADR-0041) ; sans corps |
| `POST /api/v1/csp-report` | public | 8 Kio au plus, sans contrôle CSRF (le navigateur l'envoie de lui-même, sans les en-têtes d'une requête du portail ; la route n'a aucun effet), journalisé avec un débit limité |
| `POST /api/v1/session` | public | connexion ; `Origin` vérifiée ; limite des tentatives partagée |
| `GET /api/v1/session` | session | la session courante (utilisateur, rôles, échéances) |
| `DELETE /api/v1/session` | session | déconnexion, `Clear-Site-Data` |
| `POST /api/v1/session/reauthenticate` | session | mot de passe et TOTP de l'utilisateur de la session ; nouvelle valeur du cookie |
| `POST /api/v1/session/negotiate` | public | connexion par ticket Kerberos (`Authorization: Negotiate`) et TOTP (ADR-0021) ; `Origin` vérifiée ; limite des tentatives partagée |
| `GET /api/v1/openapi.json` | session | le document embarqué |
| `GET /api/v1/login-sessions` | rôle `admin` | sessions de connexion actives, des deux canaux |
| `DELETE /api/v1/login-sessions/{id}` | rôle `admin`, authentification récente | révocation, idempotente ; `404` `WEB-E005` pour une session inconnue |
| `POST /api/v1/device/lookup` | session | l'autorisation de poste en attente d'un code utilisateur (`ostena login --device`, ADR-0021) : adresse du poste, empreinte de sa clé ; `404` `WEB-E005` si inconnue, expirée ou décidée ; 5 codes par utilisateur, puis un toutes les 30 s |
| `POST /api/v1/device/decision` | session, authentification récente | approuve ou refuse cette autorisation (ADR-0021) |

**Rôles.** La table `user_role` porte les rôles du portail ; seul `admin` existe. `ostena core user role-grant <nom> admin` et `role-revoke` les administrent, avec `user.role_granted` (accordant) et `user.role_revoked` (protecteur) dans la chaîne d'audit.

**Stockage.** La migration 0007, réversible, ajoute à `login_session` la colonne `channel` (`cli` ou `web`) ; le certificat n'est obligatoire que pour `cli`. La table `web_session` garde le SHA-256 du cookie, la source, l'heure de la dernière authentification et celle de la dernière activité. Le rôle du service (`ostena_app`) y reçoit `SELECT`, `INSERT` et `UPDATE` sur `web_session`, `SELECT`, `INSERT` et `DELETE` sur `user_role` (ADR-0011). Le retour à la migration 6 supprime ces deux tables et les sessions de connexion de type `web`, qui n'ont pas de certificat et n'existent pas dans le schéma 6 ; les sessions d'`ostena login` restent.

**Décision sur une session.** Elle est une fonction pure (`web::session::decide`), dans cet ordre : révoquée ou compte inactif, échéance absolue, changement de source, inactivité.
- L'échéance absolue répond `401` sans événement : la fin de la session de connexion est déjà portée par son échéance.
- L'inactivité et le changement de source révoquent la session et écrivent `web_session.expired` ou `web_session.source_changed`, acteur `core`.
- L'activité n'est enregistrée qu'à partir de 10 s après la précédente : l'échéance d'inactivité peut être atteinte jusqu'à 10 s plus tôt que l'inactivité réelle, jamais plus tard. Une session inactive est révoquée à sa requête suivante, ou par le balayage périodique livré avec la passerelle (PR 8b), qui coupe aussi ses sessions de passerelle.

**Écouteur.** Plafond global de connexions (`core.web.max_connections`, 256) et par source (`core.web.connections_per_source`, 16), connexions persistantes bornées à 300 s. L'origine (`core.web.origin`) est une URL `https://` sans chemin. Les groupes TLS actifs sont journalisés au démarrage (`web.tls_groups`). Codes de configuration : `CFG-V019` (section `[core.web]` invalide), `CFG-P018` (`bind_source = false`) et `CFG-P019` (`tls_classic_fallback = true`), ces deux derniers refusés en production.

**En-têtes.** Ceux du tableau plus haut, plus `Reporting-Endpoints: csp="/api/v1/csp-report"` pour la directive `report-to csp`. `Permissions-Policy` ouvre `publickey-credentials-create` et `publickey-credentials-get` à `self` depuis la PR 15 (WebAuthn, ADR-0021) ; tout autre contexte reste refusé.

**Tests.** Le test d'énumération et les tests de la CSRF tournent sur une mémoire de sessions en processus, qui implémente le même trait que PostgreSQL (`WebBackend`) : la décision sur la session est celle de l'écouteur, quelle que soit la mémoire. Des tests contre PostgreSQL couvrent le chemin réel (connexion, ré-authentification, inactivité, changement de source, révocation par un administrateur, désactivation du compte).

**Coût mesuré** (`cargo bench -p ostena-core --bench web_request`, 2026-11-26, machine de développement, mémoire en processus) : un aller-retour `GET /api/v1/session` sur une connexion TLS persistante coûte 86 µs au p50 et 136 µs au p99, contre 77 µs et 127 µs pour la route publique `GET /api/v1/health`. L'authentification elle-même (cookie, recherche, décision, contrôles) ajoute donc environ 10 µs. La lecture dans PostgreSQL (une requête indexée par le SHA-256 du cookie) n'est pas comptée.

### Mise en œuvre de la PR 8b

La PR 8b est livrée en trois parties : le crate `ostena-ws` et le module `ostena-crypto::websocket` (1/3) ; la demande d'accès et les flux navigateur du tunnel côté agent (2/3) ; la WebSocket `/api/v1/gateway` et le relais du core (3/3).

**`ostena-ws`.** Un analyseur sans entrées-sorties (*sans-I/O*) : l'appelant remplit un tampon, `Parser::parse` rend le nombre d'octets lus et l'événement complété (message binaire, ping, pong, fermeture). Aucune dépendance, aucun runtime, `#![forbid(unsafe_code)]`.
- **Poignée de main** (`handshake::check`) : `GET` en HTTP/1.1, `Upgrade: websocket`, jeton `upgrade` dans `Connection`, `Sec-WebSocket-Version: 13` présent une seule fois, `Sec-WebSocket-Key` présent une seule fois et égal à 16 octets en base64 canonique, sous-protocoles en jetons HTTP (4 au plus, 512 octets chacun). `Sec-WebSocket-Extensions` est ignoré : rien n'est jamais négocié. L'origine, la session et le grant restent à l'appelant.
- **Trames** : masque exigé, bits réservés nuls, opcodes réservés refusés, longueur dans son encodage le plus court, trames de contrôle finales et de 125 octets au plus, suites seulement après un message commencé, aucun nouveau message avant la fin du précédent, rien après une fermeture. Le masque est retiré pendant la copie dans le tampon du message : une seule copie.
- **Borne** : 32 Kio par message, vérifiée sur le champ de longueur **avant** la lecture de la charge : un client ne peut pas faire tamponner davantage au core.
- **Codes de fermeture** : 1003 pour un message texte (la RFC le prévoit pour un type de données refusé, plutôt que 1002 annoncé plus haut), 1009 pour un message trop grand, 1007 pour une raison de fermeture hors UTF-8, 1002 pour le reste. Le tableau des codes est mis à jour.
- **Côté client** : une fonctionnalité `client` (trames masquées, opcodes et bits quelconques pour forger ce que le serveur doit refuser) sert aux tests de la passerelle et à la cible de fuzz. Elle n'entre jamais dans le binaire.
- **Tests** : vecteurs de la RFC 6455 (§ 5.7), chaque refus avec son code, tests de propriétés (messages fragmentés et pings mêlés, masque quelconque, lectures découpées au hasard : mêmes messages), cible de fuzz `ws_frame` (mêmes événements quel que soit le découpage des lectures, aucun message au-delà de la borne, poignée de main sur les mêmes octets), corpus rejoué par les tests stables.

**`ostena-crypto::websocket`.** `accept_key` rend `base64(SHA-1(clé ‖ GUID))` par `SHA1_FOR_LEGACY_USE_ONLY` d'aws-lc-rs, et rien d'autre (ADR-0009, amendement du 2026-11-26). Le crate `sha1` reste refusé par `deny.toml`.

**Demande d'accès (2/3).** `POST /api/v1/access` (session exigée, contrôles CSRF de toutes les routes à effet) prend `{resource, account, protocol, desktop}`, protocole `ssh` ou `rdp` ; `desktop` (`{width, height}`, 200 à 8 192 pixels) est exigé pour RDP et vaut `null` pour SSH (PR 13c, ADR-0019 section 12).
- La décision est celle de l'ADR-0014, dans une transaction : utilisateur actif, session de connexion valide, ressource, compte, droit valide, verrouillés ; durée de session la plus courte du droit, de sa fin et de la session de connexion.
- Le core choisit l'agent connecté du groupe qui a le moins de flux ouverts ; sans agent, `503` `GTW-E003`. Le grant (audience le groupe, 60 s, lié à la session de connexion et au compte) est enregistré par son jti dans `access_grant`, avec `channel = 'web'` et l'agent choisi, et l'enregistrement accordant `access.web_granted` est écrit dans la même transaction.
- Un refus rend le code et son libellé générique (`ACC-E…`, `INV-E…` en `403`) ; la cause va dans `access.web_refused` (au mieux). Les demandes d'une session sont limitées (10 d'un coup, puis une toutes les 6 s ; `429` `ACC-E009`, sans événement de chaîne).
- La migration 0010, réversible, ajoute à `access_grant` les colonnes `channel` (`cli` ou `web`) et `presented_at` (heure de présentation par la WebSocket, seulement pour `web`). Le retour à la migration précédente supprime les grants `web`, leurs sessions et leurs transcripts.

**Flux navigateur du tunnel (2/3).** Le core ouvre un canal du tunnel par session navigateur, classe interactive : les entrées du navigateur passent devant les transcripts et les transferts (ADR-0008). Sur ce canal (`ostena_tunnel::browser`) :
- le core envoie `[version 1][longueur u16][grant]` ;
- l'agent vérifie le grant et consomme son jti dans son journal, refuse un protocole qu'il ne sert pas dans le navigateur (`GTW-E006`, avant toute demande au core : un grant présenté une fois est brûlé), puis suit le chemin commun (`session_request`, `session_params`, contrôle de périmètre) ;
- il répond `[0][identifiant de session]` ou `[1][code du refus]`, puis passe son demi-flux en classe affichage ;
- les trames `ostena-frame` se suivent ensuite, auto-délimitées, dans les deux sens. La contre-pression est le contrôle de flux du canal : un lecteur qui ne lit plus arrête l'écrivain à l'autre bout.

L'agent remet chaque session à un driver navigateur (trait `BrowserDriver`) puis rapporte sa fin au core (`session_closed`, octets dans chaque sens). Le binaire de la PR 8b n'a aucun driver navigateur (`NoDriver`) : chaque flux est refusé par `GTW-E006` après consommation du grant. Le terminal SSH arrive avec la PR 12, l'affichage RDP avec la PR 13. Le tunnel accepte désormais les canaux ouverts par le core (file de 16, puis la limite de flux du tunnel) ; seuls les canaux de classe interactive sont servis.

Événements de l'agent (journal structuré) : `agent.browser_opened`, `agent.browser_refused` (code), `agent.browser_closed` (cause, octets dans chaque sens), `agent.channel_refused` (en-tête de canal invalide ou classe non servie).

**WebSocket et relais (3/3).** `GET /api/v1/gateway` (session exigée) est vérifiée dans l'ordre du parcours : `Origin` (`WEB-E002`), cookie (`WEB-E001`), poignée de main et `ostena-frame.v1` (`GTW-E002`), puis le grant, présent exactement une fois dans `ostena-grant.<grant>` (`GTW-E001`).
- **Grant** : signature ECDSA vérifiée par `ostena-grant` pour le groupe qu'il désigne, puis, dans une transaction, `UPDATE access_grant SET presented_at` sur la ligne `web` de cette session de connexion, non expirée, jamais présentée ni consommée. L'enregistrement **accordant** `gateway.opened` (jti, groupe, agent) est écrit dans la même transaction : une seconde WebSocket avec le même grant est refusée (`GTW-E001`). Côté agent, `session_request` refuse un grant `web` jamais présenté (`ACC-E008`) : un grant du portail n'ouvre de session que par sa WebSocket.
- **Agent** : celui choisi à l'émission, sinon un autre agent connecté du groupe ; sans agent, `503` `GTW-E003`. Le core ouvre le flux navigateur et attend la réponse de l'agent **avant** le `101`. Un refus une fois le grant présenté est rendu après le `101`, par la fermeture 4004 et son code : un script ne lit rien d'une WebSocket refusée en HTTP, et la page annonçait une passerelle perdue. Les codes transmis sont `GTW-E003`, `GTW-E006` et ceux du périmètre (`SCP-E…`, ADR-0005), sans l'adresse ni la règle ; tout autre refus de l'agent devient `GTW-E011`, son code allant dans `gateway.refused`. Le refus du grant lui-même reste en HTTP (`GTW-E001`).
- **Relais** : chaque message binaire du navigateur doit être une trame `ostena-frame` vers la passerelle, décodée et acceptée par un `Receiver` (version, séquence consécutive, fragmentation), puis écrite telle quelle dans le flux. La version négociée est apprise du `HelloAck` de l'agent. Vers le navigateur, les trames sont découpées par leur en-tête, vérifié (sens, type, longueur), et mises dans une file de 64 trames : pleine, le core cesse de lire le flux, et le contrôle de flux du tunnel ralentit l'agent. Une écriture vers le navigateur bloquée 30 s ferme la session (4003, `GTW-E004`).
- **Fermetures** : 1000 (fin par l'agent ou le navigateur), 1002 (trame refusée, `GTW-E005`), 1003, 1007, 1009 (message WebSocket refusé, `GTW-E005`), 1008 (session de connexion révoquée), 1011 (trame de l'agent refusée), 4003 (navigateur trop lent). Après sa fermeture, le core attend celle du navigateur, 2 s au plus, et jette ce qu'il envoie encore : une connexion coupée avec des données non lues est réinitialisée, et la page prendrait la fin de sa session pour une perte de réseau.
- **Révocation** : la révocation d'une session de connexion (déconnexion, administrateur, inactivité, changement de source) coupe à l'instant ses sessions de passerelle, à la réception de la notification de révocation par le core.
- **Inactivité** : les trames du navigateur gardent la session active (enregistrée au plus toutes les 10 s). Toutes les 30 s, le core révoque les sessions du portail inactives (`web_session.expired`), ce qui coupe leurs sessions de passerelle sans attendre une requête.
- **Connexions** : une WebSocket garde sa place dans le plafond global et dans celui de sa source jusqu'à sa fin.
- **Événements** : `gateway.opened` (accordant), `gateway.refused` (au mieux : code, cause, dont le code de l'agent), `gateway.closed` (au mieux : session, jti, cause, octets reçus du navigateur et envoyés vers lui). Journal structuré : `gateway.cut`, `web.sessions_swept`.

**Latence mesurée** (2026-11-27, machine de développement, boucle locale, build de test non optimisé) :
- aller-retour complet navigateur → core → agent → core → navigateur, WebSocket sur TLS 1.3 hybride, trames `Ping`/`Pong` d'`ostena-frame`, 500 mesures (`tests/web_gateway.rs`) : p50 0,66 à 0,87 ms, p99 1,3 à 2,0 ms ;
- le flux navigateur du tunnel seul, core → agent → core (`ostena-tunnel`, `tests/gateway.rs`) : p50 0,36 ms, p99 0,98 ms.

La part du relais WebSocket (TLS, décodage, contrôle des trames, file) est donc d'environ 0,3 à 0,5 ms au p50 et 1 ms au p99, pour un aller-retour : bien sous l'objectif de 10 ms au p99 pour le navigateur.

### Mise en œuvre de la PR 8c

La PR 8c est livrée en quatre parties : la chaîne de build du portail (1/4) ; son embarquement dans le binaire et `ostena core portal-manifest` (2/4) ; `ostena-web-client` (3/4) ; le premier E2E Playwright (4/4).

**Chaîne de build (1/4).**
- **Paquets** (`portal/package.json`, versions exactes, toutes publiées depuis plus de deux semaines) :
  - livrés au navigateur (`dependencies`) : `svelte` 5.57.3 (MIT) et `@fontsource-variable/inter` 5.3.0 (OFL-1.1, police) ;
  - outils (`devDependencies`) : `vite` 8.3.8 (MIT, qui tire `rolldown` 1.2.19 et `lightningcss` 1.33.0, MPL-2.0), `@sveltejs/vite-plugin-svelte` 7.3.1, `typescript` 6.0.3 (Apache-2.0) et `svelte-check` 4.7.8 (vérification stricte des types, composants Svelte compris).
  - Le lockfile compte 79 entrées (variantes des autres plateformes comprises) : MIT (59), MPL-2.0 (12), Apache-2.0 (4), ISC, BSD-3-Clause, 0BSD et OFL-1.1 (la police).
- **Reportés** : JetBrains Mono arrive avec le terminal (PR 12) ; `openapi-typescript` avec le portail complet (PR 16). Les trois appels de la page de connexion sont typés à la main dans `src/api.ts`.
- **Contrôles d'`xtask`** (`cargo xtask portal`, sans dépendance : un petit lecteur JSON strict) :
  - Node : la version qui tourne est exactement celle de `portal/.node-version` (22.23.5) ;
  - `package.json` : versions exactes, ni `optionalDependencies`, ni `peerDependencies`, ni `bundleDependencies` ; `.npmrc` fixe `ignore-scripts=true` ;
  - lockfile : format 3 ; chaque entrée vient de `registry.npmjs.org` (archive `.tgz`), porte une seule intégrité SHA-512, une version exacte et une licence admise (expression SPDX : une alternative dont tous les termes sont admis). OFL-1.1 n'est admise que pour les polices d'une liste fermée, et seulement parmi les `dependencies` ;
  - un paquet qui déclare un script d'installation doit figurer dans une liste fermée, relue en revue (`fsevents`, macOS seulement, jamais installé sur les plateformes de construction). Aucun script ne s'exécute de toute façon.
- **Construction** : `npm ci --ignore-scripts` (avec `--offline --cache vendor/npm` dès que `vendor/npm/` existe ; `cargo xtask portal --offline` l'exige), `svelte-check`, `vite build`, puis `scripts/pack.mjs` (modules de Node seulement) :
  - refuse toute URL absolue dans ce que le navigateur interprète (HTML, JS, CSS, SVG, JSON), hors de la liste fermée (espaces de noms XML, documentation des erreurs de Svelte) ;
  - écrit `licenses.txt`, les licences des paquets livrés (dont l'OFL de la police), servi avec le portail ;
  - compresse chaque fichier texte en brotli (qualité 11), gardé seulement s'il est plus petit ; les `woff2` ne sont pas recompressés ;
  - écrit `SHA256SUMS`, au format de `sha256sum`, trié par chemin : chaque fichier servi, variantes brotli comprises. **L'empreinte du manifeste** est le SHA-256 de ce fichier. Un évaluateur la recalcule sans outil d'Ostena : `sha256sum --check SHA256SUMS && sha256sum SHA256SUMS` ;
  - écrit `manifest.json` : chemin, type, taille et SHA-256 de chaque fichier et de sa variante brotli, l'empreinte, la liste des fichiers de la page de connexion et les trois mesures du budget.
- **Budget** : en octets (1 Ko = 1 000 o), 400 000 pour le total et 150 000 pour la page de connexion, mesurés sur ce qui part compressé. La page de connexion est `index.html`, `theme.js`, l'icône, et le morceau d'entrée de Vite avec ses imports statiques, ses feuilles de style et leurs fichiers (manifeste de Vite, retiré ensuite). `xtask portal` échoue au-delà et écrit les mesures dans le résumé du job.
- **Vendorisation** : `cargo xtask vendor` remplit aussi `vendor/npm/` (cache npm, archives adressées par leur intégrité) ; `cargo xtask vendor npm` ne fait que cette partie.
- **SBOM** : `cargo xtask sbom` écrit `ostena-portal.cdx.json` (CycloneDX 1.5) depuis le lockfile : les paquets livrés, avec licence, URL et SHA-512. Il n'utilise pas `npm sbom`, dont `--omit dev` retire un paquet livré dès qu'un outil en dépend aussi (`svelte`, dépendance de `@sveltejs/vite-plugin-svelte`).
- **CI** (job `portal`) : `cargo xtask vendor npm` (connecté), puis deux constructions `--offline` dans deux copies propres des sources, avec un registre injoignable ; `manifest.json` doit être identique octet pour octet, et les deux arbres aussi. Le portail construit est un artefact, pour que les binaires Linux et Windows embarquent le même.
- **Mesures** (2026-11-27) : page de connexion 62,9 Ko, total 68,2 Ko (brotli, police comprise), soit 17 % du budget. Deux constructions, en ligne et hors ligne, dans deux dossiers différents : même empreinte.

**Embarquement (2/4).**
- **`build.rs` d'`ostena-core`** lit `portal/dist/SHA256SUMS` (ou `$OSTENA_PORTAL_DIST/SHA256SUMS`) et génère la table `web::portal::EMBEDDED` : pour chaque fichier, son chemin, son type (liste fermée, la même que `pack.mjs`), son SHA-256, ses octets et ceux de sa variante brotli (`include_bytes!`), et leurs ETags tirés des empreintes. Il refuse un chemin qui n'est pas fait de segments `[A-Za-z0-9._-]`, une empreinte mal formée, un doublon, une variante brotli sans son fichier, une extension non servie, et un manifeste sans `index.html`. Ni cryptographie ni dépendance.
- **Sans `portal/dist/`** : la table est vide, la construction affiche un avertissement de Cargo, l'API fonctionne et toute requête du portail répond `503` `WEB-E008`. Le script surveille alors le dossier `portal/` (un chemin absent relancerait la construction à chaque fois) : le binaire se reconstruit dès que `cargo xtask portal` écrit `dist/`.
- **Service** (`GET` seulement, hors de la table de routes, public) : `/` sert `index.html`, tout autre chemin le fichier de ce nom ou `404` `WEB-E005`, jamais de repli ni de liste. La variante brotli part si `Accept-Encoding` accepte `br` (poids non nul), avec `Content-Encoding: br` et `Vary: Accept-Encoding`. L'ETag est le SHA-256 de la variante envoyée (`"br-…"` pour brotli) ; `If-None-Match` donne `304`. `Cache-Control` : `no-store` pour `index.html`, `public, max-age=31536000, immutable` pour `assets/` (noms tirés du contenu par Vite), `no-cache` pour le reste (`theme.js`, l'icône, `licenses.txt`), revalidé par l'ETag. Les en-têtes de sécurité et la CSP sont ceux de toutes les réponses.
- **`ostena core portal-manifest`** (sans configuration) recalcule par `ostena-crypto` le SHA-256 de chaque fichier embarqué et de chaque variante, vérifie que `SHA256SUMS` décrit exactement cet ensemble, puis affiche l'empreinte du manifeste et le manifeste. Un écart ou l'absence de portail : code de sortie 1. Un test unitaire fait la même vérification à chaque `cargo test`.
- **`cargo xtask check-release BINAIRE`** refuse un binaire Linux sans portail (il cherche la ligne `index.html` de `SHA256SUMS` après une empreinte). Le binaire Windows n'embarque pas le core, donc pas le portail.
- **CI** : `release-linux` reçoit l'artefact du job `portal`, construit le binaire musl avec, et vérifie que `ostena core portal-manifest` donne l'empreinte du `SHA256SUMS` construit ; la taille du binaire et l'empreinte vont dans le résumé du job. Le binaire signé de `release-sign`, et donc la démonstration M1, embarquent ainsi le portail.
- **Empreinte mesurée** (2026-11-27, binaire de release Linux x86-64 glibc, avec et sans `portal/dist/`) : 13 852 272 → 14 022 512 octets, soit +170 240 octets (+166 Kio, +1,2 %), sous les deux seuils de la règle d'empreinte (+10 % et 1 Mio). La mémoire résidente au démarrage ne change pas (8 432 Kio dans les deux cas) : les octets du portail sont des pages du fichier, lues seulement quand un fichier est servi.

**Client WebAssembly (3/4).**
- **`ostena-web-client`** (`crates/`, `#![forbid(unsafe_code)]`, `cdylib` et `rlib`) : une `Session` en Rust ordinaire, testée en natif, et sa liaison `Client` par wasm-bindgen. La session tient l'ordonnanceur, l'émetteur et le récepteur d'`ostena-frame` : `hello()`, `ping(jeton)` (refusé avant la négociation, `FRM-E013`), `nextFrame()` (la trame suivante par priorité, numérotée), `receive(message)` (une trame entière vers le navigateur, dans l'ordre, de la version négociée ; le `HelloAck` fixe la version), `version()`. Les erreurs sont les codes stables `FRM-E0xx`. Tests : négociation puis `Ping`/`Pong` contre l'émetteur et le récepteur de la passerelle, refus (trame avant la négociation, mauvais sens, tronquée, doublon), et un test de propriétés : des messages quelconques ne font jamais paniquer la session.
- **wasm-bindgen** 0.2.130, version exacte, sans sa fonctionnalité par défaut `msrv` (`rustversion`), ni `js-sys` ni `web-sys`. C'est une dépendance ordinaire (pas propre à la cible) : `cargo deny` la contrôle avec les cibles natives, et `deny.toml` n'ajoute pas `wasm32-unknown-unknown`, qui ferait apparaître les dépendances WebAssembly des crates natives. Aucune crate n'entre au lockfile : `wasm-bindgen` et ses crates (`wasm-bindgen-macro`, `-macro-support`, `-shared`, `bumpalo`, `rustversion`, `cfg-if`, MIT ou Apache-2.0) y étaient déjà, par des dépendances WebAssembly d'autres crates.
- **Outil de liaison : écart à la décision.** Le `wasm-bindgen-cli` publié embarque son lanceur de tests, dont le client et le serveur HTTP tirent `ring`, `webpki-roots` (CDLA-Permissive-2.0) et les tables `icu_*` (Unicode-3.0), que `deny.toml` refuse. `tools/wasm-bindgen` (espace de travail et lockfile propres, exclu de celui du dépôt) est donc un petit binaire autour de la bibliothèque de l'outil officiel, `wasm-bindgen-cli-support`, à la même version exacte : 43 crates, contrôlées par `cargo deny` avec `tools/wasm-bindgen/deny.toml` (mêmes licences et interdictions, doublons signalés sans être refusés pour un outil de build). Il écrit la colle JavaScript pour un module ES (`--target web`), avec ses déclarations TypeScript (pour `svelte-check`, jamais livrées), sans sections de noms ni de producteurs. `cargo xtask vendor` vendorise ses sources avec celles du dépôt (`cargo vendor --sync`).
- **Construction** : `cargo xtask portal` construit le module (`--release`, `wasm32-unknown-unknown`, dans `target/portal`), puis l'outil (dans `target/tools`), et écrit le module et sa colle dans `portal/src/wasm/` (non versionné) avant `vite build`. Les chemins de la machine sont réécrits (`--remap-path-prefix` vers `/ostena`, `/cargo` et `/rust-src` ; une crate de `vendor/` reçoit le chemin qu'elle a dans le registre) et le module garde ses sections personnalisées pour l'outil (`strip` désactivé pour ce seul module) : deux constructions dans deux dossiers différents donnent le même module, vérifié par la double construction de la CI, qui récupère les crates une fois (`cargo fetch`) puis construit avec `--offline`.
- **Chargement** : le portail importe le module à la demande, une fois la session ouverte (`import()` puis `WebAssembly.instantiateStreaming`, permis par `'wasm-unsafe-eval'`) ; la page de connexion ne le télécharge jamais. Il vérifie que le module encode un `Hello` et affiche la version d'`ostena-frame` (« Client de session prêt »), ou `PORTAL-E002`.
- **Mesures** (2026-11-27) : module de 41,8 Ko, 15,2 Ko en brotli (suivi, sans seuil) ; colle de 3,6 Ko. Page de connexion 63,8 Ko, total hors WebAssembly 70,5 Ko.

**Premier E2E (4/4).**
- **Paquet à part** : `portal/e2e/` a son `package.json` et son lockfile : `@playwright/test` 1.63.0 (Apache-2.0, avec `playwright` et `playwright-core`) et `@axe-core/playwright` 4.14.0 (MPL-2.0, avec `axe-core`), 5 entrées. La construction du portail ne les installe jamais, hors ligne ou non ; `cargo xtask portal` contrôle pourtant ce lockfile avec les mêmes règles (versions exactes, registre, SHA-512, licences, scripts d'installation).
- **Harnais** (`tests/portal/e2e.sh`) : le vrai binaire en rôle core, en mode `development` (avec `core.audit.worm = "disabled"` : les exécuteurs n'ont pas `CAP_LINUX_IMMUTABLE`), avec `[core.web]` sur `https://localhost:<port>`, une PKI tirée par `ostena ca` (certificat du core pour `localhost`, que les navigateurs ne connaissent pas : `ignoreHTTPSErrors`, la poignée de main TLS hybride reste celle du produit), une base PostgreSQL neuve (`core db init`, `core migrate`), puis six utilisateurs, un par test et par navigateur, chacun avec mot de passe et TOTP confirmé (un pas TOTP n'est accepté qu'une fois par utilisateur). Le script lance Playwright, puis échoue si le core a reçu un rapport CSP (`web.csp_report`). Le générateur TOTP des tests (`portal/e2e/tests/totp.mjs`, `node:crypto`) ne fait pas partie du portail.
- **Parcours** (Chromium et Firefox, thèmes clair et sombre) : connexion par mot de passe et TOTP, chargement du client WebAssembly, déconnexion ; refus (`AUTH-E001` annoncé par `role="alert"`, champ du mot de passe vidé) ; thème imposé par l'utilisateur avant le premier affichage (`theme.js`). Les couleurs de fond de la charte sont vérifiées dans les deux thèmes. Le portail étant isolé (`Cross-Origin-Opener-Policy: same-origin`, `Cross-Origin-Embedder-Policy: require-corp`), Firefox l'ouvre dans un nouveau contexte de navigation, qui ne reprend pas le schéma de couleurs émulé sur la page vide : le test émule le schéma sur le contexte du portail, vérifie `matchMedia`, puis recharge la page.
- **Contrôles à chaque test** : interception de toutes les requêtes et WebSockets, refus et échec pour toute autre origine ; Chromium lancé avec `--host-resolver-rules` ; un écouteur `securitypolicyviolation` posé avant tout script de la page doit compter zéro violation ; aucune erreur dans la console, hormis le `401` du refus attendu ; axe sur chaque écran (`wcag2a`, `wcag2aa`, `wcag21a`, `wcag21aa`) : zéro violation.
- **Correction trouvée par l'E2E** : la déconnexion (`DELETE /api/v1/session`, sans corps) n'envoyait pas `Content-Type: application/json` et le core la refusait (`WEB-E003`). Le portail déclare désormais JSON pour toute méthode autre que `GET`. Pour la même raison de propreté de la console, le portail ne demande plus `GET /api/v1/session` à la première visite : il le fait seulement si l'onglet a ouvert une session (`sessionStorage`), ce qui évite un `401` à chaque affichage de la page de connexion.
- **CI** (job `portal-e2e`, après `release-linux`) : le binaire musl publié par ce job, qui embarque le portail du job `portal`, PostgreSQL 16 comme `core-db`, `npm ci` dans `portal/e2e/`, puis `npx playwright install --with-deps chromium firefox` : les navigateurs sont téléchargés (exécuteur connecté) et mis en cache par empreinte du lockfile. Les traces des tests en échec sont un artefact. Le job entre dans `ci-ok`.
- **Pas encore** : l'agent et la cible SSH de test sont entrés dans l'E2E avec le terminal (PR 12) ; catalogue, lancement, expiration, révocation, tests au clavier seul et seconde langue avec le portail complet (PR 16).

**Page de connexion.** Un formulaire natif (identifiant, mot de passe, code à usage unique) envoie `POST /api/v1/session` ; l'erreur est annoncée (`role="alert"`), liée aux champs, et affiche toujours le code stable. Lien d'évitement, repères `header` et `main`, focus visible, `prefers-reduced-motion` respecté. Les jetons de couleur de la charte sont des propriétés CSS ; le thème clair et le thème sombre sont de même rang, le système décide, et `theme.js` applique avant l'affichage un thème imposé par l'utilisateur. Une session ouverte affiche l'utilisateur et un bouton de déconnexion (`DELETE /api/v1/session`). Le français seul en attendant l'i18n de la PR 16.

### Mise en œuvre de la PR 12

La PR 12 est livrée en deux parties : le Rust (1/2 : trames v2, client WebAssembly, terminal de l'agent) et le portail avec son E2E (2/2).

**Trames v2** ([ADR-0006](0006-framing-passerelle-navigateur.md), révision du 2026-11-30). `TerminalInput` (`0x13`), `TerminalOutput` (`0x23`) et `TerminalSize` (`0x24`) n'existent qu'en v2 : une trame v1 qui en porte une est refusée (`FRM-E003`). La v1 reste négociable ; le terminal exige la v2 des deux côtés (un navigateur v1 reçoit `Error` puis `Close` « refusée »). Le sous-protocole WebSocket reste `ostena-frame.v1` : il nomme le format de l'en-tête, pas la version négociée. Le relais du core contrôle déjà chaque trame selon la version du `HelloAck` : il n'a pas changé.

**Client WebAssembly.** `input(octets)` (fragments de 1 Kio, 64 Kio au plus par appel, `FRM-E006` au-delà), `resize(colonnes, lignes)` (1 à 10 000, `FRM-E008` hors bornes), `close(raison)`, et à la réception `lastCode()` (raison d'un `Close`, code d'une `Error`) et `takeData()` (la sortie du terminal, remise une seule fois). Avant la négociation ou en v1, l'entrée est refusée (`FRM-E013`, `FRM-E003`).

**Terminal de l'agent** (`ostena-ssh::web`, appelé par le driver navigateur de l'agent, `ostena-cli::web_ssh`).
- Le grant porte la cible épinglée, le compte et la clé hôte de la cible (paramètres déjà renvoyés par le core) : le driver client SSH de l'accès natif s'y connecte, clé hôte stricte et contrôle de périmètre compris.
- La session prend sa place dans le **gestionnaire de sessions partagé avec le serveur SSH natif** : mêmes quotas (l'utilisateur du grant est le sujet), même délai d'inactivité (les entrées du terminal sont l'activité), durée maximale du grant, arrêt de l'agent.
- Le pty (`xterm-256color`) est ouvert à la taille annoncée par le navigateur (attendue 2 s après le `HelloAck`, 80×24 sinon), puis le shell. Une taille suivante devient un `window-change` et un événement de redimensionnement du transcript.
- **Même transcript** que l'accès natif (asciicast v2, [ADR-0016](0016-transcripts-des-sessions.md)) : flux d'enregistrement ouvert par l'agent vers le core, sortie enregistrée avant d'être relayée, session coupée si le transcript est perdu. Le core le scelle (`transcript.sealed`).
- **Fonctions** : pas de transfert de fichiers ni de redirection dans le navigateur. Une trame d'un type que la session ne sert pas (fichier, presse-papiers, affichage) reçoit `Error` (code 4, avec le type) puis `Close` « refusée ». Le grant d'une session web porte des droits vides. **Un collage est une entrée du terminal**, comme dans un client natif : les fonctions presse-papiers du modèle d'autorisation ([ADR-0022](0022-pdp-et-roles-d-administration.md)) visent l'affichage graphique, et pour un terminal un collage n'est que des frappes, qu'aucun contrôle ne distinguerait d'une saisie. Il n'est donc pas filtré, et il est enregistré dans le transcript par son écho, comme en SSH natif.
- **Fin** : raisons de fermeture de l'ADR-0006 (fermée, expirée, inactive, révoquée, arrêt, erreur, refusée, injoignable), les mêmes que celles des sessions natives, et événements `ssh.web_opened`, `ssh.web_refused` (`SSH-E017`, `SSH-E019`), `ssh.web_closed`, ainsi que `ssh.session_expired`, `ssh.session_idle`, `ssh.session_revoked` et `ssh.transcript_lost` avec `channel="web"`. Le bilan de session part au core comme pour toute session navigateur (`session_closed`).
- **Sans changer le protocole de contrôle core ↔ agent** (pour ne pas croiser la PR 13) : le quota par cible d'une session web est compté sur l'identifiant de la ressource (le nom pour une session native) ; la révocation d'une session du portail est appliquée par le core, qui ferme la WebSocket et le flux du tunnel (le gestionnaire de l'agent ne la voit pas). À unifier si le contrôle évolue.
- La ligne `authorized_keys` de l'agent doit porter `pty` (`ostena agent ssh-key --pty`) pour qu'un terminal s'ouvre sur la cible.

**Portail.**
- **Paquets** (versions exactes, publiées depuis plus de deux semaines, livrés au navigateur) : `@xterm/xterm` 6.0.0 et `@xterm/addon-fit` 0.11.0 (MIT), `@fontsource/jetbrains-mono` 5.3.0 (OFL-1.1, police : ajoutée à la liste fermée des polices d'`xtask`, sa licence est dans `licenses.txt` et la SBOM).
- **Chargement** : la carte de session propose « Terminal SSH » (ressource, compte). Le portail demande l'accès (`POST /api/v1/access`), puis charge le module du terminal (`import()` : xterm.js, `addon-fit`, leurs styles et JetBrains Mono), attend la police (`document.fonts.load`) et ouvre la WebSocket. La page de connexion ne charge ni xterm.js ni la police.
- **Cale CSP** (`src/constructable.ts`) : comme prévu au § 5, seulement pendant `term.open()` ; les trois `<style>` de xterm.js 6 deviennent des feuilles construites, mises à jour aux changements de thème ou de taille, retirées avec le terminal. Zéro violation dans l'E2E.
- **Envoi** : chaque trame part tant que `bufferedAmount` reste sous 64 Kio ; au-delà, l'envoi reprend quand la WebSocket s'est vidée. Un collage plus grand que 64 Kio est découpé avant le client. Ce qu'affiche xterm.js n'est jamais interprété autrement que comme des octets de terminal (pas de liens, pas d'OSC 52, `allowProposedApi` désactivé).
- **Thèmes et accessibilité** : 16 couleurs ANSI par thème (`src/terminal-theme.json`), suivant `prefers-color-scheme` ou le thème imposé. Un test `node --test` (`portal/tests/contrast.test.mjs`, sans dépendance, lancé par `cargo xtask portal`) exige 4,5:1 pour chaque couleur de texte du terminal sur son fond, pour le curseur et pour la sélection, et pour les couples texte/fond de la charte dans `app.css`. Le mode lecteur d'écran de xterm.js est une préférence locale (case à cocher). Le terminal prend Tab : **Ctrl+Alt+Maj+F12** rend le focus au portail (critère 12.9), annoncé à l'ouverture. L'état de la session (ouverture, ouverte et enregistrée, fin et sa raison) est annoncé par `role="status"`, la fin rend le focus au bouton « Retour ».
- **Codes** : les refus d'accès du core (`ACC-E…`, `INV-E…`, `POL-E…`, `GTW-E…`) sont traduits ; `PORTAL-E003` quand le module du terminal ne se charge pas, `PORTAL-E006` quand celui du bureau RDP ne se charge pas (PR 13c). Une WebSocket refusée avant le `101` (grant refusé, aucun agent) se ferme sans raison : le portail l'annonce comme une connexion perdue.

**E2E** (`portal/e2e/tests/terminal.spec.ts`).
- Le harnais enrôle un agent avec `[agent.ssh]` (mode `development`, comme le core), lance une cible sshd dans un espace de noms réseau (comme `lab/demo-m1.sh` : le contrôle de périmètre refuse le loopback et les adresses de l'agent), dépose la clé de l'agent avec `pty`, et donne un droit à deux utilisateurs par navigateur. Le certificat du core nomme aussi `127.0.0.1`, que l'agent compose. `OSTENA_E2E_SSH=0` le saute (sans `ip` ni `sshd`).
- Parcours : accès refusé (`INV-E001` annoncé) ; ouverture ; commande et sa sortie ; redimensionnement suivi par le pty (`stty size` change) ; fin par la cible (`exit`) ; retour au focus par le raccourci ; fermeture par l'utilisateur. Zéro requête externe (les WebSockets sont enregistrées par la page, pas relayées par Playwright, qui fausserait la mesure), zéro violation de CSP, axe sur le portail autour du terminal (l'écran du terminal exclu : son contenu est celui de la cible).
- Après Playwright, le harnais exige un `transcript.sealed` et un transcript contenant la sortie de la commande tapée dans le navigateur.
- **Latence frappe → écho**, mesurée dans la page (de l'envoi de la trame d'entrée à la réception de la première trame de sortie), 200 frappes à l'invite du shell, publiée dans le résumé du job.

**Mesures** (2026-11-30).
- Agent seul (test `ostena-ssh/tests/web.rs`, cible locale) : p50 186 µs, p99 435 µs.
- E2E local (binaires de débogage, Chromium sans affichage, machine chargée) : dans la page, p50 11 ms, p99 28 ms. Une capture des paquets sur le même essai répartit la médiane : environ 2,3 ms entre l'écriture de la frappe sur la socket du navigateur et la réception de l'écho sur cette socket (core, tunnel QUIC, agent, cible et son shell compris), le reste dans le navigateur (transmission de la WebSocket au moteur JavaScript, entre deux rendus). L'objectif de 10 ms au p99 vise la latence ajoutée par le bastion : elle se mesure sur les sockets, pas dans la page. En CI (binaire de release, exécuteur GitHub), dans la page : Firefox p50 0,76 ms, p99 1,66 ms ; Chromium p50 6,0 ms, p99 17,4 ms. Le même chemin donne moins de 2 ms au p99 dans Firefox : l'écart de Chromium tient à la remise des messages de la WebSocket au moteur JavaScript, pas au bastion, dont la part reste sous l'objectif de 10 ms.
- Budget : page de connexion 68,0 Ko, total 168,7 Ko (avec la page du second facteur fusionnée entre-temps) (brotli, polices comprises) ; le morceau du terminal (xterm.js, `addon-fit`, le module) fait 336 Ko brut, ses styles 4,9 Ko, JetBrains Mono 21,2 Ko.

**Reportés.** Le catalogue (le terminal se lance aujourd'hui en saisissant ressource et compte) et l'i18n avec la PR 16 ; l'expiration du grant (60 s, usage unique) est vérifiée par les tests du core et de la passerelle, pas par l'E2E ; la durée maximale et l'inactivité par les tests de l'agent.

### Mise en œuvre de la PR 16

La PR 16 est livrée en deux parties : l'API et le portail de l'utilisateur, langues et E2E compris (16a) ; l'administration minimale de l'inventaire (16b). Le RDP dans le navigateur s'ajoute au catalogue avec la PR 13, le rejeu avec la PR 14.

**Catalogue (`GET /api/v1/catalog`, session).**
- Le core demande au PDP le **catalogue de l'utilisateur** (`CompiledPolicy::catalog`, [ADR-0022](0022-pdp-et-roles-d-administration.md)) : les comptes nommés par les règles d'autorisation valides de l'utilisateur et de ses groupes, chacun décidé pour chaque protocole comme une demande d'accès sans fonction demandée, si bien qu'une interdiction retire l'entrée. Un test de propriétés vérifie que le catalogue est exactement l'ensemble des couples compte × protocole qu'une décision autorise.
- Le core nomme ces comptes depuis l'inventaire (une requête, comptes et ressources désactivés exclus), trie par ressource puis compte, et s'arrête à **500 entrées** (`truncated`) ; le filtre `q` (64 caractères au plus, cherché sans casse dans `compte@ressource`) est appliqué par la base. Chaque protocole porte `browser` (le portail sait l'ouvrir : le terminal SSH, cible à la clé d'hôte épinglée), la durée maximale d'une session et la fin de l'autorisation, et la réponse la version de la politique qui a décidé.
- Lister n'ouvre rien : **aucun enregistrement d'audit** (ADR-0022) ; l'ouverture qui suit passe par `POST /api/v1/access`, décidée et auditée comme avant. Sans politique chargée : `503` `POL-E003`.
- **Mesures** (banc `ostena-policy`, 10 000 règles, 100 000 comptes) : un catalogue de 35 000 entrées en 9,8 ms au p50 et 17 ms au p99 ; la décision reste à 0,87 µs au p99. Les comptes du PDP sont désormais un tableau trié (l'indice d'un compte est sa position, lue par le catalogue) au lieu d'une table de hachage : la politique compilée passe de 6,5 à 4,4 Mio, le pic pendant la compilation de 8,0 à 9,7 Mio (transitoire).

**Sessions de l'utilisateur (`GET /api/v1/access-sessions`, session).** Les 100 dernières sessions de l'utilisateur (accès natif et portail), les plus récentes d'abord : compte, protocole, canal, ouverture, fin et sa raison, ramenée à une liste fermée (`closed`, `expired`, `idle`, `revoked`, `shutdown`, `error`, sinon `other` : le portail n'affiche aucun texte libre de l'agent), état de l'enregistrement (ADR-0016). La colonne « Rejeu » ouvre le lecteur d'un enregistrement RDP scellé (`GET /api/v1/access-sessions/{id}/recording`, ADR-0023, § 7) ; le rejeu des transcripts SSH viendra plus tard.

**Types.** Les messages sont dans `ostena_common::api::portal`, stricts comme ceux de `api::web`, fuzzés par `web_messages`, et leurs exemples de l'OpenAPI passent par eux. Les types TypeScript restent écrits à la main dans `src/api.ts` : `openapi-typescript` tirerait une quarantaine de paquets de build (analyseur OpenAPI et ses dépendances) pour une dizaine de types ; le contrat vérifié reste celui des types Rust. À revoir si l'API du portail grandit.

**Portail.**
- Après la connexion, le **catalogue** est la page d'accueil : un tableau (ressource, compte, accès, fin de l'autorisation) ; le bouton « Terminal SSH » de la ligne ouvre la session, d'où le **lancement en deux clics** (connexion, puis le bouton). La saisie libre de la ressource et du compte disparaît. Les protocoles que le portail ne sert pas encore sont indiqués « client natif ». Un refus est annoncé sous la ligne (`role="alert"`, lié au bouton).
- **Navigation** : `<nav>` (« Catalogue », « Mes sessions », « Autoriser un poste » pour `ostena login --device`, ADR-0021), adresses `#catalog`, `#sessions` et `#device`, page courante marquée par `aria-current`, par la graisse et un trait (pas par la couleur seule) ; le focus va au titre de la page ouverte, et au titre du catalogue au retour d'un terminal.
- **Fin de la session du portail** : toute réponse `WEB-E001` (expirée, révoquée) ramène à la page de connexion, qui l'annonce et place le focus sur l'identifiant. Le portail vérifie aussi la session toutes les 30 s et au retour de l'onglet, en tâche de fond (`X-Ostena-Background`, ce n'est pas une activité), sauf pendant un terminal, que le core coupe lui-même.
- **Langues** : français par défaut, anglais. Les catalogues sont des objets TypeScript (`src/locales/fr.ts`, la référence ; `en.ts` est typé `Record<Key, string>`, si bien qu'une clé manquante ou en trop fait échouer `svelte-check`). Pas de bibliothèque : remplacement de `{nom}`, `Intl.DateTimeFormat` pour les dates. Les codes d'erreur sont traduits et toujours affichés. Les noms de langue du menu portent leur propre `lang`.
- **Écart** (§ 5) : la préférence de langue est **locale au navigateur** (`ostena.lang`, appliquée avant l'affichage par `theme.js`, qui pose `<html lang>`), puis la langue du navigateur, puis le français ; elle n'est pas enregistrée sur le core. La page de connexion doit choisir avant toute session, et une préférence côté core demanderait une migration et une route de plus pour un gain faible. À reprendre si les postes partagés le demandent.
- **Thème** : le menu « Thème » (système, clair, sombre) écrit la préférence que `theme.js` applique déjà ; le terminal ouvert suit le changement.
- **Budget** (2026-11-30) : page de connexion 73,8 Ko, total 174,5 Ko (brotli, polices comprises).

**E2E** (`portal/e2e/tests/catalog.spec.ts`, et les parcours existants adaptés au catalogue).
- Catalogue : l'entrée du droit, le filtre appliqué par le core, le thème sombre choisi dans le portail, le lancement en deux clics, la commande, la fin, puis « Mes sessions » avec la session du portail, fermée, son enregistrement scellé.
- Accès refusé : une ressource d'un groupe sans agent est listée, son ouverture refusée (`GTW-E003`, annoncé sous la ligne).
- Seconde langue : anglais choisi, retenu au rechargement, `<html lang="en">`, un refus traduit avec son code, connexion, catalogue et sessions, axe dans les deux thèmes.
- Clavier seul : lien d'évitement, connexion, bouton du catalogue, terminal, raccourci Ctrl+Alt+Maj+F12, fermeture, retour, navigation et déconnexion, sans souris.
- Expiration : le harnais vieillit d'une heure l'activité de la session dans la base (`OSTENA_E2E_PSQL`) ; l'action suivante ramène à la connexion avec `WEB-E001`, focus sur l'identifiant (`web_session.expired` dans l'audit).
- Révocation : un administrateur, dans un autre navigateur, révoque la session de connexion (`DELETE /api/v1/login-sessions/{id}`) ; le terminal ouvert est coupé, puis le portail revient à la connexion.
- Partout : zéro requête externe, zéro violation de CSP, axe (`wcag2a`, `wcag2aa`, `wcag21a`, `wcag21aa`) sur chaque écran. Douze utilisateurs par navigateur.

**Administration minimale de l'inventaire (PR 16b, rôle `admin`).**
- **Routes** : `GET /api/v1/admin/inventory` (groupes de passerelles, ressources et leurs comptes, groupes de comptes et leurs membres, 500 éléments au plus par liste, `truncated` au-delà) ; `POST /api/v1/admin/resources` (nom, hôte, port, groupe de passerelles, ligne de clé d'hôte OpenSSH ECDSA P-256 de la cible, épinglée comme par `ostena core resource add --host-key`, ou `null` ; réglages RDP `rdp`, ou `null` ; l'un des deux au moins, PR 13c), `POST /api/v1/admin/accounts`, `POST /api/v1/admin/account-groups`, `POST` et `DELETE /api/v1/admin/account-group-members`. Les créations répondent `201` avec l'identifiant, l'ajout et le retrait d'un membre `204`.
- **Mêmes fonctions que les commandes.** Chaque route appelle la fonction de l'inventaire qu'appelle la commande `ostena` correspondante, avec l'utilisateur pour acteur : l'enregistrement d'audit (`resource.created`, `target_account.created`, `account_group.created`, `account_group.member_added`, `account_group.member_removed`) porte l'acteur `user:<id>` et le champ `channel` = `web`, et reste écrit dans la transaction du changement pour les événements accordants (sans écriture, rien ne change : `503` `CORE-E010`). Les refus de l'inventaire gardent leur code : `409` `CORE-E012` (nom pris, membre déjà présent…), `404` `CORE-E009` (groupe, ressource ou compte inconnu) ; l'hôte et la clé d'hôte invalides sont refusés en `400` `WEB-E006` sur leur champ. Le portail traduit le code, jamais le message.
- **Authentification récente** : ce qui accorde (ressource, compte, groupe, ajout d'un membre) exige une authentification de moins de 5 minutes, comme la révocation d'une session (`WEB-E007`) ; le retrait d'un membre ne fait que reprendre et ne l'exige pas. Sur `WEB-E007`, la vue demande de nouveau le mot de passe et le code (`POST /api/v1/session/reauthenticate`), puis rejoue le changement une fois. Une session ouverte par une source d'identité n'a pas de facteur local que le portail puisse redemander : le core répond alors `403` `WEB-E011` à la route sensible comme à `POST /api/v1/session/reauthenticate` (sans essayer de mot de passe ni compter de tentative), et le portail propose alors une clé WebAuthn ou le code TOTP (`POST /api/v1/session/second-factor`), ou la ré-authentification auprès de la source (`POST /api/v1/sso/reauthenticate` : OIDC `prompt=login` et `max_age=0`, SAML `ForceAuthn`, ADR-0021) ; l'une ou l'autre rend l'authentification récente, et le changement est rejoué une fois.
- **Hors du portail** : les règles d'accès, les droits, les utilisateurs et les rôles restent aux commandes (`ostena core rule`, `ostena core right`, `ostena core user`) : l'administration minimale du plan M2 porte sur l'inventaire. Pas de suppression : l'inventaire ne supprime rien (ADR-0014), il désactive, par les commandes.
- **Portail** : l'entrée « Administration » de la navigation (`#admin`) n'apparaît que pour le rôle `admin` (le core refuse de toute façon, `WEB-E004`) ; deux tableaux (ressources, groupes de comptes avec un bouton « Retirer » nommé par compte et groupe) et quatre formulaires étiquetés. Le résultat est annoncé dans une zone `role="status"`, qui prend le focus après une confirmation ou un retrait ; un refus en `role="alert"`.
- **E2E** (`portal/e2e/tests/admin.spec.ts`, utilisateur 12, rôle `admin`) : création d'un groupe de comptes ; le harnais vieillit de 10 minutes l'authentification dans la base, la création suivante demande les deux facteurs, puis s'applique ; ajout et retrait d'un membre ; nom déjà pris annoncé avec `CORE-E012` ; axe dans les deux thèmes. Le parcours du catalogue vérifie qu'un utilisateur sans rôle n'a pas l'entrée.
- **Budget** (2026-11-30, après 16b) : page de connexion 77,8 Ko, total 178,5 Ko (brotli, polices comprises).

### Mise en œuvre de la PR 14 du jalon M4

Reprise d'une session du portail après la perte de sa WebSocket. Le mécanisme, ses mesures et ses limites sont dans l'[ADR-0041](0041-haute-disponibilite.md#état-après-la-pr-14). Côté passerelle :

- **Ouverture** : un troisième sous-protocole, `ostena-ticket.<ticket>`, annonce le ticket de reprise (256 bits en base64url, tirés par la page). Sans lui, la session s'ouvre et ne se reprend pas.
- **Reprise** : `ostena-frame.v1`, `ostena-resume.<ticket>` et `ostena-ticket.<suivant>`, sans grant. `Origin` refusée : `403` `WEB-E002` ; en-têtes mal formés : `400` `GTW-E002`. Tout autre refus arrive **après** le `101`, dans la fermeture, parce qu'un navigateur ne montre pas à la page le statut d'une poignée de main refusée. La raison est le code.
- **Fermetures** ajoutées : 4004 (refus définitif), 4005 (réessayer), et 4001, envoyée par la page qui quitte une liaison sans quitter la session. La fermeture de la page (1001) termine la session.
- **La page** envoie un `Ping` après 5 s sans rien recevoir et tient la liaison pour perdue 7 s plus tard. Elle réessaie après 100 ms, puis de plus en plus lentement jusqu'à 2 s, pendant 310 s au plus. L'état est annoncé aux lecteurs d'écran.
- **Rien n'est écrit** dans le stockage du navigateur : le ticket vit dans la mémoire de la page.

## Amendement du 2026-12-25 : guides embarqués

- Les guides de `docs/` sont livrés dans le portail (« ? » dans l'en-tête), lus sans réseau. `portal/scripts/docs.mjs` les traduit au build en données, jamais en HTML : la page les affiche comme du texte, et la CSP ne change pas.
- La traduction refuse une construction Markdown inconnue ou un lien mort : la CI le contrôle à chaque PR.
- Les guides sont publics et servis sans connexion, comme le reste des fichiers du portail. Leur taille a son propre plafond, séparé de celui du code.

## Conséquences

- **Node** entre dans la chaîne de build, jamais dans le produit. La construction hors ligne demande `vendor/npm/` et la version épinglée de Node, à transférer comme la toolchain Rust.
- **Binaires précompilés** : deux outils de build sont des binaires natifs précompilés (`rolldown`, `lightningcss`), épinglés par leur intégrité mais non reconstruits depuis les sources. C'est un risque de chaîne d'approvisionnement accepté et consigné, à revoir pour la CSPN (empaqueteur en WebAssembly, ou reconstruction).
- **Taille du binaire** : le core embarque le portail en version brute et brotli : 0,17 Mio pour la page de connexion (PR 8c), environ 0,6 Mio prévus avec le portail complet. Le job `release-linux` affiche la taille du binaire à chaque PR. Cet ajout volontaire est consigné, et n'est pas une régression.
- **Écart à CLAUDE.md** : axum n'est pas adopté. La ligne « axum REST + OpenAPI » de CLAUDE.md est devenue « hyper, routeur à table statique + OpenAPI » (PR 8a).
- **Nouveau crate** : `ostena-ws` (protocole, sans dépendance, fuzzé).
- **Framing** : `ostena-frame` passe en version 2 pour le terminal. L'en-tête ne change pas ; la v1 reste négociable.
- **Cale CSP** : xterm.js dépend d'une cale CSP tant que l'amont n'utilise pas les feuilles de style construites. Une montée de version de xterm.js doit repasser le test E2E de la CSP.
- **Liaison à la source** : elle peut couper la session d'un poste en double pile ou en mobilité. C'est voulu ; le guide d'exploitation l'explique.

## Arbitrages (2026-11-26)

Le responsable du projet a retenu les trois propositions ; elles sont consignées dans l'amendement du 2026-11-26 de l'ADR-0009.

1. **Groupes TLS des navigateurs.** Sur l'écouteur `core.web` seulement : `SecP256r1MLKEM768`, puis `X25519MLKEM768`, admis comme écart. Le repli classique `secp256r1` n'existe que par `core.web.tls_classic_fallback`, journalisé et refusé en production (`CFG-P019`). rustls suit l'ordre du client : la garantie est que tout échange accepté est hybride, pas que `SecP256r1MLKEM768` soit choisi. L'écouteur de `ostena login` et le tunnel restent inchangés.
2. **SHA-1 dans la poignée de main WebSocket.** Admis pour `Sec-WebSocket-Accept` seulement, dans le module `ostena-crypto::websocket` (`SHA1_FOR_LEGACY_USE_ONLY` d'aws-lc-rs), qui arrivera avec la PR 8b. Le crate `sha1` reste refusé.
3. **Licence des polices.** OFL-1.1 est admise pour les seules polices embarquées, avec leur licence livrée dans le paquet et dans la SBOM (CLAUDE.md).
