# Rapport du test d'intrusion interne du jalon M3

- **Lot** : L16 (ligne 13 du [plan M3](../plan-m3.md)).
- **Date** : 2026-12-22.
- **Grille** : [grille-test-intrusion-m3.md](grille-test-intrusion-m3.md), écrite et versionnée avant le déroulé.
- **Code testé** : branche `dev` au commit `6f2611d` (vagues 1 et 2 de M3, PR #141 à #186).
- **Conclusion** : **aucune vulnérabilité critique ni haute ouverte**. Le critère de sortie du jalon (« aucune vulnérabilité critique ouverte ») est tenu. Trois constats sont relevés, tous corrigés : deux dans la PR du lot, le troisième (PT-M3-03) dans la PR de lecture des enregistrements par fenêtres, plus des observations de défense en profondeur.

## 1. Périmètre

Celui de la grille, cibles C1 à C10 : portail et API REST du core, authentification (mots de passe, TOTP, WebAuthn, OIDC, SAML, Kerberos, API de `ostena login`), sessions web et CSRF, grants, tunnel agent ↔ core et enrôlement, écoutes natives de l'agent (SSH, RDP porte directe, RD Gateway, VNC), proxy des applications web, contrôle de périmètre, chaîne d'audit et enregistrements, rôles, configuration de production.

Hors périmètre, comme prévu par la grille : configuration d'un site réel, poste de l'administrateur, système hôte, déni de service volumétrique, audit des bibliothèques tierces au-delà de leur usage.

## 2. Méthode

1. **Lecture de code ciblée**, cible par cible, en suivant le chemin d'une requête hostile depuis l'écoute jusqu'à la décision (ordre des contrôles, valeurs par défaut, cas d'erreur), avec les ADR comme référence de l'intention.
2. **Tests d'attaque automatisés** : les suites existantes jouent déjà une grande partie de la grille (énumération de toutes les routes et de tous les refus dans `crates/ostena-core/tests/web_api.rs`, enveloppement de signature SAML, rejeu des grants, plancher du périmètre…) ; elles ont été relues contre la grille et complétées par `crates/ostena-core/tests/pentest_web.rs` (cas C1.3, C1.4, C1.6, C1.8 : dépôt de cookie depuis un hôte voisin, comparaison exacte de l'origine, liste fermée des routes `GET` et des exemptions CSRF, routes refusées tant que le second facteur est dû, traversée des fichiers du portail) et par un test de non-régression par constat corrigé.
3. **Fuzz court des analyseurs exposés** (`cargo xtask fuzz 45`, 45 s par cible, chaîne nocturne épinglée) : `tsgu_http`, `tsgu_packets`, `tsgu_websocket`, `ws_frame`, `tunnel_mux_decode`, `tunnel_control_decode`, `rfb_handshake`, `ssh_login`, `ssh_precheck`, `rdp_server_x224`, `rdp_server_credssp`, `rdp_server_mcs`, `saml_xml`, `oidc_jws`, `webauthn_cbor`, `webproxy_headers`, `webproxy_url`, `webproxy_cookie`, `frame_decode`, `grant_decode`, `login_messages`, `web_messages`, `kerberos_token`. Résultat en section 5. La campagne longue reste celle de la CI de nuit (`fuzz-nightly.yml`).

Gravité selon la section 2 de la grille (plages CVSS 3.1).

## 3. Constats

| Constat | Cible | Gravité | CVSS 3.1 | État |
|---|---|---|---|---|
| PT-M3-01 | C6.5 | Moyenne | 4,2 | corrigé (commit `e59cd7a`) |
| PT-M3-02 | C2.5 | Basse | 3,7 | corrigé (commit `dba6730`) |
| PT-M3-03 | C8.2 | Moyenne | 6,5 | corrigé (PR #182) |

### PT-M3-01 — Chemins autorisés d'une application web contournables par un segment `..;`

- **Gravité** : moyenne, `CVSS:3.1/AV:N/AC:H/PR:L/UI:N/S:U/C:L/I:L/A:N` (4,2).
- **Description** : les chemins autorisés d'une application (ADR-0030, `WPX-E012`) refusent les segments `.` et `..` et leurs encodages, mais pas un point-segment suivi de paramètres de segment. `/ui/..;/admin` passait le préfixe `/ui` ; plusieurs serveurs d'applications retirent les paramètres de segment avant de normaliser le chemin et servent alors `/admin`. Un utilisateur titulaire d'un droit web sur l'application sortait ainsi des chemins que l'inventaire lui ouvre. Les autres contrôles (lecture seule, téléversement, téléchargement, origine) restaient appliqués.
- **Preuve** : `ostena_webproxy::rights::path_allowed("/ui/..;/admin", &["/ui"])` valait `true`.
- **Correctif** : `path_allowed` compare chaque segment privé de ses paramètres (`..;x` est traité comme `..`). ADR-0030 précisé.
- **Non-régression** : `rights::tests::dot_segments_with_parameters_are_refused` et la propriété `a_dot_segment_never_passes` étendue.

### PT-M3-02 — Demande de déconnexion SAML d'un autre fournisseur de services acceptée

- **Gravité** : basse, `CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:N/A:L` (3,7).
- **Description** : une `LogoutRequest` signée par l'IdP était acceptée sans contrôle de sa `Destination`. Quand l'IdP fédère d'autres fournisseurs de services avec la même clé et un `NameID` commun (format courriel, par exemple), une demande qu'il a signée pour un autre service, rejouée sur `POST /api/v1/sso/saml/slo` du core, révoquait les sessions du portail de ce `NameID`. Effet : déconnexion forcée, aucune ouverture de session.
- **Correctif** : `ostena_authn::saml::validate_logout_request` exige, si la `Destination` est présente, qu'elle soit exactement le service de déconnexion du core (`Rules::slo_url`). Une demande signée transmise par une liaison HTTP porte toujours sa `Destination` (SAML 2.0, liaisons, § 3.5.5.2). ADR-0021 précisé.
- **Non-régression** : `saml::tests::logout_requests_and_messages` (demande signée pour un autre service refusée, pour ce service acceptée).

### PT-M3-03 — Enregistrement servi au lecteur lu en entier en mémoire, sans borne de concurrence

- **Gravité** : moyenne, `CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:N/A:H` (6,5).
- **Description** : `GET /api/v1/access-sessions/{id}/recording` lit l'enregistrement entier en mémoire, déchiffré, jusqu'à 256 Mio (`MAX_SERVED_RECORDING`, ADR-0023 § 7), puis le garde le temps de l'envoi au navigateur. Rien ne borne le nombre de lectures simultanées : avec les 16 connexions par source admises par défaut, un utilisateur qui possède un long enregistrement (ou un titulaire du rôle `audit`) peut faire tenir plusieurs Gio au core en lisant lentement les réponses, et le faire tomber par manque de mémoire. Chaque consultation est tracée dans la chaîne d'audit avant d'être servie : l'attaque n'est pas anonyme et laisse une trace.
- **Correctif** (PR #182, plan M3, ligne 14) : plus aucun chemin ne lit un enregistrement entier en mémoire. Le lecteur du portail lit par fenêtres de 4 Mio (`?from=`) ; sans `from`, un fichier de plus de 4 Mio est refusé (`WEB-E012`) avant toute lecture. Le sceau est vérifié sur le fichier entier, par tampon de taille fixe, à l'ouverture de la lecture ; chaque morceau d'un enregistrement chiffré s'authentifie ensuite. Au plus 16 lectures simultanées pour tout le core, dont 4 par utilisateur : la place est tenue de la vérification du sceau à la fin de l'envoi, une lecture de plus attend 5 s puis reçoit 503 `WEB-E014`. Le core tient donc environ 64 Mio au plus pour les rejeux, quelle que soit la lenteur des clients. ADR-0023 § 7 et ADR-0035 § 6 révisés.
- **Reste, accepté** : un enregistrement en clair (antérieur au chiffrement, ou mode développement) n'a pas d'authentification par morceau entre l'ouverture et les fenêtres suivantes (ADR-0023 § 7) ; en production, les enregistrements sont chiffrés (`CFG-P035`).
- **Non-régression** : `web_pg::recordings_are_served_by_windows` (refus au-delà d'une fenêtre sans `from`, cinquième lecture d'un utilisateur refusée pendant que quatre réponses ne sont pas lues, autre utilisateur servi, place rendue à l'abandon).

## 4. Observations (sans constat)

Défense en profondeur ou choix documentés, sans vulnérabilité exploitable dans le modèle de menace de la grille.

- **Limiteur de connexions fermé quand il est plein** (C2.1) : au-delà de 10 000 sources suivies avec des tentatives dans leur fenêtre, une nouvelle source est refusée (`MAX_TRACKED_ADDRESSES`). Un attaquant distribué sur autant d'adresses IPv4 (ou de /64) peut retarder les connexions légitimes d'une minute. Choix assumé (échec fermé plutôt qu'oubli des compteurs) ; à rappeler dans le guide d'exploitation (filtrage en amont).
- **Code de lancement d'une application web dans l'URL** (C6.1) : il transite dans la requête `GET /.ostena/launch?code=…`, donc dans l'historique du navigateur et les journaux d'un éventuel relais TLS. Atténué par sa durée (60 s), son usage unique, sa liaison à l'hôte et à la source, et `Referrer-Policy: no-referrer`.
- **Fenêtre résiduelle de la chaîne d'audit entre deux têtes** (C8.1) : décrite par l'ADR-0012 ; bornée par la cadence des têtes, signalée à l'export (`AUD-W001`), et réduite depuis que les têtes partent au SIEM.

## 5. Cas conformes

Chaque cas de la grille non cité en section 3 est conforme. Points vérifiés notables :

- **C1** : toutes les routes non publiques refusent sans session valide et sans effet de bord ; une route `/api/` inconnue répond 401 sans session ; `Origin` comparé octet par octet (pas de casse, de port par défaut, de point final ni d'information d'utilisateur), deux en-têtes `Origin` refusés, `Sec-Fetch-Site` et type JSON exigés ; seules les routes de retour des fournisseurs et le rapport CSP échappent au contrôle CSRF, et toutes sont publiques ; cookie `__Host-`, `HttpOnly`, `SameSite=Strict`, renouvelé à chaque authentification, refusé s'il est présent deux fois ; session liée à sa source ; rôles relus en base à chaque requête ; authentification de moins de 5 min pour chaque action qui accorde ; fichiers du portail trouvés par nom exact. La recherche d'un code utilisateur d'autorisation d'appareil (candidat écarté pendant le test) est déjà bornée par utilisateur dans le magasin PostgreSQL (cinq essais, puis un toutes les 30 s).
- **C2** : message et durée uniformes pour tout échec, verrouillage du compte, limiteur par source (IPv6 par /64) partagé avec `ostena login` ; pas TOTP rejoué refusé ; WebAuthn (défi lié au navigateur et consommé, origine exacte, `crossOrigin` refusé, RP ID, UP et UV, compteur de clone, clé liée à l'utilisateur) ; OIDC (`iss`, `aud`/`azp`, `nonce` en temps constant, `iat` récent, algorithmes par fournisseur) ; SAML (ID uniques, signature enfant direct de l'élément signé, référence unique, transformations imposées, clé de la configuration, DTD refusée, `InResponseTo` lié au flux, flux initié par le fournisseur refusé en production sans justification, rejeu des assertions mémorisé) ; Kerberos (cache anti-rejeu, TOTP exigé) ; requêtes signées de l'API de connexion à domaines de signature distincts et fraîcheur bornée.
- **C3** : signature vérifiée avant tout champ, algorithme figé dans l'en-tête, jti consommé par l'agent puis par le core sous verrou de ligne et pour le seul groupe d'audience ; liaison du grant à la session du portail et au compte vérifiée par la porte directe RDP et le VNC natif.
- **C4** : enrôlement fermé par défaut, jeton brûlé après trois échecs ; un agent ne peut fermer que ses sessions et ne déposer que leurs enregistrements (`agent_id` dans chaque requête) ; grant d'un autre groupe refusé.
- **C5** : SSH natif à certificat seul, callback appelé après vérification de la signature du client (russh 0.65.1), principal unique, aucune option critique ni extension autre que `permit-pty`, durée ≤ 8 h ; porte directe RDP et RD Gateway liées au grant et à la cible ; VNC natif en VeNCrypt X509Plain seul.
- **C6** : aiguillage strict par `Host` et SNI, API jamais joignable depuis un hôte d'application, préfixe `/.ostena/` réservé ; forme absolue, `CONNECT` et `TRACE` refusés par l'agent ; provenance contrôlée (`Origin` et `Sec-Fetch-Site`), même entre applications du même site ; cookies des applications gardés sur l'agent ; redirections hors des origines supprimées.
- **C7** : plancher complet (y compris IPv4 dans IPv6 mappé, SIIT, NAT64, compatible, Teredo, 6to4, métadonnées IPv4 et IPv6).
- **C8** : rejeu réservé au propriétaire et au rôle `audit`, motif obligatoire pour ce dernier, consultation tracée avant d'être servie, sceau vérifié à la lecture.
- **C9** : `policy` n'approuve jamais sa propre demande ; approbation et fenêtres en authentification fraîche ; cumul tracé.
- **C10** : mode `production` par défaut ; refus vérifiés pour `bind_source = false` et le flux SAML initié par le fournisseur sans justification ; dérogations tolérées journalisées selon les ADR.

**Fuzz** : aucune panique, aucun dépassement de borne ni fuite détectée sur les 23 cibles (45 s chacune, à partir des corpus du dépôt). Exécutions par cible : tsgu_websocket 503 095 ; ws_frame 1 231 515 ; tsgu_packets 569 397 ; tsgu_http 620 751 ; tunnel_mux_decode 462 148 ; tunnel_control_decode 298 382 ; ssh_login 4 885 913 ; rfb_handshake 282 307 ; ssh_precheck 1 524 635 ; rdp_server_x224 791 155 ; rdp_server_credssp 180 683 ; rdp_server_mcs 224 893 ; saml_xml 113 480 ; oidc_jws 2 360 936 ; webauthn_cbor 1 374 572 ; webproxy_headers 279 360 ; webproxy_url 2 272 130 ; webproxy_cookie 681 094 ; frame_decode 3 349 287 ; grant_decode 1 344 584 ; login_messages 224 881 ; web_messages 121 476 ; kerberos_token 212 171.

## 6. Suites

- Rejouer la grille à chaque jalon ; tout nouveau constat critique ou haut non corrigé est décrit au seul mainteneur, jamais dans le dépôt public.
