# ADR-0030 : Applications web par proxy isolé

- **Statut** : Accepté pour le choix du proxy en M3 (mode 1) et du navigateur isolé en v1 (mode 3), qui amende l'ADR-0013 (décision du mainteneur du projet, 2026-12-07). Le profil TLS des équipements web (section 6), écart à l'ADR-0009, est accepté le même jour sur le modèle des annuaires LDAPS : TLS 1.3 à échange classique et certificats RSA admis, TLS 1.2 en option par application (journalisée, mise en œuvre avec la PR 7), HTTP en clair refusé en production.
- **Date** : 2026-12-07
- **Révision** : 2026-12-07, PR 3b : magasin de cookies, relais des WebSocket, journal `web-jsonl-v1` (« Mise en œuvre des PR 3a et 3b »)
- **Révision** : 2026-12-07, PR 7a : configuration, inventaire, PDP, lancement et relais du core, service sur l'agent (« Mise en œuvre de la PR 7a »)
- **Révision** : 2026-12-08, PR 7b1 : journal par le flux d'enregistrement, chiffré et scellé, lu dans le portail ; bouton du catalogue (« Mise en œuvre de la PR 7b1 »)
- **Révision** : 2026-12-08, PR 7b3 : test de bout en bout contre une console du laboratoire ; lancement vers le premier chemin autorisé (« Mise en œuvre de la PR 7b3 »)
- **Révision** : 2026-12-08, PR 7b2 : authentification de l'agent auprès de l'application (Basic, en-tête, formulaire) avec le secret du compte lu sur l'agent (« Mise en œuvre de la PR 7b2 »)
- **Amendement** : 2026-12-23, connexion par formulaire à champs cachés variables : la page de connexion est lue par l'agent (« Amendement du 2026-12-23 »)
- **Révision** : 2026-12-23, taille maximale par fichier des envois et des téléchargements (`WPX-E018`)
- **Amende** : [ADR-0013](0013-applications-web-et-navigateur-isole.md)

## Contexte

Le jalon M3 doit montrer la console d'un équipement réseau ouverte depuis le portail (plan M3, lot L9 : « applications web par proxy isolé, mode 1 »). L'ADR-0013, resté au statut « Proposé », avait choisi le **navigateur isolé seul** (Chromium sans affichage dans un bac à sable de l'agent, le poste ne recevant que des images) et écarté le **proxy HTTP inverse**, avec une objection juste : par un proxy, *le code de la cible s'exécute dans le navigateur de l'administrateur*. Une console vulnérable ou piégée exécute son JavaScript sur le poste qui détient les accès les plus sensibles, et la réécriture des URL, des cookies et des `Origin` crée une surface de confusion avec le portail.

Le navigateur isolé reste la bonne réponse pour les consoles non fiables, mais il ne tient pas dans M3 :

- **empreinte** : quelques centaines de Mio par session, contre quelques Mio pour l'agent (ADR-0007) ;
- **latence** : capture et encodage de l'écran, sans doute au-delà des 10 ms ajoutées au p99 (l'ADR-0013 le reconnaît) ;
- **chantier** : service d'isolement, espaces de noms et `unsafe` dans `ostena-platform`, client CDP, durcissement d'une seconde unité, suivi des versions de Chromium hors de `cargo deny` ;
- **ergonomie** : copier-coller, sélection de texte, téléchargements, zoom, tout passe par des images.

Un proxy, lui, ajoute peu de mémoire (des tampons bornés), une latence de l'ordre de la milliseconde, et sert la grande majorité des consoles d'équipements (BMC, commutateurs, pare-feu, hyperviseurs, stockage) qui sont des applications HTTPS ordinaires.

Les autres ADR fixent le cadre :

- **tunnel** (ADR-0008) : seul l'agent atteint les cibles ; le core lui parle par des flux multiplexés, avec contre-pression de bout en bout ;
- **portail et passerelle navigateur** (ADR-0020) : l'écouteur web du core reçoit le navigateur, vérifie la session et le grant, puis relaie vers un agent du groupe ; le core est le premier à lire les données hostiles du navigateur ; l'agent revalide tout ;
- **périmètre** (ADR-0005) : toute connexion d'un driver passe par `ostena-scope` (résolution unique, adresse épinglée, plancher) ; « le proxy web devra repasser chaque redirection HTTP par `ostena-scope` » ;
- **authentification jouée par l'agent** (CLAUDE.md, ADR-0019) : l'injection d'identifiants vers l'application (formulaire, Basic, en-tête, NTLM, Kerberos ; plan M3, PR 7) doit se faire là où sont les secrets et Kerberos, sur l'agent, jamais dans le navigateur.

## Décision

### 1. Trois modes, deux livrés dans l'ordre

| Mode | Principe | Jalon |
|---|---|---|
| 1. Proxy isolé | le navigateur de l'administrateur exécute la console, servie sous une origine dédiée et jetable ; le bastion garde les cookies, impose ses en-têtes et filtre chaque connexion | **M3** (cet ADR) |
| 2. (réservé) | proxy avec réécriture des corps (HTML, JavaScript) | non retenu : réécrire du JavaScript est une course perdue d'avance, et casse le flux sans tampon |
| 3. Navigateur isolé | Chromium dans un bac à sable de l'agent, le poste ne reçoit que des images (ADR-0013) | **v1**, pour les consoles non fiables |

Chaque application de l'inventaire déclarera son mode (PR 7). Le mode 3 reste décrit par l'ADR-0013, qui devient sa référence ; il n'est plus « le seul mode » mais celui des applications qu'on ne veut pas laisser s'exécuter sur le poste. Il s'ouvre depuis le 2026-12-25 (jalon M5) ; une application qui l'exige ne s'ouvre jamais autrement.

### 2. Où tourne le proxy

```text
navigateur ──TLS──> écouteur web du core ──tunnel mTLS──> agent ──TLS épinglé──> application
  https://<jeton>.<domaine des applications>   (HTTP/1.1 relayé)   ostena-webproxy   (adresse épinglée)
```

- **Le core** termine TLS pour le domaine des applications (certificat générique `*.<domaine des applications>`), sur l'écouteur `core.web` : le nom présenté (SNI) et l'en-tête `Host` séparent strictement les deux mondes. Une requête dont l'hôte est sous le domaine des applications ne touche jamais la table des routes de l'API ; une requête pour l'origine du portail ne touche jamais le relais des applications. Le core vérifie la session de l'application (section 4) à chaque requête, retire son propre cookie, puis relaie la requête HTTP/1.1, analysée et bornée par hyper comme le reste de l'API, sur un flux du tunnel ouvert vers l'agent de la session. Il ne voit ni les cookies de la cible ni ses secrets.
- **L'agent** fait tourner le moteur `ostena-webproxy` : réécriture, magasin de cookies, connexion à la cible par `ostena-scope`, TLS épinglé ou PKI, journal. C'est le chemin commun des drivers (ADR-0018) : grant vérifié et consommé par l'agent puis par le core, `session_params`, périmètre appliqué localement, la configuration locale servant de plafond (ADR-0008).

Pourquoi pas tout dans le core : le core n'atteint aucune cible, et lui faire tenir le TLS des cibles à travers un relais TCP de l'agent l'obligerait à porter les épinglages, les cookies (donc des jetons de session des consoles) et, avec la PR 7, des secrets et Kerberos, que l'architecture réserve à l'agent. Pourquoi pas un écouteur web sur l'agent : l'agent est dans la zone des cibles, sans exposition aux postes d'administration (ADR-0007, ADR-0020), et le parcours d'authentification du portail est sur le core.

### 3. Origine dédiée par session

- Chaque session d'application reçoit un **jeton aléatoire** de 128 bits au moins (26 caractères en base32 minuscule, tiré par `ostena-crypto`). L'origine publique de l'application est `https://<jeton>.<domaine des applications>`. Si l'application a plusieurs origines autorisées (section 5), la *n*-ième reçoit `https://<jeton>-<n>.<domaine des applications>` : la structure des origines de la cible est conservée, chacune devient une origine distincte et jetable.
- Le **domaine des applications** (`core.web.apps_domain`, PR 7) est propre aux applications et distinct du portail : ni parent ni enfant de l'hôte de `core.web.origin`, ce que la validation de la configuration refusera. Il est recommandé de le prendre sous un autre domaine enregistrable que le portail (par exemple `bastion-apps.example` à côté de `bastion.example`) : le navigateur considère alors les deux comme des sites différents.
- Conséquence : **aucun script de la cible n'atteint les cookies, le stockage local, IndexedDB, les service workers ni la fenêtre du portail**. Le cookie du portail est `__Host-` sur l'origine du portail et `SameSite=Strict` (ADR-0020) ; la politique d'origine du navigateur fait le reste. Deux sessions, même de la même application, ne partagent rien : origines différentes, donc stockages différents, et le jeton d'une session n'est jamais donné à une autre.
- Le jeton n'est pas un secret d'authentification (le cookie de la section 4 l'est) mais il rend l'origine imprévisible : une page tierce ne peut pas viser une session qu'elle ne connaît pas.

### 4. Accès du navigateur à l'origine de la session

Le détail du lancement est fixé par la PR 7 ; ses invariants :

- le portail obtient le grant (`POST /api/v1/access`, protocole 4 « Web » de l'ADR-0004) et un **code de lancement** à usage unique (60 s, 256 bits, lié à la session de connexion et à sa source) pour chaque hôte public ;
- la navigation vers `https://<jeton>.<domaine>/.ostena/launch?code=…` échange le code contre un cookie `__Host-ostena_app` (`Secure`, `HttpOnly`, `SameSite=Strict`, `Path=/`, sans `Domain`), puis la page renvoie vers `/` (vers le premier chemin autorisé de l'application quand elle en a, PR 7b3) par une redirection interne à l'origine (`<meta http-equiv="refresh">`, sans script), pour que le cookie `Strict` soit envoyé ;
- ce cookie ne vaut que pour cet hôte, que pour la durée de la session d'application, et tombe avec la session de connexion du portail (révocation, déconnexion, changement de source) ;
- le préfixe `/.ostena/` est réservé au core sur les hôtes d'application et n'est jamais relayé.

### 5. Le moteur `ostena-webproxy`

Crate protocolaire, `#![forbid(unsafe_code)]`, sans base ni API, testable et *fuzzable* seule. Elle reçoit une description de session (`SessionSpec`) et sert les requêtes que lui passe l'agent.

**Liste d'origines autorisées.** Une application déclare de 1 à 16 origines `https://hôte[:port]`. Seules ces origines sont jointes, et seulement par leurs adresses épinglées. Toute autre destination, qu'elle vienne d'un en-tête `Location`, d'une redirection ou d'une requête du navigateur, est refusée. Les cibles en `http` clair ne sont pas prises en charge dans cette PR : les admettre serait un affaiblissement, à décider avec la configuration de la PR 7 (option refusée en production).

**Anti-SSRF.** Chaque origine est épinglée par `Scope::pin` d'`ostena-scope` à sa première utilisation dans la session : analyse stricte, résolution unique, plancher (boucle locale, lien local, métadonnées des nuages, adresses propres de la passerelle, infrastructure Ostena), politique du groupe. Le résultat est gardé pour toute la durée de la session : **le moteur ne résout jamais deux fois le même nom**, ce qui ferme la porte au DNS rebinding. Une résolution refusée n'est pas gardée, une nouvelle tentative repasse par le contrôle entier.

**Redirections.** Le moteur ne suit **jamais** une redirection. Un `Location` qui vise une origine autorisée est réécrit vers l'origine publique correspondante ; une URL relative est laissée telle quelle ; tout le reste (autre hôte, `127.0.0.1`, schéma autre que `https`, informations d'utilisateur, encodage `%` dans l'autorité, caractères de contrôle ou espaces, `\` qui ferait d'un chemin une autorité pour le navigateur) est refusé par une réponse `502` (`WPX-E004`) : la redirection n'atteint pas le navigateur. `Content-Location` et l'URL de `Refresh` suivent la même traduction, et sont retirés quand elle échoue.

**Requêtes du navigateur.**

- `Host` doit être l'un des hôtes publics de la session, sinon `WPX-E001` ; il est remplacé par l'autorité de l'origine de la cible. Formes absolue et `CONNECT`, ainsi que `TRACE`, sont refusées (`WPX-E011`).
- `Origin` : si présente, elle doit être une origine publique de la session (ou `null`) ; elle est alors traduite vers l'origine de la cible. Une autre origine donne `WPX-E002`. `Referer` est traduit de la même façon, ou retiré.
- *Fetch metadata* : `Sec-Fetch-Site: cross-site` est refusé (`WPX-E002`) ; `same-site` n'est admis que pour une navigation `GET`, ou avec une `Origin` de la session (deux sessions sont des sites voisins sous le domaine des applications).
- En-têtes retirés : ceux de connexion (`Connection` et ceux qu'il nomme, `Keep-Alive`, `Proxy-*`, `TE`, `Trailer`, `Transfer-Encoding`, `Upgrade` hors WebSocket, `Expect`), `Cookie` (remplacé par le magasin), et tout ce qui est propre au bastion ou le décrirait : `X-Ostena-*`, `Forwarded`, `X-Forwarded-*`, `X-Real-IP`, `Via`.
- **Lecture seule** (option de session) : seules `GET`, `HEAD` et `OPTIONS` passent ; toute autre méthode est refusée (`403`, `WPX-E003`) et journalisée ; une WebSocket est refusée aussi, puisqu'elle peut tout envoyer. C'est un garde-fou contre la fausse manœuvre, pas une garantie : une application peut modifier son état par un `GET`.

**Réponses de la cible.**

- **Magasin de cookies côté bastion** : chaque `Set-Cookie` est retiré de la réponse et capturé dans le magasin de la session (en mémoire de l'agent, borné, détruit avec la session). **Aucun cookie de la cible n'atteint le navigateur**, et les cookies que le navigateur enverrait sont retirés : les jetons de session des consoles restent sur l'agent, hors de portée d'un script de la cible comme d'un vol du poste. Limite assumée : une console qui lit en JavaScript un cookie posé par le serveur (motif « XSRF-TOKEN ») ne fonctionne pas en mode 1 ; une liste de noms exposés au navigateur, par application, pourra être proposée en PR 7 comme affaiblissement journalisé.
- En-têtes retirés : ceux de connexion, `Set-Cookie`, `Set-Cookie2`, `Strict-Transport-Security`, `Alt-Svc`, `Clear-Site-Data` (qui effacerait le cookie de session du core), `Public-Key-Pins`, `Expect-CT`, `Report-To`, `Reporting-Endpoints`, `NEL`, `Server`, `X-Powered-By`, et les en-têtes de sécurité que le bastion impose (remplacés).
- `Access-Control-Allow-Origin` est traduit vers l'origine publique, ou retiré.
- La `Content-Security-Policy` de la cible est conservée : elle ne peut que restreindre davantage.

**En-têtes de sécurité imposés** sur chaque réponse, d'erreur comprise :

| En-tête | Valeur |
|---|---|
| `Content-Security-Policy` | `default-src 'self' <autres origines de la session> data: blob: 'unsafe-inline' 'unsafe-eval'; connect-src 'self' <autres origines, en https et wss>; frame-ancestors 'self' <autres origines>; form-action 'self' <autres origines>; base-uri 'self'; object-src 'none'` |
| `Strict-Transport-Security` | `max-age=63072000` (sans `includeSubDomains`) |
| `X-Content-Type-Options` | `nosniff` |
| `Referrer-Policy` | `same-origin` |
| `Cross-Origin-Opener-Policy` | `same-origin` |
| `Cross-Origin-Resource-Policy` | `same-site` |
| `Origin-Agent-Cluster` | `?1` |
| `Permissions-Policy` | tout refusé sauf `clipboard-write=(self)` et `fullscreen=(self)` |
| `Cache-Control` | `no-store` : rien de la console ne reste dans le cache du poste |

La CSP ne cherche pas à empêcher la console d'exécuter son propre code (`'unsafe-inline'`, `'unsafe-eval'` : sans eux, la plupart des consoles cassent) ; elle **enferme** ce code : il ne charge et ne contacte que les origines de sa session, ne peut pas être encadré par une autre page, ni poster un formulaire ailleurs.

**WebSocket** : la poignée de main est relayée avec `Origin` traduite, la réponse `101` de la cible est rendue au navigateur, puis les octets sont copiés dans les deux sens sans être interprétés (aucune trame n'est analysée par le bastion).

**Corps en flux.** Les corps des requêtes et des réponses passent morceau par morceau, sans tampon complet ni réécriture : la mémoire par requête est bornée par les tampons de hyper et la contre-pression remonte du navigateur à la cible (ADR-0020, ADR-0008). Conséquence : une console qui écrit en dur l'URL absolue de sa propre origine dans son HTML ou son JavaScript ne fonctionne pas en mode 1 (le navigateur ne peut pas joindre cette origine, et la CSP l'en empêche) ; elle relève du mode 3.

**Connexions vers la cible** : HTTP/1.1 seul (ALPN `http/1.1`), réserve par origine de quatre connexions inactives au plus, délai d'établissement et d'en-têtes de réponse bornés. Un en-tête `Host` et un SNI au nom de l'origine déclarée, jamais à celui que demande le navigateur.

### 6. TLS vers les équipements : épinglage ou PKI, profil proposé

Sécurité par défaut, comme pour RDP : le certificat d'une application est soit **épinglé**, soit **validé par la PKI du client**. Ignorer les erreurs de certificat n'existe pas.

- **Épinglage** : empreinte SHA-256 de la `SubjectPublicKeyInfo` (DER) du certificat présenté, comparée en temps constant à celle de l'inventaire. La chaîne, les dates et le nom ne sont pas examinés (certificat autosigné d'un contrôleur de serveur, souvent expiré) ; la signature de la poignée de main l'est toujours (preuve de possession de la clé). Épingler la clé plutôt que le certificat laisse l'équipement renouveler son certificat sur la même clé.
- **PKI** : chaîne vers les seules autorités configurées, jamais les racines publiques ni celles du système ; nom de l'origine dans le SAN ; usage `serverAuth` ; dates. Pas de contrôle de révocation (limite connue, comme pour RDP et les annuaires).

Les équipements web ne proposent pas ML-KEM et sont presque toujours certifiés en RSA : le profil du tunnel est inapplicable. **Profil proposé** (`ostena_crypto::tls::webapp`), figé et non négociable par l'équipement : TLS 1.3 seulement, `TLS13_AES_256_GCM_SHA384` seulement, ni reprise ni 0-RTT ; groupes `SecP256r1MLKEM768` en premier, puis P-256 et P-384 ; certificats et signatures RSA de 2 048 à 8 192 bits ou ECDSA P-256 / SHA-256. C'est **le profil des annuaires LDAPS de l'ADR-0009, étendu à un nouvel usage** : un écart que le mainteneur du projet doit accepter (amendement de l'ADR-0009). Il n'est pas étendu davantage : beaucoup de contrôleurs de serveurs et d'équipements plus anciens ne parlent que TLS 1.2, voire n'offrent qu'AES-128 ; ils sont **refusés** par ce profil. Admettre TLS 1.2 (avec *extended master secret*, suites ECDHE AES-256-GCM, comme pour RDP et les annuaires) par application serait un écart de plus, à décider, puis une option journalisée à chaque démarrage.

### 7. Journal `web-jsonl-v1`

Le moteur émet un événement par requête relayée ou refusée, **sans aucun corps ni valeur d'en-tête** : une ligne JSON par événement, format décrit dans [docs/formats/web-jsonl-v1.md](../formats/web-jsonl-v1.md). Champs : version, horodatage, session, origine de la cible, méthode, chemin sans la requête ni le fragment (ils portent souvent des jetons), statut, octets reçus et envoyés, durée, et pour un refus son code `WPX-E…` (avec le code `SCP-E…` du périmètre). Les WebSocket ont un événement d'ouverture et un de fermeture avec leurs volumes. Le journal part vers le core par le flux d'enregistrement de la session (ADR-0008, ADR-0016), avec une ligne de fin (PR 7b1).

### 8. Codes

| Code | Refus |
|---|---|
| `WPX-E001` | hôte public inconnu de la session |
| `WPX-E002` | requête d'une origine hors de la session (`Origin`, *fetch metadata*) |
| `WPX-E003` | méthode refusée par la lecture seule |
| `WPX-E004` | redirection ou URL de réponse hors des origines autorisées |
| `WPX-E005` | destination refusée par le contrôle de périmètre (le code `SCP-E…` est joint) |
| `WPX-E006` | connexion à l'application impossible ou hors délai |
| `WPX-E007` | certificat de l'application refusé (épinglage, PKI ou profil TLS) |
| `WPX-E008` | réponse de l'application invalide ou hors délai |
| `WPX-E009` | WebSocket refusée (lecture seule, poignée de main invalide) |
| `WPX-E010` | description de session invalide |
| `WPX-E011` | requête mal formée (forme absolue, `CONNECT`, `TRACE`) |
| `WPX-E012` | chemin hors des chemins autorisés de l'application (PR 7a) |
| `WPX-E013` | envoi de fichier refusé : pas de fonction `upload` (PR 7a) |
| `WPX-E014` | téléchargement refusé : pas de fonction `download` (PR 7a) |
| `WPX-E015` | connexion par formulaire à l'application refusée : réponse ni `2xx` ni `3xx` au `POST` (PR 7b2, `502`) ; avec la lecture de la page, aussi une réponse qui redemande le mot de passe |
| `WPX-E016` | page de connexion inutilisable (formulaire absent, ambigu, envoyé ailleurs, hors bornes) : mot de passe non envoyé (amendement du 2026-12-23, `502`) |
| `WPX-E017` | connexion automatique suspendue après un refus récent du compte : mot de passe non envoyé (amendement du 2026-12-23, `502`) |
| `WPX-E018` | fichier au-delà de la taille maximale du droit, ou dont la taille ne peut pas être mesurée sous une limite (`413` ; le corps dit pourquoi) |
| `WPX-E019` | fichier du navigateur isolé coupé avant sa fin (ADR-0013, ligne 13c) |
| `WPX-E020` | application qui fait confiance à Ostena : preuve d'identité refusée ou non portée ([ADR-0047](0047-ostena-fournisseur-d-identite.md), section 11, `502`) |

### 9. Découpage

1. **PR 3a** : cet ADR, le profil TLS proposé dans `ostena-crypto`, la crate `ostena-webproxy` (origines, réécriture des en-têtes et des redirections, anti-SSRF, lecture seule, connexions épinglées), ses tests et ses cibles de fuzz.
2. **PR 3b** : magasin de cookies, relais des WebSocket, journal `web-jsonl-v1` et son format.
3. **PR 7** : inventaire, PDP, configuration (`core.web.apps_domain`, applications, mode), lancement depuis le portail, relais du core et de l'agent, authentification vers l'application, consoles du laboratoire.

### Mise en œuvre des PR 3a et 3b

- **Magasin de cookies** (`ostena_webproxy::cookie`) : analyse de `Set-Cookie` selon la RFC 6265 (§ 5.2, dates du § 5.1.1), nom et valeur de 4 Kio au plus, préfixes `__Host-` et `__Secure-` respectés ; `Max-Age` l'emporte sur `Expires`, une échéance passée retire le cookie. Correspondance par domaine et par chemin (§ 5.1.3 et 5.1.4) ; sans liste des suffixes publics, un attribut `Domain` doit contenir un point et couvrir l'hôte, et un hôte donné par son adresse IP ne prend que ses propres cookies. Bornes par session : 256 cookies et 128 Kio, les plus anciens cédant la place. `HttpOnly` et `SameSite` n'ont pas de sens côté bastion ; toute application est en HTTPS, `Secure` est donc toujours satisfait.
- **WebSocket** : seule la mise à niveau `websocket` (`GET`, `Connection: Upgrade`, `Sec-WebSocket-Key`) est relayée ; toute autre (`h2c`…) est refusée (`WPX-E009`). Les cookies de la réponse `101` vont au magasin. Les octets sont copiés par `copy_bidirectional` sur les connexions mises à niveau, et comptés même si la copie s'interrompt.
- **Journal** : trait `Journal` fourni par l'agent (PR 7) ; `MemoryJournal`, borné à 10 000 lignes, sert aux tests. Les refus sont aussi journalisés par `tracing` (`web.request_denied`, avec la cause en français, sans valeur d'en-tête).
- **Cibles de fuzz** : `webproxy_url` (URL et origines, dans les deux sens), `webproxy_headers` (réécriture des en-têtes), `webproxy_cookie` (`Set-Cookie`, dates, magasin) ; leurs corpus sont rejoués sur la chaîne stable.

### Mise en œuvre de la PR 7a

La PR 7 est scindée : **7a** (configuration, inventaire, PDP, lancement et relais) et **7b** (journal `web-jsonl-v1` par le flux d'enregistrement et sa lecture dans le portail, lancement depuis le catalogue du portail, authentification vers l'application, tests de bout en bout Playwright).

**Configuration.**

- `core.web.apps_domain` : domaine des applications, ni égal, ni parent, ni enfant de l'hôte de `core.web.origin` (`CFG-V019`). Sans lui, aucune application web ne s'ouvre (`GTW-E007`). Le port public des applications est celui de `core.web.origin` (443 par défaut). Le certificat du serveur doit porter `*.<domaine des applications>` : `ostena ca server sign` accepte désormais un nom générique, dans le seul label de gauche d'un nom d'au moins deux labels.
- `[agent.web]` : active le service des applications sur l'agent ; `ca_bundle` (chemin absolu, `CFG-V008`) donne les autorités de la PKI du client pour les applications sans empreinte. Une application sans empreinte sur un agent sans `ca_bundle` est refusée à l'ouverture : la confiance n'est jamais vide.
- **TLS 1.2 par application** : drapeau `tls12` de l'application dans l'inventaire, sans code de configuration (comme l'option par source des annuaires) ; l'agent le journalise à chaque session (`web.tls12_admitted`, avertissement). Profil : TLS 1.3 comme à la section 6, ou TLS 1.2 avec ECDHE ECDSA ou RSA, AES-256-GCM / SHA-384 et *extended master secret* exigé ; les suites plus faibles restent refusées.
- **HTTP en clair** : non pris en charge, en production comme en développement ; une origine `http://` est refusée par l'inventaire.

**Inventaire** (migration 21). Une ressource peut porter des réglages d'application web : de 1 à 16 origines `https://hôte[:port]` (la première est le point d'entrée ; la cible SSH ou RDP éventuelle de la ressource n'est pas utilisée), une empreinte SPKI par origine ou aucune (PKI), le mode (`proxy`, ou `isolated`, sans compte rejoué ; `INV-E008` si l'agent ne le connaît pas, ADR-0013), `tls12`, et des **préfixes de chemins autorisés** (32 au plus ; aucun : tous les chemins). Une ressource sans réglages web demandée en web est refusée (`INV-E007`). `ostena core resource add` prend `--web-origin` (répété), `--web-spki-sha256`, `--web-path`, `--web-tls12` et `--web-mode` ; l'API d'administration du portail prend l'objet `web` (`ResourceWeb`).

**Droits et PDP.** Les fonctions d'une application web sont `upload`, `download` et `write` (nouvelle fonction, bit 10 des droits du grant, `WEB_WRITE`, ADR-0004) ; le presse-papiers n'a pas de sens pour une application servie au navigateur du poste : accordé par une règle, il est retiré du grant. Il ne vaut qu'en mode `isolated` ([ADR-0013](0013-applications-web-et-navigateur-isole.md), amendement de la ligne 13c). Sans `write`, la session est en lecture seule (section 5) ; sans `upload`, un corps `multipart/form-data` ou `application/octet-stream` est refusé (`WPX-E013`) ; sans `download`, une réponse `Content-Disposition: attachment` est refusée (`WPX-E014`). Ces deux derniers contrôles sont des garde-fous sur la forme des échanges, pas une garantie : une application peut transférer un fichier autrement. Les chemins autorisés sont une propriété de l'application (inventaire), pas du droit : ils bornent ce que l'application expose, pour tous ses utilisateurs ; un chemin qui contient un point-segment (y compris suivi de paramètres de segment, `..;x`, que certains serveurs lisent comme `..`), `//`, `\` ou leurs encodages `%` est refusé (`WPX-E012`). Une demande web demande toutes les fonctions web ; le grant porte celles que la règle accorde.

**Ouverture** (`POST /api/v1/access`, protocole `web`). Le core émet le grant, tire l'étiquette de l'origine publique (26 caractères base32, 130 bits, gardée dans la ligne du grant), puis **présente lui-même le grant** à l'agent sur un flux navigateur, la *ligne de vie* de la session : l'agent ouvre la session par le chemin commun (grant vérifié et consommé, `session_params` portant les origines, les empreintes, `tls12`, les chemins, l'étiquette et le domaine), et la session vit autant que ce flux. La réponse porte `launch`, l'URL de lancement de l'hôte d'entrée.

**Lancement et relais sur le core.** Sur l'écouteur `core.web`, le SNI et `Host` décident : un hôte sous le domaine des applications ne touche jamais l'API, l'origine du portail jamais le relais, un mélange des deux est refusé (`421`, `APP-E005`). Codes de lancement : 256 bits, 60 s, usage unique, un par hôte, gardés par leur empreinte SHA-256 ; le lancement de l'hôte *n* pose son cookie puis enchaîne, par `<meta http-equiv="refresh">`, vers le lancement de l'hôte *n + 1* avec un nouveau code, le dernier renvoyant vers `/` de l'hôte d'entrée (vers son premier chemin autorisé depuis la PR 7b3). Le cookie `__Host-ostena_app` (256 bits, empreinte gardée) ne vaut que pour son hôte ; avec `core.web.bind_source`, code et cookie ne valent que depuis la source de la session de connexion. Chaque requête admise est relayée, sans aucun en-tête `Cookie`, sur un nouveau flux `Transfer` du tunnel portant l'identifiant de la session : l'agent y sert HTTP/1.1 avec le moteur. Les réponses propres au core sur un hôte d'application portent une CSP `default-src 'none'`, `no-store`, `no-referrer`.

**Fin.** La session d'application se termine avec sa session de connexion (déconnexion, révocation, inactivité), à sa durée maximale, quand l'agent ferme la ligne de vie (inactivité, quotas, arrêt) ou à l'arrêt du core ; ses cookies n'ouvrent alors plus rien. Sur l'agent, la session est dans le gestionnaire commun (quotas par utilisateur et par cible, délai d'inactivité, durée maximale) ; chaque requête marque l'activité.

**Agent.** Le moteur épingle chaque origine par la politique effective du groupe (plafond local et politique poussée par le core), comme les autres drivers : `ostena-webproxy` prend pour cela un trait `Pinning`, que `Scope` et la passerelle de l'agent implémentent. Le service est dans la fonctionnalité `web` du binaire (avec `ssh`), active dans un binaire de release, absente des références d'empreinte.

**Audit.** `web_app.launched` (champ `web_host`) à chaque hôte lancé ; l'ouverture et la fin suivent `access.web_granted`, `gateway.opened` et `gateway.closed` (la ligne de vie est une session de passerelle) ; l'ajout d'une ressource porte `web_origins`, `web_mode`, `web_trust`, `web_paths`, `web_tls12`.

**Codes** ajoutés : `APP-E001` (pas de session valide pour cet hôte : cookie absent, inconnu, session terminée ou autre source, `401`), `APP-E002` (code de lancement absent, inconnu, utilisé ou expiré, `403`), `APP-E003` (chemin réservé du core, `404`), `APP-E004` (agent de la session injoignable, `502`), `APP-E005` (hôte et nom présenté de deux mondes différents, `421`), `GTW-E007` (domaine des applications non configuré), `INV-E007`, `INV-E008`, `WPX-E012` à `WPX-E014`.

`APP-E007` (`502`, ajouté le 2026-12-27) : l'agent a fermé la session avant d'avoir répondu à une seule requête (application refusée, limite atteinte, coffre fermé). L'URL de lancement est rendue avant que l'agent ait accepté la session ; le core retient donc 5 minutes le nom d'une session ainsi refusée, pour ne pas répondre à tort `APP-E002`. La cause reste dans l'audit et le journal de l'agent. Une navigation refusée, quel que soit son code, reçoit une page avec un lien vers le portail ; un script reçoit le code en texte.

**Reste pour la PR 7b** : journal par le flux d'enregistrement et liste des requêtes d'une session dans le portail, bouton du catalogue (PR 7b1, plus bas), authentification vers l'application (formulaire, Basic, en-tête ; NTLM et Kerberos à évaluer), tests Playwright avec une application locale.

### Mise en œuvre de la PR 7b1

**Journal par le flux d'enregistrement.** L'agent ouvre le flux d'enregistrement de la session (classe `Recording`, ADR-0016) **avant** de servir la première requête, puis y écrit une ligne `web-jsonl-v1` par événement. `Journal::record` ne doit pas bloquer (une ligne `request` est écrite quand son corps se termine) : les lignes passent par une file non bornée dont les octets sont comptés. Le journal échoue fermé, comme les transcripts : flux refusé ou perdu (sans grâce : les flux du navigateur passent par la même connexion du tunnel), core qui n'acquitte plus, ou plus de 1 Mio en attente (`recording::BUFFER`), et la session est coupée (`web.journal_lost`, journal de l'agent).

**Ligne de fin.** À la fin de la session, l'agent attend que ses connexions se ferment (deux secondes au plus : leurs dernières requêtes sont journalisées quand leurs corps tombent), puis écrit une ligne `{"kind":"end","reason":…}` et finit le flux. Le format gagne ce type (`docs/formats/web-jsonl-v1.md`) : sans lui, un journal coupé entre deux lignes passerait pour complet. Un journal sans ligne de fin est scellé incomplet (`REC-E005`) ; rien ne peut suivre la fin.

**Core.** Un flux d'enregistrement d'une session `web` de l'agent est accepté (migration 27 : format `web-jsonl` de `session_transcript`) et lu par un lecteur strict, sans dépendance (`ostena_recorder::web`) : lignes UTF-8 de 16 Kio au plus, objets JSON plats (chaînes et entiers non signés), champs du format typés, session de chaque ligne égale à celle du flux, refus avec son code, 256 Mio au plus. Les lignes sont écrites telles que reçues dans `<session>.jsonl`, par l'écrivain chiffrant de l'ADR-0035 (contenu 3), et scellées sur le chiffré : `transcript.sealed` avec `format = "web-jsonl"`, `events` = lignes, `output_bytes` = octets rendus au navigateur, `reason` = celle de la ligne de fin. La purge (ADR-0033) et `ostena audit verify --transcripts` (fichiers `.jsonl` ; une session web sans journal scellé est une erreur `AUD-E019` une fois qu'elle a dû finir) les traitent comme les autres enregistrements. Cible de fuzz `recorder_web`.

**Portail.** La page des sessions ouvre le journal d'une session web scellée (bouton « Journal », route de rejeu existante, `application/jsonl`, consultation tracée par `recording.viewed`) : une ligne par requête (heure, type, méthode, origine, chemin, statut, octets, durée, code), affichage borné à 5 000 requêtes, fin de session ou mention d'un journal incomplet. Le catalogue gagne un bouton « Application web » : le grant porte l'URL de lancement, ouverte dans un nouvel onglet sans `opener` ni `Referer`, avec un lien de secours si le navigateur a bloqué l'onglet.

**Reste pour la PR 7b2 et suivantes** : authentification vers l'application (formulaire, Basic, en-tête ; NTLM et Kerberos à évaluer), tests Playwright contre une console du laboratoire.

### Mise en œuvre de la PR 7b2

**Ce que l'inventaire décide.** Une application web déclare comment l'agent s'y authentifie (`web.auth`, migration 28 : colonnes `web_auth` et `web_auth_params`, contrainte sur le nombre de paramètres par type) : `none` (défaut), `basic`, `header` (nom de l'en-tête, préfixe) ou `form` (chemin du formulaire, champ du compte, champ du mot de passe). Le core vérifie les noms (un en-tête que le proxy gère est refusé : `Host`, `Cookie`, `Origin`, en-têtes de connexion, `X-Forwarded-*`, `X-Ostena-*`, `Sec-*`, `Proxy-*`…) et transmet le réglage à l'agent dans les paramètres de la session, avec le compte de l'accès. Jamais le secret : le grant porte l'autorisation, l'agent lit le secret du compte dans `[agent.web] accounts_dir`, protégé comme ceux de `[agent.rdp]` et `[agent.vnc]` (DPAPI, identifiant systemd chiffré ; `secret_storage = "plain"` refusé en production, `CFG-P028`). Sans secret, la session est refusée à l'ouverture.

**Ce que joue le moteur.** `Basic` (RFC 7617) et `header` sont posés sur chaque requête relayée, après la réécriture ; l'en-tête de même nom envoyé par le navigateur est retiré, la valeur construite par requête et marquée sensible (jamais journalisée par hyper). Pour `Basic`, `WWW-Authenticate` est retiré des réponses : le navigateur ne doit pas demander à l'utilisateur un secret qu'il n'a pas à connaître. Le formulaire est joué une fois, à l'ouverture de la session et avant la première requête du navigateur : `GET` de la page (ses cookies, souvent un cookie de pré-session, vont au magasin de l'agent), puis `POST` en `application/x-www-form-urlencoded` sur l'origine d'entrée ; les cookies de la réponse restent dans le magasin, le navigateur n'en voit aucun. Les deux requêtes sont des lignes `login` du journal (sans corps). Une réponse ni `2xx` ni `3xx` au `POST` est `WPX-E015` : la session reste ouverte sur la page de connexion de l'application (`web.login_failed`). Le corps du formulaire est dans un tampon effacé à sa libération ; le secret dans un `SecretString`, effacé à la fin de la session.

**Limites.** Un formulaire qui exige un jeton lu dans la page (champ caché anti-CSRF) n'était pas pris en charge par cette PR (il l'est depuis l'amendement du 2026-12-23) ; le secret part en clair dans le TLS épinglé ou validé de la section 6, comme un mot de passe saisi par l'utilisateur, sans primitive cryptographique nouvelle. NTLM et Kerberos vers les applications ne sont pas faits : ils demandent les primitives de `ostena-rdp` (NTLM) ou un client Kerberos sur l'agent Debian ; à décider.

**Reste** : tests Playwright contre une console du laboratoire ; NTLM et Kerberos vers les applications.

### Mise en œuvre de la PR 7b3

**Bout en bout.** `tests/portal/e2e.sh` lance, dans l'espace de noms réseau de la cible SSH, une console web de laboratoire (`tests/portal/console.py`, outil de test seulement : HTTPS TLS 1.3, clé épinglée dans l'inventaire, authentification HTTP Basic), inscrite avec `--web-auth basic` ; l'agent de test lit le secret du compte dans `[agent.web] accounts_dir`. `portal/e2e/tests/web.spec.ts` ouvre l'application depuis le catalogue : nouvel onglet sans `opener` ni `Referer`, origine jetable de la session, console affichée sans que le navigateur envoie ni reçoive d'en-tête `Authorization`, formulaire refusé en lecture seule (`WPX-E003`), chemin hors liste refusé (`WPX-E012`), puis déconnexion du portail, qui ferme la session d'application. Le script exige ensuite un journal `.jsonl` scellé et chiffré, la requête reçue par la console, et l'absence du secret dans les journaux du core, de l'agent et les enregistrements. Le domaine des applications du test, `apps-e2e.test`, est résolu vers `127.0.0.1` par Chromium seul (`--host-resolver-rules`) : le test est sauté dans Firefox, qui n'a pas de règle équivalente pour un nom tiré à chaque session.

**Lancement vers le premier chemin autorisé.** Le test a montré qu'une application bornée à des chemins (`--web-path /ui`) ne s'ouvrait pas : le lancement menait à `/`, refusé (`WPX-E012`). Il mène désormais au premier chemin autorisé de l'application, pris tel quel s'il ne contient que des caractères de chemin simples (`[A-Za-z0-9/._~-]`), sinon à `/`.

**Reste** : NTLM et Kerberos vers les applications.

### Amendement du 2026-12-23 : formulaire dont les champs cachés changent

**Contexte.** Beaucoup de consoles ajoutent à leur formulaire de connexion un champ caché anti-CSRF. Celui d'OPNsense a un nom **et** une valeur tirés au hasard pour chaque session, écrits dans la page par le serveur (sources publiques : `csrf.inc`, `authgui.inc`) ; aucun script n'y participe, mais un formulaire posté sans ce champ, ou sans le bouton `login=1`, est refusé. Le formulaire fixe de la PR 7b2 ne peut pas le remplir : l'utilisateur devait connaître le mot de passe de l'équipement, ce que l'exigence NF-03 interdit.

**Décision.** Une option du type `form`, `hidden_fields` (`--web-form-hidden-fields`, **désactivée par défaut**), fait lire la page de connexion par l'agent. À l'ouverture de la session, avant toute requête du navigateur :

1. `GET` du chemin configuré : statut `200`, `text/html`, 256 Kio au plus, sans compression ;
2. recherche du seul formulaire qui porte les deux champs configurés, et relevé de ses champs cachés et de son bouton d'envoi par défaut (le premier) ;
3. `POST` de ces champs, du compte et du mot de passe, au **même chemin** de l'origine d'entrée épinglée ;
4. lecture de la réponse, puis de quatre redirections internes au plus, en `GET` et sans secret : si une page redemande le mot de passe, la connexion est refusée. Beaucoup d'applications, OPNsense comprise, répondent `200` à un mauvais mot de passe.

Les cookies restent dans le magasin de l'agent ; ni la page, ni le jeton, ni le mot de passe n'atteignent le navigateur.

Le navigateur arrive pendant que l'agent joue ces requêtes. La session est donc enregistrée avant, et ses requêtes attendent la fin de la connexion, réussie ou non. Avant cet amendement, pour le formulaire fixe aussi, une application lente à répondre laissait le navigateur devant une erreur (`web.stream_refused`), défaut trouvé par le laboratoire avec OPNsense.

**La page est une donnée hostile**, puisque l'équipement peut être compromis. Ce qui protège le mot de passe est d'abord la destination, que la page ne choisit jamais : origine épinglée et chemin de l'inventaire. Le lecteur refuse ensuite plutôt que de deviner (`WPX-E016`, mot de passe non envoyé) : `action` vers une autre origine, un autre chemin ou une autre requête, `base` qui la déplacerait, `formaction`, `formmethod` ou `formenctype`, méthode autre que `POST`, encodage autre que `application/x-www-form-urlencoded`, deux formulaires candidats, formulaires imbriqués ou non terminés, champ rattaché par l'attribut `form`, champ configuré en double, désactivé ou d'un autre type, référence de caractère inconnue. Une redirection vers une autre origine après l'envoi est `WPX-E004` ; `307` et `308`, qui renverraient le mot de passe, sont refusés.

**Lecteur** (`ostena_webproxy::form`) : écrit à la main, sans nouvelle dépendance. Un analyseur HTML complet (arbre, corrections d'erreurs, tables d'entités) n'apporterait rien à la sûreté, qui ne repose pas sur une lecture identique à celle d'un navigateur, et pèserait plus que le reste de la crate. Il lit les balises en une passe, sans construire d'arbre ni exécuter de script, saute commentaires, `script`, `style`, `textarea`, `noscript` et `template`, et a des bornes : 64 attributs par balise, 16 niveaux de `template`, 32 champs cachés, noms de 256 octets, valeurs de 16 Kio, 64 Kio en tout. Propriétés `proptest`, cible de fuzz `webproxy_form`.

**Échec : une seule tentative.** Le mot de passe part au plus une fois par session, et n'est jamais rejoué. Avec cette option, un échec ferme la session au navigateur : toute requête reçoit une page du bastion, en français, qui dit la cause et le code, et rien n'est relayé. Laisser voir la page de connexion de l'équipement inviterait l'utilisateur à y saisir un mot de passe qu'il n'a pas à connaître. Si le mot de passe était parti, l'agent ne rejoue pas ce compte sur cette origine pendant **cinq minutes** (`WPX-E017`, `web.login_suspended`) : des ouvertures répétées ne doivent pas verrouiller un compte partagé. Cette retenue est en mémoire (256 comptes) ; un redémarrage de l'agent la lève.

**Session expirée côté application.** Règle : jamais de reconnexion automatique en cours de session. L'application montre alors sa page de connexion ; l'utilisateur ferme l'onglet et rouvre l'application depuis le portail, ce qui crée une session d'accès, avec son droit revérifié, son journal et sa connexion. Rejouer le mot de passe à chaque page de connexion vue donnerait à un équipement hostile le moyen de le redemander à volonté.

**Stockage et compatibilité.** Aucune migration : le chemin stocké dans `web_auth_params` est précédé de `hidden-fields:` (un chemin commence par `/`, sans confusion possible). Un agent plus ancien ne connaît pas le champ `hidden_fields` et refuse la session. L'option n'affaiblit rien : pas de refus supplémentaire en production ; le secret reste soumis à `CFG-P028`.

**Traces.** La chaîne d'audit dit `web_auth = "form_hidden_fields"` à l'ajout de la ressource. Le journal scellé de la session a une ligne `login` par requête jouée (page, formulaire, pages suivantes), avec le code en cas de refus, y compris désormais pour le formulaire fixe ; jamais le contenu de la page ni du formulaire.

**Limites.** La page et la destination du formulaire ont le même chemin : un formulaire posté ailleurs est refusé. Les champs visibles autres que le compte et le mot de passe (domaine, langue, « se souvenir de moi ») ne sont pas envoyés. Un formulaire construit ou transformé par un script, un second facteur ou un captcha ne sont pas pris en charge. Une application qui refuserait un compte sans redemander le mot de passe serait vue comme connectée ; l'utilisateur verrait alors sa page.

### Taille maximale par fichier (2026-12-23)

Quand le grant porte une limite (ADR-0004), le moteur la tient sur l'agent.

**Envois.** Tout corps de requête compte, quel que soit son type déclaré, et compte **en entier** : pour un formulaire `multipart`, la somme des fichiers et de leur enveloppe. C'est plus strict que « par fichier » : un fichier d'exactement la limite, envoyé par formulaire, est refusé. Une taille annoncée trop grande est refusée avant tout octet ; sans `Content-Length`, l'envoi est coupé avant l'octet qui dépasserait, et l'application voit une requête inachevée. Un corps compressé (`Content-Encoding`) et un morceau (`Content-Range`) d'un fichier plus grand sont refusés.

**Téléchargements.** Compte une réponse `Content-Disposition: attachment`, ou sans type, ou d'un type que le navigateur enregistre plutôt que d'afficher (`application/octet-stream`, archives, PDF…). Les pièces d'une page (HTML, scripts, styles, JSON, images, polices, son, vidéo) ne comptent pas. L'agent demande à l'application de ne pas compresser (`Accept-Encoding: identity`) et refuse un fichier compressé, plusieurs parties (`multipart/byteranges`) et un morceau qui dépasse la limite. Sans taille annoncée, la réponse est coupée : le navigateur signale un téléchargement échoué, sans message.

**Réponse lisible.** Le corps d'un envoi refusé d'emblée est encore lu, et jeté, pendant 10 s et 64 Mio au plus : fermé tout de suite, le flux donnerait à l'émetteur une connexion rompue au lieu de la raison du refus. Rien n'en part vers l'application.

**Trace.** `web.request_denied` et une ligne `denied` avec `WPX-E018` dans le journal `web-jsonl-v1` de la session.

**Ce que la limite ne voit pas** : un fichier que l'application découpe elle-même en plusieurs requêtes ordinaires, envoie par WebSocket, ou affiche comme une page. Comme `upload` et `download`, c'est un garde-fou, pas une frontière. Aucune empreinte des fichiers web n'est calculée.

## Conséquences

- **Ce que le proxy ne protège pas, et que le mode 3 protégera** : le code de la console s'exécute sur le poste d'administration. Une console piégée peut exploiter une faille du navigateur lui-même, afficher une fausse page, ou naviguer en premier plan vers un site externe en y emportant ce qu'elle affiche (la CSP ne régit pas la navigation). Les mesures de la section 5 bornent le reste : elle ne lit ni les cookies ni le stockage du portail ni d'une autre session, ne voit pas ses propres cookies de session, ne charge ni ne contacte rien hors de sa session, ne joint par le bastion que ses origines déclarées, et ne laisse rien en cache.
- La recommandation d'exploitation est donc de réserver le mode 1 aux consoles d'équipements maîtrisés et tenus à jour, et de prévoir le mode 3 pour les autres dès la v1.
- **Empreinte** : par session, un magasin de cookies borné et au plus quatre connexions inactives par origine ; par requête, les tampons de hyper. Aucune mémoire proportionnelle à la taille des corps.
- **Latence** : une analyse HTTP sur le core et une sur l'agent, plus le tunnel ; l'objectif de 10 ms au p99 côté navigateur s'applique, mesuré par les bancs de la PR 11.
- **Compatibilité** : sans réécriture des corps, les consoles qui écrivent leur origine absolue dans leurs pages, ou qui lisent leurs cookies en JavaScript, ne fonctionnent pas en mode 1. Les équipements limités à TLS 1.2 sont joignables par l'option `tls12` de l'application (PR 7a).
- **Certificat générique** : le core porte un certificat `*.<domaine des applications>`, de la racine Ostena ou de la PKI du client ; sa clé ouvre toutes les origines d'application, elle est protégée comme celle du portail.
- **Vérification** : tests unitaires et propriétés (`proptest`) sur la traduction des URL, des origines et des en-têtes ; tests d'intégration avec un serveur hyper local en TLS (cookies jamais rendus au navigateur, redirection vers `127.0.0.1` refusée, origine hors liste refusée, nom résolu vers une adresse du plancher refusé, résolution unique, épinglage SPKI, lecture seule, WebSocket relayée) ; cibles de fuzz sur les analyseurs maison (URL et origines, `Set-Cookie`).
