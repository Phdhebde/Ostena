# ADR-0047 : Ostena fournisseur d'identité pour les applications web

- **Statut** : Accepté : OpenID Connect (ligne 12a) et SAML 2.0 (ligne 12b), code et tests. Les deux écarts à l'[ADR-0009](0009-choix-cryptographiques.md) de la section 7 sont acceptés (décision du responsable du projet, 2026-12-25)
- **Date** : 2026-12-25
- **Révision** : 2026-12-25, ligne 12a : ce que la mise en œuvre a précisé ou changé (section 9) ; ligne 12b : SAML, sans déconnexion unique (section 10)
- **Portée** : jalon M5, lignes 8 (cet ADR), 12a (OIDC) et 12b (SAML) de [plan-m5.md](../plan-m5.md)
- **Complète** : [ADR-0030](0030-applications-web-par-proxy-isole.md) (applications web), [ADR-0004](0004-format-des-grants.md) (grants), [ADR-0021](0021-identites-multi-sources.md) (Ostena client d'un fournisseur), [ADR-0045](0045-supervision-des-sessions-en-direct.md) (coupure)

## Contexte

Le proxy isolé (mode 1) convient à une console d'équipement. Il convient mal à une grosse application moderne, qui écrit son adresse dans ses pages et sait déjà déléguer sa connexion par OpenID Connect ou SAML 2.0. Pour elle, le plus simple et le plus sûr est qu'elle ne connaisse **qu'un** fournisseur d'identité : Ostena.

L'exigence est qu'une application fédérée ne soit accessible **que par Ostena**, avec les mêmes droits, fenêtres horaires, approbations et traces qu'une session SSH. Un fournisseur d'identité ordinaire répond « voici qui est cette personne ». Ostena doit répondre « cette personne a, maintenant, le droit d'entrer ici, sous ce compte ».

## Décision

### 1. Une assertion ne sort que d'un grant

- Une application fédérée est une ressource de l'inventaire, avec ses comptes. Les règles d'accès, fenêtres, approbations et tickets s'y appliquent sans rien de nouveau.
- Quand l'application demande une connexion, le core interroge le point de décision, émet un grant (protocole « Web », même format, même signature), **le consomme lui-même** par l'anti-rejeu persistant, puis fabrique l'assertion. Les trois écritures sont dans une même transaction. Pas de droit, pas de grant ; pas de grant, pas d'assertion.
- L'identité donnée est le **compte applicatif** de la règle (`admin-reseau`), pas le nom de la personne. L'application ne reçoit ni courriel ni nom, sauf attribut déclaré dans l'inventaire. La chaîne d'audit relie le compte à la personne.
- Si plusieurs comptes sont ouverts à la personne pour cette application, une page du portail demande lequel.

### 2. Deux façons d'arriver

- **Depuis le portail** : la tuile ouvre l'adresse de départ de l'application, qui demande une connexion à Ostena.
- **Depuis l'application** : même suite. Une personne sans session passe d'abord par la page de connexion du portail.

Une réponse SAML non demandée (« IdP-initiated ») n'est **pas** émise : elle ne porte pas d'`InResponseTo` et permet de faire entrer quelqu'un sous un autre compte. L'application qui ne sait faire que cela relève du mode 1.

Le cookie du portail est `SameSite=Strict` et ne part pas avec une navigation venue de l'application. Le point d'entrée range donc la demande et redirige vers la page du portail, `/#federation=<identifiant>`, dont les appels partent de sa propre origine. La demande est gardée par le core sous un identifiant à usage unique ; ses paramètres ne sont pas relus du navigateur.

### 3. OpenID Connect (ligne 12a)

| Sujet | Choix |
|---|---|
| Flux | code d'autorisation seul ; ni implicite, ni hybride, ni mot de passe, ni client seul |
| PKCE | `S256` exigé ; `plain` refusé ; exception par application pour un client confidentiel qui ne sait pas faire, journalisée |
| Adresse de retour | égalité stricte avec une adresse déclarée ; aucun joker |
| Code | 256 bits, 60 s, un seul usage, lié au client, à l'adresse de retour, au défi PKCE et à la session de connexion ; un second usage révoque le jeton d'accès émis |
| Client | `client_secret_basic`, `client_secret_post` ou `private_key_jwt` (ES256). Secret tiré par le core, montré une fois, gardé haché. Pas de client public, pas d'enregistrement dynamique |
| Jeton d'identité | `iss`, `sub`, `aud`, `exp` (5 min), `iat`, `auth_time`, `nonce`, `amr`, `sid`, et les attributs déclarés |
| Jeton d'accès | opaque, 5 min, valable pour `/userinfo` seulement |
| Jeton de rafraîchissement | aucun : prolonger, c'est redemander au point de décision |
| Réponse | paramètre `iss` présent (RFC 9207), contre la confusion entre fournisseurs |
| Déconnexion | canal arrière (*Back-Channel Logout*) à la fin de la session Ostena |

Ces choix suivent la RFC 9700 (bonnes pratiques de sécurité d'OAuth 2.0).

### 4. SAML 2.0 (ligne 12b)

| Sujet | Choix |
|---|---|
| Profil | Web Browser SSO demandé par l'application ; demande en Redirect ou POST ; réponse en POST |
| Adresse de retour | celle de l'inventaire. Celle de la demande doit lui être égale, sinon refus |
| Demande signée | vérifiée si l'application a un certificat enregistré ; alors exigée |
| Signature | sur l'assertion **et** sur la réponse, canonicalisation exclusive |
| Assertion | une seule, `Audience` de l'application, `InResponseTo`, `Recipient`, validité de 2 min, `OneTimeUse`, `SessionNotOnOrAfter` à la fin du grant |
| Nom | `NameID` persistant, égal au compte applicatif |
| Déconnexion | aucune dans un premier temps (section 10) |
| Chiffrement de l'assertion | non offert dans un premier temps : la réponse passe en TLS par le navigateur de la personne même qu'elle décrit |

L'analyse des documents reçus réemploie l'analyseur XML strict d'`ostena-authn` (ni DTD, ni entité externe), déjà *fuzzé*. L'écriture se fait par gabarits, avec échappement, jamais à partir d'un document reçu.

### 5. Ce que voit Ostena, et ce qu'il ne voit pas

Une fois la personne entrée, le navigateur parle à l'application **sans passer par Ostena**. Donc :

- la session figure dans l'historique, avec son début, son compte et sa fin prévue, mais **sans enregistrement**. Le portail et l'inventaire l'écrivent ;
- la coupure (ADR-0045) envoie la déconnexion à l'application. Une application qui ne la gère pas garde sa session jusqu'à sa propre échéance : `ostena core federation list` écrit « non prévenue de la fin des sessions » pour celle qui n'a pas d'adresse, et rien ne prétend le contraire ;
- l'observation est refusée (`SUP-E002`).

**Pour une application sensible, la fédération se combine au mode 1 ou au mode 3.** L'agent, qui voit la redirection vers l'adresse d'Ostena, porte lui-même la demande au core par le tunnel et rend la réponse à l'application : l'assertion n'atteint jamais le navigateur, les requêtes sont journalisées, et la coupure ferme le chemin. L'application n'accepte alors que des connexions venues de l'agent, ce qui se règle dans son pare-feu. C'est la **configuration recommandée**, et la seule qui tienne entièrement « accessible que par Ostena » : en accès direct, la page de connexion de l'application reste joignable, même si personne n'y entre sans Ostena.

L'inventaire rappelle à l'administrateur de fermer les comptes locaux de l'application, sauf un compte de secours gardé au coffre. Ostena ne peut pas le vérifier.

### 6. Clés

- Une clé de signature **propre à cet usage** (`core.federation.signing_key`, credential comme les autres clés du core), ECDSA P-256. Elle ne signe ni grant, ni tête d'audit, ni certificat.
- Rotation : la clé suivante est publiée avant d'être utilisée ; l'ancienne reste publiée jusqu'à la fin des jetons qu'elle a signés. En SAML, où l'application garde un certificat à demeure, les deux certificats figurent dans les métadonnées et l'administrateur choisit la date.
- Une paire de nœuds partage la clé par l'enveloppe des clés communes (ADR-0041).
- **Pas de signature post-quantique ici.** ML-DSA est normalisé pour JOSE (RFC 9964), mais une application ne la vérifie pas encore. Une assertion vit de deux à cinq minutes : la forger plus tard ne sert à rien. À revoir quand les applications suivent.

### 7. Deux écarts, acceptés le 2026-12-25

Le responsable du projet a accepté les deux, **application par application** pour le premier. Ils sont inscrits dans l'[ADR-0009](0009-choix-cryptographiques.md).

**a. Signer en RSA pour les applications qui ne savent vérifier que cela.** ECDSA P-256 (`ES256`, `ecdsa-sha256`) reste le défaut. Or `RS256` est l'algorithme par défaut d'OpenID Connect, le seul que certaines applications connaissent, et beaucoup de produits SAML ne vérifient que `rsa-sha256`. Sans RSA, une part des applications ne se fédère pas.

**Retenu** : une seconde clé, RSA-3072, PKCS#1 v1.5 avec SHA-256, par `aws-lc-rs`, admise **application par application**, journalisée à chaque démarrage et écrite dans l'audit. SHA-1 reste refusé.

**b. Un échange TLS classique pour les serveurs des applications.** En OIDC, c'est le **serveur** de l'application qui vient chercher les jetons. L'écouteur du portail n'accepte que des échanges hybrides, que peu de bibliothèques de serveur proposent aujourd'hui. SAML n'a pas ce besoin.

**Retenu** : un écouteur séparé (`core.federation.listen`), désactivé par défaut, qui ne sert que les quatre routes appelées par des serveurs (découverte, clés, jetons, `/userinfo`) : TLS 1.3 seulement, hybride d'abord, P-256 et P-384 en repli, comme pour les annuaires LDAPS. L'écouteur du portail ne change pas.

Sans eux, la fédération se limiterait aux applications qui vérifient `ES256` et dont le serveur propose un groupe hybride.

### 8. Audit et codes

| Événement | Classe | Contenu |
|---|---|---|
| `federation.asserted` | accordant | personne, application, compte, protocole, `jti` du grant, empreinte du client |
| `federation.refused` | au mieux | application, cause (`FED-E…`) |
| `federation.token_issued` | au mieux | application, `jti` |
| `federation.code_replayed` | protecteur | application, `jti` |
| `federation.logout_sent` | au mieux | application, résultat |
| `federation.client_changed` | accordant | application, réglage modifié, jamais le secret |

Les codes sont à la section 9. L'application reçoit l'erreur normalisée de son protocole, sans la cause ; la personne voit le code.

### 9. Mise en œuvre d'OpenID Connect (ligne 12a)

- **Accès direct et droits réduits.** Une règle en lecture seule, ou qui limite la taille des fichiers, ne peut pas être respectée par une application qu'Ostena ne voit pas. L'entrée est refusée (`ACC-E010`) plutôt que d'ignorer la limite. Pour limiter quelqu'un, la règle vise un compte qui a moins de droits dans l'application.
- **Inactivité du portail.** Elle ne ferme pas une session fédérée : la personne travaille dans l'application. La déconnexion, la révocation, le retrait du droit, la désactivation et la fin du grant la ferment, au plus tard 5 s après.
- **Fin de session.** Aucun agent ne la rapporte : le core la constate toutes les 5 s, la clôt, puis prévient l'application, huit fois en une dizaine de minutes si elle ne répond pas.
- **Authentification.** `prompt=login` et `max_age` sont suivis : le portail demande de s'authentifier à nouveau. `prompt=none` reçoit `login_required`, toujours : le choix du compte passe par le portail. `acr` n'est pas émis, faute d'une échelle commune ; `amr` vaut `["mfa"]`, car le portail exige toujours deux facteurs.
- **Sans PKCE** (exception par application), un `nonce` est exigé : il lie le code à sa demande.
- **Bornes** : une demande attend 10 minutes, 4 096 attendent au plus ; 600 requêtes par minute et par adresse pour les routes des serveurs.
- **Écouteur séparé** : quand `listen` est réglé, les routes des serveurs disparaissent de l'écouteur du portail (404).

| Code | Sens |
|---|---|
| `FED-E001` | application inconnue, ou adresse de retour non déclarée |
| `FED-E002` | demande hors du profil |
| `FED-E003` | demande inconnue, expirée ou déjà utilisée |
| `FED-E004` | l'application n'a pas prouvé qui elle est |
| `FED-E005` | code inconnu, expiré, déjà utilisé ou d'une autre demande |
| `FED-E006` | jeton d'accès inconnu ou expiré |
| `FED-E007` | application admise en RSA, sans clé RSA configurée |
| `FED-E008` | trop de demandes en attente |
| `FED-E009` | application ouverte par l'agent : entrée directe refusée (section 11) |

### 10. Mise en œuvre de SAML 2.0 (ligne 12b)

- **Pas de déconnexion unique.** La proposition prévoyait une demande signée portée par le navigateur. Or une coupure est décidée par le core, sans navigateur sous la main : il faudrait attendre que la personne revienne au portail, donc rater justement le cas qui compte. L'offrir ferait croire à une garantie. L'inventaire écrit « non prévenue de la fin des sessions », le guide conseille OpenID Connect quand l'application a le choix, et `SessionNotOnOrAfter` borne la session.
- **Deux signatures**, sur l'assertion puis sur la réponse. Une réponse de refus est signée aussi.
- **La réponse se pose par une page d'Ostena** (`GET /api/v1/federation/requests/{id}/response`), que la session qui a répondu lit une seule fois, dans la minute. Son script, connu par son empreinte, envoie le formulaire ; sans script, un bouton le fait. Sa politique de contenu n'admet comme destination que l'origine de l'adresse déclarée et celle de l'adresse de départ.
- **La demande** : Redirect (DEFLATE, borné à la décompression) ou POST, sans HTTP-Artifact. `ForceAuthn` demande une nouvelle authentification ; `IsPassive` reçoit `NoPassive`, comme `prompt=none`. Le format de nom est persistant ou non précisé ; tout autre reçoit `InvalidNameIDPolicy`. Une application sans certificat de demande reste admise : une demande forgée ne mène qu'à l'adresse déclarée.
- **La signature d'une demande POST** est celle du document, celle d'une demande Redirect porte sur la requête reçue, octet pour octet.
- **Certificats** : SAML transporte les clés dans des certificats X.509. Ostena en fait un par clé de signature, auto-signé, à son premier usage, et le garde en base (`federation_certificate`) pour que l'application retrouve le même après un redémarrage et sur les deux nœuds. Dix ans de validité : l'application épingle la clé, et beaucoup refusent un certificat expiré.
- **Métadonnées** : une adresse pour ECDSA, une pour RSA. Un seul document avec les deux clés laisserait une application prendre la mauvaise. L'`entityID` d'Ostena est le même dans les deux.
- **Une dépendance directe de plus** pour `ostena-authn` : `miniz_oxide`, déjà dans l'arbre par `ostena-rfb`.

### 11. L'assertion portée par l'agent (ligne 12c)

- **Une application, un chemin.** Une application web de l'inventaire, sans compte rejoué, est déclarée avec `--through-agent`. Elle ne s'ouvre plus que par l'agent : une demande arrivée par un navigateur est refusée (`FED-E009`), sinon l'accès direct contournerait l'enregistrement.
- **Pas de second grant.** La session est déjà ouverte par un grant, avec son compte. Le core vérifie qu'elle est ouverte, sur cet agent, ni coupée ni échue, et que la demande vient de l'application de cette session et d'aucune autre. Il écrit `federation.asserted` avec le `jti` de ce grant.
- **Tunnel** : `assertion_request` porte les paramètres reçus, `assertion_answer` l'adresse de retour et, en SAML, le formulaire. Version 9 des messages ([ADR-0008](0008-tunnel-agent-core-et-enrolement.md)), 32 Kio au plus, un débit borné par agent. L'agent n'analyse rien du protocole.
- **L'agent ne porte la réponse qu'à une origine de la session** : le contrôle de périmètre s'applique comme à toute requête.
- **Mode 1** : l'agent suit la redirection HTTP vers Ostena, présente la réponse et rend au navigateur ce que l'application répond ensuite. Le code ou l'assertion n'atteint jamais le poste. Une demande postée par une page ou faite par un script n'est pas suivie : elle irait du navigateur de la personne au portail, qui la refuse.
- **Mode 3** : la demande est arrêtée dans le navigateur isolé, quelle que soit sa forme. L'assertion y passe, mais ne quitte pas le bastion.
- **Nouvelle authentification exigée** : refusée. L'agent n'a pas la personne devant lui, et répondre avec l'ancienne authentification mentirait à l'application.
- **Fin** : la session suit le sort de toute session d'application web. L'application OpenID Connect qui a une adresse de déconnexion est prévenue aussi.
- **Échec** : `WPX-E020`, avec la raison donnée par le core. La session reste ouverte.
- **Limite** : retirer la déclaration ne ferme pas les sessions déjà ouvertes par l'agent.

## Solutions écartées

- **Un fournisseur d'identité du marché à côté d'Ostena** : une machine virtuelle Java ou un second service, une seconde base d'utilisateurs, et une assertion qui ne dépend plus d'un grant.
- **Rendre l'assertion plus riche** (nom, courriel, groupes d'annuaire) pour que l'application décide elle-même : les droits se retrouveraient à deux endroits.
- **Un jeton de rafraîchissement** borné au grant : même durée qu'une nouvelle demande silencieuse, mais un secret de plus chez l'application.

## Conséquences

- Le core gagne des routes publiques. Leurs analyseurs (demande d'autorisation, jetons, `private_key_jwt`, `AuthnRequest`) ont leurs propriétés et leurs cibles de fuzz.
- Pas de dépendance nouvelle dans l'arbre : JOSE, XML et canonicalisation existent dans `ostena-authn`, dont l'émission ne sert aujourd'hui qu'aux tests.
- Tests : applications de test maison en OIDC et en SAML, puis au moins une application libre du marché au laboratoire. Une compatibilité non jouée est écrite « non jouée ».
- **Limites connues** : aucun essai avec une application du marché ; pas d'enregistrement ni de coupure garantie en accès direct ; en SAML, pas de déconnexion unique, pas d'assertion chiffrée, pas de réponse non demandée.

## Références

- OpenID Connect Core 1.0 ; OpenID Connect Back-Channel Logout 1.0
- [RFC 9700](https://www.rfc-editor.org/rfc/rfc9700.html), [RFC 7636](https://www.rfc-editor.org/rfc/rfc7636.html), [RFC 9207](https://www.rfc-editor.org/rfc/rfc9207.html), [RFC 9964](https://www.rfc-editor.org/rfc/rfc9964.html)
- SAML 2.0 : Core, Bindings, Profiles (OASIS)
