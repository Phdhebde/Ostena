# Grille du test d'intrusion interne du jalon M3

- **Lot** : L16 (ligne 13 du [plan M3](../plan-m3.md)).
- **Statut** : grille écrite avant le déroulé, figée au 2026-12-22. Les constats et leur état sont dans le [rapport](rapport-test-intrusion-m3.md).
- **Nature** : test interne en boîte blanche, sur le code de la branche `dev` (toutes les PR des vagues 1 et 2 de M3 fusionnées), par lecture de code ciblée, tests d'attaque automatisés (tests d'intégration Rust qui démarrent les écoutes) et campagne courte de fuzz des analyseurs exposés.
- **Hors périmètre** : la configuration réelle d'un site (pare-feu, annuaire, IGC du client), le poste de l'administrateur, le système hôte, les attaques physiques, le déni de service volumétrique, les bibliothèques tierces au-delà de leur usage par Ostena (leur suivi relève de `cargo deny` et de la veille).

## 1. Méthode

Pour chaque cible : la menace, l'attaquant supposé, les cas de test et le moyen de preuve. Un cas est **conforme** si le refus attendu est observé (test existant ou nouveau, lecture de code argumentée) ; sinon il produit un **constat** numéroté `PT-M3-nn`, avec une preuve reproductible, une gravité et un correctif.

Attaquants supposés :

| Code | Attaquant |
|---|---|
| A1 | anonyme sur le réseau du portail ou des écoutes natives de l'agent |
| A2 | utilisateur authentifié du portail, sans rôle d'administration |
| A3 | titulaire d'un rôle (`admin`, `policy`, `audit`) qui cherche à sortir de son rôle |
| A4 | application web ou cible administrée malveillante (contenu servi par le proxy, serveur RDP, VNC ou SSH hostile) |
| A5 | agent compromis d'un groupe de passerelles, face au core |
| A6 | lecteur du dépôt d'enregistrements ou d'une sauvegarde de la base |

## 2. Gravité

Échelle simple, alignée sur les plages de score de base CVSS 3.1 ; le vecteur CVSS est donné pour chaque constat.

| Gravité | CVSS 3.1 | Critère de décision |
|---|---|---|
| **Critique** | 9,0 – 10 | A1 obtient un accès à une cible, une session du portail ou un grant valide ; contournement de la signature des grants ; exécution de code sur le core ou l'agent ; falsification indétectable de la chaîne d'audit. |
| **Haute** | 7,0 – 8,9 | A2 ou A4 obtient un accès hors de ses droits (autre compte, autre cible, autre fonction) ; contournement du second facteur ; lecture d'un enregistrement ou d'un secret d'autrui ; option affaiblissante admise en production ; panne de l'agent ou du core déclenchable par A1 (panique, épuisement mémoire non borné). |
| **Moyenne** | 4,0 – 6,9 | contournement partiel d'une restriction à l'intérieur d'un droit accordé ; énumération ou divulgation d'informations utiles à une attaque ; limitation de débit absente sur une surface authentifiée ; trace d'audit manquante pour une action sensible. |
| **Basse** | 0,1 – 3,9 | défense en profondeur, durcissement, écart de documentation, journalisation imparfaite sans effet sur la sécurité. |

Critère de sortie du jalon : **aucune vulnérabilité critique ouverte**. Les constats critiques et hauts sont corrigés dans la PR du lot quand le correctif est local et sûr, sinon dans une PR suivante (`m3/pentest-b`…). Pour un constat critique ou haut non corrigé, le dépôt public ne porte pas de détail exploitable : il est décrit au seul mainteneur.

## 3. Cibles, menaces et cas de test

### C1. Portail et API REST du core (`core.web`, ADR-0020)

| Cas | Attaquant | Test |
|---|---|---|
| C1.1 | A1 | Chaque route non publique refuse sans session, avec un cookie inconnu, expiré, révoqué, inactif, d'un utilisateur désactivé, mal formé (`WEB-E001`), sans effet de bord. |
| C1.2 | A1 | Une route `/api/` inconnue est indiscernable d'une route connue sans session (401, pas 404). |
| C1.3 | A2, A4 | CSRF : `Origin` absent, vide, `null`, étranger, avec `/` final, en `http`, en double ; `Sec-Fetch-Site` `cross-site` ou `same-site` ; `Content-Type` autre que JSON (`text/plain`, formulaire) ; méthodes à effet exposées en `GET`. |
| C1.4 | A2 | Cookie : attributs (`__Host-`, `Secure`, `HttpOnly`, `SameSite=Strict`), deux cookies du même nom, rotation à la connexion et à la réauthentification (fixation de session). |
| C1.5 | A2 | Liaison à la source : un cookie présenté depuis une autre adresse révoque la session. |
| C1.6 | A2, A3 | Rôles : chaque route à rôle refuse sans le rôle (`WEB-E004`) ; les actions qui accordent (inventaire, approbation, fenêtres, révocation, WebAuthn, autorisation d'appareil) exigent une authentification de moins de 5 min (`WEB-E007`). |
| C1.7 | A2 | Corps bornés, JSON strict, en-têtes de sécurité et CSP sur toutes les réponses, refus compris ; pas de cache. |
| C1.8 | A1 | Fichiers du portail : traversée de chemin, méthodes autres que `GET`. |
| C1.9 | A2 | Limitation de débit des surfaces qui devinent un secret : connexion, réauthentification, défis WebAuthn, second facteur, code utilisateur de l'autorisation d'appareil. |
| C1.10 | A2 | Contrôle d'accès objet : enregistrement d'une session d'autrui, demande d'accès d'autrui, auto-approbation, session de connexion d'autrui. |

### C2. Authentification

| Cas | Attaquant | Test |
|---|---|---|
| C2.1 | A1 | Mot de passe : énumération des comptes (message et temps uniformes), verrouillage, compteur d'échecs, limiteur par source (IPv6 par /64). |
| C2.2 | A1 | TOTP : rejeu du même pas, fenêtre, secret illisible traité comme un échec compté. |
| C2.3 | A1 | WebAuthn : défi lié au navigateur et à usage unique, `type`, origine exacte, `crossOrigin`, RP ID, drapeaux UP et UV, compteur de signatures (clone), identifiant de clé lié à l'utilisateur. |
| C2.4 | A1, A4 | OIDC : `state` lié au navigateur, `nonce`, PKCE, `iss`, `aud`/`azp`, `exp`/`iat`/`nbf`, algorithmes admis par fournisseur (pas de `none`), clé de la configuration ; déconnexion par canal arrière (signée, sans `nonce`, rejeu). |
| C2.5 | A1, A4 | SAML : enveloppement de signature (ID en double, signature hors de l'élément signé, référence étrangère), transformations imposées, clé de la configuration et jamais `KeyInfo`, DTD et entités refusées, `InResponseTo` lié au flux du navigateur, flux initié par le fournisseur refusé par défaut, rejeu de l'assertion, audience, destinataire, échéances. |
| C2.6 | A1 | Kerberos (SPNEGO) : cache anti-rejeu des authentificateurs, écart d'horloge, enctypes refusés, TOTP toujours exigé. |
| C2.7 | A1 | API de connexion de `ostena login` : requêtes signées (domaines de signature distincts, fraîcheur), certificat lié à la session de connexion. |

### C3. Grants (ADR-0004)

| Cas | Attaquant | Test |
|---|---|---|
| C3.1 | A1, A5 | Signature vérifiée avant toute lecture de champ ; algorithme figé (octet d'algorithme autre que P-256 refusé) ; `kid` inconnu, retiré, révoqué. |
| C3.2 | A1 | Durée de vie, écart d'horloge, `expires_at ≤ issued_at`, durée de session maximale. |
| C3.3 | A1, A5 | Usage unique : jti consommé par l'agent (journal persistant, barrière après réparation) puis par le core (ligne `FOR UPDATE`, groupe d'audience) ; grant d'un autre groupe. |
| C3.4 | A2 | Liaison du grant à la session du portail et au compte (porte directe RDP, VNC natif, passerelle navigateur). |

### C4. Tunnel agent ↔ core (ADR-0008)

| Cas | Attaquant | Test |
|---|---|---|
| C4.1 | A1 | Enrôlement : écoute fermée par défaut, jeton à usage unique, brûlé après 3 échecs, preuve de possession de la clé, ALPN imposé. |
| C4.2 | A1, A5 | mTLS : certificat d'agent émis par le core et lié au groupe, révocation, renouvellement. |
| C4.3 | A5 | Ce qu'un agent peut faire croire au core : ouvrir une session avec le grant d'un autre groupe, fermer la session d'un autre agent, déposer l'enregistrement d'une session qui n'est pas la sienne. |
| C4.4 | A1, A5 | Multiplexeur et messages de contrôle : analyse bornée, fuzz (`tunnel_mux_decode`, `tunnel_control_decode`). |

### C5. Écoutes natives de l'agent

| Cas | Attaquant | Test |
|---|---|---|
| C5.1 | A1 | SSH natif : certificat seul (clé nue refusée), certificat vérifié après la signature du client, type, principal unique, options critiques, extensions, durée ; pré-contrôle avant `russh` ; fuzz `ssh_login`, `ssh_precheck`. |
| C5.2 | A1 | RDP natif (porte directe) : grant comme mot de passe, liaison au compte et à la session du portail, Restricted Admin refusé, bornes des connexions non authentifiées ; fuzz `rdp_server_x224`, `rdp_server_mcs`, `rdp_server_credssp`. |
| C5.3 | A1 | RD Gateway : appariement des deux moitiés HTTP depuis la même adresse, ressource du canal limitée à la cible du grant ; fuzz `tsgu_http`, `tsgu_packets`, `tsgu_websocket`. |
| C5.4 | A1 | VNC natif : VeNCrypt X509Plain seul, grant comme mot de passe, nom d'utilisateur conforme à la ressource ; fuzz `rfb_handshake`. |

### C6. Proxy des applications web (ADR-0030)

| Cas | Attaquant | Test |
|---|---|---|
| C6.1 | A1 | Lancement : code de 256 bits, 60 s, usage unique, lié à l'hôte et à la source ; cookie `__Host-` par hôte. |
| C6.2 | A1, A4 | Aiguillage : `Host` et SNI de deux mondes (portail, applications), hôte mal formé, préfixe réservé `/.ostena/`. |
| C6.3 | A4 | Anti-SSRF : forme absolue, `CONNECT`, `TRACE`, `Host` hors de la session, redirections hors des origines, rebinding DNS (épinglage de l'IP par `ostena-scope`). |
| C6.4 | A2, A4 | Isolation des origines et des sessions : provenance (`Origin`, `Sec-Fetch-Site`), cookies de l'application gardés sur l'agent, par session ; requêtes d'une application vers le portail (même site). |
| C6.5 | A2 | Restrictions du droit : chemins autorisés (normalisations, encodages, paramètres de segment), lecture seule, téléversement, téléchargement, WebSocket. |
| C6.6 | A4 | Réécriture des en-têtes et des URL ; fuzz `webproxy_headers`, `webproxy_url`, `webproxy_cookie`. |

### C7. Contrôle de périmètre de tous les drivers (ADR-0005)

| Cas | Attaquant | Test |
|---|---|---|
| C7.1 | A2, A4 | Plancher : bouclage, lien local, métadonnées des nuages (IPv4 et IPv6), adresses non spécifiées, multidiffusion, IPv4 dans IPv6 (mappé, SIIT, NAT64, compatible), Teredo, 6to4. |
| C7.2 | A4 | Épinglage de l'adresse résolue (rebinding), appliqué par chaque driver (SSH, RDP, VNC, web). |

### C8. Chaîne d'audit et enregistrements

| Cas | Attaquant | Test |
|---|---|---|
| C8.1 | A3, A6 | Chaîne : altération, suppression, réordonnancement détectés par `ostena-verify` ; fenêtre résiduelle entre deux têtes documentée. |
| C8.2 | A2, A3 | Rejeu d'un enregistrement : réservé au propriétaire et au rôle `audit`, motif obligatoire pour le rôle `audit`, consultation tracée avant de servir. |
| C8.3 | A6 | Chiffrement des enregistrements (ADR-0035) : clé enveloppée, empreinte et taille vérifiées à la lecture. |

### C9. Rôles et séparation des privilèges (ADR-0022)

| Cas | Attaquant | Test |
|---|---|---|
| C9.1 | A3 | `policy` n'approuve jamais sa propre demande ; le cumul de rôles est tracé à chaque usage. |
| C9.2 | A3 | Les rôles sont relus en base à chaque requête (retrait immédiat). |

### C10. Configuration de production

| Cas | Attaquant | Test |
|---|---|---|
| C10.1 | A1 | Mode `production` par défaut ; chaque option affaiblissante (`CFG-P0xx`) refusée au démarrage ou tolérée et journalisée selon l'ADR ; `bind_source = false`, flux SAML initié par le fournisseur sans justification, vérification SSH non stricte refusés. |
