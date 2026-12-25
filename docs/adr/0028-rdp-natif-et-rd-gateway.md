# ADR-0028 : RDP natif et RD Gateway

- **Statut** : Accepté. Les trois écarts de la section « Écarts acceptés » (NTLM côté client pour la porte directe, profil TLS des écouteurs natifs, signature RSA des fichiers `.rdp` en repli) sont acceptés par le mainteneur du projet le 2026-12-07 ; l'amendement de l'ADR-0009 est écrit (PR 8a).
- **Date** : 2026-12-07
- **Complète** : ADR-0004 (grants), ADR-0010 (accès natif SSH), ADR-0019 (driver RDP), ADR-0023 (enregistrement RDP), ADR-0024 (paquets de l'agent)
- **Mise en œuvre** : jalon M3, lot L10, PR 8 (`m3/rdp-native-server`) et PR 9 (`m3/rd-gateway`)
- **Révision** : 2026-12-07 — le certificat d'écoute de l'agent est partagé avec l'écoute VNC native (ADR-0029, PR 6b2) : une clé, un certificat dont les noms sont l'union des `names` de `[agent.rdp_native]` et `[agent.vnc_native]`, émis par la même autorité (`[core.rdp_native]`)
- **Révision** : 2026-12-08 — RD Gateway de l'agent Windows (`[agent.rd_gateway]`, `CFG-V027`) et fichiers `.rdp` du mode passerelle (`[core.rdp_files] mode = "gateway"`), PR 9b ; voir « Constats de la mise en œuvre de la PR 9b »
- **Révision** : 2026-12-22 — la RD Gateway envoie la mention d'information des personnes enregistrées en message de consentement ; voir « Mention d'information »
- **Révision** : 2026-12-23, taille maximale par fichier sur les lecteurs redirigés
- **Révision** : 2026-12-23, presse-papiers et lecteurs accordés par les règles d'accès (ADR-0022, « Fonctions des bureaux »)

## Contexte

Au jalon M2, RDP n'est servi que par le portail : l'agent Windows ouvre la session vers la cible (ADR-0019) et relaie l'image au navigateur. Le lot L10 ouvre l'accès avec le **client habituel de l'administrateur** (`mstsc`, Windows App, Remmina, `xfreerdp`), par trois portes :

1. **directe** : `compte#cible` sur le port 3389 de la passerelle ;
2. **fichier `.rdp`** à usage unique, signé, téléchargé depuis le portail ;
3. **RD Gateway** ([MS-TSGU]), sur HTTP et WebSocket.

Exigences :

- jamais de mot de passe de la cible montré ni demandé ; l'utilisateur ne s'authentifie qu'au bastion ;
- le grant porte l'autorisation, jamais le secret (ADR-0004) ; la session vers la cible reste ouverte par le driver existant, avec Kerberos ou CredSSP joués par l'agent (ADR-0019) ;
- moins de 5 s (p95) du double-clic sur le fichier à la première image ; au plus 5 ms (p99) de latence ajoutée en passthrough ;
- 500 sessions sur une passerelle de 16 vCPU, moins de 8 Mo et moins de 2 % d'un cœur par session ;
- cibles de fuzz : X.224, MCS, CredSSP côté serveur, MS-TSGU ;
- l'agent n'écoute sur aucun port par défaut (*dial-back*, ADR-0024).

Références : [MS-RDPBCGR], [MS-CSSP], [MS-TSGU], [MS-RDPEGFX], [MS-RDPEFS], [MS-RDPECLIP], [MS-NLMP], et la documentation publique des propriétés des fichiers `.rdp` et de `rdpsign`.

## Décision

### 1. Où écoutent le serveur RDP et la RD Gateway

**Sur l'agent Windows, dans le même processus que le driver**, comme le serveur SSH natif écoute sur l'agent (ADR-0010). Le flux va du client à l'agent, puis de l'agent à la cible, sans passer par le core : la latence ajoutée est celle de l'agent seul.

- **Désactivés par défaut.** `ostena agent setup` n'écrit ni `[agent.rdp_native]` ni `[agent.rd_gateway]` : l'agent installé par paquet n'écoute toujours sur aucun port, et le test de l'ADR-0024 ne change pas. Activer une porte est un acte d'exploitation, comme `[agent.ssh]`.
- **Côté zone d'administration seulement.** `listen` nomme des adresses explicites, celles de l'interface tournée vers les postes d'administration. Une adresse non spécifiée (`0.0.0.0`, `::`), qui exposerait aussi l'écoute côté cibles, est refusée en production (`CFG-P029`). Le MSI n'ouvre aucun port du pare-feu Windows : l'exploitant ouvre ceux qu'il active.
- **Conflit avec le Bureau à distance de l'hôte.** L'hôte de la passerelle a souvent son propre service RDP sur 3389. L'écoute native prend une adresse dédiée, ou un autre port (le client écrit alors `hôte:port`) ; une adresse déjà prise arrête le démarrage (`AGT-E018`).
- **La RD Gateway et le serveur RDP sont dans le même agent.** La connexion RDP intérieure, portée par le canal de la passerelle, est remise au serveur RDP **en mémoire** : elle ne repasse jamais par une socket et n'atteint jamais l'écoute 3389.
- Le core ne prend pas d'écoute RDP : il ne lie pas `ostena-rdp` (ADR-0019, section 12) et un relais par le core ajouterait un saut au chemin de l'image.

**Agent Debian.** Il ne porte ni le serveur RDP ni la RD Gateway au jalon M3. La passerelle seule n'y aurait de sens qu'en relayant chaque canal vers un agent Windows (par le core ou d'agent à agent) : un saut et une terminaison TLS de plus, et une autorisation à répartir entre deux agents. `ostena-tsgu` reste une crate protocolaire sans système, et rien n'empêche de reprendre la question plus tard. Avec `[agent.rdp_native]` ou `[agent.rd_gateway]`, l'agent Debian refuse de démarrer (`AGT-E016`, comme pour `[agent.rdp]`).

Alternatives écartées :

- **écoute sur le core** : le core est Linux et ne lie pas le driver, le flux traverserait le tunnel deux fois ;
- **RD Gateway sur Debian, relais vers l'agent Windows** : ci-dessus ;
- **écoute ouverte par défaut** : contredit l'ADR-0024 et la sécurité par défaut.

### 2. Authentification au bastion, porte par porte

Le principe est le même pour les trois portes : **le grant de l'ADR-0004 sert de justificatif à usage unique**. L'utilisateur l'obtient du portail, où il s'est authentifié (mot de passe et second facteur, ou SSO, ADR-0021) ; le grant est lié à cette session du portail et au compte de la ressource (liaison v2).

**Certificat de la passerelle.** Les écouteurs natifs présentent un certificat TLS **émis par la CA du core** pour les noms DNS déclarés de l'agent (`names`), clé ECDSA P-256 créée par l'agent, demandée et renouvelée par le tunnel comme le certificat d'hôte SSH (ADR-0010), 30 jours de validité. Les postes d'administration font confiance à la racine du core, déployée par stratégie de groupe ou Intune. Les fichiers `.rdp` exigent l'authentification du serveur (`authentication level:i:1`) : pas de connexion sur un certificat non vérifié.

**Porte 1, directe (`compte#cible` sur 3389).**

- Le client se connecte avec le nom `compte#cible` (dernier `#`, le domaine NTLM éventuel est rattaché au compte : `CORP\admin#srv01`) et, comme mot de passe, le **grant à usage unique** copié depuis le portail (246 caractères, ADR-0004 ; la saisie des clients admet 256 caractères, à confirmer en laboratoire).
- **NLA exigée** : le serveur ne retient que `PROTOCOL_HYBRID_EX` et `PROTOCOL_HYBRID`. TLS, puis CredSSP version 6 terminé à la passerelle.
- **Vérifier une réponse NTLM demande de connaître le mot de passe à l'avance.** À l'émission d'un grant direct, le core le pousse aux agents du groupe d'audience, qui le gardent **en mémoire** jusqu'à son expiration, indexé par `(compte, cible)`. Un seul grant direct en attente par couple et par groupe : en émettre un autre retire le précédent (une seule session par compte à la fois, ADR-0026). Rien n'est écrit sur le disque de l'agent.
- CredSSP joue SPNEGO avec NTLM ([MS-NLMP]) contre ce grant, puis reçoit dans `TSCredentials` le mot de passe du client, c'est-à-dire le grant : l'agent le vérifie alors entièrement (signature, audience, durée, jti consommé localement puis par le core, liaison au compte et à la session du portail renvoyée dans `session_params`). La réponse NTLM ne prouve que la connaissance du grant ; c'est la vérification du grant qui autorise.
- **Pourquoi NTLM ici n'est pas le risque de l'ADR-0019** : le secret prouvé est un grant de 60 s, à usage unique, lié à un compte et à une session ; CredSSP lie la clé publique TLS de la passerelle à l'échange (`pubKeyAuth`), et le client a déjà vérifié le certificat. Un relais n'obtient au mieux qu'un grant déjà brûlé. MD4, HMAC-MD5 et RC4 entrent toutefois dans le chemin côté client : c'est un **écart cryptographique** (point à trancher 1).
- Refusé : le mot de passe du bastion dans NLA (il faudrait garder une empreinte NT, donc MD4, de chaque mot de passe utilisateur sur le core) ; un compte dans le nom sans grant ; le Restricted Admin et Remote Credential Guard demandés par le client (ils n'envoient pas de `TSCredentials`, `RDP-E031`).

**Porte 3, RD Gateway (cookie PAA).** La RD Gateway termine HTTP ou WebSocket sur TLS, puis [MS-TSGU] : poignée de main, création du tunnel, authentification du tunnel, création du canal.

- **Authentification par le cookie PAA** (*pluggable authentication and authorization*, [MS-TSGU]) porté par la création du tunnel : le cookie est le grant. L'agent le vérifie comme ci-dessus avant toute création de canal. Pas de limite de 512 octets : c'est aussi la porte qui accueillera un grant post-quantique (ADR-0009, question ouverte).
- **Basic sur TLS**, en option par agent (`basic = true`), pour les clients qui ne savent pas présenter un cookie : le mot de passe est encore le grant, vérifié directement, sans NTLM. Le support par client est à valider en laboratoire.
- **Ressource du canal** : le nom demandé doit être le nom de la ressource du grant ou un nom de l'agent ; sinon `TSG-E005`. Le port demandé est ignoré : la connexion intérieure va au serveur RDP de l'agent, jamais ailleurs.
- **Connexion intérieure** : TLS seule (`PROTOCOL_SSL`, fichier `.rdp` avec `enablecredsspsupport:i:0`), admise **uniquement** sur un canal de passerelle authentifié, jamais sur l'écoute 3389. L'utilisateur est celui du tunnel ; aucune invite. Un client qui exige NLA sur la connexion intérieure n'est pas pris en charge au jalon M3 (matrice des clients, section 8).
- Refusé : l'authentification HTTP NTLM, le transport RPC sur HTTP, le transport UDP de la passerelle et le côté UDP de RDP ([MS-RDPEMT]) ; `TSG-E002`.

**Porte 2, fichier `.rdp`.** Le fichier (section 3) passe par la RD Gateway de l'agent avec le grant en cookie PAA : un double-clic, aucune invite. Si le groupe n'a pas de RD Gateway, le fichier vise l'écoute directe avec `username:s:compte#cible`, et le portail montre le grant à coller (porte 1).

**Kerberos : pas au jalon M3.** Kerberos côté client (SPNEGO dans CredSSP, `Negotiate` sur la RD Gateway) servirait l'authentification unique des postes du domaine. Il demande un compte de service et une clé pour `TERMSRV/<agent>` et `HTTP/<agent>`, la correspondance du principal avec une identité d'Ostena (ADR-0021) et, surtout, une session du bastion avec son second facteur à laquelle lier le grant, que l'agent devrait alors demander lui-même comme pour SSH. C'est un ADR à part, après M3.

**Refusé en production, sans option** : la sécurité RDP standard (`PROTOCOL_RDP`, sans TLS) ; TLS seule sur l'écoute 3389 ; CredSSP antérieur à la version 6 ; la redirection de serveur ; la reconnexion automatique par cookie (aucun `ARC` n'est émis : une reconnexion demande un nouveau grant).

### 3. Fichiers `.rdp` à usage unique signés

**Émission.** Le portail propose « Ouvrir avec le client natif » pour un accès RDP. `POST /api/v1/access` avec un canal `rdp-file` : le core décide (PDP), émet le grant (canal `rdp-file`, audience le groupe de la ressource, liaison à la session du portail et au compte) et rend le fichier, servi en `application/x-rdp`, `Content-Disposition: attachment`, `Cache-Control: no-store`.

**Contenu** (propriétés publiques des fichiers `.rdp`) :

- `full address` (nom de l'agent), `gatewayhostname`, usage de la passerelle et méthode d'authentification par jeton, `gatewayaccesstoken` (le grant) ; valeurs exactes vérifiées en laboratoire ;
- `enablecredsspsupport:i:0` (connexion intérieure), `authentication level:i:1`, `prompt for credentials:i:0` ;
- redirections au reflet des fonctions du grant : `redirectclipboard` selon les bits 0 et 1, `drivestoredirect` vide sans le bit 4 ; imprimantes, ports, cartes à puce, périphériques, caméras, audio en entrée : désactivés. Le fichier n'est qu'un confort : l'agent applique les droits quoi que le client demande (section 4) ;
- taille de l'écran : celle du poste, laissée au client ;
- aucun autre secret. Le grant est un justificatif au porteur, valable 60 s et une fois.

**Durée de vie** : celle du grant, 60 s par défaut, `[core.rdp_files] ttl_secs` de 30 à 300 (borne du vérificateur, ADR-0004). Le fichier resté dans le dossier des téléchargements est inutile après usage ou expiration.

**Signature.** `signscope` liste toutes les propriétés, `gatewayaccesstoken` comprise ; `signature` porte une signature CMS (*SignedData* détachée) sur ces propriétés, par la clé « éditeur de fichiers RDP » du core, certifiée par la CA du core, dans `ostena-crypto`. Les postes déclarent l'éditeur de confiance par stratégie de groupe. Le format exact du champ `signature` (en-tête, texte signé) n'est pas décrit par les spécifications ouvertes de Microsoft, seulement l'outil `rdpsign` (SHA-256 depuis Windows Server 2016) : il est écrit d'après la documentation publique et validé en laboratoire contre `mstsc`, avec nos propres fichiers.

- **ECDSA P-256 / SHA-256 par défaut**, dans la liste figée de l'ADR-0009.
- **Si `mstsc` ou Windows App refuse une signature ECDSA**, la seule issue est RSA : RSA-3072, PKCS#1 v1.5 avec SHA-256, clé privée sur le core, signature par aws-lc-rs (temps constant, pas la crate `rsa`). Ce serait un écart (point à trancher 3), sous `[core.rdp_files] signature = "rsa"`, journalisé à chaque démarrage (`CFG-P033`).
- Un fichier non signé (`sign = false`) n'existe qu'en développement : `CFG-P032` en production.

Alternatives écartées : un fichier non signé (les clients récents avertissent, et l'utilisateur ne peut pas distinguer un fichier piégé) ; le mot de passe chiffré du fichier (`password 51:b:`, chiffré par DPAPI pour le compte du poste, que le core ne peut pas produire).

### 4. Relais, canaux et enregistrement

**Session vers la cible : le driver existant.** Une fois l'utilisateur authentifié, l'agent ouvre la session par le chemin commun (grant, `session_request`, `session_params`, contrôle de périmètre, ADR-0005) et le driver de l'ADR-0019 : Kerberos ou NTLM en Restricted Admin selon la cible, secret du compte lu sur l'agent, certificat de la cible épinglé ou validé, licences, fermeture de la session Windows à la fin (ADR-0026). Rien de ce qui existe ne change.

- **Pré-ouverture** : la connexion à la cible (TCP, X.224, TLS, CredSSP) démarre dès que le grant est vérifié, pendant que le client finit sa séquence ; MCS attend la taille d'écran et les canaux du client.
- **Capacités** : le client annonce, la cible confirme, l'agent transmet en ne gardant que ce qu'il traite (table des `earlyCapabilityFlags`, ADR-0019 section 4). La séquence côté client reste suspendue avant la *Demand Active* jusqu'à celle de la cible.

**EGFX sans réencodage.** Les capacités EGFX du client, filtrées, sont celles proposées à la cible ; la confirmation de la cible est rendue au client. Les segments ZGFX de la cible sont relayés **tels quels**, après décompression pour la validation et l'enregistrement (historique de 2,5 Mio, [MS-RDPEGFX]) : l'historique du client reste celui de la cible, l'agent ne recompresse rien. La validation de l'ADR-0019 s'applique (`RDP-E020`). Les acquittements de trame viennent du client, jamais de l'agent. L'offre d'import de cache du client reçoit une réponse vide de l'agent et n'est pas transmise. Sans EGFX, les mises à jour bitmap sont relayées validées, telles quelles.

**Entrées** : relayées en fast-path, en priorité sur l'affichage (ADR-0019 section 5). Changement de taille ([MS-RDPEDISP]) transmis si les deux côtés le prennent.

**Canaux, refus par défaut** (un canal non accordé n'est pas déclaré à la cible) :

- **presse-papiers** (`cliprdr`) : la politique de la PR 17a, texte seul, bits 0 et 1, `[rdp] clipboard_max_size`, `rdp.clipboard_transfer` sans contenu ;
- **RDPDR, lecteurs seulement** ([MS-RDPEFS]) : canal déclaré avec le bit 4 (redirection de lecteurs) ; une lecture sur le lecteur du poste n'est servie qu'avec le bit 2 (dépôt vers la cible), une écriture qu'avec le bit 3 (récupération depuis la cible). Chaque fichier ouvert donne `rdp.drive_file` (chemin borné et assaini, sens, octets, SHA-256 quand le fichier est lu ou écrit d'un bout à l'autre). Réponses d'erreur complètes (`REG-RDP-05`), copie de 5 Go (`REG-RDP-01`) ;
- **refusés et journalisés** (`rdp.device_refused`, `RDP-E033`) : imprimantes (bit 5), audio (bit 6), ports série et parallèles, cartes à puce, périphériques Plug and Play et USB, caméras, WebAuthn, localisation, et tout canal dynamique inconnu.

**Enregistrement : le chemin du portail.** L'observateur graphique de l'ADR-0023 voit les PDU de la cible, avant le relais : même MKV, même flux `Recording`, même sceau `transcript.sealed`, même échec fermé (`RDP-E026`). Le flux `Recording` est ouvert avant tout contact avec la cible. Aucune entrée n'est enregistrée. Le rejeu dans le portail ne change pas.

**Fin et révocation** : quotas et inactivité de l'ADR-0018 ; durée maximale du grant ; la révocation de la session du portail coupe les sessions natives qui en dépendent, comme pour SSH.

### 5. IronRDP côté serveur, dépendances, empreinte

**`ironrdp-acceptor` `=0.12.0`**, déjà épinglé comme dépendance de test (ADR-0019, section 7), devient une dépendance normale d'`ostena-rdp`. Il est de la même génération que le reste d'IronRDP (2026-10-27) et couvre, vérifié dans ses sources : la négociation X.224 et le choix du protocole de sécurité, CredSSP côté serveur sur `sspi::credssp::CredSspServer` (NTLM ou SPNEGO, serveur Kerberos optionnel), le résultat *Early User Authorization* de `HYBRID_EX`, MCS et GCC, la jonction des canaux, la phase de licences, l'échange de capacités, la finalisation, la désactivation-réactivation, le jeton de routage, et le refus d'accès. La TLS reste celle d'`ostena-crypto`.

**`ironrdp-server` n'est pas retenu** : sa dernière version (0.13.0, juillet 2026) dépend de la génération précédente (`ironrdp-pdu` 0.9) et doublerait l'arbre ; ses encodeurs d'image, son et affichage ne servent pas un relais.

**Ce qu'Ostena écrit** : le pilotage de CredSSP serveur (grant attendu, contrôle des jetons NTLM, `TSCredentials`), la boucle de session côté client (démultiplexage, entrées), DRDYNVC côté serveur, le relais EGFX et bitmap, les relais `cliprdr` et RDPDR filtrés, et `ostena-tsgu` (analyseur HTTP/1.1 minimal et strict pour `RDG_OUT_DATA`, `RDG_IN_DATA` et la montée WebSocket, paquets [MS-TSGU], trames WebSocket). La valeur `Sec-WebSocket-Accept` vient d'`ostena_crypto::websocket`, déjà admise (ADR-0009). `hyper` n'est pas pris pour la passerelle : méthodes non standard, corps sans longueur dans les deux sens, et l'agent ne le lie pas pour servir.

**Dépendances nouvelles dans le binaire de l'agent Windows** : `ironrdp-acceptor`, `ironrdp-async` (déjà dans `Cargo.lock` par les tests), `async-trait` (macro, compilation seulement). Aucune nouvelle licence, aucun doublon nouveau attendu ; `deny.toml` étend l'enveloppe d'IronRDP à `ironrdp-acceptor`. L'agent Debian ne bouge pas.

**Empreinte attendue** : de +0,4 à +0,8 Mio de binaire pour l'agent Windows (accepteur, relais, `ostena-tsgu`), à mesurer par `xtask footprint` dans les PR 8 et 9, et sous le plafond de +1 Mio de mémoire au repos de RDP (ADR-0019 section 12). **Par session**, en régime établi : historique ZGFX 2,5 Mio, deux TLS et leurs tampons environ 0,2 Mio, contexte CredSSP libéré après l'authentification, soit environ 3 Mio ; au pire, les réassemblages DRDYNVC (4 Mio) et la file de l'enregistrement (8 Mio, ADR-0023) restent bornés et alloués à la demande. CPU : deux chiffrements AES-GCM, la décompression ZGFX et la validation, sans décodage d'image. Le critère de 500 sessions (moins de 8 Mo et 2 % d'un cœur chacune) est mesuré en régime établi par le banc de la PR 11.

### 6. Événements, codes et configuration

**Codes** (`ostena_rdp::RdpError`, suite des codes de l'ADR-0019) :

| Code | Cas | Événement |
|---|---|---|
| `RDP-E027` | protocole de sécurité refusé (sans NLA sur 3389, sécurité RDP standard, CredSSP < 6) | `rdp.native_refused` |
| `RDP-E028` | nom d'utilisateur invalide (pas de `#`, compte ou cible invalide) | `rdp.native_auth_refused` |
| `RDP-E029` | NLA refusée : aucun grant en attente, réponse NTLM fausse, `TSCredentials` différent du grant | `rdp.native_auth_refused` |
| `RDP-E030` | grant refusé ; l'événement porte le code `GRT` ou `TUN` en cause | `rdp.native_access_refused` |
| `RDP-E031` | mode demandé par le client refusé (Restricted Admin, Remote Credential Guard, redirection, reconnexion automatique, multitransport) | `rdp.native_refused` |
| `RDP-E032` | capacités du client inconciliables avec la cible | `rdp.native_refused` |
| `RDP-E033` | périphérique ou requête RDPDR refusé (non fatal) | `rdp.device_refused` |
| `RDP-E034` | trop de connexions non authentifiées, ou délai d'authentification dépassé | `rdp.native_connection_limited` |
| `RDP-E035` | le core refuse de certifier la clé d'écoute d'un agent : `[core.rdp_native]` absent, nom hors des noms du groupe (PR 8b2) | `rdp.listener_refused` |

**Codes de la RD Gateway** (`ostena_tsgu`, nouveau préfixe `TSG`) : `TSG-E001` requête HTTP ou WebSocket invalide, `TSG-E002` transport ou méthode d'authentification refusés (RPC sur HTTP, UDP, NTLM, Basic désactivé), `TSG-E003` paquet [MS-TSGU] invalide ou hors séquence, `TSG-E004` cookie ou mot de passe absent, grant refusé (code en cause), `TSG-E005` ressource du canal refusée, `TSG-E006` délai dépassé. Événements `tsg.tunnel_opened`, `tsg.tunnel_refused`, `tsg.channel_opened`, `tsg.channel_refused`, `tsg.closed` (octets, durée, raison).

**Succès** : `rdp.native_session_opened` (porte, client annoncé, protocole de sécurité, version TLS, adresse du client), `rdp.native_session_closed` (raison, octets, durée), `rdp.native_ntlm` à chaque authentification de la porte directe, `rdp.drive_file`. Côté core : `access.rdp_file_issued` (grant, durée, algorithme de signature) et `access.native_granted` (porte), dans la chaîne d'audit. Codes `AGT-E018` (écoute native inutilisable). Le canal d'un grant RDP, jusqu'ici `web` seul, peut aussi valoir `rdp-direct` ou `rdp-file` (migration de la PR 8).

**Configuration de l'agent** (`CFG-V0xx` à la PR 8) :

- `[agent.rdp_native]` : `listen` (requis), `names` (noms du certificat), `max_unauthenticated` (16), `max_unauthenticated_per_source` (4), `login_grace_secs` (30) ;
- `[agent.rd_gateway]` : `listen`, `names`, `websocket` (vrai), `basic` (faux), mêmes bornes ;
- `[core.rdp_files]` : `ttl_secs` (60), `sign` (vrai), `signature` (`ecdsa`).

**Refus en production et dérogations journalisées** (codes réservés par cet ADR, suite de `CFG-P028`) :

| Code | Réglage | Traitement |
|---|---|---|
| `CFG-P029` | `listen` sur une adresse non spécifiée | refusé en production |
| `CFG-P030` | `tls12_clients = true` (section 7) | admis en production, journalisé à chaque démarrage, si le point 2 est accepté |
| `CFG-P031` | `[agent.rdp_native]` présent (porte directe, NTLM côté client) | admis en production, journalisé (écart accepté le 2026-12-07) |
| `CFG-P032` | `[core.rdp_files] sign = false` | refusé en production |
| `CFG-P033` | `[core.rdp_files] signature = "rsa"` | admis en production, journalisé, si le point 3 est accepté |

### 7. Profil TLS des écouteurs natifs

Les écouteurs natifs servent des clients Windows et Linux qui ne proposent pas tous ML-KEM ni TLS 1.3 pour RDP. Profil proposé, `ostena_crypto::tls::native_listener`, non négociable au-delà :

- TLS 1.3 ; groupes `SecP256r1MLKEM768` et `X25519MLKEM768` si le client les offre, sinon P-256 et P-384 ; `TLS13_AES_256_GCM_SHA384` ;
- TLS 1.2 seulement avec `tls12_clients = true` : *extended master secret* exigé, `TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384`, sans reprise de session ;
- certificat ECDSA P-256 émis par la CA du core.

C'est le profil des cibles RDP (ADR-0009) vu du côté serveur, plus les groupes hybrides : un écart (point à trancher 2).

### 8. Tests et matrice des clients

- **CI Windows** : `mstsc` par chacune des trois portes contre l'agent, la cible étant l'exécuteur lui-même (job `rdp-windows`) ; mesure du double-clic à la première image.
- **CI Linux** : `xfreerdp` contre le serveur et la passerelle sur un agent Windows de test, ou contre les crates seules (`ostena-rdp` serveur et `ostena-tsgu`) avec la cible de test d'IronRDP.
- **Laboratoire** : Windows App et Remmina ; matrice client × porte publiée dans `docs/demo-m3.md`. Une case vide est rapportée, jamais contournée en affaiblissant la sécurité.
- **Fuzz** : `rdp_server_x224` (requête de connexion, jeton de routage), `rdp_server_mcs` (*Connect Initial*, blocs GCC du client, jonctions), `rdp_server_credssp` (`TSRequest`, messages NTLM, `TSCredentials`), `rdp_server_client_info`, `rdp_server_input` (fast-path, *Confirm Active*), `tsgu_http` (en-têtes HTTP et montée WebSocket), `tsgu_packets`, `tsgu_websocket`. Graines produites par nos tests ; corpus rejoués en CI stable.
- **Propriétés** : analyse de `compte#cible`, filtre RDPDR (aucune lecture ni écriture hors des bits accordés), table des grants en attente (au plus un par couple, purge à l'expiration).
- **Non-régression** : `REG-RDP-01`, `REG-RDP-05`, `REG-RDP-07` en natif ; `REG-SEC-07` (aucun mot de passe de la cible ne traverse le client : `TSCredentials` vers la cible jamais construit à partir de ce que le client envoie).

### 9. Découpage

- **PR 8 `m3/rdp-native-server`** : serveur sur `ironrdp-acceptor`, profil TLS des écouteurs et certificat de l'agent émis par le core, CredSSP serveur et grants directs poussés, relais EGFX et bitmap, `cliprdr` et RDPDR (`REG-RDP-01`, `REG-RDP-05`), enregistrement, canaux `rdp-direct` et `rdp-file` du core, fichiers `.rdp` signés en mode direct, codes `RDP-E027` à `RDP-E034`, réglages et refus ; fuzz `rdp_server_*` ; `mstsc` et `xfreerdp` en CI. Peut être scindée : 8a serveur et porte directe, 8b canaux et fichiers.
- **PR 8a, cette PR** (socle protocolaire, testable seul) : `ostena_crypto::tls::native` (profil de la section 7) ; `[agent.rdp_native]` et ses règles (`CFG-V024`, `CFG-P029` refusé en production, `CFG-P030` et `CFG-P031` tolérés et journalisés) ; dans `ostena-rdp::server`, l'analyse de `compte#cible`, la table des grants directs en attente, les bornes des connexions non authentifiées, CredSSP serveur (NTLM contre le grant en attente, puis `TSCredentials`), la séquence d'acceptation complète sur `ironrdp-acceptor` et les codes `RDP-E027` à `RDP-E034` ; cibles de fuzz `rdp_server_x224`, `rdp_server_mcs`, `rdp_server_credssp` ; tests de bout en bout où le driver de l'agent joue le client natif. L'agent refuse encore `[agent.rdp_native]` (`AGT-E018`) : l'écoute n'est pas branchée.
- **PR 8b** (relais, testable seul) : dans `ostena-rdp::server`, le côté serveur de `drdynvc` vers le client natif (`dvc`), le contrôle de la sortie fast-path de la cible (`output`), le relais (`relay`) et le mode natif de la boucle de session du driver ; test de bout en bout où le driver joue le client natif et la cible de test, cible de fuzz `rdp_server_relay`.
- **PR 8b2** : l'écoute dans l'agent Windows, le certificat d'écoute émis et renouvelé par le core, la poussée des grants directs par le tunnel et le canal `rdp-direct` du core (migration), le branchement du relais sur la session du driver (pré-ouverture), l'enregistrement, les événements `rdp.native_session_opened` et `rdp.native_session_closed` dans l'audit, `mstsc` et `xfreerdp` en CI, l'empreinte.
- **PR 8c** : `cliprdr` et RDPDR filtrés (`REG-RDP-01`, `REG-RDP-05`), `rdp.device_refused`, puis les fichiers `.rdp` signés en mode direct (`[core.rdp_files]`, `CFG-P032`, `CFG-P033`, canal `rdp-file`).
- **PR 8c1** : `cliprdr` et RDPDR filtrés côté client natif (`REG-RDP-01`, `REG-RDP-05`), `rdp.device_refused`, `rdp.drive_file`, cibles de fuzz `rdp_server_rdpdr` et `rdp_server_cliprdr`.
- **PR 8c2** : les fichiers `.rdp` signés en mode direct (`[core.rdp_files]`, `CFG-P032`, `CFG-P033`, canal `rdp-file`, `access.rdp_file_issued`) et les boutons du portail (grant de la porte directe à copier, téléchargement du fichier).

Constats de la mise en œuvre de la PR 8a :

- **Candidats de SPNEGO.** Le serveur SPNEGO de `sspi` prend ses identités candidates à l'ouverture de l'échange, avant que le client ne se nomme : chaque échange reçoit une copie des grants en attente au moment de son premier `TSRequest`, et seule celle du couple nommé sert. La table est bornée (1 024 grants de 1 024 octets au plus, soit 1 Mio au pire par échange, libéré à la fin de CredSSP). Le nom du message `AUTHENTICATE` est lu avant NTLM : un nom qui n'est pas `compte#cible` (`RDP-E028`) ou un couple sans grant en attente (`RDP-E029`) arrête l'échange sans jouer NTLM, avec `STATUS_LOGON_FAILURE`.
- **Premier jeton SPNEGO.** `sspi` 0.23 décode le `NegTokenInit` du client par `ApplicationTag0` de `picky-krb` 0.12.4, qui lit un TLV de n'importe quelle étiquette puis décode son contenu avec un `unwrap` : un TLV lisible dont le contenu n'est pas un `NegTokenInit` faisait paniquer l'agent (trouvé par la cible de fuzz `rdp_server_credssp`). Aucune version publiée ne corrige ce point : `picky-krb` 0.13.2, la dernière au 2026-12-07, garde le même `unwrap`. `ostena-rdp` rejoue donc le même décodage, sans panique, avant `sspi`, tant que la négociation de `sspi` reste dans son état initial (un `NegTokenInit` qui place NTLM en tête sans `mechToken` l'y laisse) ; un jeton refusé arrête l'échange (`RDP-E012`). `ostena-rdp` dépend pour cela directement de `picky-krb` et `picky-asn1-der`, déjà tirées par `sspi`, aux mêmes versions, pour l'analyse seule (aucune crate nouvelle, `deny.toml` admet `ostena-rdp` comme enveloppe de `picky-krb`).
- **Capacités côté client.** `ironrdp-acceptor` fixe les capacités du serveur à sa création, avant que la cible ne soit jointe : la passerelle annonce au client un jeu fixe (sortie fast-path, entrées fast-path, bitmap 32 bits à la taille demandée par le client, sans ordres de dessin) et le relais de la PR 8b réconcilie ce jeu avec celui de la cible (`RDP-E032` si impossible) au lieu de transmettre la *Demand Active* de la cible.
- **Domaine NTLM des postes.** Un client qui saisit `compte#cible` sans domaine peut envoyer dans NTLM un domaine qu'il choisit lui-même (nom du poste ou de la passerelle) : le couple ne correspond alors à aucun grant. À vérifier en laboratoire avec `mstsc` et Windows App ; la parade éventuelle (ignorer un domaine égal au nom de la passerelle) est à décider, pas à deviner.
Constats de la mise en œuvre de la PR 8b :

- **Segments ZGFX tels quels.** Chaque message du canal graphique de la cible est décompressé et validé par le pipeline du driver, puis relayé au client **octet pour octet** : l'historique de décompression du client reste celui de la cible, l'agent ne recompresse rien et n'insère rien dans ce flux.
- **Offre d'import de cache.** Une réponse de l'agent (même vide) entrerait dans l'historique ZGFX du client sans entrer dans celui de la cible et désynchroniserait les segments suivants. L'offre du client n'est donc **ni transmise ni répondue** (comptée parmi les requêtes ignorées) ; la cible ne voit jamais de cache importé. Écart de forme avec la section 4 (« réponse vide de l'agent »), même effet.
- **Capacités EGFX.** Le client ouvre le canal graphique et annonce ses jeux avant que la cible soit jointe : la cible ne se voit proposer que les jeux de la passerelle dont la version figure dans l'annonce du client (AVC420 et AVC444 selon ce que le client annonce), si bien que la confirmation de la cible, relayée telle quelle, est toujours acceptable par le client ; aucune version commune : `RDP-E032`. Un client sans `drdynvc` ou qui refuse le canal est servi en bitmaps : la cible se voit refuser le canal graphique.
- **Sortie fast-path.** Les trames de la cible sont relayées entières, en-tête compris (TLS des deux côtés, sans chiffrement RDP) : mises à jour bitmap validées (et vues par l'enregistrement), pointeurs décodés avec un index de cache inférieur à celui annoncé par le client (32 au plus, la taille annoncée par le driver), synchronisation. Une trame qui porte des ordres, une palette, des commandes de surface ou un grand pointeur (jamais négociés) est écartée et comptée.
- **Entrées.** Les entrées fast-path du client sont décodées puis réencodées avant la cible ; les entrées slow-path, `Refresh Rect` et `Suppress Output` sont ignorées et comptées ; une demande d'arrêt ou une déconnexion MCS du client termine la session.
Constats de la mise en œuvre de la PR 8b2 :

- **Autorité d'écoute.** La CA émettrice du core porte des contraintes de nom qui excluent tout nom DNS et toute adresse IP (certificats d'agent seulement) : elle ne peut pas émettre le certificat serveur d'un écouteur. Une **autorité d'écoute** distincte (`ostena ca listener sign`, CA de longueur de chemin 0, usage `serverAuth`, adresses IP exclues, domaines DNS permis optionnels `--permit-dns`) est certifiée par la racine à la cérémonie et chargée par le core sous `[core.rdp_native]` (`listener_certificate`, `listener_private_key`, `listener_certificate_days` de 1 à 90, 30 par défaut). Sans cette section, aucun certificat d'écoute n'est émis (`RDP-E035`).
- **Noms certifiés.** Le core ne certifie que des noms du groupe de l'agent, pris parmi `gateway_group.ssh_host_names` (casse ignorée) : ce sont déjà les noms par lesquels les postes joignent les agents du groupe. Un nom hors liste refuse toute la demande (`RDP-E035`, `rdp.listener_refused`, au mieux) ; un certificat émis est accordant (`rdp.listener_certified` : groupe, clé, noms, empreinte, fin de validité). La clé d'écoute est une clé P-256 de l'agent, fichier privé `rdp_listener_key` de son répertoire d'état, envoyée avec sa preuve de possession liée au certificat du tunnel (domaine `ostena-rdp-listener-key-v1`) à chaque connexion au core et aux deux tiers de la validité. Avant le premier certificat, une connexion native est fermée aussitôt.
- **Canal `rdp-direct`.** `POST /api/v1/access` reçoit `channel` = `rdp-direct` : grant RDP sans taille de bureau, enregistré avec l'événement accordant `access.native_granted` (champ `door`), puis poussé à **tous** les agents connectés du groupe (`rdp_direct_grant`). La migration `0022_native_rdp_channels` (réversible ; `0021` revient au proxy web) admet les canaux `rdp-direct` et `rdp-file`, réservés à RDP. Un grant `rdp-direct` n'est jamais présenté à la passerelle du navigateur ; à l'ouverture, le core renvoie dans `session_params` la session du portail (`login_session`) : l'agent vérifie lui-même la liaison du grant au compte saisi et à cette session.
- **Session.** La session native est une session du gestionnaire de l'agent (quotas, inactivité, durée maximale du core), enregistrée par le chemin de l'ADR-0023 (flux `Recording` ouvert avant de joindre la cible), coupée à la révocation de la session du portail, signalée au core par le bilan de session habituel. La taille du bureau est celle du client, bornée de 200 à 8192. Pas de presse-papiers à ce stade (PR 8c).
- **Interface du portail.** Le bouton qui demande un grant `rdp-direct` et l'affiche à copier n'est pas livré : l'API suffit aux essais ; il vient avec les fichiers `.rdp` (PR 8c).

Constats de la mise en œuvre de la PR 8c1 :

- **Canaux joints selon le grant.** `ironrdp-acceptor` ne joint que les canaux statiques déclarés : la passerelle déclare `cliprdr` (bit 0 ou 1) et `rdpdr` (bit 4) **après** la vérification du grant et avant la phase MCS, si bien qu'un canal non accordé n'est joint ni avec le client ni avec la cible. Chaque canal demandé par le client et non joint donne `rdp.device_refused` (`RDP-E033`, nom du canal) : imprimantes, son, ports, cartes à puce, et le presse-papiers ou les lecteurs sans leur fonction. Les canaux dynamiques restent ceux de la PR 8b : seul le canal graphique est ouvert.
- **Presse-papiers.** La passerelle est serveur `cliprdr` du client (`ostena-rdp::server::clip`) et reste client `cliprdr` de la cible avec le module du portail : même politique (texte seul, bits 0 et 1, `[rdp] clipboard_max_size`), mêmes événements `rdp.clipboard_transfer` et `rdp.clipboard_refused`. Le texte copié sur le poste est demandé au client dès son annonce (pas à la demande de la cible) et seulement avec le bit 0 ; sans lui, il n'est jamais lu. Aucun flux de fichier, aucun verrou.
- **Deux exigences de Windows** (constatées contre Windows Server 2022 au laboratoire, 2026-12-23). Les messages `cliprdr` portent `CHANNEL_FLAG_SHOW_PROTOCOL` ([MS-RDPBCGR] § 2.2.6.1.1) : sans lui, `rdpclip` ne lit rien. Ceux de `rdpdr` ne le portent pas, car Windows écarterait alors les messages en plusieurs morceaux. Avec `rdpdr`, l'agent déclare aussi `rdpsnd` à la cible, sans jamais le servir : Windows n'émet rien sur `rdpdr` si le client n'annonce pas `rdpsnd` ([MS-RDPEFS], note 1 des comportements produit). Le son reste refusé au client (`RDP-E033`). La cible de test applique les deux règles.
- **RDPDR.** Aucune crate RDPDR n'est ajoutée : `ironrdp-rdpdr`, prévue par l'ADR-0019, n'est pas dans l'arbre, et le relais n'a besoin que des en-têtes, des annonces de périphériques, des requêtes d'E/S et de leurs réponses ; `ostena-rdp::rdpdr` les lit et les écrit d'après [MS-RDPEFS], longueurs vérifiées, sans allocation sur une longueur annoncée. La boucle de session de la cible ne fait que réassembler et découper le canal ; le filtre (`ostena-rdp::server::drive`) vit dans la tâche du relais et voit les deux sens.
- **Politique.** Seuls les systèmes de fichiers sont annoncés à la cible (32 lecteurs au plus) ; les autres périphériques reçoivent de la passerelle `STATUS_NOT_SUPPORTED`. Sans le bit 2, une lecture est refusée ; sans le bit 3, l'écriture, la modification (`IRP_MJ_SET_INFORMATION` : renommage, suppression, taille, attributs) et toute ouverture qui crée, écrase ou demande un droit d'écriture ou de suppression (`CreateDisposition` autre que `FILE_OPEN`, `FILE_DELETE_ON_CLOSE`) sont refusées. Le contrôle de périphérique et la modification du volume sont toujours refusés ; une fonction inconnue reçoit `STATUS_NOT_SUPPORTED`. Un refus reçoit de la passerelle une réponse d'erreur complète (`STATUS_ACCESS_DENIED`), la requête n'atteint pas le client. Bornes : 1 024 requêtes en attente, 256 fichiers ouverts.
- **Réponses d'erreur complètes (`REG-RDP-05`).** Une réponse d'erreur du client est reconstruite avec tous les champs de sa forme ([MS-RDPEFS] 2.2.1.5 : `Length` et remplissage compris), quel que soit ce que le client a envoyé ; une réponse de succès doit être bien formée (une lecture plus longue que demandée arrête la session) ; une réponse à une requête inconnue est écartée.
- **`rdp.drive_file`.** Émis à la fermeture de chaque fichier dont des données ont traversé la passerelle (et à la fin de la session pour ceux restés ouverts) : chemin assaini et borné à 260 caractères, octets lus et écrits, SHA-256 des octets lus (ou écrits) **d'un seul tenant depuis le début du fichier** ; un déplacement dans le fichier ou une erreur supprime l'empreinte. Un fichier ouvert sans lecture ni écriture (navigation, attributs) ne donne pas d'événement, pour ne pas noyer le journal. `rdp.drive_announced` journalise chaque lecteur redirigé. Au plus 64 refus sont journalisés un à un par session, les suivants sont comptés.
- **`REG-RDP-01`.** La copie de 5 Go traverse le filtre en lectures de 64 Kio, comptée et empreinte de bout en bout (`reg_rdp_01_a_copy_of_5_gb_goes_through`, quelques secondes). La copie réelle avec `mstsc` reste à mesurer au laboratoire.
- **Reste pour le laboratoire** : `mstsc`, Windows App et `xfreerdp` avec un lecteur redirigé et le presse-papiers ; le comportement de l'explorateur de la cible face aux refus (`STATUS_ACCESS_DENIED` sur une ouverture en écriture, contrôle de périphérique refusé).

Constats de la mise en œuvre de la PR 8c2 :

- **Réponse de l'API.** Le fichier n'est pas servi en `application/x-rdp` par `POST /api/v1/access` : la réponse reste le JSON `AccessGrant` de toutes les portes, avec le champ `rdp_file` (texte du fichier, lignes CRLF) en plus, et `Cache-Control: no-store` comme toute l'API. Le portail l'enregistre aussitôt sous `<ressource>.rdp` (`Blob` de type `application/x-rdp`), sans le garder dans la page. Une route et un type de contenu de plus pour la même décision n'apportaient rien, et le portail doit de toute façon montrer le grant à coller en mode direct.
- **Mode direct.** Le fichier vise `<premier nom DNS du groupe>:<direct_port>` (`gateway_group.ssh_host_names`, les noms certifiés des écouteurs ; `[core.rdp_files] direct_port`, 3389 par défaut, le core ne connaît pas l'adresse d'écoute des agents) avec `username:s:compte#ressource`, `enablecredsspsupport:i:1`, `prompt for credentials:i:1`, `authentication level:i:1`, `autoreconnection enabled:i:0`. Il ne porte aucun secret : le grant (canal `rdp-file`) est poussé aux agents du groupe comme un grant `rdp-direct`, et le portail l'affiche à coller. Sans nom DNS pour le groupe : `INV-E005`. Sans `[core.rdp_files]` : `ACC-E011` (nouveau code, 403).
- **Redirections.** `redirectclipboard` suit les bits 0 et 1, `drivestoredirect` vaut `*` avec le bit 4 et reste vide sinon ; imprimantes, ports, cartes à puce, périphériques, caméras, USB, localisation, WebAuthn désactivés, `audiomode:i:2`, `audiocapturemode:i:0`. Les fonctions viennent de la règle d'accès depuis le 2026-12-23 (ADR-0022, « Fonctions des bureaux ») ; avant, aucun grant RDP n'en portait.
- **Signature.** `signscope` liste toutes les propriétés du fichier (noms de portée en casse mixte : `Full Address`, `Username`, `EnableCredSspSupport`…), le texte signé est la suite des lignes de la portée, puis la ligne `signscope`, chacune terminée par CRLF, puis un caractère nul, en UTF-16LE ; `signature:s:` porte, en base64, un en-tête de trois mots de 32 bits petit-boutistes (`0x00010001`, `0x00000001`, longueur) suivi d'une *SignedData* CMS détachée (version 1, SHA-256, attributs signés `contentType` et `messageDigest`, chaîne de l'éditeur), écrite par `ostena_crypto::rdp_file` avec l'encodeur DER d'`ostena_crypto::tsp`. **À valider au laboratoire** : les noms de portée admis par les clients (en particulier `Username` et `GatewayAccessToken`), la présence des attributs signés, la coupure éventuelle de la ligne `signature`.
- **Éditeur.** `ostena ca rdp-publisher sign` certifie à la cérémonie une clé P-256 créée sur le core : certificat final, `digitalSignature`, usage étendu de signature de code (usage exact exigé par les clients à confirmer au laboratoire). `[core.rdp_files]` admet aussi un certificat de l'IGC que les postes connaissent déjà. RSA (`signature = "rsa"`, `CFG-P033`) : clé de 3072 à 4096 bits, PKCS#1 v1.5 / SHA-256 par aws-lc-rs ; le core ne crée ni ne certifie de clé RSA, l'exploitant l'apporte avec son certificat. Le core refuse de démarrer sur une clé qui n'est pas celle du certificat, d'un autre algorithme que `signature`, ou sur un certificat expiré ; la clé P-256 de l'éditeur entre dans la règle « une clé, un usage » (`CFG-V016`).
- **Durée.** `Issuer::issue_grant_for` émet le grant pour `ttl_secs` (30 à 300 s, la borne du vérificateur) ; les autres grants gardent 60 s.
- **Audit.** `access.native_granted` (`door` = `rdp-file`) puis `access.rdp_file_issued` (jti, groupe, `ttl_secs`, `expires_at`, `rdp_file_mode` = `direct`, `signature_algorithm` = `ecdsa-p256-sha256`, `rsa-pkcs1-sha256` ou `none`), accordants, dans la transaction qui enregistre le grant.
- **Portail.** Le catalogue montre pour un accès RDP les boutons « RDP direct » (grant `rdp-direct` à copier avec le nom `compte#ressource`) et « Fichier .rdp » (fichier enregistré, grant à copier) ; le grant est oublié à son échéance.

- **PR 9 `m3/rd-gateway`** : crate `ostena-tsgu` (sans base ni API), transports HTTP et WebSocket, cookie PAA et Basic, remise en mémoire au serveur de la PR 8, fichiers `.rdp` en mode passerelle par défaut ; fuzz `tsgu_*` ; `mstsc` par la RD Gateway en CI.
- **PR 9a** (socle protocolaire, testable seul) : la crate `ostena-tsgu` (analyseur HTTP, corps du canal IN, paquets [MS-TSGU], machine à états du tunnel, service sur une connexion TLS avec appariement des deux connexions HTTP et relais vers le serveur RDP fourni par l'appelant), le client de test écrit d'après la spécification, les cibles de fuzz `tsgu_http`, `tsgu_packets` et `tsgu_websocket`. Rien n'est encore lié au binaire.
- **PR 9b** : `[agent.rd_gateway]` et ses règles, l'écoute dans l'agent Windows (même certificat d'écoute que la PR 8b2), la vérification du grant par le tunnel du core, la connexion intérieure en TLS seule (`PROTOCOL_SSL`) remise en mémoire au serveur de la PR 8, les fichiers `.rdp` en mode passerelle (`gatewayhostname`, `gatewayaccesstoken`), l'empreinte, et `mstsc` par la RD Gateway quand la CI Windows le permet.

Constats de la mise en œuvre de la PR 9a :

- **Montée WebSocket.** Elle est admise sur `RDG_OUT_DATA` comme sur `GET`, avec les contrôles d'`ostena-ws` (version 13, clé, aucune extension). Un message WebSocket porte au plus deux paquets (`MAX_WS_MESSAGE`, environ 128 Kio) : `ostena-ws` admet désormais une borne donnée par l'appelant jusqu'à 256 Kio (`MAX_LIMIT`), la borne par défaut du portail (32 Kio) ne change pas. Les paquets sont lus comme un flux : un paquet peut tenir sur plusieurs messages, un message peut en porter plusieurs. Les trames de la passerelle ne sont jamais masquées ; un ping reçoit son pong.
- **Transport HTTP.** `RDG_OUT_DATA` reçoit `200 OK` sans longueur ; le corps est le flux des paquets de la passerelle jusqu'à la fin de la connexion. `RDG_IN_DATA` ne reçoit pas de réponse ; son corps est découpé (`chunked`) ou de longueur donnée (`Content-Length`), jamais les deux. Les deux connexions sont appariées par `RDG-Connection-Id` (GUID), dans l'ordre où elles arrivent, à condition de venir **de la même adresse** ; un identifiant déjà en attente du même côté, ou présenté depuis une autre adresse, est refusé sans déloger la moitié en attente (`TSG-E001`). Au plus `max_parked` moitiés attendent, chacune au plus `login_grace` (`TSG-E006`).
- **Authentification HTTP.** Une requête sans `Authorization` est admise : l'authentification est alors celle du tunnel (cookie PAA exigé par la poignée de main, `TSG-E004` sinon). La passerelle n'émet aucun défi `401` : avec `basic = true`, le client doit présenter Basic d'emblée. Si un client pris en charge attend un défi avant d'envoyer Basic, le laboratoire le dira, et le défi sera ajouté sous `basic = true` seulement. NTLM, Negotiate et tout autre schéma : `TSG-E002`, réponse `403`.
- **Cookie PAA.** Il est lu en UTF-16LE (avec ou sans zéro final), forme des propriétés de chaîne des clients, ou en ASCII ; seul un texte ASCII imprimable est un grant. Il n'est jamais formaté ; les tampons qu'il a traversés (message WebSocket, flux de paquets) sont effacés après la vérification, et à la fin du tunnel.
- **Séquence.** Poignée de main en version 1.0 (PAA si le client l'offre, sinon Basic si la requête le porte) ; grant vérifié dès la création du tunnel, avant toute création de canal ; réponse d'authentification du tunnel portant les drapeaux de redirection fournis par l'agent (indicatifs : l'agent applique les droits du grant quoi que le client fasse) ; un seul canal, protocole RDP seulement (`TSG-E005` sinon), ressource contrôlée par `ostena_tsgu::resource_allowed` (ressource du grant ou nom de l'agent, sans égard à la casse ni au point final). Refusés : réauthentification, authentification étendue carte à puce ou NTLM (`TSG-E002`), tout paquet hors de sa place (`TSG-E003`). Aucune capacité n'est annoncée (ni état de santé, ni messages, ni UDP), sauf le message de consentement depuis le 2026-12-22.
- **Périmètre.** Le nom demandé par le canal n'est jamais joint : la connexion intérieure va au serveur RDP de l'agent, et le driver joint la cible du grant par le contrôle de périmètre de l'ADR-0005. `ostena-tsgu` ne dépend donc pas d'`ostena-scope`.
- **Valeurs `HRESULT`.** Les codes d'erreur envoyés au client (`E_PROXY_COOKIE_AUTHENTICATION_ACCESS_DENIED` pour un grant refusé, `E_PROXY_RAP_ACCESSDENIED` pour une ressource, `E_PROXY_UNSUPPORTED_AUTHENTICATION_METHOD`, `E_PROXY_SESSIONTIMEOUT`, `E_PROXY_INTERNALERROR`) sont à confirmer contre les clients au laboratoire ; ils ne changent que le message affiché.
- **Réponses HTTP de refus.** `400` (`TSG-E001`), `403` (`TSG-E002`, `TSG-E004`, `TSG-E005`), `408` (`TSG-E006`), toujours avec `Connection: close` et l'en-tête `X-Ostena-Code`.
- **Événements** (journal de l'agent ; la session, une fois ouverte, suit le bilan habituel vers le core) : `tsg.tunnel_opened` (session, porte `paa` ou `basic`, transport `websocket` ou `http`, adresse), `tsg.tunnel_refused` (code `TSG-E001` à `TSG-E004` ou `TSG-E006`, avec le code `GRT` ou `TUN` en cause dans le texte, adresse), `tsg.channel_opened` (session, nom du poste, ressource et port demandés, adresse), `tsg.channel_refused` (`TSG-E005`), `tsg.closed` (session, raison `client_closed`, `client_ended`, `server_closed` ou le code d'erreur, octets dans chaque sens, durée, adresse).
- **Empreinte.** Par tunnel établi : deux tampons de lecture de 16 Kio et le tampon d'écriture ; au pire, 128 Kio de réassemblage WebSocket et trois paquets en attente (environ 192 Kio), bornés et libérés avec le tunnel.
- **Tests.** Un client de test écrit d'après [MS-TSGU] (`ostena_tsgu::client`, fonction `client`, jamais dans le binaire) joue les deux transports de bout en bout contre la passerelle et un serveur RDP d'écho, en mémoire : séquence complète, données dans les deux sens, ping, maintien de connexion, fermeture par chaque côté, refus de grant, de ressource, de NTLM, de RPC sur HTTP, appariement depuis une autre adresse, délais. **Reste pour le laboratoire** : `mstsc` et Windows App par la RD Gateway (WebSocket et HTTP), la forme exacte du cookie envoyé, l'absence de réponse sur le canal IN, la réponse sans longueur du canal OUT, le besoin d'un défi `401` pour Basic, et les valeurs `HRESULT`.

Constats de la mise en œuvre de la PR 9b :

- **Configuration.** `[agent.rd_gateway]` : `listen`, `names`, `websocket` (vrai), `basic` (faux), les bornes des écoutes natives, `max_parked` (16, de 1 à 256) et `tls12_clients` (faux, `CFG-P030` journalisé). Règles sous `CFG-V027` : celles de `CFG-V024`, `[agent.rdp]` exigé, aucune adresse partagée avec `[agent.rdp_native]` ou `[agent.vnc_native]` ; adresse non spécifiée `CFG-P029`. Les `names` rejoignent l'union des noms du certificat d'écoute partagé. L'agent Debian refuse la section (`AGT-E018`).
- **Écoute.** TLS avec le certificat d'écoute (profil de la section 7) et le même pour le TLS de la connexion intérieure ; avant le premier certificat, la connexion est fermée. Au plus `max_unauthenticated` connexions (et `max_unauthenticated_per_source` par adresse) entre l'acceptation TCP et le grant vérifié : la place est rendue dès la vérification, pour que les tunnels établis ne bornent pas les suivants ; une moitié HTTP garée est bornée par `max_parked`.
- **Grant.** Vérifié comme à chaque porte : par l'agent (jti consommé dans son journal), puis par le core à travers le tunnel ; la réponse doit nommer RDP, une session du portail, et la liaison du grant à cette session et au compte des paramètres RDP. Un refus ici, ou un tunnel fermé avant son canal, déclare la session close au core aussitôt. Un grant `rdp-direct` présenté à la passerelle est admis aussi : il autorise la même session pour le même utilisateur.
- **Canal.** Ressource contrôlée par `resource_allowed` (cible du grant ou nom de la passerelle), puis connexion en mémoire (`tokio::io::duplex`, 64 Kio par sens) vers `accept_inner` (TLS seul, aucun CredSSP) et la session du driver du portail, partagée avec la porte directe (`native_rdp::run_session`, `door = "gateway"` dans les événements). Les drapeaux de redirection annoncés suivent les droits du grant (imprimantes, ports et périphériques toujours refusés ; `DISABLE_ALL` sans fonction).
- **Fichiers `.rdp`.** `[core.rdp_files] mode = "gateway"` (défaut `direct`) et `gateway_port` (443) : `full address` = premier nom DNS du groupe (nom du certificat que le client vérifie à l'intérieur), `gatewayhostname` = ce nom et `gateway_port`, `gatewayusagemethod:i:1`, `gatewayprofileusagemethod:i:1`, `gatewaycredentialssource:i:5`, `gatewayaccesstoken` = le grant, `enablecredsspsupport:i:0`, `prompt for credentials:i:0`, sans `username`. `access.rdp_file_issued` porte `rdp_file_mode` = `gateway` ; le grant n'est pas poussé aux agents. Le portail n'affiche aucun grant à coller pour un tel fichier. La passerelle n'est pas encore le mode par défaut des fichiers : l'agent ne l'active que si l'exploitant l'écrit.
- **Tests.** La logique de la passerelle de l'agent est générique sur le core et sur le serveur natif : elle est testée sous Linux de bout en bout (TCP, TLS, transport WebSocket, client de test de [MS-TSGU]) : canal remis en mémoire, grant refusé, ressource refusée et session déclarée close, place d'admission rendue après le grant. `accept_inner` est testé dans `ostena-rdp` avec un client IronRDP en TLS seul, et un client qui exige NLA est refusé (`RDP-E027`). Seul le raccordement au driver RDP (`rd_gateway::native`) est propre à Windows ; il n'a pas pu être compilé hors de la CI Windows.
- **Empreinte.** Mesure à la demande (`cargo test --release -p ostena-cli --bin ostena -- --ignored --nocapture memory_per_tunnel`) : 50 tunnels établis, 256 Kio passés dans chaque sens par canal, **environ 221 Kio de mémoire résidente par tunnel, passerelle et client de test réunis** (les deux TLS et leurs tampons sont dans le même processus) ; la part de la passerelle reste donc sous l'estimation de la PR 9a (192 Kio au pire). La session RDP native derrière le canal garde l'empreinte de la section 5 (environ 3 Mio en régime établi). Binaire : `ostena-tsgu` n'ajoute aucune dépendance externe ; la mesure par `xtask footprint` revient à la CI Windows.
- **Correction (2026-12-25).** Quand le client et la cible envoyaient beaucoup en même temps, le relais attendait d'écrire vers l'un sans plus lire l'autre, et la session se figeait. Il garde maintenant ce qui attend et continue de lire. Trouvé par le client de l'ADR-0049, section 2 ; un essai envoie 600 Ko dans les deux sens sans lire.
- **Reste pour le laboratoire** : `mstsc` et Windows App par la passerelle avec un fichier du mode `gateway` (forme du cookie, acceptation de `gatewayaccesstoken` dans `signscope`, absence de NLA à l'intérieur avec `enablecredsspsupport:i:0`), TLS 1.3 de `mstsc` côté passerelle sur les postes Windows 10 (sinon `tls12_clients = true`), et les valeurs `HRESULT`.

Mention d'information (2026-12-22, critère de sortie du lot RGPD) :

- **RD Gateway.** La mention de `[core.notice]`, poussée par le core (message `notice`, ADR-0008), part dans la réponse de création du tunnel : `consentMsg` de `HTTP_TUNNEL_RESPONSE_OPTIONAL` ([MS-TSGU] 2.2.10.21, drapeau `0x10`), français puis anglais, fins de ligne CRLF. Le client la remet à la personne avant de poursuivre (3.7.5.2) ; il ne la reçoit donc qu'une fois le grant vérifié, et toujours avant le canal, donc avant tout enregistrement. Elle n'est envoyée, avec la capacité `HTTP_CAPABILITY_MESSAGING_CONSENT_SIGN`, qu'à un client qui annonce cette capacité ; un autre client se connecte sans elle, et `tsg.tunnel_opened` le dit (`notice` = `unsupported`). Le refuser fermerait la porte à des clients pris en charge pour une information déjà donnée au portail.
- **Délai.** La personne a 120 s (`CONSENT_GRACE`) pour accepter, hors de `login_grace_secs`, qui repart ensuite. Elle est déjà authentifiée et son grant est consommé : l'attente n'occupe aucune place des connexions non authentifiées.
- **Révocation pendant la lecture.** La session n'est pas encore dans le gestionnaire qui la couperait : la passerelle suit les révocations dès avant la vérification du grant et refuse le canal (`TSG-E005`) si la session du portail a été révoquée, ou si des révocations ont été perdues.
- **Porte directe.** Rien de standard : ni [MS-RDPBCGR] ni CredSSP ne portent un texte du serveur avant la session, ni les propriétés des fichiers `.rdp`. Dessiner la mention à l'écran avant le relais demanderait un rendu de texte et une saisie propres à la passerelle : écarté. La porte directe exige un grant du portail, où la mention est affichée.
- **Reste pour le laboratoire** : l'affichage par `mstsc` et Windows App (longueur du texte dans les deux langues, capacité annoncée, fermeture du tunnel au refus).

## Conséquences

- L'administrateur garde son client RDP ; aucun mot de passe de cible ne lui est montré, il ne présente au bastion qu'un grant de 60 s obtenu après son authentification au portail.
- La passerelle Windows peut écouter, mais seulement si l'exploitant l'active, et côté zone d'administration ; le modèle *dial-back* reste celui par défaut.
- L'image n'est ni décodée ni recompressée : le coût par session est celui de deux TLS, de la décompression ZGFX et de la validation.
- Un seul chemin d'enregistrement pour le portail et les clients natifs.
- Le core garde peu de temps des grants en clair pour la porte directe et les pousse aux agents : un agent compromis les lit, mais ils sont à usage unique, liés et courts.
- La porte directe fait entrer NTLM côté client ; la RD Gateway l'évite. Un exploitant qui refuse l'écart n'active que la passerelle.
- Les postes doivent faire confiance à la racine du core et à l'éditeur des fichiers `.rdp`.

### Limites connues

- Pas de Kerberos ni d'authentification unique depuis les postes du domaine au jalon M3.
- Un client qui exige NLA sur la connexion intérieure de la RD Gateway n'est pas pris en charge.
- Le format du champ `signature` des fichiers `.rdp` n'est pas spécifié publiquement : une évolution des clients peut le casser, la CI le surveille.
- Un grant direct en attente par couple compte et cible et par groupe.

### Écarts acceptés (mainteneur du projet, 2026-12-07)

1. **Écart NTLM côté client (porte directe)** : MD4, HMAC-MD5 et RC4 de CredSSP avec NTLM, dans `ostena-rdp` sur l'agent Windows seul, pour prouver la connaissance d'un grant à usage unique. Accepté : la porte directe est admise en production, journalisée (`CFG-P031`).
2. **Profil TLS des écouteurs natifs** (section 7) : groupes classiques P-256 et P-384 admis en repli des groupes hybrides, TLS 1.2 en option (`CFG-P030`) pour les postes qui n'ont pas TLS 1.3.
3. **Signature des fichiers `.rdp`** : ECDSA P-256 par défaut ; si le laboratoire montre qu'un client pris en charge la refuse, RSA-3072 PKCS#1 v1.5 / SHA-256 sur le core (`CFG-P033`). Accepté.

### Amendement du 2026-12-23 : taille maximale par fichier

Quand le grant porte une limite (ADR-0004), le filtre des lecteurs la tient dans les deux sens, sur la **position** dans le fichier et non par ouverture :
- une écriture vers le poste qui dépasse la limite, une fin de fichier ou une allocation fixée au-delà, une création qui réserve au-delà ne sont pas relayées ;
- une réponse de lecture qui dépasse la limite n'est pas donnée à la cible, pas même en partie ;
- une ouverture en ajout seul (`FILE_APPEND_DATA` sans `FILE_WRITE_DATA`) est refusée : le poste écrirait à la fin, où qu'elle soit ; de même une écriture à l'offset -1 et une classe de modification inconnue.

L'agent répond `STATUS_FILE_TOO_LARGE` et la session continue. Le refus donne `rdp.device_refused` (`RDP-E033`, une fois par fichier ouvert) ; `rdp.drive_file` porte `limit_reached`. Ces événements sont dans le journal de l'agent, pas dans la chaîne d'audit, comme les autres événements des lecteurs.

**Presse-papiers : non concerné.** Il ne porte que du texte, jamais de fichier, et chaque passage est borné par `[rdp] clipboard_max_size` (64 Kio par défaut, 256 Kio au plus), sous la limite la plus basse (1 Mio). VNC (ADR-0029) ne sert aucun transfert de fichiers.

**État réel.** La règle d'accès accorde les lecteurs depuis le 2026-12-23 (ADR-0022, « Fonctions des bureaux ») ; la limite de la règle est signée dans le grant et tenue par l'agent. Non joué avec `mstsc`. Une ouverture `MAXIMUM_ALLOWED` d'un fichier que les droits du poste ne laissent ouvrir qu'en ajout n'est pas reconnue : c'est l'utilisateur qui règle les droits de son poste.

### Amendement du 2026-12-22 : client réel devant la porte directe

La démonstration M3 est la première à placer un client RDP qui n'est pas le nôtre (FreeRDP 3) devant l'agent de production. La porte directe le refusait (`RDP-E012`) : sans ticket Kerberos, FreeRDP envoie NTLM **nu** dans CredSSP, sans l'enveloppe SPNEGO, alors que l'agent n'acceptait que l'enveloppe. D'après les commentaires de la bibliothèque `sspi`, `mstsc` fait de même ; ce n'est pas vérifié ici.

- **Décision.** La forme du premier jeton fixe celle de tout l'échange : NTLM nu ou NTLM dans SPNEGO. Rien d'autre ne change : NTLM seul (Kerberos reste refusé), grant en attente exigé avant tout calcul, CredSSP version 6, liaison à la clé TLS, comparaison du grant de `TSCredentials`. Aucune primitive nouvelle (ADR-0009). L'enveloppe SPNEGO n'apportait pas de protection ici : elle protège le choix entre plusieurs mécanismes, et l'agent n'en admet qu'un.
- **Preuves.** `crates/ostena-rdp/tests/native_relay.rs` ouvre un bureau avec FreeRDP par la porte directe et par la connexion intérieure d'un tunnel RD Gateway (job `vnc-interop`, qui rend FreeRDP obligatoire).
- **Reste ouvert.** `mstsc`, Windows App et Remmina n'ont pas été joués : la matrice de [demo-m3](../demo-m3.md) le dit case par case.
