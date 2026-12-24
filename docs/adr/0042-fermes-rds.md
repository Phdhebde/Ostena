# ADR-0042 : Fermes RDS et redirection par le Connection Broker

- **Statut** : Proposé
  - PR 6 (jalon M4, lot L13a) : décodage de la redirection et suivi vers un membre déclaré de la ferme, dans `ostena-rdp`.
  - PR 6b (jalon M4) : déclaration des membres dans l'inventaire du core, envoi à l'agent et hôte final dans la chaîne d'audit (section 7).
  - PR 18 (jalon M4) : licences d'accès par ferme (section 8). La ferme du laboratoire reste à faire.
- **Date** : 2026-12-23
- **Amende** : ADR-0019, section 4 : la licence RDS est conservée par l'agent, non par le core (section 8)
- **Complète** : ADR-0019 (driver RDP), ADR-0005 (périmètre), ADR-0026 (sessions Windows des cibles)

## Contexte

Dans une ferme RDS, le client se connecte à un point d'entrée (le Connection Broker, un hôte de session, un répartiteur de charge) qui répond par une *Server Redirection PDU* ([MS-RDPBCGR] 2.2.13) : « reconnectez-vous à tel hôte, à telle session ». L'agent la refusait (`RDP-E013`) : aucune session n'aboutissait sur une ferme.

La suivre, c'est laisser une **donnée reçue de la cible** choisir où part le secret du compte. Un point d'entrée compromis pourrait désigner un hôte à lui, une adresse interne ou le service de métadonnées d'un cloud. La PDU porte en outre un nom de compte, un mot de passe et un certificat, qui ne viennent pas de l'inventaire.

Contraintes : le contrôle de périmètre s'applique à toute adresse contactée ; le certificat est validé avant tout identifiant ; les règles NTLM et Restricted Admin (ADR-0009, ADR-0019) ne s'allègent pas au deuxième saut ; une cible sans ferme garde le comportement actuel ; le délai d'établissement reste unique.

## Décision

### 1. Une ferme se déclare, elle ne se découvre pas

Les paramètres de session (`RdpSessionParams`) reçoivent un champ facultatif `farm` :

```json
"farm": {
  "members": [
    { "name": "rdsh1.corp.example", "certificate_sha256": "…" },
    { "name": "rdsh2.corp.example", "certificate_sha256": "…" }
  ],
  "load_balance_info": "tsv://MS Terminal Services Plugin.1.Admins"
}
```

- `members` : de 1 à 64 noms DNS, sans doublon. Leur port est celui de la cible. En mode `pinned`, **chaque** membre a son empreinte, sinon la session est refusée avant tout contact (`RDP-E017`) ; en mode `pki`, le nom suffit.
- `load_balance_info` : facultatif, présenté comme jeton de routage à la **première** connexion. Un Broker qui sert plusieurs collections en a besoin pour savoir laquelle est demandée ; c'est la ligne `loadbalanceinfo` d'un fichier `.rdp`.
- **Sans `farm`, rien ne change** : l'agent n'annonce pas la redirection (*Client Cluster Data* absent) et la refuse (`RDP-E013`).

La liste arrive par le même canal que l'empreinte de la cible (tunnel mTLS, `session_params`), avec la même confiance. Le point d'entrée n'est pas membre d'office : s'il est aussi hôte de session, il est déclaré.

### 2. Décodage

`ostena_rdp::redirect` décode les deux formes : *Enhanced Security* (2.2.13.3.1), la seule attendue puisque l'agent exige NLA, et *Standard Security* (2.2.13.2.1) non chiffrée. Une forme chiffrée par la sécurité RDP standard est refusée.

`ironrdp-pdu` 0.11 a un décodeur de cette PDU, mais il n'est pas utilisé : il copie le mot de passe dans un `Vec` ordinaire, et le connecteur, qui l'appelle, journalise les autres champs en `debug`. Le nôtre lit les octets en place, sans jamais copier le mot de passe, et prend la PDU **avant** le connecteur. Il est plus strict : canal d'E/S seulement, chaînes bornées avec un seul caractère nul, final, 32 adresses au plus, longueur déclarée égale aux champs au bourrage près. L'encodeur d'`ironrdp-pdu` sert de référence indépendante dans les tests de propriétés.

**Le mot de passe de la PDU (`LB_PASSWORD`) n'est jamais lu ni utilisé.** La spécification demande de le transmettre à l'hôte désigné. C'est un écart assumé : il sert à un client qui n'a plus d'identifiants à présenter, alors que l'agent rejoue CredSSP avec le secret du compte du grant. Le transmettre ferait passer par l'agent un secret choisi par la cible. La PDU est effacée de la mémoire une fois lue ; les tampons internes de TLS ne sont pas couverts. De même :

- **compte et domaine** (`LB_USERNAME`, `LB_DOMAIN`) : ignorés, le compte est celui du grant ;
- **certificat** (`LB_TARGET_CERTIFICATE`) : ignoré, le certificat attendu est celui de l'inventaire ;
- **GUID et mot de passe chiffré** : ignorés, ils servent RDSTLS, que l'agent ne propose pas (NLA seulement) ;
- **`TsvUrl`** : ignoré, propre à Windows Server 2008 R2.

### 3. Où mène une redirection

1. **Le membre** est désigné par `TargetFQDN` ; à défaut par `TargetNetBiosName`, comparé au premier label des membres ; à défaut par une adresse qu'un seul membre possède. Un nom présent décide seul : un nom étranger accompagné de l'adresse d'un membre est refusé. Aucun membre, plusieurs, ou aucun hôte désigné : `RDP-E036`.
2. **L'adresse** vient du nom du membre, résolu une fois par le contrôle de périmètre et épinglé (ADR-0005), jamais de la PDU seule. Si la PDU donne des adresses, l'agent prend celle du membre qui y figure ; s'il n'y en a pas, il refuse. Adresse hors périmètre, plancher (boucle locale, métadonnées), nom inconnu, désaccord : `RDP-E037`.
3. **Le jeton de routage** (`LoadBalanceInfo`) est présenté tel quel dans la requête X.224, à la place du cookie. Il doit tenir en 238 caractères ASCII imprimables. Sans adresse dans la PDU, la connexion retourne au même serveur, qui route par le jeton (1.3.8) : le membre doit alors être nommé, car c'est **son** certificat qui est exigé derrière le répartiteur.

### 4. La deuxième connexion est une connexion comme une autre

L'agent ferme la connexion, puis replanifie tout pour le membre, par le même code que pour une cible : TCP, TLS, validation du certificat (empreinte du membre, ou PKI avec son nom), puis CredSSP avec le SPN `TERMSRV/<membre>`. Le choix entre Kerberos, NTLM et Restricted Admin repasse par la même règle ; un membre qui n'annonce pas le Restricted Admin est refusé (`RDP-E008`). **Aucun identifiant ne part vers un hôte dont le certificat n'est pas validé** (`RDP-E001`).

- **Session demandée** : `RedirectedSessionID` porte l'identifiant de la PDU. L'identifiant 0 n'est pas annoncé comme valide : il désignerait la session de console, pas une nouvelle session.
- **ADR-0026** : les sessions du compte sont fermées sur chaque hôte avant de s'y connecter, et la session Windows est fermée en fin de session sur l'hôte où elle vit. Un Broker ramène volontiers vers une session laissée déconnectée : l'agent la ferme et en demande une nouvelle, il ne s'y rattache pas.
- **Licences** : l'agent garde sur toute la ferme l'identité de client dérivée de la cible, et présente à chaque hôte la dernière licence reçue. Elle est conservée d'une session à l'autre (section 8).

### 5. Bornes

- Au plus **3 redirections** par session, et jamais deux fois la même (hôte, session et jeton) : `RDP-E038`. Un point d'entrée qui se désigne lui-même est suivi une fois s'il est membre, et coupé s'il recommence.
- Un seul délai d'établissement pour l'ensemble (`RDP-E015`).
- Une redirection reçue **après** l'ouverture de la session reste refusée (`RDP-E013`), même avec une ferme : le navigateur ou le client natif est déjà relié aux canaux de la première connexion.

### 6. Codes et événements

| Code | Cas | Événement |
|---|---|---|
| `RDP-E013` | redirection sans ferme déclarée, ou session déjà ouverte | `rdp.target_refused` |
| `RDP-E036` | hôte désigné non membre de la ferme, ambigu ou absent | `rdp.redirection_refused` |
| `RDP-E037` | adresse du membre refusée par le périmètre, ou autre que celle désignée | `rdp.redirection_refused` |
| `RDP-E038` | redirection répétée, ou plus de 3 | `rdp.redirection_refused` |

`RDP-E035` appartient au core. Une PDU mal formée est une séquence invalide (`RDP-E012`). Chaque redirection suivie émet `rdp.redirected` dans le journal de l'agent (membre, adresse, session, présence d'un mot de passe ignoré). Le bilan de connexion (`ConnectReport`) porte `redirected_to`, et une phase `redirection` mesure le temps passé avant la dernière connexion.

### 7. Raccordement au core (PR 6b)

1. **Inventaire** (migration 36) : table `rdp_farm_member` (`resource_id`, `name`, `certificate_sha256`), clé primaire `(resource_id, name)`, et colonne `resource.rdp_load_balance_info`. Le nom est enregistré normalisé, en minuscules et sans point final : une contrainte le vérifie, et la clé n'a pas besoin de `lower(name)`. Le service peut ajouter et retirer un membre, et n'en modifier que l'empreinte.
2. **Déclaration** : `ostena core resource farm add`, `remove`, `list` et `load-balance-info`. Chaque changement verrouille la ligne de la ressource : la borne de 64 membres et les règles ci-dessous tiennent face à deux commandes simultanées, et une décision d'accès lit une ferme entière.
   - Le nom passe par l'analyseur du contrôle de périmètre : nom DNS obligatoire, jamais une adresse, `localhost` ou une forme numérique. Un nom court est refusé si la politique poussée au groupe ne l'admet pas. Le core ne résout aucun nom : l'agent garde le dernier mot (`RDP-E037`).
   - **Une ressource au certificat épinglé exige l'empreinte de chaque membre.** Le core ne connaît pas le mode de validation des agents : il en juge par l'empreinte de la ressource. Un agent en mode `pinned` qui recevrait un membre sans empreinte refuse encore la session (`RDP-E017`).
   - Remplacer une empreinte (certificat renouvelé) demande `--replace` ; sans lui, un membre déjà déclaré est refusé.
   - L'information de répartition demande au moins un membre, et part avec le dernier.
3. **Audit des changements** : `rdp_farm.member_set` et `rdp_farm.load_balance_info_set` sont accordants (ils ouvrent un hôte de plus au secret du compte), `rdp_farm.member_removed` est protecteur (ADR-0012). Les membres ne décident d'aucun accès : l'historique des droits (ADR-0040) ne les garde pas, la chaîne d'audit oui.
4. **Décision d'accès et tunnel** : les membres sont lus avec la ressource et partent dans `RdpTargetParams.farm`, de la forme de la section 1, pour les deux portes (portail et client natif). Le champ est omis sans membre. Un changement vaut pour les sessions suivantes ; retirer un membre ne coupe pas celles qui y sont ouvertes.
5. **Hôte final** : l'agent renvoie dans son bilan (`session_closed`, champ `redirected_to`) le dernier membre atteint, dans l'écriture de l'inventaire. Le core l'inscrit dans `access.session_closed`, écrit dans la transaction qui ferme la session, avec `redirected_to_declared` : vrai si l'hôte est membre de la ferme à cet instant. **Faux** veut dire que le membre a été retiré pendant la session, ou que l'agent n'est pas digne de foi ; le core le signale aussi dans son journal (`access.session_redirected_undeclared`). Il ne tait pas l'hôte : un auditeur doit le voir. Sans redirection, les deux champs sont absents.
   - Le nom est borné et vérifié (forme d'un nom DNS, 253 octets) à l'envoi et à la réception. L'agent écarte un nom invalide et envoie le bilan sans lui (`agent.report_host_invalid`) : un bilan refusé couperait le tunnel à chaque renvoi.
   - Si l'ouverture échoue **après** une redirection, le bilan ne porte que la raison ; l'hôte est dans le journal de l'agent (`rdp.redirected`).

**Versions mélangées.** L'ordre reste : le core, puis les agents, puis la première ferme.

| Cas | Effet |
|---|---|
| Agent antérieur, ressource sans ferme | rien ne change |
| Agent antérieur, ressource avec ferme | session refusée (`RDP-E017`) : le driver refuse un champ inconnu |
| Agent antérieur, bilan sans `redirected_to` | accepté |
| File de bilans écrite par un agent antérieur | relue par le nouveau |
| Agent ramené à une version antérieure | file relue, sauf si elle contient un bilan avec redirection : elle est alors mise de côté et la perte déclarée (`agent.reports_lost`) |
| Core ramené à une version antérieure, bilan avec redirection en attente | l'ancien core refuse le message et coupe le tunnel à chaque renvoi : laisser les agents vider leur file avant le retour |

**Limites.** L'API et le portail ne montrent pas les fermes : elles se gèrent par la CLI du core, comme les autres réglages RDP d'une ressource. Le mode d'emploi, flux et DNS compris, est dans [core-installation.md](../exploitation/core-installation.md) (« Fermes RDS »).

### 8. Licences d'accès (PR 18)

Un hôte de session demande une licence d'accès client ([MS-RDPELE]). En mode « par périphérique », un client qui ne présente pas la sienne en demande une autre à chaque session.

1. **L'agent la conserve, pas le core.** L'ADR-0019 prévoyait le core ; rien n'y avait été construit. La licence est liée à l'identité matérielle que l'agent dérive de sa propre clé : elle ne sert à aucun autre agent. La garder sur place évite un message du tunnel, une migration et un secret de plus dans la base. Un agent réinstallé avec une nouvelle clé est un nouvel appareil, et en demande une autre.
2. **Une licence par ferme**, c'est-à-dire par point d'entrée : l'identité de client (nom et identifiant matériel) est celle du point d'entrée, la même sur tous les membres. Une cible sans ferme suit la même règle. La licence n'est présentée qu'à un serveur qui demande le même émetteur (*scope*), la même société et le même produit ; la version n'est pas comparée, le serveur met lui-même à niveau une licence plus ancienne.
3. **Fichier** : `rdp_licenses/<HMAC du nom>.lic` dans le dossier d'état, créé avec ses droits définitifs (`ostena-platform`), remplacé d'un seul coup. Il est scellé par un HMAC-SHA-256 sous la clé d'identité, qui couvre le nom de la ferme. Bornes : 16 Kio par licence, 1 Kio par champ, 256 fichiers ; au-delà, le plus ancien part. La licence n'est pas chiffrée : elle ne sert qu'avec l'identité de l'agent, dont la clé est dans le même dossier.
4. **Un fichier inutilisable compte comme absent** : manquant, tronqué, altéré, d'une autre ferme, d'un autre agent ou illisible, il est ignoré et la session en demande une. Une écriture impossible ne coûte que la conservation ; elle se fait à part, sans retenir la session.
5. **Refus.** Si le serveur refuse la licence présentée, ferme la connexion ou se tait plus de 4 s, l'agent recommence **une fois**, sans licence, vers le même hôte et avec les mêmes contrôles (périmètre, certificat, CredSSP, ADR-0026). Il n'en présente plus de toute la session. Une licence refusée par une réponse est supprimée aussitôt. Sans réponse, elle ne l'est que si la connexion sans elle aboutit : la panne peut venir du réseau. Un refus sans licence présentée est définitif (`RDP-E010`), comme avant.
6. **Jamais journalisée.** `ironrdp-connector` écrit les PDU de licence, et les clés qui les protègent, aux niveaux `debug` et `trace` : l'agent coupe ces traces pendant ses étapes de licence. Les erreurs restent journalisées.

Une licence n'ouvre aucun accès : ses événements vont au journal de l'agent, pas à la chaîne d'audit.

| Événement | Cas |
|---|---|
| `rdp.license_kept` | licence délivrée ou renouvelée, conservée |
| `rdp.license_refused` | licence présentée refusée, nouvelle connexion sans elle (`answered` : le serveur a répondu) |
| `rdp.license_dropped`, `rdp.license_drop_failed` | licence refusée supprimée, ou non |
| `rdp.license_file_ignored` | fichier inutilisable |
| `rdp.license_not_kept` | écriture impossible, ou licence vide ou hors bornes |

Le bilan de connexion porte `license_presented` et `license_issued`, et une phase `license_retry` mesure la connexion refusée.

## Conséquences

- Une ferme RDS devient accessible par les deux portes, portail et client natif, qui partagent `RdpDriver::connect`, sans que la cible puisse choisir un hôte hors de l'inventaire.
- Ajouter un hôte à la ferme demande de le déclarer dans Ostena. C'est voulu ; en mode `pki`, seul le nom est à saisir. En mode `pinned`, renouveler le certificat d'un hôte demande aussi une commande.
- L'hôte où une session a vécu se lit dans la chaîne d'audit, sans le journal de l'agent.
- Une session sur ferme ouvre deux connexions et joue CredSSP deux fois. Une fermeture de sessions (ADR-0026) s'ajoute par hôte.
- Une licence refusée coûte une connexion de plus, une seule fois.
- Aucune dépendance nouvelle. `ostena-rdp` dépend désormais d'`ostena-platform` sur tous les systèmes, pour ses fichiers privés.

### Ce que les tests prouvent, et ce que seule une vraie ferme prouvera

Le serveur de test joue le point d'entrée et deux hôtes sur trois adresses de la boucle locale, à travers un vrai contrôle de périmètre. Sont couverts : suivi vers un membre par les deux portes, hôte non membre, adresse hors périmètre ou de métadonnées, mauvais certificat (épinglé et PKI) sans aucun octet de CredSSP, boucles, redirection vers soi-même, jetons, sessions de l'ADR-0026, délai global. CredSSP y passe par NTLM. Le décodeur a sa cible de fuzz (`rdp_redirection`).

Les licences passent par un serveur simulé : délivrance, présentation à un autre membre, renouvellement, refus, silence, coupure, fichiers altérés, journal. **Aucun essai n'a eu lieu avec un vrai serveur de licences.** Les champs reçus et le fichier ont leur cible de fuzz (`rdp_license_file`).

La ferme du laboratoire n'est pas construite : le laboratoire actuel n'a ni rôle RDS, ni machine pour un Broker, deux hôtes et un serveur de licences. Restent à y vérifier :

- que le Broker envoie sa redirection pendant l'ouverture, avant la *Demand Active PDU*, et non après l'ouverture ;
- les champs réellement remplis par Windows Server 2016 à 2025, et la forme du jeton d'un répartiteur ;
- que l'hôte accepte la connexion sans le mot de passe de la PDU, et avec l'identifiant de session 0 non annoncé ;
- Kerberos vers le point d'entrée (SPN du nom de la ferme) puis vers le membre ;
- le **Restricted Admin sur une ferme** : ces sessions sont administratives et le Broker pourrait ne pas les rediriger ; la délégation avec Kerberos serait alors le seul mode utile ;
- la fermeture des sessions (ADR-0026) sur le point d'entrée : derrière un nom de ferme réparti sur plusieurs machines, le canal de gestion peut échouer et faire refuser la session. L'agent ne contrôle pas non plus, après une redirection, qu'aucune session ne reste sur le point d'entrée ;
- les licences d'accès, émises par un vrai serveur de licences, dans les modes par périphérique et par utilisateur. Deux défauts d'`ironrdp-pdu` 0.11.0, à signaler en amont, sont à surveiller :
  - la réponse au défi de plateforme commence par 8 octets nuls de trop, et son propre décodeur la refuse : un serveur strict pourrait ne délivrer **aucune** licence (`RDP-E010`). Le serveur simulé ne contrôle pas cette réponse ;
  - une licence délivrée, coupée après son émetteur, le fait paniquer. Seule une cible au certificat validé peut l'envoyer ; la panique ne coûte que la session (`RDP-E099`).
