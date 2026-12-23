# ADR-0042 : Fermes RDS et redirection par le Connection Broker

- **Statut** : Proposé
  - PR 6 (jalon M4, lot L13a) : décodage de la redirection et suivi vers un membre déclaré de la ferme, dans `ostena-rdp`. Le raccordement à l'inventaire du core reste à faire (section 7).
  - PR 18 (jalon M4) : licences d'accès par ferme et ferme du laboratoire.
- **Date** : 2026-12-23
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
- **Licences** : l'agent garde sur toute la ferme l'identité de client dérivée de la cible, et présente à chaque hôte la dernière licence reçue. La conservation par ferme est l'objet de la PR 18.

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

### 7. Raccordement au core (à faire)

Le driver est prêt ; il manque ce qui remplit `farm` :

1. **Migration** : table `rdp_farm_member` (`resource_id` vers `resource`, `name` avec la contrainte de `rdp_target_name`, `certificate_sha256 bytea` de 32 octets facultatif, clé primaire `(resource_id, lower(name))`), et colonne `resource.rdp_load_balance_info text`, de 1 à 238 caractères ASCII imprimables, admise seulement avec `rdp_port`. Au plus 64 membres par ressource, vérifié par la commande. Droits des rôles du core comme pour `resource`.
2. **Décision d'accès** (`ostena-core::access`) : lire les membres avec la ressource et les ajouter à `Target::Rdp`. Le core contrôle à l'enregistrement le nom de chaque membre contre le périmètre du groupe, comme pour la cible ; l'agent garde le dernier mot.
3. **Message du tunnel** : `RdpTargetParams` (`ostena-tunnel::control`) reçoit `farm: Option<…>`, de même forme JSON que la section 1, omis s'il est absent. Le driver refuse les champs inconnus : un **agent antérieur** à cette PR refuse la session (`RDP-E017`) si la ressource a une ferme, et rien ne change pour les autres ressources. 64 membres tiennent dans la borne de 32 Kio (`MAX_RDP_PARAMS`). Le test `the_parameters_of_the_core_are_those_of_the_driver` est à étendre.
4. **CLI et API** : ajouter, retirer et lister les membres, avec l'empreinte ; fixer l'information de répartition. Chaque changement est audité comme un changement de cible.
5. **Audit de la session** : l'agent doit renvoyer le membre atteint (`redirected_to`) dans son bilan, et le core l'inscrire dans l'événement de session. **Tant que ce n'est pas fait, l'hôte final n'est que dans le journal de l'agent.**
6. **Pare-feu et DNS** : l'agent doit joindre chaque membre sur le port RDP et sur 445 (ADR-0026) ; les règles de périmètre du groupe doivent les couvrir.

## Conséquences

- Une ferme RDS devient accessible par les deux portes, portail et client natif, qui partagent `RdpDriver::connect`, sans que la cible puisse choisir un hôte hors de l'inventaire.
- Ajouter un hôte à la ferme demande de le déclarer dans Ostena. C'est voulu ; en mode `pki`, seul le nom est à saisir.
- Une session sur ferme ouvre deux connexions et joue CredSSP deux fois. Une fermeture de sessions (ADR-0026) s'ajoute par hôte.
- Aucune dépendance nouvelle.

### Ce que les tests prouvent, et ce que seule une vraie ferme prouvera

Le serveur de test joue le point d'entrée et deux hôtes sur trois adresses de la boucle locale, à travers un vrai contrôle de périmètre. Sont couverts : suivi vers un membre par les deux portes, hôte non membre, adresse hors périmètre ou de métadonnées, mauvais certificat (épinglé et PKI) sans aucun octet de CredSSP, boucles, redirection vers soi-même, jetons, sessions de l'ADR-0026, délai global. CredSSP y passe par NTLM. Le décodeur a sa cible de fuzz (`rdp_redirection`).

Restent à vérifier sur la ferme du laboratoire (PR 18) :

- que le Broker envoie sa redirection pendant l'ouverture, avant la *Demand Active PDU*, et non après l'ouverture ;
- les champs réellement remplis par Windows Server 2016 à 2025, et la forme du jeton d'un répartiteur ;
- que l'hôte accepte la connexion sans le mot de passe de la PDU, et avec l'identifiant de session 0 non annoncé ;
- Kerberos vers le point d'entrée (SPN du nom de la ferme) puis vers le membre ;
- le **Restricted Admin sur une ferme** : ces sessions sont administratives et le Broker pourrait ne pas les rediriger ; la délégation avec Kerberos serait alors le seul mode utile ;
- la fermeture des sessions (ADR-0026) sur le point d'entrée : derrière un nom de ferme réparti sur plusieurs machines, le canal de gestion peut échouer et faire refuser la session. L'agent ne contrôle pas non plus, après une redirection, qu'aucune session ne reste sur le point d'entrée ;
- les licences d'accès, émises par un vrai serveur de licences.
