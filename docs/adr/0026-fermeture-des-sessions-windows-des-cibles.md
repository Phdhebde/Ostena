# ADR-0026 : Fermeture des sessions Windows des cibles RDP

- **Statut** : Proposé
- **Date** : 2026-11-27 ; révision du 2026-11-27 : points à trancher décidés (agent Debian, canal de gestion par nom DNS et Kerberos, signature SMB), section 7 ; révision du 2026-12-25 : fermeture laissée à la cible là où l'agent ne le peut pas (décision du responsable du projet), section 8
- **Complète** : ADR-0019 (driver RDP)

## Contexte

En fin de session, le driver RDP envoie la déconnexion MCS (*Disconnect Provider Ultimatum*) et ferme le transport. Pour Windows, c'est une **déconnexion** : la session reste ouverte sur la cible, programmes et identifiants compris. La connexion suivante sur le même compte cible s'y **rattache** (comportement par défaut, une session par utilisateur).

Conséquence constatée en CI : une session Restricted Admin, qui ne transmet aucun secret à la cible, a repris la session ouverte juste avant en délégation du mot de passe. Elle disposait donc du mot de passe délégué en mémoire (identifiants réseau de la session) et des fenêtres de l'administrateur précédent. C'est un défaut de sécurité : l'isolement entre deux sessions, deux administrateurs et deux modes d'authentification n'existe plus. La CI a été contournée par un compte par mode (#75). Les réglages de la cible `fResetBroken` et `MaxDisconnectionTime` (1 s) n'y ont rien changé.

Ce que permet le protocole ([MS-RDPBCGR]) :

- le client n'a **aucune PDU de fermeture de session** (*logoff*) ;
- la *Shutdown Request PDU* (2.2.2.1) ne ferme rien : le serveur répond par la *Shutdown Request Denied PDU* dès qu'un utilisateur est connecté à la session (3.3.5.4.1), et la fin de la connexion ne fait que déconnecter ;
- en revanche, le serveur annonce l'identifiant de la session ouverte dans sa notification d'ouverture (*Save Session Info PDU*, 2.2.10.1, `TS_LOGON_INFO` et `TS_LOGON_INFO_VERSION_2`), que le client demande (`INFO_LOGONNOTIFY`, déjà posé par le connecteur).

Agir sur la session par des frappes simulées (menu de fermeture) ou un shell de remplacement serait fragile et contournable. La fermeture passe donc **hors de RDP**, par l'interface de gestion des sessions Bureau à distance de la cible (API WTS de Windows, RPC sur les canaux nommés de la cible). Aucun agent n'est installé sur la cible.

## Décision

### 1. En fin de session, l'agent ferme la session Windows

Après la fin de la boucle de session, quelle qu'en soit la cause (arrêt demandé, fin par la cible, erreur), l'agent :

1. reprend l'identifiant de session lu dans la *Save Session Info PDU* ;
2. ouvre une vue sur les sessions de la cible (nom DNS vérifié, identifiants du compte, sections 4 et 7) ;
3. attend au plus 3 s que la cible voie cette session déconnectée, puis la ferme (`WTSLogoffSession`, en attendant la fin de la fermeture) ; si elle a déjà disparu (l'utilisateur s'est déconnecté lui-même), rien à faire ;
4. sans identifiant (notification absente), ferme toutes les sessions **déconnectées** du compte.

Une session restée tenue par une connexion après le délai (une autre connexion l'a reprise) n'est **pas** fermée : l'échec est journalisé (`RDP-E019`) et la session suivante sera refusée (section 2). La fermeture est bornée à 20 s ; `close()` du driver l'attend.

### 2. Avant une session, l'agent ferme les sessions laissées, ou refuse

Avant la connexion TCP, l'agent liste les sessions de la cible et retient celles du compte (même nom d'utilisateur, et même domaine si le compte en nomme un, sans tenir compte de la casse) :

- une session du compte **tenue par un client** (états *Active*, *Connected*, *ConnectQuery*, *Shadow*) : la nouvelle connexion la reprendrait. **Refus** (`RDP-E018`), sans rien fermer ;
- toute autre session du compte (déconnectée, en cours de réinitialisation…) est **fermée**, puis l'agent vérifie qu'aucune session déconnectée du compte ne reste ;
- toute impossibilité (pas de mécanisme sur l'agent, identifiants refusés, cible injoignable par RPC, fermeture refusée) : **refus** (`RDP-E019`).

C'est le comportement par défaut, le plus sûr. Le temps passé est mesuré dans la phase `sessions` du bilan de connexion (`ConnectReport`), à part de l'établissement RDP ; quand il n'y a rien à fermer, c'est une liste par RPC (quelques allers-retours).

### 3. Une seule option d'affaiblissement, refusée en production

```toml
[rdp]
disconnected_sessions = "logoff"   # défaut ; "keep" : CFG-P022, refusé en production
```

`keep` désactive les sections 1 et 2 : les sessions restent déconnectées et une connexion suivante peut s'y rattacher. Il est refusé à la validation de la configuration en production (`CFG-P022`), refusé aussi par le driver (`RDP-E019`), et journalisé à chaque session en développement (`rdp.session_cleanup_skipped`). Il sert aux essais sur une machine sans gestion à distance des sessions.

### 4. Mécanisme : API WTS de l'agent Windows

- `ostena-platform::wts` (seule crate où vit l'`unsafe`, chaque bloc commenté `SAFETY` et testé sous Windows) : `WTSOpenServerW`, `WTSEnumerateSessionsExW` (niveau 1 : identifiant, état, utilisateur, domaine), `WTSLogoffSession`, `WTSCloseServer`. Aucune nouvelle crate : `windows-sys`, déjà présente, avec la fonctionnalité `Win32_System_RemoteDesktop`.
- **Identifiants** : le fil qui travaille emprunte un jeton `LOGON32_LOGON_NEW_CREDENTIALS` du compte cible (`LogonUserW`) ; ces identifiants ne servent qu'à l'authentification sortante, jamais à une ouverture de session locale sur l'agent. Le mot de passe est relu dans la source des secrets à chaque usage, converti dans un tampon effacé après l'appel. Le compte est celui de la session : un administrateur de la cible (exigé par le Restricted Admin) peut lister et fermer ses sessions ; un compte non administrateur doit en avoir reçu le droit sur l'écouteur RDP, sinon la session est refusée.
- **Fil dédié** : l'emprunt d'identité est lié au fil. Chaque opération tourne sur un fil créé pour elle, qui se termine avec elle : un échec de `RevertToSelf` ne peut pas donner cette identité à une autre tâche.
- **Périmètre et authentification** : voir la section 7 (vue ouverte par le nom DNS de la cible, vérifié contre l'adresse épinglée ; Kerberos ; signature SMB).
- **Domaine** : `DOMAINE\compte` tel quel ; `compte@royaume` en nom principal, sans domaine ; un compte local de la cible s'authentifie dans le domaine de la machine (premier label de son nom DNS dans l'inventaire).
- **Agent Debian** : l'API WTS n'existe pas. Réimplémenter l'interface RPC de gestion des sessions ([MS-TSTS]) sur SMB 2 et DCE/RPC est hors de portée de ce correctif. La fermeture y est donc **impossible** : la session est refusée (`RDP-E019`). **Décision du 2026-11-27 : en M2, un agent Debian n'ouvre pas de session RDP** (comportement ci-dessus, sans option). Un client [MS-TSTS] sur SMB 2 est inscrit comme suite **après M2** ; il devra suivre les règles de la section 7 (nom vérifié, Kerberos, signature SMB).
- **Côté driver** (`ostena-rdp::target_sessions`) : la règle (quelles sessions fermer, quand refuser) est indépendante du mécanisme (trait `SessionControl`), testée sous Linux avec une cible simulée.

### 5. Défense en profondeur : stratégie des cibles

La fermeture par l'agent ne couvre pas un agent arrêté brutalement ni une coupure réseau entre la fin de session et la fermeture. Les cibles doivent donc aussi fermer elles-mêmes les sessions déconnectées. **Prérequis documenté** (stratégie de groupe, *Configuration ordinateur > Modèles d'administration > Composants Windows > Services Bureau à distance > Hôte de session Bureau à distance*) :

| Réglage (stratégie) | Valeur | Registre (`HKLM\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services`) |
|---|---|---|
| *Limites de temps de session* : définir une limite de temps pour les sessions déconnectées | 1 minute | `MaxDisconnectionTime` = 60000 |
| *Limites de temps de session* : mettre fin à la session quand les limites de temps sont atteintes | activé | `fResetBroken` = 1 |
| *Connexions* : restreindre chaque utilisateur à une seule session | activé | `fSingleSessionPerUser` = 1 |
| *Connexions* : configurer l'intervalle de conservation des connexions actives | 1 minute | `KeepAliveEnable` = 1, `KeepAliveInterval` = 1 (indispensable avec la section 8) |
| *Connexions* : autoriser la gestion à distance des sessions (RPC) | activé | `AllowRemoteRPC` = 1 (`HKLM\SYSTEM\CurrentControlSet\Control\Terminal Server`) |

| *Paramètres de sécurité > Options de sécurité* : serveur réseau Microsoft, signer numériquement les communications (toujours) | activé | `RequireSecuritySignature` = 1 (`HKLM\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters`) |

La plus petite durée proposée par la stratégie est 1 minute : c'est une fenêtre de rattachement que seule la fermeture par l'agent supprime. `AllowRemoteRPC` et l'accès de l'agent au port 445 de la cible (canaux nommés de gestion des sessions) sont nécessaires au mécanisme de la section 4. La **signature SMB exigée** est un prérequis, contrôlé par l'agent (section 7).

### 6. Codes et événements

| Code | Cas | Événement |
|---|---|---|
| `ACC-E014` (core) | la cible ferme elle-même ses sessions, et peut encore tenir celle d'une autre personne (section 8) | `access.web_refused` ou `access.session_refused` |
| `RDP-E018` | une session du même compte est tenue par une autre connexion : refus | `rdp.session_in_use` |
| `RDP-E019` | sessions du compte impossibles à lister ou à fermer, aucun mécanisme sur l'agent, ou `keep` en production | `rdp.session_cleanup_failed` |
| `AGT-E013` | échec de l'API WTS (`ostena-platform`), repris dans le message de `RDP-E019` | — |
| `CFG-P022` | `rdp.disconnected_sessions = "keep"` en production | `config.weakening` en développement |
| `RDP-E021` | canal de gestion refusé : cible sans nom DNS, nom refusé par le contrôle de périmètre, ou nom qui ne résout pas vers l'adresse épinglée (section 7) | `rdp.session_channel_refused` |
| `RDP-E022` | aucun ticket Kerberos pour `cifs/<nom>` et NTLM non admis sur le canal (production, ou `ntlm_fallback = false`) | `rdp.session_channel_ntlm_refused` |
| `RDP-E023` | la cible n'exige pas la signature SMB, en production | `rdp.smb_signing_refused` |
| `AGT-E014` | ticket Kerberos du canal impossible (`ostena-platform`), repris dans le message de `RDP-E022` | — |

Événements de succès et d'avertissement :

- `rdp.session_logged_off` (info) : `target`, `session` (identifiant sur la cible), `state` (état avant fermeture), `moment` (`before` ou `end`) ;
- `rdp.session_cleanup_skipped` (warn, `code = CFG-P022`) : sessions laissées déconnectées en développement ;
- `rdp.session_channel_ntlm` (warn) : `target`, `server`, `moment` ; canal ouvert sans ticket Kerberos, NTLM admis (développement avec `ntlm_fallback`) ;
- `rdp.smb_signing_not_required` (warn) : `target`, `server` ; la cible n'exige pas la signature SMB (développement) ;
- `rdp.session_closed` (debug) : `reason` ; raison d'une fermeture de la connexion vue par le transport.

### 7. Canal de gestion des sessions : nom DNS vérifié, Kerberos, signature SMB

Décision du 2026-11-27. Le canal de gestion (RPC sur les canaux nommés de la cible, donc SMB sur le port 445) suit les mêmes règles que la connexion RDP :

1. **Nom DNS obligatoire** : la vue est ouverte par le nom DNS de la cible (celui de l'inventaire, sinon celui de l'épinglage). Sans nom, refus (`RDP-E021`) : une adresse n'a pas de nom principal de service, donc pas de Kerberos.
2. **Nom vérifié par le contrôle de périmètre** : avant la première ouverture, l'agent résout ce nom par la portée du groupe de passerelles (`ostena-scope`, résolution unique, règles et plancher appliqués **pour le port 445**) et exige que l'adresse épinglée de la session figure parmi les adresses obtenues. Sinon, refus (`RDP-E021`). Les règles d'autorisation des cibles RDP doivent donc ouvrir le port 445 en plus du port RDP.
3. **Kerberos exigé** : sur le fil qui emprunte l'identité du compte, l'agent demande d'abord par SSPI (paquet Kerberos seul) un ticket de service pour `cifs/<nom>` ; le ticket reste dans le cache de cette session d'ouverture, où le client SMB de Windows le prend pour authentifier le canal. Sans ticket, la vue n'est pas ouverte (`AGT-E014`, `RDP-E022`) : NTLM n'est jamais laissé à la négociation de Windows. NTLM n'est admis sur ce canal qu'en développement avec `rdp.ntlm_fallback = true` (événement `rdp.session_channel_ntlm`) : la règle suit `ntlm_fallback = false` et le refus en production, sans nouvelle option.
4. **Signature SMB contrôlée** : avant la première ouverture, l'agent envoie à l'adresse épinglée, port 445, une seule requête SMB 2 NEGOTIATE ([MS-SMB2] 2.2.3, dialectes 2.0.2 à 3.0.2, sans session ni authentification) et lit dans la réponse le drapeau `SMB2_NEGOTIATE_SIGNING_REQUIRED` (2.2.4). Une cible qui n'exige pas la signature est refusée en production (`RDP-E023`), signalée en développement (`rdp.smb_signing_not_required`). L'analyseur de la réponse a sa cible de fuzz (`rdp_smb_negotiate`).

**Pourquoi le nom et l'adresse** : Windows résout le nom une seconde fois pour ouvrir le canal ; l'agent ne peut pas lui imposer l'adresse. La vérification par le contrôle de périmètre garantit que le nom désigne, au moment de la session, la cible épinglée et une adresse admise ; l'authentification mutuelle Kerberos lie ensuite le canal au compte de machine qui détient la clé de `cifs/<nom>` : un DNS falsifié entre les deux résolutions mène à un serveur qui ne peut pas répondre au ticket.

**Conséquence** : en production, une cible RDP doit être membre d'un domaine joignable par l'agent (KDC), inscrite par son nom DNS, et exiger la signature SMB. Une cible hors domaine (compte local seul) ne peut plus être ouverte en production, sauf par la section 8.

**CI** : le runner Windows n'appartient à aucun domaine. La cible y est connue par un nom du laboratoire, `target.ostena.test`, que le script de la CI associe à `127.0.0.1` dans le fichier hosts : l'épinglage, la vérification du nom par la portée et l'ouverture de la vue par ce nom passent par le code de production, sans dérogation. `localhost` ne convient pas : le contrôle de périmètre le refuse toujours (nom réservé). Le nom de la machine ne convient pas non plus : il résout vers les adresses des interfaces, pas vers l'adresse épinglée de la boucle locale. Kerberos y étant impossible, la CI prouve le refus en production (`RDP-E022`, avec `AGT-E014`) et ouvre les sessions en développement, NTLM admis ; le script déclare le nom du laboratoire comme nom de la machine pour NTLM (`BackConnectionHostNames`) et exige la signature SMB, que l'agent lit sur la vraie cible. Le chemin Kerberos complet (ticket obtenu, canal authentifié) relève du laboratoire (ADR-0025), sur une cible membre d'un domaine.

### 8. Là où l'agent ne le peut pas, la cible ferme elle-même (2026-12-25)

**Le cas.** Trois sortes de cibles n'offrent ni Kerberos ni port 445 à l'agent : celles qu'on ouvre par un compte local géré par LAPS, celles qui sont derrière la RD Gateway du client, et les postes joints à Entra ID seulement ([ADR-0049](0049-acces-aux-parcs-windows-existants.md)). La section 7 les refuse en production.

**La décision.** L'administrateur peut déclarer, **ressource par ressource**, que la cible ferme elle-même ses sessions par la stratégie de la section 5 :

```console
$ ostena core resource session-end pc-compta windows     # retour : … ostena
```

L'agent n'ouvre alors plus de canal de gestion pour cette ressource, avant ni après la session (`rdp.session_end_by_target` à chaque session). Le reste ne change pas : certificat épinglé, NLA, Restricted Admin.

**Ce que fait le core à la place.** Entre la coupure et la fermeture par Windows, la session existe encore, et la connexion suivante sur ce compte la reprendrait. Le core refuse donc l'accès à toute **autre** personne (`ACC-E014`) :

| Session précédente, d'une autre personne | Attente |
|---|---|
| ouverte | jusqu'à sa fin |
| finie normalement | 2 minutes après que le core l'apprend |
| finie par une erreur | 5 minutes : la cible doit d'abord constater la coupure |
| sans bilan de l'agent (agent disparu) | jusqu'à la durée maximale de la session, puis 5 minutes |

- La même personne ne retrouve que ses propres fenêtres : elle n'attend pas.
- Le compte est comparé sans son domaine, et la machine par son adresse **et** son nom DNS : deux ressources d'une même machine s'attendent l'une l'autre. Une machine inscrite sous une adresse ici et sous un autre nom là, sans nom DNS commun, n'est pas reconnue.
- La vérification se fait à la demande puis de nouveau à l'ouverture, sous un verrou par compte : deux personnes ne passent pas ensemble.
- Une ferme garde la fermeture par l'agent : ses machines sont membres d'un domaine.

**Ce que cela ne garantit pas.** Ostena ne peut pas vérifier que la stratégie est en place. Sans elle, la session reste ouverte et la personne suivante pourrait la reprendre après l'attente. C'est le risque accepté, borné aux ressources déclarées et écrit dans l'audit (`resource.session_end_set`, accordant). De même, une session ouverte hors d'Ostena sur ce compte serait reprise : réservez le compte au bastion.

**Écarté** : admettre NTLM sur le port 445 pour les comptes LAPS. Il ne servirait que l'un des trois cas, et rouvrirait le relais que la section 7 ferme.

## Conséquences

- Deux sessions successives sur le même compte cible n'ont plus rien en commun : une session Restricted Admin ne peut plus hériter d'un mot de passe délégué ni des fenêtres d'un autre administrateur. Le test de CI le vérifie sur une vraie cible Windows avec **un seul compte** pour les deux modes (délégation puis Restricted Admin), et vérifie qu'une session laissée déconnectée est fermée avant la connexion suivante ; le contournement « un compte par mode » est retiré.
- Une session ouverte sur le même compte en dehors d'Ostena (console, autre poste) bloque l'accès par le bastion (`RDP-E018`) au lieu d'être reprise. C'est voulu : la reprise déconnecterait cet utilisateur et donnerait sa session à un autre.
- Ce que l'utilisateur laisse ouvert dans sa session est perdu à la fin : il n'y a plus de reprise d'une session interrompue. Une reconnexion après une coupure du navigateur ouvre une session neuve.
- La connexion ajoute une liste des sessions par RPC (quelques allers-retours vers la cible) ; la fermeture d'une session laissée, rare, prend une à quelques secondes.
- **Agent Debian : pas de RDP en M2** (section 4, décidé) ; le client [MS-TSTS] sur SMB 2 vient après M2.
- L'agent Windows a besoin d'un flux vers le port 445 des cibles, en plus de 3389, admis par les règles du contrôle de périmètre.
- **En production, les cibles RDP sont membres d'un domaine**, inscrites par leur nom DNS, et exigent la signature SMB (section 7).
- Le test sur un seul compte a révélé un défaut du transport, corrigé avec cette décision : les octets clairs de TLS n'étaient vidés qu'après toute une lecture TCP ; au-delà de 16 Kio retenus, la lecture suivante échouait et la boucle prenait l'erreur pour une fin de session par la cible. La rafale graphique qui suit l'ouverture de session fermait ainsi des sessions de la CI par intermittence. Ils sont désormais vidés après chaque lot d'enregistrements (test unitaire du transport).

### Limites connues

- **Kerberos du canal** : l'agent prouve qu'un ticket pour `cifs/<nom>` est obtenu, dans la session d'ouverture qui sert au canal, avant de l'ouvrir ; il n'observe pas le paquet que le client SMB de Windows négocie ensuite. Avec un ticket en cache, Windows choisit Kerberos ; la signature SMB exigée par la cible ferme le relais restant. La stratégie « restreindre NTLM : trafic sortant » sur l'agent Windows est recommandée en complément.
- En CI, la cible est la machine de l'agent (boucle locale), hors domaine : le chemin Kerberos n'y est prouvé que par son refus. Le laboratoire (ADR-0025) doit couvrir une cible distante membre d'un domaine (ticket obtenu, canal ouvert, signature exigée).
- La correspondance entre une session et le compte se fait sur les noms : sans domaine dans le compte, un homonyme d'un autre domaine est traité comme le compte (une fermeture de trop d'une session déconnectée, ou un refus de trop), jamais l'inverse.
- Les sessions ouvertes par un agent arrêté brutalement restent déconnectées jusqu'à la limite de la stratégie de la cible (section 5), ou jusqu'à la connexion suivante sur le compte, qui les ferme.

### Points tranchés (2026-11-27)

1. **Agent Debian** : RDP refusé en M2 ; client [MS-TSTS] sur SMB 2 après M2 (section 4).
2. **Canal de gestion** : nom DNS vérifié par le contrôle de périmètre, Kerberos exigé (NTLM refusé en production), signature SMB exigée et contrôlée (section 7).
