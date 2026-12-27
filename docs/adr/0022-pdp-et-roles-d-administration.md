# ADR-0022 : PDP compilé en mémoire et rôles d'administration séparés

- **Statut** : Accepté.
  - PR 10a : crate `ostena-policy` (modèle, compilation, décision, installation, rôles), banc.
  - PR 10b : le core décide des accès SSH par le PDP, chargé depuis les droits, avec le rechargement, l'invalidation et les événements d'audit. S'y ajoutent l'option de cumul des rôles (`CFG-P023`) et les contrôles de séparation, au démarrage et à l'attribution d'un rôle.
  - PR 10c : migration 11 (groupes de comptes, règles sur des groupes, interdictions, rôles `policy` et `audit`, ligne de version de la politique), commandes d'administration, `admin.role_cumulation_used` et le champ `restricted_by`.
  - PR 16a (ADR-0020) : catalogue de l'utilisateur pour le portail.
  - 2026-12-23 : fonctions des bureaux (migration `0033_desktop_functions`), voir « Fonctions des bureaux ».
  - 2026-12-23 : décisions sur un instant passé, par le même PDP (ADR-0040) : `decisions_of_user`, `decisions_on_account`. Sur `access_right`, le service ne modifie plus que la révocation (migration 35).
  - 2026-12-24 : une règle suspendue pour une personne ne vaut plus pour elle (ADR-0040, section 10, migration 39). Le rôle `policy` revoit les droits, le rôle `admin` ouvre les campagnes et rétablit.
  - 2026-12-26 : le cumul de rôles est déconseillé et non plus interdit ; un accord nominatif, audité, le permet compte par compte (`user_role.accepted`, migration 59, [ADR-0052](0052-administration-des-personnes-et-des-droits.md)).
  - 2026-12-27 : l'usage d'un cumul n'est plus écrit à chaque lecture, mais une fois par session de connexion et par rôle ; chaque modification reste écrite.
  - 2026-12-27 : un rôle se donne aussi en partie, sur un seul groupe et jusqu'à une date (migration 64, [ADR-0057](0057-droits-d-administration-en-detail.md)). Chaque route demande une permission, et non plus un rôle.
- **Date** : 2026-11-26

## Contexte

Au jalon M1, le core décide d'un accès SSH par une requête SQL dans la transaction du grant (ADR-0014) : un droit `access_right` relie **un utilisateur à un compte** d'une ressource, pour un protocole, avec une fin obligatoire. La PR 4a y ajoute les **fonctions** d'un droit (transferts, redirections de ports, d'agent, X11), signées dans les droits du grant (ADR-0004). La PR 9c ajoute les **groupes d'utilisateurs** alimentés par les sources d'identité (`user_group`, `user_group_member`, migration `0009`, ADR-0021).

Le modèle « un droit par utilisateur et par compte » ne tient pas à l'échelle visée : un parc de dizaines de milliers de ressources administré par des équipes. Il faut des autorisations du type **groupe d'utilisateurs × groupe de comptes × protocoles × fonctions**, et des **interdictions** qui priment, pour retirer un accès ou une fonction sans réécrire les autorisations.

Contraintes :

- **latence** : la décision est sur le chemin de l'établissement d'une session (< 5 s au total) et de chaque requête du portail qui liste les cibles autorisées ; critère du plan M2 : **p99 < 1 ms pour 10 000 autorisations et 50 000 ressources** ;
- **empreinte** : la politique tient en mémoire du core, sans base supplémentaire ni moteur externe ; pas de dépendance nouvelle ;
- **sécurité par défaut** : refus par défaut, l'interdiction l'emporte, une erreur ou une politique illisible refuse ;
- **testable seule** : comme les crates protocolaires, sans base ni API, avec des tests de propriétés ;
- **séparation des pouvoirs** : celui qui peut élargir un accès ne doit pas être celui qui lit la trace de cet accès (exigence habituelle d'une évaluation CSPN). Aujourd'hui, le seul rôle d'administration est `admin` (ADR-0020).

## Décision

### La crate `ostena-policy`

Point de décision (PDP) **pur** : ni base, ni API, ni entrée-sortie. Seule dépendance : `thiserror`, déjà dans le binaire. Le core lit la politique dans PostgreSQL, la donne à la crate sous forme d'un `Snapshot`, et installe le résultat compilé.

Alternatives écartées :

- **requête SQL à chaque décision** (l'existant) : avec des groupes des deux côtés, la requête joint quatre tables et sa latence dépend de la charge de la base ; le portail, qui évalue chaque cible du catalogue, multiplierait les requêtes ;
- **moteur de politiques générique** (langage de règles embarqué, ou service externe) : dépendances lourdes, et l'expressivité n'est pas souhaitée : un modèle fermé se vérifie, s'explique à un évaluateur et se teste exhaustivement.

### Modèle

Un `Snapshot` porte une **version** et trois listes :

| Élément | Contenu |
|---|---|
| membres des groupes d'utilisateurs | `(groupe, utilisateur)`, **à plat** : les sources résolvent les groupes imbriqués (ADR-0021) |
| membres des groupes de comptes | `(groupe de comptes, compte)` |
| règles | identifiant, sujet, cible, protocoles, effet, fenêtre de validité |

- **Sujet** : un utilisateur ou un groupe d'utilisateurs. **Cible** : un compte ou un groupe de comptes. Un droit `access_right` de l'ADR-0014 est donc une règle « utilisateur × compte » : il se charge **sans migration**.
- **Protocoles** : un ensemble non vide parmi SSH, RDP, VNC, web (valeurs du grant).
- **Effet** :
  - `Allow { functions, max_session_secs }` : autorise, avec ces fonctions, des sessions de 60 s à 12 h ;
  - `Deny` : refuse l'accès, quelles que soient les autorisations ;
  - `DenyFunctions(f)` : retire ces fonctions, l'accès restant décidé par les autorisations.
- **Fenêtre** `[valid_from, valid_until)`, en secondes Unix. Une autorisation **finit toujours**, 366 jours au plus, comme un droit. Une interdiction peut durer indéfiniment (`u64::MAX`) : la faire durer n'élargit rien.
- Un groupe nommé par une règle et absent des membres est vide.

**Fonctions.** Le bit d'une fonction est celui des droits du grant (ADR-0004) : presse-papiers vers la cible (0) et depuis la cible (1), dépôt (2) et récupération de fichiers (3), redirection de lecteurs (4), d'imprimante (5), audio (6), redirection de ports SSH (7), d'agent SSH (8), X11 (9). Noms : ceux de la PR 4a (`port-forwarding`, `agent-forwarding`, `x11-forwarding`), `upload`, `download`, `clipboard-to-target`, `clipboard-from-target`, `drive-redirection`, `printer-redirection`, `audio-redirection` ; `transfer` et `clipboard` nomment les deux sens.

Chaque protocole n'accorde que les fonctions qui ont un sens pour lui, quoi que dise la règle :

| Protocole | Fonctions possibles |
|---|---|
| SSH | transferts (les deux sens ensemble), redirections de ports, d'agent, X11 |
| RDP | presse-papiers, transferts, lecteurs, imprimante, audio |
| VNC | presse-papiers |
| web | presse-papiers (navigateur isolé seulement, ADR-0013), transferts, écriture |

En SSH, un transfert dans **un seul sens** n'est jamais accordé : l'agent ne sait pas séparer les sens de `sftp`, `scp` et `rsync` (ADR-0004, bits 2 et 3 ensemble) ; accorder les deux élargirait la règle, on retire donc les deux.

### Fonctions des bureaux

*Ajout du 2026-12-23.* Jusque-là, une règle ne pouvait nommer que les fonctions SSH et web : aucun grant RDP ni VNC ne portait de fonction, et le presse-papiers comme les lecteurs restaient fermés, quoi que veuille l'exploitant. La migration `0033_desktop_functions` (réversible) ajoute `clipboard-to-target`, `clipboard-from-target` et `drive-redirection` aux droits et aux règles ; `clipboard` est admis à la saisie et enregistre les deux sens. Aucune règle existante ne gagne une fonction.

Le grant ne porte que ce que sa porte sait servir :

| Porte | Fonctions du grant |
|---|---|
| RDP dans le portail | presse-papiers |
| RDP natif (mot de passe unique, fichier `.rdp`, RD Gateway) | presse-papiers ; lecteurs du poste avec `transfer`, `upload` ou `download` |
| VNC, portail et natif | presse-papiers |

En RDP, un fichier ne passe que par un lecteur, et un lecteur ne sert qu'aux fichiers : l'un sans l'autre ne donne ni l'un ni l'autre. L'imprimante et l'audio ne sont pas servis et ne peuvent pas être accordés. Une **demande d'accès** peut nommer les fonctions de son protocole ([ADR-0039](0039-approbations-multiples-et-tickets.md), section 8).

### Décision

Pour une demande (utilisateur, compte, protocole, fonctions voulues, instant) :

1. pas de politique installée, ou politique invalidée : **refus `POL-E003`** ;
2. on lit **seulement** les règles du compte et celles de ses groupes de comptes, et on garde celles qui portent le protocole, sont valides à l'instant et dont le sujet est l'utilisateur ou l'un de ses groupes ;
3. une **interdiction** s'applique : **refus `POL-E002`**, qui nomme la plus petite règle interdisante ;
4. aucune autorisation : **refus par défaut `POL-E001`** ;
5. sinon, **une seule autorisation est retenue**, dans cet ordre : celle qui porte toutes les fonctions voulues (pour le protocole), puis des fichiers aussi grands que voulu (s'il s'agit de décider de nouveau d'une session), puis celle qui finit le plus tard, puis la plus longue session, puis la **plus petite** taille maximale par fichier, puis le plus petit identifiant (amendement du 2026-12-23). Les fonctions de plusieurs autorisations **ne s'additionnent pas**, comme pour les droits (ADR-0014, révision de la PR 4a) : l'autorisation retenue est celle que l'audit nomme et que l'ouverture de session vérifie de nouveau ;
6. les fonctions des interdictions de fonctions qui s'appliquent sont retirées ; la décision indique les fonctions voulues mais non accordées (`missing`) et, si des fonctions ont été retirées, la plus petite interdiction de fonctions en cause (`restricted_by`) ;
7. la durée maximale de session est celle de l'autorisation, bornée par le temps restant jusqu'à sa fin ;
8. la taille maximale par fichier est celle de l'autorisation retenue, jamais celle d'une autre (testé par propriété) ; elle n'est rendue que si un transfert est accordé.

Le résultat ne dépend pas de l'ordre des listes du `Snapshot` (testé), et la décision **n'alloue pas** (testé avec `dhat`).

### Compilation

`CompiledPolicy::compile` vérifie **toute** la politique avant d'en indexer quoi que ce soit : règle en double, sans protocole, fenêtre vide, autorisation de plus de 366 jours ou de session hors de [60 s, 12 h], interdiction de fonctions vide, liste de plus de 2²⁴ éléments. Une seule erreur refuse la politique entière (`POL-E004`), et la politique en place reste.

Chaque identifiant (UUID, 128 bits) reçoit un index dense ; les relations (groupes d'un utilisateur, groupes d'un compte, règles d'un compte, règles d'un groupe de comptes) sont des tableaux triés, un tableau de décalages et un de données par relation, sans allocation par élément. Une décision coûte deux recherches dans une table de hachage, puis, par règle candidate, une recherche dichotomique dans les groupes de l'utilisateur. La mémoire est **linéaire** dans la taille de la politique : une règle sur un groupe de 50 000 comptes ne coûte qu'une entrée, les appartenances ne sont jamais multipliées par les règles.

### Installation et invalidation

Un `Pdp` tient la politique en place derrière un verrou en lecture-écriture. Une décision prend le verrou en lecture le temps de cloner un `Arc`, puis décide hors du verrou : une installation n'attend jamais une décision.

- **Installation** (`install`) : remplace la politique **en entier**. La version ne recule jamais : une version plus ancienne que la plus haute déjà installée est refusée (`POL-E005`), si bien qu'un rechargement lent qui finit après un plus récent ne ramène pas une ancienne politique. La même version est acceptée de nouveau (rechargement après une invalidation).
- **Invalidation** (`invalidate`) : retire la politique ; tout est refusé (`POL-E003`) jusqu'à la prochaine installation. **Échec fermé.**

### Intégration au core

**PR 10b (sans migration).** Les règles sont pour l'instant les droits de l'ADR-0014 :

- **Chargement.** Le core lit en une requête les droits non révoqués et non échus (`access_right`) ; chacun devient une règle « utilisateur × compte » qui autorise ses fonctions (PR 4a) pour son protocole, sur sa fenêtre. Le core compile la politique hors du verrou, puis l'installe. Il la charge **avant d'accepter le premier agent** : un échec arrête le démarrage.
- **Version.** Chaque rechargement reçoit un numéro, propre au processus et croissant. Les rechargements sont **sérialisés et fusionnés** : une demande arrivée pendant une lecture de la base relance une seule lecture après celle-ci, jamais en parallèle. Une lecture lente ne peut donc pas installer des règles plus anciennes.
- **Rechargement.** `right grant` et `right revoke` notifient `policy` sur le canal `ostena_registry` (ADR-0014), dans la transaction du changement ; le core relit tout. **Pendant le rechargement, la politique précédente reste en place** : refuser tout à chaque rechargement couperait le service à chaque changement. Le rejeu des notifications perdues recharge aussi.
- **Échec.** Si le rechargement échoue (base injoignable, politique invalide), la politique est **invalidée** et tout est refusé (`POL-E003`), jusqu'au prochain rechargement réussi ; le rejeu réessaie toutes les 5 s (ADR-0014). Chaque installation est consignée (`policy.installed`), chaque échec aussi (`policy.invalidated`).
- **Décision d'un accès SSH.** À la demande de grant et à l'ouverture de session (avec, comme fonctions voulues, celles signées dans le grant), la décision du PDP remplace la recherche du droit en SQL. La transaction garde ses verrous (ADR-0014) et **confirme** la décision dans la base :
  - autorisation : le droit retenu est relu avec `FOR SHARE` (non révoqué, valide, mêmes utilisateur, compte et protocole, avec toutes les fonctions accordées). Une révocation concurrente attend donc le grant et le trouve, comme avant ;
  - droit introuvable ou révoqué, ou refus par défaut alors qu'un droit valide existe dans la base : la politique est **en retard**. Le core la recharge une fois et décide de nouveau. S'il est encore en retard après ce rechargement, il refuse (`POL-E003`) ;
  - refus par défaut confirmé : `ACC-E006`, comme avant, avec `POL-E001` dans la raison.

  Une autorisation n'est donc jamais plus large que les droits que voit la transaction. Un droit **ajouté** alors qu'un autre droit valide sur le même compte est déjà connu ne sert qu'après le rechargement qui suit sa notification, de l'ordre de la milliseconde.
- **Essai à blanc** (`access check`) : la commande, hors du core, charge la politique depuis la base et décide de la même façon.

**PR 10c (migration 11).**

- **Tables.** `account_group` et `account_group_member` (groupes de comptes, créés par les commandes d'administration, jamais modifiés ni supprimés ; un membre s'ajoute et se retire). `access_rule` : un sujet (un utilisateur, ou un groupe d'utilisateurs `user_group` de la PR 9c), une cible (un compte, ou un groupe de comptes), des protocoles, un effet (`allow`, `deny`, `deny_functions`), des fonctions et une fenêtre. Une règle qui autorise finit dans les 366 jours, comme un droit, ou porte l'instant réservé « sans fin » ; elle peut exiger un accord à chaque fois (`on_request`, [ADR-0052](0052-administration-des-personnes-et-des-droits.md)) ; une interdiction peut n'avoir pas de fin. Une règle se révoque, ne se supprime pas.
- **Rôles.** `user_role` admet `policy` et `audit`.
- **Grant.** `access_grant` nomme le droit (`right_id`) **ou** la règle (`rule_id`) sous lequel il est émis, l'un des deux exactement.
- **Ligne de version** (`policy_version`). Un déclencheur sur `access_right`, `access_rule`, `account_group_member` et `user_group_member` l'augmente dans la transaction de chaque changement, et notifie `policy`. Le chargement lit la version, les règles et les groupes dans une même transaction en lecture répétable : **la version du PDP est celle de la base**. La transaction d'un grant relit la ligne avec `FOR SHARE` et la compare à la version qui a décidé :
  - égales : la décision vaut telle quelle, aucun droit n'est relu ;
  - différentes (ou aucune politique) : la politique est en retard. Le core la recharge une fois et décide de nouveau ; encore en retard, il refuse (`POL-E003`).

  Un changement doit poser un verrou exclusif sur cette ligne : il attend donc les grants en cours, qui l'attendent à leur tour. Cela remplace la détection du retard de la PR 10b, qui ne valait que pour les droits : un droit ajouté, une règle, un membre d'un groupe servent dès le grant suivant, sans attendre la notification.
- **Commandes.** `ostena core rule create|list|revoke`, `ostena core account-group create|add|remove|list`. `ostena core user role-grant` admet `policy` et `audit`.
- **Retour en arrière** (migration 10) : les règles, les groupes de comptes et la ligne de version disparaissent, les rôles `policy` et `audit` sont retirés. S'il existe un grant émis sous une règle, la migration échoue sans rien changer : son droit serait obligatoire dans le schéma 10.

### Codes

| Code | Signification |
|---|---|
| `POL-E001` | aucune autorisation valide : refus par défaut |
| `POL-E002` | une interdiction valide s'applique |
| `POL-E003` | aucune politique installée, ou politique invalidée |
| `POL-E004` | politique invalide : non compilée, la précédente reste |
| `POL-E005` | version plus ancienne que celle en place : non installée |
| `POL-E006` | un même compte cumulerait l'audit et un rôle qui élargit les accès |

Comme pour l'ADR-0014, l'utilisateur refusé ne reçoit que le libellé générique ; le code et la règle vont dans la chaîne d'audit.

### Événements d'audit

**PR 10b.** Les décisions sont consignées par les événements d'accès existants, avec de nouveaux champs :

- `access.ssh_granted`, `access.web_granted` (portail, ADR-0020) et `access.session_opened` portent `pdp_version` (la version qui a décidé) et `rule_id` (la règle retenue, aujourd'hui le droit, aussi nommé par `right_id`) ;
- `access.ssh_refused` et `access.web_refused` portent `pdp_version` quand le PDP a décidé, et le code (`ACC-E006` avec `POL-E001` dans la raison, `POL-E002`, `POL-E003`) ;
- RDP fera de même à son arrivée.

| Événement | Classe (ADR-0012) | Contenu |
|---|---|---|
| `policy.installed` | au mieux | `pdp_version`, `previous_version`, `rules`, `compile_micros` |
| `policy.invalidated` | au mieux | `code`, `reason` |

**PR 10c.** `access_rule.created` (accordant ; une interdiction est protectrice), `access_rule.revoked` (protecteur), `account_group.created` et `account_group.member_added` (accordants), `account_group.member_removed` (protecteur), `admin.role_cumulation_used` (au mieux), et le champ `restricted_by`.

Une décision du portail qui ne fait que lister le catalogue n'est pas auditée une par une (elle n'ouvre rien) ; l'ouverture qui suit l'est.

**Catalogue (PR 16a, ADR-0020).** `CompiledPolicy::catalog(utilisateur, maintenant)` donne les couples compte × protocole que l'utilisateur peut ouvrir : les candidats sont les comptes nommés par les règles d'autorisation valides de l'utilisateur et de ses groupes (directement ou par un groupe de comptes), puis chaque couple est décidé par `decide`, sans fonction demandée. Trois relations s'ajoutent à la politique compilée (règles par utilisateur, règles par groupe d'utilisateurs, comptes par groupe de comptes), et les comptes deviennent un tableau trié par identifiant (l'indice est la position, cherchée par dichotomie) au lieu d'une table de hachage. Banc (10 000 règles, 100 000 comptes) : politique compilée 4,4 Mio au lieu de 6,5, décision 0,87 µs au p99, catalogue de 35 000 entrées en 9,8 ms au p50. Un test de propriétés compare le catalogue à toutes les décisions possibles.

### Rôles d'administration séparés

Trois rôles (la PR 10c étend la contrainte de `user_role` ; aujourd'hui seul `admin` existe en base) :

| Rôle | Pouvoirs |
|---|---|
| `admin` | utilisateurs, groupes et inventaire |
| `policy` | règles d'autorisation et droits |
| `audit` | lecture de la chaîne d'audit, des sessions et de leurs transcripts, export des données d'une personne (`ostena audit user-export`, plan M3, R6), accès d'un instant passé (`ostena audit access-at`, ADR-0040) ; rien d'autre |
| `supervisor` | sessions en cours de tous les utilisateurs, message à l'utilisateur, observation dont il est averti, coupure ([ADR-0045](0045-supervision-des-sessions-en-direct.md), amendement du 2026-12-24) ; rien d'autre |

**`audit` est incompatible avec `admin` et avec `policy`.** La demande vise le cumul « politique et audit » ; on l'étend à `admin`, parce qu'ajouter un utilisateur à un groupe, ou un compte à un groupe de comptes, **accorde** un accès aussi sûrement qu'une règle : sans cela, la séparation se contourne en changeant de rôle. `admin` et `policy` restent cumulables : ils élargissent tous deux les accès, les séparer ne protège pas l'audit. `supervisor` suit la même règle qu'`audit` : incompatible avec `admin` et `policy`, compatible avec `audit` (ADR-0045).

- À l'attribution d'un rôle, le cumul est refusé (`POL-E006`, au même titre que `CORE-E012`), sauf accord explicite pour ce compte (ADR-0052).
- Au démarrage, les rôles déjà donnés sont vérifiés : un cumul que personne n'a accepté **arrête le core en production** (`POL-E006`), et n'est qu'averti en développement.
- **Option explicite** (décision du mainteneur du 2026-11-27), pour les petites équipes qui ne peuvent pas séparer : `[core.admin] allow_role_cumulation = true`, avec `role_cumulation_justification`, **obligatoire en production** (20 caractères au moins, espaces de début et de fin non comptés ; sinon la configuration est refusée en production par `CFG-P023`, et l'option est journalisée comme affaiblissement en développement). Sans l'option, le cumul est refusé en production. Avec elle :
  - elle est journalisée **à chaque démarrage**, avec sa justification : `CFG-P023` en avertissement et dans l'audit (`config.waiver`), comme les autres affaiblissements tolérés (ADR-0003). Chaque compte qui cumule est aussi journalisé au démarrage (`admin.role_cumulation`) ;
  - elle est journalisée **à chaque usage** : chaque attribution d'un rôle cumulé (`user.role_granted`) et chaque modification faite par un compte qui cumule (`admin.role_cumulation_used`, au mieux ; PR 10c, avec les rôles). Une lecture n'est écrite que la première fois, par session de connexion et par rôle : les pages du portail relisent d'elles-mêmes, et une ligne par tour enterrait les autres.

  Justification : la règle générale refuse en production toute option qui affaiblit ; ici, l'interdire sans recours pousserait ces équipes à partager un compte, ce qui détruit l'imputabilité, pire que le cumul. La dérogation est motivée et visible dans l'audit.

La règle d'incompatibilité est dans la crate (`roles`), testée seule. La PR 10b y ajoute :

- l'option `[core.admin]` et son code `CFG-P023` ;
- la vérification au démarrage (`ostena core run`), qui arrête le core en production sur `POL-E006` ;
- le refus à l'attribution d'un rôle (`ostena core user role-grant`, `POL-E006`).

Avec la PR 10c, les rôles `policy` et `audit` existent en base, et ces contrôles s'appliquent. Pour un compte qui cumule, chaque modification faite sous un rôle, et la première lecture sous chaque rôle d'une session de connexion, sont consignées (`admin.role_cumulation_used` : utilisateur, session de connexion, rôle exigé, rôles tenus, route, adresse). Les commandes d'administration sont faites sous le compte de la base (ADR-0011), pas sous un compte du produit : le cumul ne s'y applique pas.

### Hors du périmètre v0

Fenêtres horaires récurrentes, groupes de comptes imbriqués, conditions (adresse source, force de l'authentification), approbations et workflows : ils s'ajoutent comme filtres d'une règle sans changer l'ordre de décision. Le PDP ne vit que dans le core ; l'agent applique ce que le grant signe.

## Conséquences

- **Mesures** (`cargo bench -p ostena-policy --bench decision`, machine de développement partagée à 4 cœurs) : 10 000 règles (80 % groupe × groupe de comptes, 10 % utilisateur × compte, 5 % interdictions, 5 % interdictions de fonctions), 50 000 ressources à deux comptes, 5 000 utilisateurs dans 500 groupes (10 groupes chacun), 1 000 groupes de comptes ; 200 000 décisions par le `Pdp` (verrou et clonage compris) : **p50 0,50 µs, p99 0,95 µs**, maximum 55 µs ; aucune allocation. Compilation 36 ms. **Mémoire tenue : 6,5 Mio** (pic de 8,0 Mio pendant la compilation). Le critère (p99 < 1 ms) est tenu avec trois ordres de grandeur de marge. Banc affiché, pas bloquant (ADR-0005).
- Les droits de l'ADR-0014 deviennent des règles comme les autres : une seule logique de décision, testée contre une lecture naïve des règles (propriétés).
- Un changement de politique s'applique en mémoire après un rechargement complet (36 ms de compilation à cette taille, plus la lecture de la base). Pour des politiques beaucoup plus grandes, un rechargement incrémental sera à étudier ; la version monotone le permet sans changer l'interface.
- **Limites connues** :
  - comme un droit (ADR-0014), une règle retirée **ne coupe pas** les sessions ouvertes ; elle empêche tout nouveau grant et toute ouverture avec un grant déjà émis ;
  - depuis la PR 10c, un grant ne décide jamais avec une politique plus ancienne que la base (ligne de version) ; en contrepartie, chaque changement attend les grants en cours, et le premier grant après un changement paie le rechargement (de l'ordre de 40 ms à 10 000 règles) s'il précède la notification ;
  - un compte inconnu du PDP est refusé par défaut : une ressource ajoutée n'est accessible qu'après le rechargement qui suit son ajout.
