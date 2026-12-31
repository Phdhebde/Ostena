# ADR-0039 : Approbations multiples et tickets

- **Statut** : Proposé
  - PR 3 du [plan M4](../plan-m4.md) (lot L11) : une ou deux approbations, numéro de ticket, fonctions des bureaux et des applications web dans une demande, migration 34, codes `APR-E013` à `APR-E016`.
  - PR 15 du même plan : accès d'urgence (section 11) et vérification du ticket par un webhook sortant (section 12), migration 41, codes `APR-E017`, `APR-E018` et `EMG-E001` à `EMG-E015`, `CFG-P040`.
- **Date** : 2026-12-23
- **Complète** : ADR-0031 (§ 8, approbation simple), ADR-0022 (PDP et rôles), ADR-0012 (chaîne d'audit), ADR-0033 (conservation et effacement)

## Contexte

Depuis l'ADR-0031, un accès refusé hors fenêtre ou faute de règle se demande, et **un** second compte du rôle `policy` l'accorde. Les exploitants de systèmes très sensibles demandent davantage :

- **deux personnes** pour les accès les plus graves, pour qu'un seul compte `policy` compromis ou complaisant ne suffise pas ;
- un **numéro de ticket** qui rattache l'accès à un changement ou à un incident de leur outil de gestion ;
- des demandes qui portent sur le presse-papiers et les lecteurs d'un bureau, alors que seules les quatre fonctions SSH étaient admises.

Contraintes :

- le chemin de décision du PDP et le grant (184 octets) ne changent pas ;
- le demandeur n'affaiblit jamais l'exigence, et ne choisit pas entre plusieurs ;
- deux approbations simultanées ne se perdent ni ne se comptent en double ;
- le format du ticket est écrit par l'administrateur, le numéro par un utilisateur : pas de nouvelle dépendance, pas de motif au coût non borné.

## Décision

### 1. Où vit l'exigence

Dans une table à part, `approval_requirement`, et **pas dans une règle** : une demande peut se faire sans aucune règle (`POL-E001`), le cas le plus grave serait donc sans exigence. Une ligne vaut pour :

- **tout** le bastion ;
- une **ressource** (tous ses comptes) ;
- un **groupe de comptes**.

Elle porte un nombre d'approbations (1 ou 2) et l'obligation d'un ticket. **La plus stricte de toutes les lignes applicables l'emporte**, champ par champ : le plus grand nombre d'approbations, un ticket si une seule l'exige. Une ligne plus précise n'allège donc jamais une ligne plus générale. Sans ligne, rien ne change : une approbation, sans ticket.

Le PDP ne lit pas cette table et la version de la politique n'en dépend pas : l'exigence porte sur la **création** d'une règle temporaire, pas sur la décision d'accès. Le grant ne change pas.

```bash
ostena core approval require --everything --approvals 1 --ticket
ostena core approval require --resource win-lab01 --approvals 2
ostena core approval require --account-group comptes-tier0 --approvals 2 --ticket
ostena core approval list
ostena core approval remove --resource win-lab01
```

L'administration se fait par la ligne de commande du core seulement. Un compte `policy` du portail ne peut donc pas abaisser l'exigence qui le concerne.

> **Révisé le 2026-12-30** ([ADR-0068](0068-exigences-et-fermes-dans-le-portail.md)) : ces exigences se règlent aussi dans le portail, avec une permission du rôle `admin`. Un compte `policy` seul ne peut toujours pas les abaisser.

### 2. Nombre fixé à la création, relevé ensuite

`access_request.approvals_required` est fixé à la création. À chaque approbation, le core relit l'exigence et garde **le plus grand** des deux nombres : une exigence durcie entre-temps s'applique aux demandes en attente, une exigence allégée ne les allège pas. Un déclencheur refuse toute baisse en base.

Une exigence de ticket posée après la demande se vérifie aussi : une demande sans ticket n'est plus approuvable (`APR-E013`). Elle se refuse, s'annule ou expire, et se refait.

### 3. Qui compte

- **Jamais le demandeur** : contrôle dans le code (`APR-E006`) et contrainte `approver_id <> requester_id` de `access_request_approval`, liée au demandeur par une clé étrangère composée.
- **Des personnes différentes** : la clé primaire est (demande, approbateur) ; une seconde approbation de la même personne est refusée (`APR-E015`). Deux comptes d'une même personne sont deux personnes pour le bastion : la revue des comptes `policy` reste une mesure d'organisation.
- **Rôle `policy` et authentification de moins de 5 minutes à chaque approbation**, comme pour l'approbation simple.
- **À la dernière approbation, les précédentes sont revérifiées** : une approbation ne compte que si son auteur est encore actif et tient encore le rôle `policy`. Sinon elle reste enregistrée, ne compte plus, et la demande attend une autre personne. Une personne écartée entre-temps ne doit pas avoir accordé un accès qui s'ouvre après son départ. Si elle est rétablie avant l'expiration, son approbation compte de nouveau.
- **Un seul refus termine la demande**, quel que soit le nombre d'accords déjà donnés. Une personne qui a accepté peut encore refuser tant que la demande attend.

### 4. Effet

La dernière approbation crée la règle temporaire dans la même transaction, exactement comme dans l'ADR-0031 (§ 8). Jusque-là, aucune règle n'existe. Une interdiction (`POL-E002`) est recherchée à **chaque** approbation. Une demande « dès l'accord » commence à la **dernière** approbation. La première ne prolonge pas la vie de la demande : les deux personnes doivent décider dans `request_ttl_secs`.

### 5. Concurrence

Dans la transaction d'une approbation :

1. la ligne de la demande est verrouillée (`FOR UPDATE`) : les décisions d'une même demande se suivent ;
2. les comptes des approbateurs le sont ensuite, dans l'ordre de leurs identifiants (`FOR NO KEY UPDATE`), puis leur rôle est relu : un retrait de rôle ou une désactivation attend, ou est vu ;
3. l'approbation est insérée, puis la demande reste en attente ou devient `approved` avec sa règle ;
4. l'événement accordant est écrit en dernier : sans enregistrement, pas d'approbation.

En dernier rempart, un déclencheur **recompte** en base, au passage à `approved`, les approbations de comptes actifs du rôle `policy`, dont celle de `decided_by`. Un core défectueux ne peut pas accorder avec une approbation de moins ; un core compromis, qui peut écrire de fausses approbations, le peut (il signe déjà les grants).

### 6. Numéro de ticket

Les formats sont dans la configuration du core, 8 au plus :

```toml
[core.approval]
ticket_formats = ["INC#{7}", "CHG-#{1,8}"]
```

| Écrit | Vaut |
|---|---|
| `#` | un chiffre |
| `@` | une lettre ASCII |
| `*` | une lettre ou un chiffre |
| `#{4}`, `#{1,8}` | le même, quatre fois, d'une à huit fois |
| lettre, chiffre, `-`, `_`, `.`, `:`, `/` | lui-même |

Le numéro entier doit correspondre à l'un des formats, casse comprise. Ni alternative, ni groupe, ni répétition sans borne ; 64 octets par format, 64 caractères par numéro ; un format sans aucun signe variable est refusé (tout le monde donnerait le même numéro). La comparaison suit toutes les lectures à la fois, un bit par position : son coût est borné par longueur du numéro × longueur du format, **sans retour arrière** (pas de ReDoS). Un format invalide arrête le démarrage (`CFG-V012`).

- Exigé et absent : `APR-E013`. Présent et hors format : `APR-E014`. Donné sans être exigé, il est accepté s'il est bien formé.
- Sans `ticket_formats`, aucun ticket n'est accepté, et la commande refuse d'en exiger un. Si les formats sont retirés ensuite de la configuration, les demandes concernées sont refusées (`APR-E016`), jamais acceptées sans ticket.
- Le bastion vérifie la **forme** du numéro, pas son existence : c'est l'objet du webhook de la PR 15. L'approbateur voit le numéro et peut le contrôler.

Le numéro est montré aux approbateurs et au demandeur, gardé dans `access_request.ticket`, et purgé avec la demande.

### 7. Ce qui entre dans la chaîne d'audit

Le numéro n'y est **jamais en clair** : `ticket_length` et `ticket_hmac`, HMAC-SHA-256 sous la clé des commandes (`core.ssh.command_mac_key`), lié à l'identifiant de la demande, dans un domaine séparé de celui des motifs. Raisons :

- la chaîne ne s'efface pas avant le retrait de son époque, alors que la demande suit `sessions_days` et l'effacement du compte ;
- le format est libre : il peut contenir un matricule ou des initiales, et le numéro ouvre dans un autre outil un dossier nominatif ;
- c'est le traitement des motifs (ADR-0031), donc une seule règle à expliquer.

Un numéro connu se vérifie par recalcul avec la clé. En contrepartie, un SIEM ne peut pas chercher un ticket : il passe par `access_request`, puis par la base tant que la demande y est. Sans `[core.ssh]`, la longueur seulement.

| Événement | Classe | Champs ajoutés |
|---|---|---|
| `access_request.created` | au mieux | `approvals_required`, `ticket_length`, `ticket_hmac` |
| `access_request.approval_added` (nouveau) | accordant | `access_request`, `user_id`, `account_id`, `protocol`, `functions`, `approvals`, `approvals_required`, empreinte du motif |
| `access_request.approved` | accordant | `approvals`, `approvals_required`, `earlier_approvers` (UUID séparés par des virgules) |
| `approval_requirement.set` (nouveau) | accordant | portée (`resource`, `account_group`, ou aucune pour tout), `approvals_required`, `ticket_required` |
| `approval_requirement.removed` (nouveau) | accordant | portée, `approvals_required`, `ticket_required` retirés |

`approval_requirement.*` est accordant même pour un durcissement : la même commande peut alléger une exigence.

### 8. Fonctions d'une demande

Une demande nomme des fonctions, vérifiées selon le protocole ; aucune par défaut.

| Protocole | Fonctions admises |
|---|---|
| SSH | `transfer`, `port-forwarding`, `agent-forwarding`, `x11-forwarding` |
| RDP | `clipboard-to-target`, `clipboard-from-target`, `drive-redirection` avec `transfer`, `upload` ou `download` |
| VNC | `clipboard-to-target`, `clipboard-from-target` |
| Applications web | `upload`, `download`, `write` ; `clipboard-to-target`, `clipboard-from-target`, sans effet hors du navigateur isolé (ADR-0013) |

En RDP, `drive-redirection` sans transfert, ou l'inverse, est refusé : l'ADR-0022 n'y attache aucun effet, et l'approbateur croirait accorder quelque chose. L'imprimante et l'audio, que le bastion ne sert pas, ne se demandent pas. L'alias `clipboard` des commandes d'administration n'existe pas dans l'API : chaque sens se demande séparément. Une fonction étrangère au protocole donne une requête invalide (400).

### 9. API, portail, données personnelles

- `GET /api/v1/access-requests` et `GET /api/v1/approvals` : `approvals_required`, `approvals` (nom, heure et mot de chaque personne qui a accepté) et `ticket` par demande ; `ticket_formats` sur la liste des siennes. `POST /api/v1/access-requests` accepte `ticket`. `POST /api/v1/approvals/{id}/approve` répond 204 comme avant ; l'état se relit dans la liste. Une demande déjà acceptée par la personne disparaît de sa liste « À valider ».
- Le demandeur voit « Accords : 1 sur 2, de … » ; l'approbateur voit aussi le ticket, les fonctions et le mot de la première personne. Le demandeur connaît donc le nom de ses approbateurs, comme dans l'ADR-0031.
- **Purge** (ADR-0033, § 4) : approbations et ticket partent avec la demande.
- **Effacement d'un compte** (§ 7) : ticket retiré des demandes gardées de la personne ; motifs de ses approbations remplacés. Sa fiche vide reste tant qu'une approbation gardée la désigne. Une session gelée retient le compte de **chaque** approbateur.
- **Export d'une personne** : ses demandes avec leur ticket, le nombre, la date et le motif des approbations, sans l'identité des autres ; et ses propres décisions sur les demandes d'autrui (`request_decisions`).

### 10. Ce que la PR 3 laissait à la PR 15

- L'**accès d'urgence** : section 11.
- La **vérification du ticket par un webhook** : section 12.

### 11. Accès d'urgence

Quand personne ne peut approuver, une personne ouvre elle-même un accès, tout de suite. L'approbateur est remplacé par une alerte, un enregistrement et une revue par quelqu'un d'autre.

**Qui, sur quoi.** Une règle d'autorisation peut porter `emergency_secs` (300 à 14 400 s ; `ostena core rule create --emergency-mins`). Absent par défaut ; fixé à la création. Il faut aussi `[core.approval.emergency]` dans la configuration, absente par défaut.

- L'urgence lève **la fenêtre horaire de cette règle, et rien d'autre**. Personne, groupe, compte, protocole, fonctions, durée de session et taille de fichier restent ceux de la règle. Une interdiction l'emporte toujours (`EMG-E003`). Une règle suspendue par une revue (ADR-0040) n'offre plus d'urgence.
- Un accès réservé à l'urgence s'écrit donc comme une règle sous une fenêtre très étroite (une maintenance annuelle, par exemple). Pas de nouvel effet de règle : le PDP ne change pas.
- La personne ne choisit ni la durée ni les fonctions : la durée est celle de la règle, bornée par `max_secs` (1 h par défaut) et par la fin de la règle.

**Ouverture.** `POST /api/v1/emergency-accesses` : compte, protocole, motif (10 à 500 caractères), ticket facultatif.

- **Authentification** : deux facteurs de moins de **2 minutes** pour un compte local, soit une saisie pour chaque ouverture en pratique. Une session ouverte par une source d'identité garde la limite commune de 5 minutes : repasser chez un fournisseur en panne ou lent serait un obstacle de plus au pire moment, et le second facteur du bastion est exigé dans les deux cas.
- Dans une seule transaction : la ligne `emergency_access`, une règle dérivée sur la personne et le compte (comme pour une approbation), et l'événement `emergency.opened`. **Pas d'enregistrement d'audit, pas d'accès** (`CORE-E010`).
- La règle dérivée ne vaut que tant que la règle d'origine couvre encore la personne et le compte : révocation, sortie d'un groupe ou suspension coupent la session par la nouvelle décision du PDP (30 s au plus).
- **Limites**, sur 24 heures glissantes : 2 par personne, 10 pour tous par défaut (`EMG-E006`, `EMG-E007`), comptées sous verrou. Au portail, 5 demandes puis une toutes les 30 s.
- La base refuse elle-même une ouverture plus large ou plus longue que sa règle, une revue par la personne, une revue avant la fin, une seconde revue, la suppression avant la revue.

**Alerte.** `emergency.opened` et `emergency.review_overdue` sont de gravité **critique** (OCSF 5, CEF 10) et partent **sans attendre leur tour** : ils réveillent l'export, passent devant les enregistrements en retard, puis repartent à leur place. Le collecteur reçoit donc deux fois le même `metadata.uid` quand l'export a du retard ; la preuve de complétude ne change pas (ADR-0012). Un collecteur injoignable ne bloque pas l'ouverture : l'alerte part à la reprise. En production, l'urgence est refusée sans collecteur syslog TLS, et sans `[core.ssh]`, qui porte les enregistrements (`CFG-P040`).

**Trace.** `access.session_opened` et les grants portent `emergency_access`. L'historique et la vue d'audit marquent la session « Urgence ». L'enregistrement est celui de toute session : s'il ne peut pas s'écrire, elle est coupée.

**Revue obligatoire.** Une fois l'accès terminé (à son terme, ou avant par la personne ou un titulaire de `policy`), **une autre personne** du rôle `policy` dit s'il était justifié et ce qu'elle a vérifié, en 10 caractères au moins. Elle a `review_hours` (72 h par défaut) après la fin prévue.

- Rappel à mi-parcours : `emergency.review_reminder`.
- **Sans revue à l'échéance, l'accès n'est jamais clos en silence.** `emergency.review_overdue`, critique, est répété chaque jour jusqu'à la revue. En attendant : la personne ne peut plus ouvrir d'accès d'urgence (`EMG-E008`), ses sessions et enregistrements d'urgence ne sont pas purgés, son compte ne s'efface pas, et le retour au schéma 40 est refusé.
- Pourquoi pas une clôture automatique « non justifié » : elle mettrait un verdict que personne n'a rendu dans un registre qui sert de preuve. Pourquoi pas la suspension des droits ordinaires : la personne serait punie de l'inaction d'autrui, et un incident long couperait l'astreinte.
- « Pas justifié » est un résultat en échec (gravité élevée), sans sanction automatique : révoquer ou désactiver reste une décision humaine.
- Retirer `[core.approval.emergency]` empêche toute ouverture ; les revues dues restent dues et possibles.
- L'ouverture n'est **pas** refusée faute de relecteur actif : l'urgence peut venir de là. La revue due et ses alertes le disent.

**Revue des droits** (ADR-0040) : une règle dérivée n'entre pas dans une campagne ; une règle qui prévoit l'urgence y entre, mais n'est jamais signalée comme dormante, car elle ne sert presque jamais par nature.

**Données personnelles.** Purge avec les demandes, `sessions_days` après la fin et jamais avant la revue (`purged_emergencies`). Effacement : motif et ticket remplacés ; notes de revue remplacées à l'effacement du relecteur. Export d'une personne : ses accès d'urgence avec leur revue, sans l'identité du relecteur, et les revues qu'elle a faites. Au portail, la personne voit qui a revu son accès, et la note.

| Événement | Classe | Champs |
|---|---|---|
| `access_rule.created` | accordant | `emergency_secs` en plus, si la règle le prévoit |
| `emergency.opened` | accordant, **alerte** | `emergency_access`, `user_id`, `account_id`, `account`, `resource`, `protocol`, `functions`, `rule_id`, `valid_until`, `review_due_at`, `ticket_check`, longueur et empreinte du motif et du ticket |
| `emergency.refused` | au mieux | `user_id`, `resource`, `account`, `protocol`, `code` |
| `emergency.ended` | protecteur | `emergency_access`, `user_id` |
| `emergency.reviewed` | accordant | `emergency_access`, `user_id`, `verdict`, `review_due_at`, empreinte de la note |
| `emergency.review_reminder` | au mieux | `emergency_access`, `user_id`, `review_due_at`, `notices` |
| `emergency.review_overdue` | accordant (le rappel n'est compté que s'il est écrit), **alerte** | les mêmes |

### 12. Vérification du ticket par un webhook

`[core.approval.ticket_webhook]`, absente par défaut : rien ne sort alors du bastion et seule la forme du numéro est vérifiée.

**Question.** Un `POST` HTTPS par vérification, JSON : `version` (1), `id` (aléatoire), `time`, `purpose` (`request`, `approval`, `emergency`), `ticket`, `resource`, `account`, `protocol`. Le nom du demandeur n'y est qu'avec `send_requester = true` (minimisation). Jamais le motif.

**Réponse.** `200`, `{"id":"<le même>","valid":true}` ou `false`, rien d'autre, 4 Kio au plus. Tout champ de plus, un autre identifiant, une redirection, un autre statut ou un délai dépassé valent « indisponible », jamais « valide ».

**Sortie.**

- Périmètre de l'ADR-0005 : `networks` obligatoire, hôte résolu une fois, adresses vérifiées puis épinglées ; adresses de la machine et de métadonnées toujours refusées, dans tous les modes. Ni redirection, ni proxy, ni cookie.
- TLS : profil figé des collecteurs syslog (TLS 1.3, `SecP256r1MLKEM768`, ECDSA P-256), confiance dans le seul lot `ca`. **Aucun nouvel écart cryptographique.** Un outil de tickets qui n'offre pas ce profil passe par un relais TLS de l'exploitant. Admettre le profil des annuaires (TLS 1.3 classique, RSA) serait un écart à décider par le mainteneur.
- Le core s'authentifie par HMAC-SHA-256 du corps (`ostena-signature: v1=…`, domaine `ostena/ticket-webhook/v1\0`), par certificat client, ou les deux ; l'un des deux est exigé. Clés lues comme les autres clés du core. `time` et `id` permettent au destinataire de refuser un rejeu.
- Délai total de 5 s par défaut (0,5 à 10 s), quatre questions à la fois.

**Effet.**

| Réponse | Demande | Accord | Urgence |
|---|---|---|---|
| valide | acceptée | acceptée | ouverte, `valid` |
| refusée | `APR-E017` | `APR-E017` | ouverte, `refused` |
| indisponible | `APR-E018` | `APR-E018` | ouverte, `unavailable` |

La question est reposée à chaque accord : un ticket clos entre-temps n'ouvre plus rien. L'échec est **fermé** pour les demandes. L'urgence, elle, n'attend pas plus de 2 s et ne dépend jamais de l'outil : c'est peut-être lui qui est en panne. Le relecteur voit la réponse. Un refus de l'outil à une demande écrit `access_request.ticket_refused` (au mieux).

### Codes

| Code | Signification |
|---|---|
| `APR-E013` | numéro de ticket exigé pour cet accès (400) |
| `APR-E014` | numéro de ticket qui ne suit aucun format admis (400) |
| `APR-E015` | cette personne a déjà accepté la demande (409) |
| `APR-E016` | ticket exigé, mais aucun format configuré (503) |
| `APR-E017` | le système de tickets ne connaît pas ce ticket pour cet accès (409) |
| `APR-E018` | système de tickets injoignable, ou réponse hors du contrat (503) |
| `EMG-E001` | accès d'urgence inconnu, ou que l'appelant ne peut pas voir (404) |
| `EMG-E002` | compte ou ressource inconnu (404) |
| `EMG-E003` | une interdiction s'applique (403) |
| `EMG-E004` | accès déjà autorisé (409) |
| `EMG-E005` | aucune règle ne prévoit d'urgence, ou pas de configuration (403) |
| `EMG-E006`, `EMG-E007` | limite de la personne, limite de tous sur 24 heures (429) |
| `EMG-E008` | une revue précédente de la personne est en retard (409) |
| `EMG-E009` | numéro de ticket qui ne suit aucun format admis (400) |
| `EMG-E010` | personne ne revoit son propre accès (403) |
| `EMG-E011` | rôle `policy` absent, ou compte inactif (403) |
| `EMG-E012` | déjà revu (409) |
| `EMG-E013` | encore ouvert : y mettre fin d'abord (409) |
| `EMG-E014` | déjà terminé (409) |
| `EMG-E015` | décision d'accès indisponible (503) |

## Alternatives écartées

- **Exigence portée par la règle.** Une demande sans règle n'en aurait pas, et plusieurs règles hors fenêtre obligeraient à choisir laquelle parle.
- **Exigence choisie par le demandeur ou par le premier approbateur.** Celui qu'elle contraint la fixerait.
- **Plus de deux approbations, ou des groupes d'approbateurs.** Pas de besoin exprimé ; la table des approbations le permettrait, au prix d'une contrainte à relever.
- **Expressions régulières** pour les tickets. Une dépendance de plus dans la configuration, et un langage bien plus large que le besoin.
- **Ticket en clair dans la chaîne.** Utile au SIEM, mais ineffaçable (section 7).
- **Annuler la demande quand un approbateur perd son rôle.** Le demandeur en paierait le prix sans rien y pouvoir ; une approbation de plus suffit.

- **Compte de secours partagé** pour l'urgence. Personne n'y répond de ses actes, et son secret vieillit dans une enveloppe.
- **Urgence sans règle préalable.** Ce serait donner au demandeur le choix de ce qu'il ouvre.
- **Clé d'API ou jeton au porteur** vers l'outil de tickets. Rejouable par quiconque le lit ; HMAC et mTLS ne transportent pas le secret.

## Conséquences

- Aucun changement du PDP, du grant, des agents ni du chemin d'une session : aucune latence ajoutée.
- Avec deux approbations exigées, deux comptes `policy` autres que le demandeur doivent être joignables ensemble : prévoir au moins trois titulaires du rôle si l'un d'eux demande aussi des accès.
- Une demande en attente peut devenir plus exigeante sans que le demandeur agisse ; le portail affiche le nombre relevé dès l'approbation suivante.
- **Migration 34 réversible.** Les demandes déjà approuvées reçoivent leur approbation dans la nouvelle table. Au retour vers le schéma 33, qui ne connaît ni exigence ni ticket :
  - toute demande en attente qu'une seule approbation suffirait alors à accorder est **annulée** : celles qui en demandent deux, ont un ticket, une fonction nouvelle ou déjà un accord, et toutes celles en attente si une exigence existe ;
  - les fonctions nouvelles disparaissent des demandes anciennes ; les règles nées d'approbations restent telles qu'écrites ;
  - les exigences, les tickets et les premières approbations sont **perdus** (`ostena core approval list` avant de revenir). Après le retour, une nouvelle demande ne requiert qu'une approbation : le schéma 33 ne sait pas en exiger deux.
- L'urgence demande que le core, sa base et le portail marchent : elle ne remplace pas une procédure de secours hors du bastion pour leur propre panne.
- **Migration 41 réversible**, sauf tant qu'un accès d'urgence attend sa revue : le retour est refusé. Il supprime sinon les accès d'urgence et leurs revues (`ostena core emergency list` avant) ; les règles ordinaires perdent `emergency_secs`.
- **Limites acceptées** : pas d'écran ni d'API pour administrer les exigences (levé par l'[ADR-0068](0068-exigences-et-fermes-dans-le-portail.md)) ; pas d'exigence par utilisateur ni par protocole ; pas de rappel aux approbateurs ni aux relecteurs hors du portail et du SIEM ; `emergency_secs` se pose en ligne de commande seulement, et changer une règle demande d'en créer une autre ; un nom d'hôte sans point est refusé pour le webhook (ADR-0005).
