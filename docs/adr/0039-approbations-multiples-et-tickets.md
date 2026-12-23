# ADR-0039 : Approbations multiples et tickets

- **Statut** : Proposé
  - PR 3 du [plan M4](../plan-m4.md) (lot L11) : une ou deux approbations, numéro de ticket, fonctions des bureaux et des applications web dans une demande, migration 34, codes `APR-E013` à `APR-E016`.
  - À venir, PR 15 : accès d'urgence auto-approuvé et vérification du ticket par un webhook (section 10). Rien n'en existe aujourd'hui.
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
| Applications web | `upload`, `download`, `write` |

En RDP, `drive-redirection` sans transfert, ou l'inverse, est refusé : l'ADR-0022 n'y attache aucun effet, et l'approbateur croirait accorder quelque chose. L'imprimante et l'audio, que le bastion ne sert pas, ne se demandent pas. L'alias `clipboard` des commandes d'administration n'existe pas dans l'API : chaque sens se demande séparément. Une fonction étrangère au protocole donne une requête invalide (400).

### 9. API, portail, données personnelles

- `GET /api/v1/access-requests` et `GET /api/v1/approvals` : `approvals_required`, `approvals` (nom, heure et mot de chaque personne qui a accepté) et `ticket` par demande ; `ticket_formats` sur la liste des siennes. `POST /api/v1/access-requests` accepte `ticket`. `POST /api/v1/approvals/{id}/approve` répond 204 comme avant ; l'état se relit dans la liste. Une demande déjà acceptée par la personne disparaît de sa liste « À valider ».
- Le demandeur voit « Accords : 1 sur 2, de … » ; l'approbateur voit aussi le ticket, les fonctions et le mot de la première personne. Le demandeur connaît donc le nom de ses approbateurs, comme dans l'ADR-0031.
- **Purge** (ADR-0033, § 4) : approbations et ticket partent avec la demande.
- **Effacement d'un compte** (§ 7) : ticket retiré des demandes gardées de la personne ; motifs de ses approbations remplacés. Sa fiche vide reste tant qu'une approbation gardée la désigne. Une session gelée retient le compte de **chaque** approbateur.
- **Export d'une personne** : ses demandes avec leur ticket, le nombre, la date et le motif des approbations, sans l'identité des autres ; et ses propres décisions sur les demandes d'autrui (`request_decisions`).

### 10. Ce que cette décision laisse à la PR 15

- L'**accès d'urgence** : accès auto-approuvé avec motif, alerte immédiate au SIEM et revue obligatoire ensuite. D'ici là, une exigence de deux approbations sans deux personnes joignables bloque l'accès : l'exploitant garde un accès de secours hors du bastion.
- La **vérification du ticket par un webhook** sortant, sous contrôle de périmètre.

### Codes

| Code | Signification |
|---|---|
| `APR-E013` | numéro de ticket exigé pour cet accès (400) |
| `APR-E014` | numéro de ticket qui ne suit aucun format admis (400) |
| `APR-E015` | cette personne a déjà accepté la demande (409) |
| `APR-E016` | ticket exigé, mais aucun format configuré (503) |

## Alternatives écartées

- **Exigence portée par la règle.** Une demande sans règle n'en aurait pas, et plusieurs règles hors fenêtre obligeraient à choisir laquelle parle.
- **Exigence choisie par le demandeur ou par le premier approbateur.** Celui qu'elle contraint la fixerait.
- **Plus de deux approbations, ou des groupes d'approbateurs.** Pas de besoin exprimé ; la table des approbations le permettrait, au prix d'une contrainte à relever.
- **Expressions régulières** pour les tickets. Une dépendance de plus dans la configuration, et un langage bien plus large que le besoin.
- **Ticket en clair dans la chaîne.** Utile au SIEM, mais ineffaçable (section 7).
- **Annuler la demande quand un approbateur perd son rôle.** Le demandeur en paierait le prix sans rien y pouvoir ; une approbation de plus suffit.

## Conséquences

- Aucun changement du PDP, du grant, des agents ni du chemin d'une session : aucune latence ajoutée.
- Avec deux approbations exigées, deux comptes `policy` autres que le demandeur doivent être joignables ensemble : prévoir au moins trois titulaires du rôle si l'un d'eux demande aussi des accès.
- Une demande en attente peut devenir plus exigeante sans que le demandeur agisse ; le portail affiche le nombre relevé dès l'approbation suivante.
- **Migration 34 réversible.** Les demandes déjà approuvées reçoivent leur approbation dans la nouvelle table. Au retour vers le schéma 33, qui ne connaît ni exigence ni ticket :
  - toute demande en attente qu'une seule approbation suffirait alors à accorder est **annulée** : celles qui en demandent deux, ont un ticket, une fonction nouvelle ou déjà un accord, et toutes celles en attente si une exigence existe ;
  - les fonctions nouvelles disparaissent des demandes anciennes ; les règles nées d'approbations restent telles qu'écrites ;
  - les exigences, les tickets et les premières approbations sont **perdus** (`ostena core approval list` avant de revenir). Après le retour, une nouvelle demande ne requiert qu'une approbation : le schéma 33 ne sait pas en exiger deux.
- **Limites acceptées** : pas d'écran ni d'API pour administrer les exigences ; pas d'exigence par utilisateur ni par protocole ; existence du ticket non vérifiée ; pas de rappel aux approbateurs hors du portail.
