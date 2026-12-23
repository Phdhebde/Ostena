# ADR-0040 : Historique des droits

- **Statut** : Proposé
  - PR 4 du [plan M4](../plan-m4.md) (lot L11) : table `access_history`, `ostena audit access-at`, `access_history.read`, migration 35.
  - À venir, qui s'appuient sur elle : PR 16 (SCIM), PR 17 (recertification, droits dormants), PR 23 (pseudonymes). Rien n'en existe aujourd'hui ; la section 8 dit ce qu'elles trouvent.
- **Date** : 2026-12-23
- **Complète** : ADR-0022 (PDP et rôles), ADR-0012 (chaîne d'audit), ADR-0033 (conservation et effacement), ADR-0039 (approbations)

## Contexte

Deux questions reviennent à chaque incident et à chaque contrôle : « **qui avait le droit** d'accéder à cette machine le 3 mars à 14 h ? » et « **à quoi cette personne avait-elle droit** à cet instant ? ». La chaîne d'audit contient la réponse, mais il faut la rejouer : fusionner des milliers d'événements, puis appliquer à la main groupes, interdictions et fenêtres horaires.

La base du core répond pour aujourd'hui. Pour hier, elle en garde une partie :

| Donnée | Avant cet ADR |
|---|---|
| Droits et règles | créés puis révoqués, jamais modifiés : le passé se lit dans la ligne |
| Fenêtres horaires, groupes, réglages de protocole d'une ressource | jamais modifiés |
| Membres des groupes d'utilisateurs et de comptes, rôles d'administration | ligne **supprimée** au retrait |
| Désactivation d'un compte par sa source, puis réactivation | date **effacée** |
| Fuseau d'une ressource | **écrasé** |
| Exigences d'approbation (ADR-0039) | **écrasées** ou supprimées |

De plus, le rôle du service pouvait réécrire les dates de ces lignes, donc le passé.

Contraintes : une seule implémentation des règles (celle du PDP) ; un historique que le service ajoute sans pouvoir le réécrire ; ne jamais répondre « personne » quand la réponse est « je ne sais pas » ; la conservation et l'effacement de l'ADR-0033 s'appliquent.

## Décision

### 1. Une table des périodes closes

`access_history` reçoit une ligne **quand un état se termine** : nature, sujet, objet, valeur, et la période `[started_at, ended_at)`. L'état en cours reste dans sa seule table. Rien n'est copié : un état qui n'a jamais changé ne coûte rien, et l'état présent n'a pas deux sources.

| Nature | Sujet, objet, valeur |
|---|---|
| `user_group_member`, `account_group_member` | personne ou compte, groupe, source |
| `user_role` | personne, rôle |
| `user_disabled`, `account_disabled`, `resource_disabled` | une désactivation **levée** |
| `resource_time_zone` | ressource, ancien fuseau |
| `approval_requirement` | ressource ou groupe de comptes, approbations et ticket |

Les fenêtres, les groupes et les réglages d'une ressource n'y sont pas : aucune commande ne les change. **Une commande future qui les modifierait doit y écrire l'ancien état**, sinon les réponses sur le passé deviendraient fausses.

### 2. Le service ajoute et ne réécrit pas

- Les lignes sont écrites par des déclencheurs qui s'exécutent sous le propriétaire du schéma. `ostena_app` n'a que `SELECT`.
- Les lignes encore en place font partie de l'historique : pour `ostena_app`, un déclencheur remplace par l'heure de la base la date écrite avec une ligne (création, ajout, attribution, désactivation, révocation). Un droit ou une règle révoqués ne sont plus modifiables. Sur `access_right`, le service n'a plus que `UPDATE (revoked_at, revoked_by)`.

Un core compromis peut donc encore accorder et retirer (c'est son travail), pas antidater ni effacer. Le propriétaire de la base, lui, peut tout : contre lui, la preuve reste la chaîne signée. L'historique est un **index de consultation**, pas une preuve.

### 3. Depuis quand

`access_history_start` tient une seule ligne : `known_since`, l'instant depuis lequel l'historique est complet. C'est celui de la migration 35, puis la limite de la dernière purge. Pour un instant antérieur, la réponse est « historique inconnu avant le … », sans aucune liste, même vide. Revenir à la migration 34 puis remonter recommence un historique : ce qui s'est passé entre les deux n'est pas connu.

### 4. La réponse vient du PDP

Le core reconstruit l'instantané de la politique (`Snapshot`) tel qu'il était, dans une transaction en lecture seule à vue figée, le compile, et interroge **le même code** que pour un accès d'aujourd'hui (`CompiledPolicy`, ADR-0022). Deux parcours sont ajoutés au PDP, vérifiés par propriété contre `decide` : toutes les décisions d'une personne, toutes celles d'un compte.

Avant le PDP, le core vérifie d'autres choses ; la réponse les vérifie dans le même ordre, avec les mêmes codes : personne active (`ACC-E005`), ressource active (`INV-E001`), protocole servi (`INV-E004`, `-E006` à `-E009`), compte actif (`INV-E003`).

Chaque accès porte : autorisé ou non, le code, la règle ou le droit en cause, les fonctions, la durée et la taille de fichier maximales, la fin de la fenêtre ouverte, la règle qui a retiré des fonctions, et ce qu'une demande aurait exigé. Chaque règle citée est décrite une fois : sujet, cible, validité, fenêtre, auteur, révocation depuis, et **demande d'accès avec ses approbateurs**.

Par défaut, seuls les accès ouverts sont rendus ; `--refused` ajoute ceux qu'une règle nommait mais qui étaient refusés.

Conventions :

- un instant est une **seconde entière**, prise à son début : un changement fait pendant cette seconde n'y est pas encore ;
- les noms sont ceux d'aujourd'hui (une personne renommée par sa source apparaît sous son nom actuel) ; l'UUID est donné ;
- la réponse dit le **droit**, pas l'usage : ni si la personne pouvait se connecter (mot de passe, second facteur), ni si un agent était joignable, ni si elle est venue. Les sessions sont dans la chaîne.

### 5. Commande, rôle, trace

```bash
ostena audit access-at --at 2027-03-03T14:00+01:00 --resource srv-paie
ostena audit access-at --at 2027-03-03T14:00+01:00 --resource srv-paie --account root --refused
ostena audit access-at --at 2027-03-03T13:00:00Z --user corp/jdupont --json
```

Comme `ostena audit user-export` : requête signée par la clé de la session d'`ostena login` (`POST /v1/audit/access-at`), rôle `audit` seulement, vérifié avant le calcul puis dans la transaction de l'enregistrement. `access_history.read` (accordant) est écrit **avant** l'envoi : auditeur, question, nombre d'accès, empreinte et taille du document. Le décalage horaire est obligatoire. Code de sortie 2 pour un instant inconnu, distinct de « personne » (0).

**Pas d'écran ni de route dans le portail** : l'ADR-0037 y met les gestes courants, et la recertification (PR 17) apporte les écrans d'audit des droits où cette question aura sa place.

### 6. Bornes

10 000 accès par réponse (`total` et `truncated` disent ce qui manque), 32 Mio, une réponse calculée à la fois, hors des fils du serveur.

Mesure (`cost_of_an_answer_on_a_large_core`, machine partagée à 4 cœurs, compilation optimisée) sur 10 000 personnes, 100 000 comptes cibles, 10 000 règles dont la moitié de groupe à groupe, 200 000 appartenances terminées :

| Question | Accès | Document | Temps |
|---|---|---|---|
| une personne | 1 000 | 347 ko | 0,4 à 0,5 s |
| une ressource (10 comptes) | 700 | 243 ko | 0,4 à 0,5 s |
| un compte | 100 | 35 ko | 0,4 à 0,6 s |

Mémoire résidente de crête du processus de test : 56 Mio après les neuf réponses, 10 Mio avant.

Le coût est celui de la compilation de toute la politique d'alors, quelle que soit la question. Il est acceptable pour une consultation d'audit, et n'entre dans aucun chemin d'accès.

### 7. Conservation, effacement, export

- **Purge** : l'historique suit `sessions_days`. Une réponse cite les demandes approuvées et leurs règles, purgées à ce terme : garder les appartenances plus longtemps donnerait des réponses fausses sans le dire. La purge avance `known_since` à la limite, et la base supprime d'elle-même ce qui s'est terminé avant. Le service ne peut avancer cette date que jusqu'à la veille, et jamais la reculer. `retention.purged` compte les périodes supprimées (`purged_history`). Un déclencheur refuse de supprimer la règle d'une approbation encore couverte par l'historique. Au-delà, la chaîne répond (`audit_days`).
- **Effacement d'un compte** : ses appartenances, rôles et désactivations passés partent avec lui, dans la même transaction. Une réponse sur un instant antérieur porte `erased_since` : des personnes peuvent manquer. Elle ne dit ni qui ni combien.
- **Export d'une personne** : section `past` (rôles, groupes et désactivations terminés), et les règles de ses anciens groupes.

### 8. Ce que trouvent les PR suivantes

- **Recertification (PR 17)** : la liste à confirmer est la réponse à « qui avait accès » à la date d'ouverture de la campagne, figée par construction même si la campagne dure des semaines. Il reste à enregistrer les décisions. Un droit non confirmé se révoque comme aujourd'hui, et l'historique le montre.
- **Droits dormants (PR 17)** : l'historique dit depuis quand une personne a un accès, `access_session` et la chaîne disent quand elle s'en est servie. **Manque** : la date de dernière utilisation par droit au-delà de `sessions_days`, à ajouter là-bas.
- **SCIM (PR 16)** : un départ, un retour, un changement de groupe passent par les mêmes tables ; les déclencheurs les historisent sans code de plus, à condition d'écrire par elles.
- **Pseudonymes (PR 23)** : la table ne contient que des UUID ; les noms sont résolus à l'affichage.

## Preuve

Le test `the_history_tells_what_the_audit_chain_tells` joue des changements aléatoires (comptes locaux et fédérés, groupes, rôles, droits, règles, interdictions, fuseaux, exigences, demandes approuvées, effacements) étalés sur plusieurs mois simulés, exporte la chaîne d'audit, reconstruit l'état depuis ce seul export, et compare les deux réponses pour toutes les personnes et toutes les ressources, juste avant, à, et entre les changements. Il a demandé trois champs absents de la chaîne (ADR-0012) : `valid_from` dans `right.granted` et `access_rule.created`, `ssh_host_sha256` dans `resource.created`. Les anciens enregistrements restent lisibles ; pour eux, le début de validité est l'heure de l'enregistrement.

Limites du test : les deux côtés décident par le même PDP (vérifié ailleurs) ; ce qui est comparé est l'état reconstruit. Le temps simulé s'obtient en déplaçant les dates en base, et l'heure de chaque enregistrement est celle du changement qui l'a écrit. Les désactivations de ressources et de comptes cibles n'y sont pas : aucune commande ne les pose aujourd'hui.

## Conséquences

- Une question d'audit prend une commande au lieu d'une enquête, et la consultation est tracée.
- Retirer un membre, un rôle ou une exigence coûte une insertion de plus. Le chemin d'un accès ne change pas.
- L'historique commence à la migration 35 : rien n'est inventé pour avant.
- Les droits et règles d'un administrateur, révoqués depuis longtemps, ne sont toujours pas purgés (ADR-0033) ; ils restent invisibles des réponses avant `known_since`.
- La migration descendante perd l'historique.

## Écarté

- **Rejouer la chaîne à chaque question** : coût proportionnel à toute la vie du bastion, et réponse impossible après le retrait d'une époque.
- **Copier chaque état dans une table d'historique** (périodes ouvertes comprises), ou une photo quotidienne de la politique : deux sources pour le présent ; une photo rate ce qui se passe entre deux.
- **Tables temporelles par une extension PostgreSQL** : une dépendance de plus à installer hors ligne chez l'exploitant.
- **Garder l'historique aussi longtemps que la chaîne** : voir la section 7.
