# ADR-0040 : Historique des droits

- **Statut** : Proposé
  - PR 4 du [plan M4](../plan-m4.md) (lot L11) : table `access_history`, `ostena audit access-at`, `access_history.read`, migration 35.
  - PR 16 : SCIM 2.0 entrant, section 9
  - PR 17 : revue des droits et droits dormants, section 10, migration 39
  - PR 23 (pseudonymes, [ADR-0036](0036-pseudonymes-de-la-chaine-d-audit.md)), 2026-12-24 : s'appuie sur elle ; la section 8 dit ce qu'elle trouve.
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

**Depuis l'[ADR-0060](0060-page-securite-et-tableau-de-bord-vivant.md)**, la page Sécurité du portail pose la même question. À l'origine, **pas d'écran ni de route dans le portail** : l'ADR-0037 y met les gestes courants, et la recertification (PR 17) apporte les écrans d'audit des droits où cette question aura sa place.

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

- **Recertification (PR 17)** : la liste à confirmer est la réponse à « qui avait accès » à l'ouverture de la campagne. Section 10.
- **Droits dormants (PR 17)** : l'historique dit depuis quand une personne a un accès ; la date de dernière utilisation, gardée au-delà de `sessions_days`, est ajoutée par la section 10.
- **SCIM (PR 16)** : un départ, un retour, un changement de groupe passent par les mêmes tables ; les déclencheurs les historisent sans code de plus. Section 9.
- **Pseudonymes (PR 23)** : la table ne contient que des UUID ; les noms sont résolus à l'affichage.

### 9. SCIM 2.0 entrant

Une source fédérée (OIDC, SAML) ne dit rien entre deux connexions : une personne qui quitte l'entreprise garde sa session ouverte jusqu'à son terme. Avec SCIM (RFC 7643, RFC 7644), le fournisseur d'identité annonce lui-même l'arrivée, le changement et le départ. **Un départ coupe les sessions ouvertes en moins d'une minute.**

**Écouteur.** `[core.scim]`, absent par défaut : rien n'écoute. C'est un écouteur HTTPS à part, pas une route du portail. Le portail est joignable par tous les postes ; SCIM ne l'est que par le fournisseur ou son relais, et un pare-feu ne sépare que des adresses et des ports. TLS du core (TLS 1.3, groupe hybride, certificat serveur du core), HTTP/1.1, un échange par connexion. Aucun repli TLS classique : ce serait un écart de plus à l'ADR-0009. Un fournisseur qui ne parle pas l'échange hybride passe par le proxy inverse du client. Ces routes ne figurent pas dans l'OpenAPI du portail : autre écouteur, autre authentification, contrat fixé par les RFC et décrit par le service lui-même (`/Schemas`, `/ResourceTypes`, `/ServiceProviderConfig`).

**Authentification.** Un jeton porteur, seule méthode que les fournisseurs courants proposent tous. 256 bits aléatoires, préfixe `ostena-scim-` pour les outils qui cherchent les secrets divulgués. La base ne garde que son SHA-256 : avec cette entropie il n'y a rien à deviner, un hachage lent ne protégerait de rien. Durée de 1 à 365 jours (180 par défaut), renouvellement avec recouvrement (24 h par défaut, deux jetons valides au plus), révocation immédiate, réseaux d'origine imposés en option. Le jeton est relu en base à chaque requête, avant le chemin et le corps : sans lui, toute requête reçoit la même réponse 401. Il se gère par `ostena core scim`, jamais par le réseau.

**Ce qu'un client peut toucher.** Il est lié pour toujours à **une** source fédérée, et une source n'a qu'un client actif. Il ne voit et ne change que les personnes et les groupes de cette source ; le reste répond 404. Le code SCIM n'écrit ni rôle d'administration, ni moyen de connexion, ni compte local ; la base refuse de son côté un compte local (`scim_user`), un changement de source et le retour d'un client révoqué. Un annuaire LDAPS n'a pas de client : le core le lit déjà. Le mot de passe éventuel d'un corps est sauté sans être copié ; courriels, téléphones, `roles` et extensions sont ignorés.

**Personnes.** `externalId` est obligatoire et ne change pas : c'est l'identifiant que la source présente à la connexion (`sub`, NameID persistant), donc le même compte, qu'il soit créé par SCIM ou par une connexion. L'identifiant SCIM est l'UUID du compte. `userName` donne le nom du compte (partie avant `@`), et reste gardé entier pour les filtres.

| Le fournisseur envoie | Le core fait |
|---|---|
| `active: false` | compte désactivé, sessions révoquées, agents avertis ; facteurs effacés trois jours plus tard, car un fournisseur dit aussi cela d'une personne sortie par erreur de son périmètre (ADR-0033) |
| `DELETE` | de même, facteurs effacés aussitôt, groupes retirés ; SCIM répond ensuite 404. Le compte reste désactivé jusqu'à son effacement par la conservation : jamais effacé par SCIM |
| `active: true` | compte réactivé, sauf si un administrateur l'a désactivé ; la réponse donne l'état réel |

Dès qu'une personne est annoncée, **SCIM seul** la nomme, l'active et choisit ses groupes : ses connexions ne changent plus rien, sinon une assertion émise avant le départ rendrait ce que SCIM a retiré. Les personnes que SCIM n'a pas annoncées gardent le comportement de l'ADR-0021, création à la connexion comprise.

**Groupes.** Les règles de la source (`groups`) s'appliquent : `claim` désigne le groupe SCIM par son `externalId` ou son `displayName`, et donne le groupe du core. Un groupe sans règle est refusé ; un fournisseur ne crée donc pas de groupe que l'exploitant n'a pas nommé. Au démarrage, un groupe dont la règle a disparu perd ses membres.

**Coupure.** Rien de nouveau : une désactivation révoque les sessions de connexion (`login_revoked`, coupure immédiate) ; un groupe retiré change la version de la politique, le core redécide les sessions ouvertes et l'agent coupe après l'avertissement (25 s au plus, ADR-0031).

**Départs en nombre.** Une erreur de périmètre chez le fournisseur désactiverait tout le monde, et couperait l'accès au moment où il faut réparer. Le core compte les personnes de la source qui ont perdu leur compte ou un groupe en 24 h, requête en cours comprise. Au-delà de `departures_percent` (10 %) des personnes, et d'au moins `departures_floor` (5), la requête entière est refusée (403, `SCIM-E007`), journalisée en erreur et auditée (`scim.departures_refused`). Dès trois personnes, la limite reste sous le total. Ce qui ne retire rien à personne passe toujours. `ostena core scim allow-departures` admet un nombre de plus pour une durée. **Contrepartie** : un vrai départ au-delà du seuil attend l'administrateur, qui garde `ostena core user disable`.

**Protocole.** Lecture, création, remplacement, `PATCH` et suppression ; filtres `userName`, `externalId`, `displayName` avec `eq` seulement ; pages de 200 au plus. `PATCH` accepte les formes documentées par Entra ID et Okta (opération sans chemin, casse libre, booléens en texte, membres retirés par filtre ou par valeur). `Bulk`, `/Me`, `.search`, tri et ETag : 501 ou annoncés absents. Codes stables `SCIM-E001` à `SCIM-E011` en tête de `detail`.

**Bornes.** Corps de 1 Mio, 12 niveaux, 60 000 valeurs, 100 opérations, 10 000 membres nommés et 2 000 changements de membres par requête, 32 connexions, 1 200 requêtes par minute et par adresse, 10 000 personnes par source ; deux requêtes à la fois sur la base, pour ne jamais prendre les connexions des utilisateurs. Un attribut donné deux fois, casse ignorée, est refusé. L'analyseur est fuzzé (`scim_messages`).

**Audit.** Acteur `core`, nommé `scim:<client>` : pas de nouveau type d'acteur, le format de la chaîne ne change pas. Les événements des sources servent tels quels ; s'ajoutent `identity.user_updated` et `scim.*` (ADR-0012). Un départ s'applique même si la chaîne ne s'écrit pas.

**Limites.** Avec Entra ID en OIDC, `sub` est propre à l'application et SCIM ne le connaît pas : la correspondance exige SAML avec un NameID persistant égal à l'`externalId`, ou une option à venir qui lirait `oid`. Aucun essai n'a été fait contre un fournisseur réel : les formes viennent de leur documentation publique. La session du portail d'une personne qui perd son dernier groupe reste ouverte, sans aucun accès.

### 10. Revue des droits et droits dormants

Un droit donné reste : la personne change d'équipe, le projet finit, la règle demeure. Deux réponses : des **campagnes**, où un relecteur confirme ou retire chaque droit, et la détection des droits dont **personne ne se sert**.

**L'unité est une personne sous une règle** d'autorisation (ou un droit direct de l'ADR-0014). Demander « cette règle est-elle encore utile ? » cacherait dix personnes derrière un groupe. Les règles nées d'une approbation, 12 h au plus, ne sont pas revues. Les rôles d'administration ne sont pas des droits : aucune campagne n'y touche.

**Un retrait est une suspension** (`right_suspension`) : la règle cesse de valoir pour cette personne, et pour elle seule. Le PDP la lit et refuse comme sans règle (`POL-E001`). La règle vaut toujours pour les autres, les groupes ne changent pas, une autre règle ou une approbation donne encore l'accès. Supprimer la ligne rend le droit. L'historique (section 1) en garde la période, donc « qui avait accès » en tient compte. La suspension dure autant que la règle : quitter puis rejoindre le groupe ne l'efface pas.

**Ouverture.** Par un administrateur (portail, `ostena core review open`) ou aux dates de `[[core.rights_review.campaign]]`. Portée : tout, un groupe de comptes, ou un groupe d'utilisateurs ; une seule campagne à la fois par portée. La liste est la réponse à « qui avait accès » au début de la seconde d'ouverture (section 4), écrite dans la transaction qui ouvre. Un déclencheur refuse ensuite d'y ajouter ou d'en retirer une ligne : ce qui est accordé pendant la campagne attend la suivante.

**Relecteurs.** Le rôle `policy`, qui accorde déjà les droits, et dans la campagne les personnes nommées s'il y en a. Une contrainte de la base interdit de décider de son propre droit ; l'ouverture est refusée si un droit n'aurait aucun relecteur possible (`RVW-E005`). Depuis l'[ADR-0052](0052-administration-des-personnes-et-des-droits.md), un administrateur prévenu peut ouvrir quand même s'il existe un seul relecteur : la campagne porte `self_review`, et la contrainte ne vaut plus pour elle. Une décision est écrite une fois, avec son auteur et son enregistrement d'audit. Un lot de décisions passe en entier ou pas du tout.

**À l'échéance**, un droit non confirmé est suspendu. C'est le but de la revue, et le cas où une erreur coupe tout le monde. Les protections :

| Risque | Protection |
|---|---|
| personne n'a vu la campagne | annoncée à mi-parcours, 7 jours et 24 h avant (audit, journal, portail des relecteurs) |
| personne n'a répondu, ou trop peu | échéance repoussée **une fois** de `grace_days` (7) si aucune décision n'est prise, si plus de `postpone_percent` (20 %) des droits, et plus de 5, restent sans réponse, ou si la dernière semaine n'a jamais été annoncée (core arrêté) |
| plus aucun administrateur ne peut entrer | si plus aucun compte actif du rôle `admin` ne gardait un droit, ceux des administrateurs concernés sont épargnés, et l'enregistrement le dit (`spared`) |
| la coupure était une erreur | `ostena core suspended-right restore --campaign` rend d'un coup ce que l'échéance a suspendu ; ce qu'un relecteur a retiré le reste |

**Garder faute de réponse** (2026-12-27, [ADR-0056](0056-parcours-de-bout-en-bout.md), section 10). L'administrateur qui ouvre une campagne peut choisir que l'échéance ne suspende rien : les droits sans réponse restent en vigueur, avec la décision `kept`, et leur nombre est écrit dans `recertification.closed`. La campagne finit alors à sa première échéance, sans report. Le choix est celui de l'ouverture : le service n'a pas le droit de le changer ensuite. Suspendre reste le choix par défaut, et le seul des campagnes de la configuration.

Une seconde échéance sans réponse suspend : sans cela, ne rien faire suffirait à tout garder. Un droit confirmé entre-temps dans une autre campagne n'est pas suspendu. Une campagne entièrement décidée finit avant son échéance.

**Coupure des sessions.** Rien de nouveau : la suspension change la version de la politique, le core redécide les sessions ouvertes et l'agent coupe après l'avertissement (ADR-0031).

**Droits dormants.** `right_activity` garde, par personne et par règle, le **jour** de la dernière session, au-delà de `sessions_days` : ni heure, ni cible, ni nombre. Un déclencheur l'écrit à l'ouverture d'une session ; le service ne peut pas fixer cette date. Un droit sans session depuis `dormant_after_days` (90) est **signalé**. Une confirmation ou un rétablissement remet le compteur à zéro, et rien n'est dit dormant avant que les usages soient connus depuis assez longtemps. La **suspension** est désactivée par défaut ; `suspend_after_days` l'active, comptée depuis le signalement, à raison de 5 % des droits par 24 h au plus (5 au moins), derniers administrateurs épargnés. Un administrateur rétablit, sauf son propre droit depuis le portail.

**Audit.** `recertification.*`, `right.confirmed`, `right.suspended`, `right.restored`, `right.dormant`. Le retrait par un relecteur est aussi un `right.suspended` : son acteur le distingue de ce que fait le core. Le retrait par un relecteur est protecteur ; une suspension par le core est accordante, donc sans enregistrement possible le droit reste (ADR-0012).

**Conservation.** Une campagne et ses décisions partent `sessions_days` après leur fin ; la suspension reste avec la règle. L'effacement d'une personne retire tout ce qui la concerne ; ses décisions sur d'autres gardent son UUID. L'export d'une personne contient ses droits revus et suspendus ; il ne dit pas qui en a décidé et, pour les revues qu'elle a faites, donne seulement des nombres (ADR-0033).

**Bornes.** 200 000 droits par campagne, 10 campagnes ouvertes, 90 jours au plus, 20 relecteurs nommés. Codes `RVW-E001` à `RVW-E013`.

**Retour au schéma 38.** Le PDP précédent ne lit pas les suspensions : la migration descendante remplace chacune, encore en vigueur, par une interdiction équivalente pour cette personne. Un retour arrière ne rend donc aucun accès retiré. Campagnes, décisions et derniers usages sont perdus.

**Limites.**

- Les personnes concernées ne sont pas prévenues ; elles voient l'accès disparaître de leur catalogue.
- Retirer un droit retire la règle entière pour la personne, même si elle dépasse la portée de la campagne.
- Un droit couvert par une autre règle compte comme inutilisé : c'est celle qui a servi qui est datée.
- Remplacer une règle par une autre crée un droit nouveau, sans suspension.
- Les décisions se prennent au portail seulement : la ligne de commande n'identifie pas une personne.

## Preuve

Le test `the_history_tells_what_the_audit_chain_tells` joue des changements aléatoires (comptes locaux et fédérés, groupes, rôles, droits, règles, interdictions, fuseaux, exigences, demandes approuvées, effacements) étalés sur plusieurs mois simulés, exporte la chaîne d'audit, reconstruit l'état depuis ce seul export, et compare les deux réponses pour toutes les personnes et toutes les ressources, juste avant, à, et entre les changements. Il a demandé trois champs absents de la chaîne (ADR-0012) : `valid_from` dans `right.granted` et `access_rule.created`, `ssh_host_sha256` dans `resource.created`. Les anciens enregistrements restent lisibles ; pour eux, le début de validité est l'heure de l'enregistrement.

Limites du test : les deux côtés décident par le même PDP (vérifié ailleurs) ; ce qui est comparé est l'état reconstruit. Le temps simulé s'obtient en déplaçant les dates en base, et l'heure de chaque enregistrement est celle du changement qui l'a écrit. Les désactivations de ressources et de comptes cibles n'y sont pas : aucune commande ne les pose aujourd'hui.
**SCIM** (`crates/ostena-core/tests/scim.rs`, HTTPS et PostgreSQL) : isolement entre sources, jetons, seuil des départs, connexions d'une personne annoncée. Le délai est mesuré avec le vrai core, un lien d'agent et son gestionnaire de sessions dans un même processus : 53 ms après `active: false`, 25,1 s après un retrait de groupe avec l'avertissement le plus long.

**Revue** (`crates/ostena-core/tests/review.rs`, PostgreSQL) : liste figée pendant que les droits changent, décision unique sous concurrence, report, administrateurs épargnés, rétablissement, droits dormants, purge et effacement. Le test de l'historique ci-dessus joue aussi des suspensions et des rétablissements. Les dates (`periods.rs`) ont des tests de propriétés.

## Conséquences

- Une question d'audit prend une commande au lieu d'une enquête, et la consultation est tracée.
- Retirer un membre, un rôle ou une exigence coûte une insertion de plus. Le chemin d'un accès ne change pas.
- L'historique commence à la migration 35 : rien n'est inventé pour avant.
- Les droits et règles d'un administrateur, révoqués depuis longtemps, ne sont toujours pas purgés (ADR-0033) ; ils restent invisibles des réponses avant `known_since`.
- La migration descendante perd l'historique.
- Le fournisseur d'identité peut désormais couper des accès : son jeton est un secret d'exploitation, borné par la source et le seuil.
- Un droit que personne ne confirme finit par être suspendu : ouvrir une campagne engage à y répondre.

## Écarté

- **Retirer un droit en révoquant la règle** : coupe toutes les autres personnes du groupe. **En sortant la personne du groupe** : sa source l'y remet, et elle perd aussi d'autres accès. **Par une interdiction** : elle bloquerait aussi les approbations.
- **Ne rien couper à l'échéance** : la campagne ne serait qu'un rapport.
- **Rejouer la chaîne à chaque question** : coût proportionnel à toute la vie du bastion, et réponse impossible après le retrait d'une époque.
- **Copier chaque état dans une table d'historique** (périodes ouvertes comprises), ou une photo quotidienne de la politique : deux sources pour le présent ; une photo rate ce qui se passe entre deux.
- **Tables temporelles par une extension PostgreSQL** : une dépendance de plus à installer hors ligne chez l'exploitant.
- **Garder l'historique aussi longtemps que la chaîne** : voir la section 7.
