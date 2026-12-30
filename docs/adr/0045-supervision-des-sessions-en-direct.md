# ADR-0045 : Supervision des sessions en direct

- **Statut** : Proposé
- **Date** : 2026-12-24
- **Portée** : jalon M5, lignes 5 (coupure et message), 6 (observation) et 10 (quatre yeux) de [plan-m5.md](../plan-m5.md)
- **Complète** : [ADR-0022](0022-pdp-et-roles-d-administration.md) (rôles), [ADR-0031](0031-fenetres-horaires-et-approbation.md) (coupure en cours de session), [ADR-0006](0006-framing-passerelle-navigateur.md) (framing), [ADR-0012](0012-chaine-d-audit-du-core.md) (événements)

## Contexte

Le core sait déjà mettre fin à une session ouverte quand la politique la refuse (ADR-0031) : l'agent avertit, puis coupe au plus 30 s après. Personne ne peut demander cette fin. Pendant un incident, l'exploitant doit révoquer la session de connexion entière (rôle `admin`) ou une règle (rôle `policy`), ce qui touche d'autres accès que celui qui pose problème, sans délai garanti sous la seconde.

Le critère de sortie de M5 est une coupure en moins de 1 s.

## Décision

### 1. Un rôle `supervisor`

- Le rôle voit les **sessions en cours** de tous les utilisateurs, leur envoie un message et les coupe. Il ne change ni un droit, ni l'inventaire, ni un compte.
- Il est **incompatible avec `admin` et `policy`** (`POL-E006`), comme `audit` : celui qui ouvre les accès n'est pas celui qui les surveille. Il est compatible avec `audit` : les deux ne font que lire ou retirer.
- Il ne donne pas accès aux enregistrements passés, qui restent au rôle `audit`, motif à l'appui.
- Le rôle vaut pour toute l'installation. Un périmètre par groupe de cibles n'est pas offert.

### 2. La coupure

- `POST /api/v1/supervision/sessions/{id}/cut`, avec un **motif** obligatoire (1 à 200 caractères). Aucune réauthentification n'est demandée : l'acte ne fait que retirer un accès, et il presse. La session du portail, le jeton anti-CSRF et le rôle sont vérifiés comme partout.
- Le core écrit l'ordre (`access_session.cut_at`) et l'événement d'audit dans **une même transaction**, puis envoie le message à l'agent. L'événement est **protecteur** (ADR-0012) : si lui seul ne peut pas être écrit, la coupure a lieu quand même et l'échec est journalisé et compté, comme pour toute révocation. Si la base ne répond pas, rien n'est coupé et l'appelant reçoit une erreur.
- Message `CoreMessage::SessionCut { session_id }`, version 6 des messages. L'agent coupe **aussitôt, sans avertissement** (`EndReason::Cut`), à la différence d'un refus de la politique.
- Un agent plus ancien reçoit à la place `SessionDeadline { deadline_secs: 1, code: "POL-E001" }`, qu'il connaît : la session finit en une seconde environ, sous le motif « durée atteinte ». Pendant une mise à jour, l'objectif de 1 s n'est donc pas garanti.
- L'ordre est répété à la reconnexion de l'agent et toutes les 5 s, comme les échéances, tant que la fin n'est pas rapportée. Une session coupée ne se **reprend pas** (ADR-0041, sections 8 et 9), même si l'agent était injoignable au moment de l'ordre.
- Le sceau de l'enregistrement garde le motif « révoquée » : ses formats n'ont pas de motif propre à la coupure, et la chaîne d'audit la nomme.
- Couper une session déjà coupée réussit sans rien écrire. Une session finie ou inconnue répond 404.
- Un superviseur peut couper sa propre session.
- L'utilisateur voit que sa session a été coupée par un superviseur, sans son nom ni son motif : le motif peut décrire un incident en cours. L'auditeur trouve les deux dans la chaîne.
- L'utilisateur garde son droit : il peut rouvrir une session. Pour l'en empêcher, la règle ou la session de connexion se révoque, avec un autre rôle. L'écran du superviseur le dit.

### 3. Le message à l'utilisateur

- `POST /api/v1/supervision/sessions/{id}/message`, texte de 1 à 200 caractères sans caractère de contrôle ni caractère de mise en forme bidirectionnelle : le texte s'affiche dans un terminal.
- Message `CoreMessage::SessionMessage { session_id, text }`, version 6. Il part une fois et n'est **ni répété ni accusé** : un message qui arriverait après une reconnexion n'aurait plus de sens. L'agent en garde quatre au plus par session, les suivants sont jetés.
- Affichage :

| Session | Où le message s'affiche |
| --- | --- |
| SSH natif | sortie d'erreur du canal de session, comme l'avertissement de l'ADR-0031 |
| Terminal du portail | bandeau du portail ; dans le terminal si le navigateur parle une version plus ancienne du framing |
| RDP, VNC et navigateur isolé (ADR-0013) du portail | bandeau du portail |
| RDP et VNC natifs, application web du proxy | aucun affichage possible : refus `SUP-E002`, rien n'est envoyé |

- Le bandeau vient d'une trame `Notice` (0x51, version 4 du framing, vers le navigateur, UTF-8, 1 Kio au plus). Le portail l'affiche comme du texte, précédé de « Message d'un superviseur ».
- Le texte est écrit dans la chaîne **avant** d'être envoyé (événement accordant) : sans trace, pas de message.
- Le texte n'entre pas dans l'enregistrement de la session, qui ne contient que ce que la cible et l'utilisateur ont échangé. Il est dans la chaîne d'audit.

### 4. Audit

| Événement | Catégorie | Champs |
| --- | --- | --- |
| `access.session_cut` | protecteur | session, utilisateur de la session, agent, rôle, motif, agent joint ou non |
| `access.session_message_sent` | accordant | session, utilisateur de la session, agent, rôle, texte |
| `access.session_observed` | accordant | session, utilisateur de la session, agent, rôle, motif |
| `access.session_observation_ended` | au mieux | session, utilisateur de la session, agent, durée |

L'acteur est le superviseur. Une observation finie par l'arrêt du core n'a pas d'événement de fin. Le motif et le texte du message peuvent nommer une personne : la chaîne en garde une référence, comme pour les autres textes libres (ADR-0036). Lire la liste des sessions en cours n'écrit rien dans la chaîne, comme la liste du rôle `audit`.

### 5. L'observation

Le superviseur regarde une session en cours ; il ne peut pas y agir. **La personne observée le sait tant que cela dure.**

**Ce qui est lu.** Le core lit le fichier d'enregistrement à mesure qu'il s'écrit. L'agent n'envoie pas de second flux, la cible ne voit rien, et une observation ne garde rien en mémoire entre deux lectures. Rien n'est montré qui ne soit enregistré.

**Les routes** (rôle `supervisor`) :

| Route | Effet |
| --- | --- |
| `POST …/sessions/{id}/watch`, motif de 1 à 200 caractères | ouvre l'observation : événement d'audit écrit **avant** tout envoi, puis agent prévenu |
| `GET …/sessions/{id}/watch?from=` | la suite de l'enregistrement, 4 Mio au plus ; attend 10 s au plus s'il n'y a rien de neuf, puis répond vide. L'en-tête `Ostena-Recording-Next` donne la position suivante ; il manque une fois l'enregistrement scellé et lu en entier |
| `DELETE …/sessions/{id}/watch` | ferme l'observation ; réussit aussi si elle était finie |

**Un bail de 25 s.** Chaque lecture le renouvelle. Une page fermée, cachée ou hors ligne arrête donc d'observer, et la personne cesse de voir l'avertissement. Quatre observations au plus par session de connexion, 32 pour le core (`WEB-E014`). Les lectures ne comptent pas comme une activité du superviseur, sauf s'il a touché la souris ou le clavier depuis la précédente : sa propre session expire comme d'habitude.

**L'avertissement.** Message `CoreMessage::SessionObserved { session_id, observers }`, version 7 des messages, envoyé à chaque changement et toutes les 5 s. L'agent revient à zéro après 20 s de silence : un core arrêté ne laisse pas un avertissement faux.

| Session | Ce que voit la personne |
| --- | --- |
| Terminal, RDP, VNC et navigateur isolé du portail | « Observée en direct » dans le bandeau de la session, sans pouvoir le masquer ; trame `ObserverPresence` (0x50, toutes les versions du framing) |
| SSH natif | une ligne au début et à la fin de l'observation, sur la sortie d'erreur du canal |
| RDP et VNC natifs, application web du proxy | aucun affichage possible : **l'observation est refusée** (`SUP-E002`) |

Observer à l'insu de la personne n'est pas offert, même en option : ce serait une surveillance cachée, que l'information préalable des personnes ([information-des-personnes.md](../conformite/information-des-personnes.md)) exclut. Le nom du superviseur n'est pas montré, comme pour un message. Il est dans la chaîne d'audit.

**Rejoindre une session.** Le superviseur voit la session **depuis son début** : un terminal ou un flux vidéo ne se lit pas à partir du milieu. La page affiche tout au plus vite, dit « Rattrapage » tant que le passé défile, puis « En direct ». Elle ne lit la suite que lorsque le terminal ou le décodeur a absorbé ce qui précède.

### 6. Codes de l'observation

- `SUP-E001` : agent de la session non connecté, ou trop ancien pour prévenir la personne ; rien n'est envoyé ni montré.
- `SUP-E002` : ce type de session ne peut afficher ni message ni avertissement.
- `SUP-E003` : rien n'est enregistré pour cette session en ce moment.
- `WEB-E005` : observation inconnue, finie ou dont le bail est passé.

Une coupure demandée pendant que l'agent est absent n'est pas une erreur : la réponse dit `delivered: false`, et l'ordre part à la reconnexion.

### 7. Quatre yeux : le superviseur exigé

L'exploitant peut exiger qu'un superviseur suive certaines sessions. **Tant que personne ne suit une telle session, rien de ce que fait son utilisateur n'atteint la cible.**

**Où l'exigence se déclare.** Dans une table à part, `supervision_requirement`, comme les exigences d'approbation (ADR-0039) et pour la même raison : une règle en plus ne doit pas pouvoir l'alléger. Une ligne vaut pour tout, une ressource ou un groupe de comptes ; une seule suffit.

```bash
ostena core supervision require --resource srv-paie
ostena core supervision require --account-group comptes-tier0
ostena core supervision remove --resource srv-paie
ostena core supervision list
```

Depuis l'[ADR-0068](0068-exigences-et-fermes-dans-le-portail.md), la page « Exigences » du portail fait les mêmes réglages.

**Ce que porte le grant.** Le bit 11 des droits (ADR-0004), signé par le core. L'agent n'a rien à demander au core pour savoir qu'il doit retenir les saisies, et un agent trop ancien refuse le grant.

**Ce que fait l'agent.** La session s'ouvre et se voit, sans superviseur. Les touches, la souris, le collage et le presse-papiers sont **jetés**, jamais mis en attente : rien ne part d'un coup à l'arrivée du superviseur. Une touche ou un bouton tenu au moment où il part est relâché sur la cible. La sortie de la cible continue de s'afficher et de s'enregistrer.

**Quand il part.** S'il ferme l'observation, les saisies s'arrêtent dès que l'agent le reçoit. S'il disparaît sans le dire (page fermée, réseau coupé), le bail de ces sessions est de 8 s au lieu de 25 : elles s'arrêtent en 9 s environ. Si l'agent n'entend plus le core, en 12 s. S'il revient, ou si un autre arrive, la session reprend.

**Qui.** Toute personne du rôle `supervisor`, sauf l'utilisateur de la session (`SUP-E004`), quelle que soit la session de connexion qu'il emploie. La liste des sessions en cours met ces sessions en premier et dit lesquelles attendent ; le portail prévient les superviseurs dans les 30 s.

**Ce qui est refusé.** L'exigence ne vaut que si l'observation est possible, et si aucun autre chemin ne la contourne :

| Accès | Sous l'exigence |
| --- | --- |
| Terminal, RDP, VNC et navigateur isolé du portail | ouverts, saisies retenues sans superviseur |
| Clients natifs SSH, RDP et VNC, fichier `.rdp` | refusés, `ACC-E012` |
| Application web du proxy | refusée, `ACC-E012` |
| Mot de passe du coffre affiché (ADR-0038) | refusé, `CKO-E023` |
| Accès d'urgence (ADR-0039) | **exempté** : une urgence ne peut pas attendre un superviseur ; elle a sa propre relecture |

Le client SSH natif est refusé alors qu'il s'observe (section 5) : il porte aussi des fichiers et des redirections de ports, qu'un superviseur ne voit pas.

**Un réglage qui change.** Un grant émis avant l'exigence ne s'ouvre plus (`ACC-E013`). Une session déjà ouverte garde la règle signée dans son grant, dans les deux sens : pour l'appliquer à une session en cours, il faut la couper.

**Audit.** `supervision_requirement.set` et `supervision_requirement.removed` (accordants), avec la portée. `access.web_granted` et `access.session_opened` portent `supervised` quand il est vrai. Qui suivait la session et quand : `access.session_observed` et `access.session_observation_ended`.

## Mesures

Sur une machine de développement (core, agent et base au même endroit) : l'agent reçoit l'ordre 9 ms après la demande (`web_gateway.rs`) ; dans Chromium, la page de l'utilisateur annonce la coupure 79 à 81 ms après le clic du superviseur (`supervision.spec.ts`, qui échoue au-delà de 1 s). Un bureau VNC ouvert depuis quelques secondes s'affiche chez le superviseur 516 ms après son clic (même fichier, échoue au-delà de 2 s).

## Conséquences

- Migration 0049 du core : rôle admis, colonne `cut_at`. Le retour arrière retire les rôles `supervisor` donnés.
- Ordre de mise à jour inchangé (agents, puis core) : un core récent parle aux anciens agents.
- La base ne garde pas l'auteur d'une coupure : il est dans la chaîne d'audit, avec les règles de conservation et de pseudonymes qui s'y appliquent.
- L'agent doit parler la version 7 des messages pour que ses sessions s'observent ; l'ordre de mise à jour ne change pas.
- Le rôle `supervisor` donne accès au **contenu** des sessions en cours, plus seulement à leur liste : les textes d'information des personnes le disent.
- Migration 0051 du core : table `supervision_requirement`, bit 11 admis dans les droits d'un grant. Le retour arrière est **refusé** tant qu'une exigence existe : l'ancienne version ouvrirait ces sessions sans superviseur.
- **Limites des quatre yeux** : la cible est jointe et son écran visible avant l'arrivée du superviseur ; une commande déjà lancée continue après son départ ; une saisie déjà envoyée à la cible ne se rattrape pas ; l'agent sait qu'une page suit la session, pas que quelqu'un la regarde ; l'exigence n'est pas dans l'historique des droits (ADR-0040), seulement dans la chaîne d'audit.
- **Limites connues** : le délai pour rejoindre une longue session RDP croît avec ce qui y a été enregistré (non mesuré sur une vraie session de plusieurs heures) ; pas de périmètre par groupe ; pas de message vers un client natif RDP ou VNC ; pas d'accusé de lecture.
