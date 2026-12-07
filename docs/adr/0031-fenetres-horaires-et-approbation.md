# ADR-0031 : Fenêtres horaires et approbation

- **Statut** : Proposé
  - PR 4a (jalon M3, lot L11) : modèle et évaluation des fenêtres dans `ostena-policy`, base IANA embarquée, migration 17, refus `POL-E007`, échéance de session bornée par la fenêtre, commandes d'administration.
  - PR 4b : coupure par l'agent d'une session en cours à la révocation du droit, avertissement avant la fin, test de bout en bout à horloge injectable (section 6).
  - PR 5 (jalon M3, lot L11) : approbation simple (section 8). PR 5a : migration 19, codes `APR-E001` à `APR-E012`, `[core.approval]`, API REST des demandes et des fenêtres. PR 5b : écrans du portail (« Mes demandes », « Approbations », notification) et test de bout en bout.
- **Date** : 2026-12-07
- **Complète** : ADR-0022 (PDP compilé, section « Hors du périmètre v0 »), ADR-0004 (grants), ADR-0018 (gestionnaire de sessions)

## Contexte

Un droit de l'ADR-0014 et une règle de l'ADR-0022 sont valides sur un intervalle `[valid_from, valid_until)` : un prestataire autorisé pour un mois l'est la nuit et le dimanche. Les exploitants demandent de restreindre un accès à des **plages récurrentes** (« jours ouvrés de 8 h à 18 h à l'heure de la cible »), de **couper** la session à la fin de la plage, et, hors plage ou hors droit, de passer par une **demande motivée approuvée par un second compte** (démonstration du jalon M3 : demande hors fenêtre, approbation, session ouverte puis coupée à la fin de la fenêtre).

Contraintes :

- le PDP reste compilé et sans allocation à la décision ; le banc de l'ADR-0022 (p99 < 1 ms, 10 000 règles, 100 000 comptes) reste vert ;
- l'évaluation est déterministe : deux cores, ou un core et l'essai à blanc `access check`, décident de même, hors ligne, y compris dans l'image conteneur du core (ADR-0027), qui n'a pas de `tzdata` ;
- les changements d'heure, les plages à cheval sur minuit et les années bissextiles ont une sémantique écrite et testée ;
- la sécurité par défaut : un doute (heure inexistante, date hors domaine, fuseau inconnu) restreint, n'élargit jamais.

## Décision

### 1. Modèle

Une **fenêtre** (`access_schedule`) est un nom, un fuseau IANA (`Europe/Paris`) et de 1 à 64 **plages**. Une plage est un ensemble de jours de la semaine et un intervalle d'heures locales `[début, fin)` en minutes après minuit (`0` à `1439` pour le début, `1` à `1440` pour la fin) ; une fin qui n'est pas après le début **franchit minuit** et finit le lendemain ; `00:00-24:00` est la journée entière. Écriture : `mon-fri/08:00-18:00`, `fri/22:00-06:00`, `*/00:00-24:00`.

- **Fuseau de la règle ou de la cible.** Une fenêtre porte toujours un fuseau. Avec `target_zone`, le fuseau de la ressource du compte (`resource.time_zone`), s'il est renseigné, le remplace ; sinon celui de la fenêtre s'applique. Le repli est donc explicite, jamais l'UTC implicite.
- **Une fenêtre ne change pas** : créée, jamais modifiée ni supprimée, comme un groupe de comptes. Changer de plages, c'est créer une fenêtre et une règle, puis révoquer l'ancienne : l'audit garde ce qui valait à chaque instant.
- **Seule une règle d'autorisation porte une fenêtre** (contrainte en base et refus `POL-E004` à la compilation). Une interdiction temporaire s'écrit avec sa fin ; une interdiction récurrente n'est pas utile au MVP et compliquerait la coupure (il faudrait prévoir le début de la prochaine interdiction).
- Les droits de l'ADR-0014 n'ont pas de fenêtre.

**Dates de validité.** Elles restent les instants Unix de l'ADR-0022 (`valid_from`, `valid_until`, 366 jours au plus pour une autorisation) : un instant n'a ni fuseau ni 29 février. Les commandes les calculent depuis une durée (`--days`) ; l'approbation (section 8) depuis la plage demandée.

**Durée maximale de session.** Celle de la règle (60 s à 12 h, ADR-0022), bornée par la fin de validité et, désormais, par la fin de la fenêtre ouverte (section 3).

**Sessions simultanées.** Les quotas de l'agent par utilisateur et par cible (ADR-0018) s'appliquent. Un plafond par règle demanderait au PDP de compter les sessions ouvertes de tous les agents, donc un état partagé hors de la politique compilée : hors du MVP.

### 2. Sémantique

- **L'instant d'une heure locale `c`** est le **premier instant où l'horloge locale indique `c` ou plus tard**.
  - Heure existante une seule fois : l'instant habituel.
  - **Heure dupliquée** (passage à l'heure d'hiver) : son premier passage. Une plage qui finit dans l'heure répétée se ferme au premier passage et **ne se rouvre pas** au second ; une plage qui y commence s'ouvre au premier passage et dure une heure de plus en temps réel.
  - **Heure inexistante** (passage à l'heure d'été) : l'instant du saut. Une plage qui commence dans l'heure sautée s'ouvre au saut ; une plage qui finit dans l'heure sautée se ferme au saut ; une plage entièrement dans l'heure sautée **ne s'ouvre pas** ce jour-là.
- **Une occurrence** d'une plage, pour un jour de la semaine qu'elle porte, est l'intervalle de temps réel `[instant(début), instant(fin))`, la fin lue le lendemain si la plage franchit minuit. Une occurrence vide ne s'ouvre pas.
- **La fenêtre est ouverte** à l'instant `t` si une occurrence contient `t`. Seuls les jours de la semaine comptent : **le 29 février est un jour comme un autre**, aucune règle annuelle n'existe.
- **Fin de la fenêtre ouverte** : la fin de l'occurrence qui contient `t`, prolongée tant qu'une autre occurrence la contient (plages qui se suivent, « lundi 20:00-24:00 » puis « mardi 00:00-02:00 »). La recherche s'arrête à 16 occurrences enchaînées et à l'horizon demandé : elle ne peut que raccourcir une session.
- Un instant hors du domaine des dates (au-delà de l'an 9999) est **hors fenêtre**.

Cette définition, unique pour le début et la fin, évite les deux pièges usuels : la réouverture d'une plage dans l'heure répétée, et l'ouverture d'une plage « fantôme » une heure trop tôt quand on interprète une heure sautée dans l'ancien décalage.

### 3. Évaluation par le PDP

- Le `Snapshot` porte les fenêtres et les fuseaux des comptes dont la ressource en a un ; chaque fuseau est résolu **une fois**, à la compilation, dans la base embarquée. Un fuseau inconnu, une plage mal formée, une règle qui nomme une fenêtre absente ou une interdiction avec fenêtre refusent la politique entière (`POL-E004`), comme toute erreur de l'ADR-0022. Les commandes vérifient le fuseau avant de l'écrire.
- À la décision, une autorisation dont la fenêtre est **fermée ne s'applique pas**. L'ordre de l'ADR-0022 est inchangé : l'interdiction l'emporte ; à défaut d'autorisation, si une autorisation n'a été écartée que par sa fenêtre, le refus est **`POL-E007`** (« hors de la fenêtre horaire autorisée ») et nomme la plus petite règle en cause, sinon `POL-E001`.
- Parmi les autorisations, « celle qui finit le plus tard » compare, pour une règle à fenêtre, la **fin de sa fenêtre ouverte** (cherchée au plus 12 h devant), et pour les autres la fin de validité.
- `max_session_secs` = min(durée de la règle, fin de validité − maintenant, **fin de la fenêtre − maintenant**). La décision rend aussi `window_until`.
- **Coût.** Une fenêtre coûte, par règle candidate qui en a une, une conversion de l'instant en heure locale et deux conversions par plage portant le jour (veille, jour, lendemain) : quelques centaines de nanosecondes, aucune allocation (test `dhat`). Banc (`cargo bench -p ostena-policy --bench decision`, 10 000 règles dont une autorisation sur quatre à fenêtre parmi trois fenêtres, un compte sur dix avec un fuseau, décisions réparties sur une semaine) : **p50 0,42 µs, p99 1,24 µs** au lieu de 0,39 / 0,71 µs sans fenêtre ; sans fenêtre, le code modifié reste à p99 0,74 µs. Politique compilée : 4,5 Mio au lieu de 4,4. Catalogue du portail : 10 ms au p50 au lieu de 7 ms, parce que chaque entrée candidate évalue sa fenêtre. Le critère (p99 < 1 ms) garde trois ordres de grandeur de marge.

### 4. Base des fuseaux : embarquée

La crate `jiff` (licence « Unlicense OR MIT », admise par MIT ; sans fonction par défaut, avec `std` et `tzdb-bundle-always`) embarque la base IANA par `jiff-tzdb` (même licence, données du domaine public), version **2026f** à ce jour, figée par `Cargo.lock`. Dépendances ajoutées : `jiff`, `jiff-core`, `jiff-tzdb`, rien d'autre. Seule `ostena-policy` en dépend.

- **Pourquoi embarquée plutôt que `/usr/share/zoneinfo`** : l'image du core et un hôte minimal n'ont pas de `tzdata` ; deux cores ou un core et son essai à blanc pourraient décider différemment selon la version installée ; la version qui décide est connue, auditable, la même hors ligne et sous Windows (où il n'y a pas de base système). Un repli sur la base système rendrait la décision dépendante de l'hôte : écarté.
- **Inconvénient accepté** : une modification des règles d'un pays (quelques fois par an dans le monde) n'est prise en compte qu'avec une version d'Ostena qui embarque la nouvelle base. La version de la base est citée dans les notes de version.
- **Empreinte mesurée** (`dhat`) : la base embarquée est en lecture seule dans le binaire (environ 200 Kio, hors tas) ; chaque fuseau utilisé coûte de 0,6 à 5 Kio de tas (Paris 3,3 Kio, New York 4,9 Kio), une seule fois par politique compilée ; les 598 fuseaux ensemble : 1,0 Mio. Aucune allocation à l'évaluation.
- Alternatives écartées : `chrono-tz` (code généré pour toute la base, `chrono` et `phf` en plus, temps de compilation) ; `time` (déjà présent, sans fuseaux IANA) ; un lecteur TZif maison (format simple, mais la base elle-même reste à embarquer et à tenir à jour).

### 5. Ce que porte le grant

**Rien de nouveau** : le format de l'ADR-0004 (184 octets, champ mot de passe RDP) reste inchangé. Le grant signe déjà `max_session_secs`, que le core borne par la fin de la fenêtre. À l'ouverture de session, le core décide de nouveau (ADR-0022) et envoie à l'agent la durée recalculée (`session_params.max_session_secs`, au plus celle du grant). L'agent arme son échéance avec cette durée (ADR-0018, `EndReason::Expired`) : **la coupure à la fin de la fenêtre ne dépend ni du core ni du tunnel**, l'horloge monotone de l'agent suffit. Une échéance absolue dans le grant serait sensible à l'écart d'horloge de l'agent, ce qu'une durée relative mesurée depuis l'ouverture n'est pas.

### 6. Coupure d'une session en cours (PR 4b)

La fin de fenêtre est couverte par la section 5. Restent la **révocation** (règle révoquée, membre retiré d'un groupe, fuseau de la ressource changé, politique invalidée) et l'**avertissement**.

- **Réévaluation.** Après chaque installation de la politique, le core relit les sessions ouvertes (`access_session` sans `closed_at`, avec la règle, le compte et les fonctions de leur grant) et décide de nouveau. Une session refusée, ou dont l'échéance recule, reçoit une nouvelle échéance.
- **Plan de contrôle.** Nouveau message `CoreMessage::SessionDeadline { session_id, deadline_secs, code }` : `deadline_secs` est relatif à la réception (pas d'horloge absolue entre core et agent), `code` la raison (`POL-E001`, `POL-E002`, `POL-E003`, `POL-E007`). L'agent ne peut que **raccourcir** une échéance, jamais l'allonger. Un refus porte une échéance égale à l'avertissement configuré.
- **Avertissement.** `[agent.sessions] end_warning_secs` (0 à 25 s pour une révocation, défaut 15 ; pour la fin de fenêtre, connue dès l'ouverture, l'agent avertit `end_warning_secs` avant et au plus 5 min avant). SSH : message sur le canal de la session ; portail : trame de notification (`ostena-frame`) ; RDP natif : coupure sans message au MVP.
- **Délai garanti : 30 s** après la révocation, avertissement compris. Le message est répété à chaque reconnexion de l'agent et toutes les 5 s tant que l'agent n'a pas rapporté la fin (même mécanisme que `login_revoked`, ADR-0010) ; un agent injoignable plus de 30 s ne peut pas être joint, mais ne peut pas non plus ouvrir de nouvelle session (grant refusé) : limite acceptée et documentée.
- **Agent** : `SessionManager::cut_where` (ADR-0018) par identifiant de session, raison `Revoked`, ou échéance raccourcie, raison `Expired`.
- **Test de bout en bout** : core, agent et session SSH dans le même processus, horloge `tokio` mise en pause et avancée ; session coupée au plus 30 s après la fin de la fenêtre et après la révocation de la règle.

### 7. Événements d'audit

| Événement | Classe (ADR-0012) | Contenu | PR |
|---|---|---|---|
| `access_schedule.created` | accordant | `schedule_id`, `schedule`, `time_zone`, `target_zone`, `slots` | 4a |
| `resource.time_zone_set` | accordant | `resource_id`, `resource`, `time_zone` (`-` effacé) | 4a |
| `access_rule.created` | inchangé | `schedule_id`, `schedule` en plus quand la règle a une fenêtre | 4a |
| `access.ssh_granted`, `access.web_granted`, `access.session_opened` | inchangés | `window_until` en plus pour une règle à fenêtre | 4a |
| `access.ssh_refused`, `access.web_refused`, `access.session_refused` | inchangés | code `POL-E007`, la règle dans la raison | 4a |
| `access.session_deadline_changed` | protecteur | session, règle, code, nouvelle échéance, agents notifiés | 4b |
| `access.session_closed` | inchangé | raison `expired` (fin de fenêtre) ou `revoked` | 4b |
| `access_request.created` | au mieux | `access_request`, `user_id` (demandeur), `account_id`, `resource`, `account`, `protocol`, `functions`, `valid_from` (début demandé, s'il y en a un), `duration_secs`, `expires_at`, `code` (`POL-E007` ou `POL-E001`), motif : `length`, `reason_hmac`, `kid` | 5 |
| `access_request.approved` | accordant (dans la transaction de la règle) | `access_request`, `user_id` (demandeur), `account_id`, `rule_id`, `protocol`, `functions`, `max_session_secs`, `valid_from`, `valid_until`, motif s'il y en a un ; acteur l'approbateur (`user`), canal `web` | 5 |
| `access_request.denied` | au mieux (dans la transaction) | `access_request`, `user_id`, `account_id`, `protocol`, motif ; acteur l'auteur du refus | 5 |
| `access_request.expired` | au mieux | `access_request`, `user_id`, `account_id`, `protocol`, `expires_at` ; acteur le core | 5 |
| `access_request.cancelled` | au mieux | `access_request`, `user_id`, `account_id`, `protocol` ; acteur le demandeur | 5 |

Une fenêtre accorde : la créer est donc accordant, même si elle n'ouvre rien tant qu'aucune règle ne la nomme. Le fuseau d'une ressource déplace les fenêtres qui le suivent : accordant aussi.

### 8. Approbation simple (PR 5)

Décisions du mainteneur du projet (2026-12-07) : l'approbateur tient le rôle `policy`, jamais le demandeur ; une approbation ne lève jamais une interdiction ; une demande vit `[core.approval] request_ttl_secs` (1 h par défaut) ; l'approbation crée une autorisation temporaire, évaluée par le même mécanisme que toute règle ; l'expiration est automatique.

- **Demande** (`access_request`, migration 19) : un utilisateur actif demande un compte (ressource et nom), un protocole, des fonctions parmi celles des règles (`transfer`, `port-forwarding`, `agent-forwarding`, `x11-forwarding`, aucune par défaut) et une plage : une durée de 15 min à 12 h, un début au plus 7 jours devant ou, sans début, **à l'approbation** (le cas courant : « j'en ai besoin maintenant »). Le **motif** a de 10 à 500 caractères, sans caractère de contrôle sauf le saut de ligne. Le core décide la demande au début demandé (ou maintenant) : elle est admise **hors fenêtre** (`POL-E007`, `basis = outside_window`) ou **hors droit** (`POL-E001`, ou des fonctions qu'aucune règle n'accorde : `basis = no_rule`), jamais contre une interdiction (`POL-E002`, refus `APR-E003`), ni pour un accès déjà autorisé (`APR-E004`). Au plus 20 demandes en attente par utilisateur (`APR-E008`), une seule par compte et protocole (`APR-E012`). Une demande pour un compte que l'utilisateur ne voit pas dans son catalogue nomme la ressource et le compte ; un nom inconnu est refusé (`APR-E002`) : un utilisateur authentifié apprend ainsi qu'un compte existe, ce qui est accepté (la demande, elle, est tracée).
- **Catalogue** : une autorisation écartée seulement par sa fenêtre y figure désormais, marquée `window_closed` (durée nulle) : le portail y propose « Demander » au lieu d'« Ouvrir ». Le PDP le calcule sans coût nouveau (même décision, un cas `POL-E007` de plus) ; le libellé générique des refus d'accès ne change pas.
- **Approbation par un second compte** : un utilisateur actif qui tient le rôle `policy` (vérifié en base dans la transaction, `APR-E011`), **jamais le demandeur** (contrainte `decided_by <> requester_id` et contrôle dans le code, `APR-E006`). Elle exige une authentification de moins de 5 minutes (`WEB-E007`), comme tout changement qui accorde. Le core décide de nouveau au début de la plage : une interdiction apparue depuis la demande refuse l'approbation (`APR-E003`). Un refus est motivé (`APR-E010` sinon) ; une approbation peut l'être. Une demande décidée, expirée, annulée ou dont la plage est passée ne se décide plus (`APR-E007`). Le rôle `audit` reste incompatible avec `policy` (ADR-0022).
- **Effet** : l'approbation crée, dans la même transaction, une règle d'autorisation **utilisateur × compte** sur le protocole demandé, sans fenêtre, avec les fonctions demandées, valide sur `[max(début, approbation), début + durée)` (sans début : de l'approbation à l'approbation plus la durée), durée maximale de session égale à la durée demandée, liée à la demande (`access_rule.request_id`, unique). Elle est évaluée par le **même mécanisme de validité** que toute règle : la décision borne la session par la fin de validité, l'agent la coupe alors (section 5) ; elle se révoque par `ostena core rule revoke` ; une interdiction l'emporte toujours (ordre de l'ADR-0022). L'enregistrement `access_request.approved` tient lieu de `access_rule.created` pour cette règle.
- **Expiration automatique** : une demande non décidée expire après `request_ttl_secs` (300 à 86 400, défaut 3 600), au plus tard à la fin de la plage demandée. Le core balaie les demandes échues toutes les 30 s, avec les sessions inactives du portail ; entre deux balayages, une demande échue n'est déjà plus ni listée ni décidable.
- **Annulation** par le demandeur, tant que la demande est en attente.
- **Motifs** : ils restent dans la base, lisibles par le demandeur et les approbateurs ; la chaîne d'audit n'en garde que la longueur et le HMAC-SHA-256 sous la clé des commandes (`core.ssh.command_mac_key`, domaine séparé de celui des commandes). Sans `[core.ssh]`, la longueur seulement. Leur conservation suivra la purge de l'ADR-0033.
- **API** (OpenAPI écrite à la main) : `GET` et `POST /api/v1/access-requests` (les siennes ; créer), `POST /api/v1/access-requests/{id}/cancel`, `GET /api/v1/approvals` (rôle `policy`, les demandes en attente des autres), `POST /api/v1/approvals/{id}/approve` (rôle `policy`, authentification récente) et `…/deny` (rôle `policy`). Les fenêtres reportées de la PR 4 : `GET` et `POST /api/v1/admin/schedules` (rôle `policy`, authentification récente pour la création), avec l'utilisateur pour acteur et le canal `web`.
- **Ligne de commande** : `ostena core access-request list [--pending]`. Pas d'approbation par la ligne de commande : elle agit sous le compte de la base et n'identifie pas un second compte du bastion.
- **Notification** dans le portail, sans courriel (le modèle de données n'en a pas) : le portail sonde en arrière-plan (`x-ostena-background: 1`, sans prolonger la session) les demandes de l'utilisateur, et pour un approbateur les demandes en attente, toutes les 30 s ; un badge et un message annoncent une décision ou une demande nouvelle.

### Codes

| Code | Signification |
|---|---|
| `POL-E007` | une autorisation s'appliquerait, hors de sa fenêtre |
| `APR-E001` | demande d'accès inconnue, ou d'un autre utilisateur (404) |
| `APR-E002` | compte ou ressource inconnu (404) |
| `APR-E003` | une interdiction s'applique : une approbation ne la lève pas (403) |
| `APR-E004` | accès déjà autorisé (409) |
| `APR-E005` | début dans le passé ou à plus de 7 jours (400) |
| `APR-E006` | le demandeur ne décide pas de sa propre demande (403) |
| `APR-E007` | demande déjà décidée, expirée, annulée, ou plage passée (409) |
| `APR-E008` | plus de 20 demandes en attente pour l'utilisateur (429) |
| `APR-E009` | décision d'accès indisponible (503) |
| `APR-E010` | refus sans motif (400) |
| `APR-E011` | rôle `policy` absent ou compte inactif (403) |
| `APR-E012` | une demande est déjà en attente pour ce compte et ce protocole (409) |

`POL-E004` couvre aussi les fenêtres invalides (fuseau inconnu, plages mal formées, fenêtre absente ou sur une interdiction). L'utilisateur refusé ne reçoit que le libellé générique ; le code et la règle vont dans la chaîne d'audit.

## Conséquences

- Les fenêtres s'ajoutent comme un filtre d'une autorisation, sans changer l'ordre de décision de l'ADR-0022 ; une règle sans fenêtre décide exactement comme avant (tests de propriétés inchangés, plus un oracle arithmétique pour les fenêtres).
- La fin de fenêtre coupe une session sans aucun message supplémentaire entre core et agent, même tunnel coupé.
- Migration 17 réversible : le retour révoque les règles à fenêtre (elles vaudraient à toute heure dans le schéma 16), puis retire les tables et la colonne ; sans règle à fenêtre, rien ne change.
- Une mise à jour de la base IANA suit les versions d'Ostena.
- Migration 19 réversible : le retour supprime les demandes ; les règles créées par des approbations restent telles qu'écrites (une autorisation utilisateur × compte bornée à sa plage), pas plus larges dans le schéma 18. Elle suit la migration 18 de la PR 4b : le contrôle de numérotation continue des migrations n'est vert qu'une fois les deux dans `dev`.
- Une approbation est une règle comme une autre : aucun chemin de décision nouveau dans le PDP, aucun champ nouveau dans le grant.
- **Limites connues** (PR 4a) : la révocation d'une règle ne coupe pas encore une session ouverte (PR 4b) ; pas d'avertissement avant la fin de fenêtre (PR 4b) ; pas de plafond de sessions simultanées par règle ; l'API REST des fenêtres (PR 5) liste et crée, sans écran d'administration dans le portail.
