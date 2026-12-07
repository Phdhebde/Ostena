# ADR-0031 : Fenêtres horaires et approbation

- **Statut** : Proposé
  - PR 4a (jalon M3, lot L11) : modèle et évaluation des fenêtres dans `ostena-policy`, base IANA embarquée, migration 17, refus `POL-E007`, échéance de session bornée par la fenêtre, commandes d'administration.
  - PR 4b : coupure par l'agent d'une session en cours à la révocation du droit, avertissement avant la fin, test de bout en bout à horloge injectable (section 6).
  - PR 5 : approbation simple (section 8), écrans du portail.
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
| `access_request.created`, `.approved`, `.denied`, `.expired`, `.cancelled` | accordant pour `approved`, au mieux sinon | demande, demandeur, approbateur, motif (longueur et HMAC, comme les commandes SSH, ADR-0016), plage | 5 |

Une fenêtre accorde : la créer est donc accordant, même si elle n'ouvre rien tant qu'aucune règle ne la nomme. Le fuseau d'une ressource déplace les fenêtres qui le suivent : accordant aussi.

### 8. Approbation simple (PR 5, non codée ici)

- **Demande** (`access_request`) : un utilisateur actif demande un compte, un protocole et une plage (début, durée de 15 min à 12 h, au plus 7 jours devant), avec un **motif** (10 à 500 caractères). Elle est admise **hors fenêtre** (la décision serait `POL-E007`) ou **hors droit** (`POL-E001`), jamais contre une interdiction (`POL-E002`) : une approbation ne lève pas une interdiction.
- **Approbation par un second compte** : un utilisateur qui tient le rôle `policy` (ADR-0022 : il peut déjà élargir un accès), actif, **jamais le demandeur** (contrainte en base `decided_by <> requester` et contrôle dans le code). Le rôle `audit` reste incompatible. Un refus est motivé de même.
- **Expiration automatique** : une demande non décidée expire après `[core.approval] request_ttl_secs` (défaut 3 600 s, de 300 à 86 400) ; une demande approuvée dont la plage est passée n'ouvre rien.
- **Effet** : l'approbation crée, dans la même transaction, une règle d'autorisation **utilisateur × compte** sur le protocole demandé, valide sur la plage approuvée (`valid_from`, `valid_until`), sans fonction au-delà de celles demandées et approuvées, durée de session bornée par la plage, liée à la demande (`access_rule.request_id`). Elle est donc **évaluée par le même mécanisme de validité** que toute règle, révocable, et sa fin coupe la session comme une fin de validité (sections 5 et 6).
- **Notification** dans le portail (demandes en attente pour les approbateurs, décision pour le demandeur), sans courriel (le modèle de données n'en a pas).

### Codes

| Code | Signification |
|---|---|
| `POL-E007` | une autorisation s'appliquerait, hors de sa fenêtre |

`POL-E004` couvre aussi les fenêtres invalides (fuseau inconnu, plages mal formées, fenêtre absente ou sur une interdiction). L'utilisateur refusé ne reçoit que le libellé générique ; le code et la règle vont dans la chaîne d'audit.

## Conséquences

- Les fenêtres s'ajoutent comme un filtre d'une autorisation, sans changer l'ordre de décision de l'ADR-0022 ; une règle sans fenêtre décide exactement comme avant (tests de propriétés inchangés, plus un oracle arithmétique pour les fenêtres).
- La fin de fenêtre coupe une session sans aucun message supplémentaire entre core et agent, même tunnel coupé.
- Migration 17 réversible : le retour révoque les règles à fenêtre (elles vaudraient à toute heure dans le schéma 16), puis retire les tables et la colonne ; sans règle à fenêtre, rien ne change.
- Une mise à jour de la base IANA suit les versions d'Ostena.
- **Limites connues** (PR 4a) : la révocation d'une règle ne coupe pas encore une session ouverte (PR 4b) ; pas d'avertissement avant la fin de fenêtre (PR 4b) ; pas de plafond de sessions simultanées par règle ; pas d'API REST d'administration des fenêtres (commandes seulement, l'API viendra avec les écrans de la PR 5).
