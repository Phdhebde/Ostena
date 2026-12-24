# Dossier de preuves du jalon M4

Le jalon M4 est la **bêta v0.8** décrite dans le [plan](plan-m4.md). Ce document reprend ses critères de sortie, puis les exigences qu'il change, et donne pour chacun une preuve que l'on peut rejouer : test (fichier et nom exact), job de la CI, étape de la démonstration.

Quatre états, comme pour M3 : **prouvé** (tout ce que demande le critère a été joué), **partiel** (une part a été jouée, l'autre est nommée), **non tenu**, **non mesuré**. Ce qui n'a pas été joué est écrit « non joué ».

**Aucun vrai Windows dans cette démonstration** : ni ferme RDS, ni serveur de licences, ni Active Directory, ni `mstsc`. Le jalon n'est pas prouvé tant que ces étapes ne sont pas jouées (section 6).

**Exécutions de référence.**

- *Démonstration locale* : `lab/demo-m4.sh` du 2026-12-24, sur le commit `1044b46`, machine de développement partagée (4 processeurs), binaire de développement.
- *CI* : exécution [51641269923](https://github.com/Phdhebde/Ostena/actions/runs/51641269923) (commit `dbcb052`, tout le code du jalon), pour ce qui demande Docker et le bundle hors ligne, et pour les bancs.

**Vérification des références.** `tests/docs/demo-m4-refs.sh` vérifie que chaque test, fichier et job cité existe et que chaque exigence a son état.

## 1. Résumé

| Critère de sortie du plan | État | Ce qui manque |
|---|---|---|
| 1. Coffre ajouté à une plateforme en service, quatre refus, aucune connexion vers le bastion | **partiel** | prouvé pour SSH, avec une seconde passerelle. **Aucune session RDP n'a été gardée ouverte pendant l'ajout**, aucun bureau d'un vrai Windows n'a été ouvert avec un mot de passe du coffre, aucun mot de passe d'un vrai Active Directory n'a été changé |
| 2. Passerelle compromise : seuls les secrets de ses sessions actives sont exposables | **prouvé** | l'essai donne à l'attaquant toutes les clés de l'agent et ses grants ; il ne part pas d'une vraie prise de contrôle de la machine ([rapport](securite/rapport-test-intrusion-m4.md)) |
| 3. Accès dans le temps : F-07 et F-08, « qui avait le droit à cet instant ? » | **prouvé** | — |
| 4. Perte brutale d'un nœud core | **partiel** | joué avec de vrais PostgreSQL et de vrais cores, mais sur une seule machine ; sessions RDP jamais reprises avec un vrai Windows ; une requête web en cours au moment de la perte échoue, par choix ; quatre défauts trouvés et corrigés (section 5) |
| 5. Ferme RDS | **partiel** | redirection et licences jouées contre des cibles de test seulement. **Aucun Connection Broker ni serveur de licences réel** |
| 6. Restauration rejouée en CI, manifeste altéré ou mal signé refusé | **prouvé** | la clé de publication réelle attend sa cérémonie ; les paquets n'ont pas été mis à jour sur une vraie paire |
| 7. Bancs dans leurs seuils, aucune vulnérabilité critique ou haute ouverte | **partiel** | bancs tenus, sans le bureau RDP du portail de bout en bout par l'agent Windows, joué la nuit seulement ; intrusion : aucune critique ni haute, deux moyennes corrigées |

## 2. Matrice de traçabilité

Les exigences que M4 change. Les autres gardent l'état du [dossier de M3](demo-m3.md), dont le manque le plus lourd : `mstsc` n'a toujours pas été joué.

| Exigence | Demande | État | Preuves | Ce qui n'est pas prouvé |
|---|---|---|---|---|
| **F-07** | Demande motivée, un ou plusieurs approbateurs, ticket optionnel, expiration | **prouvé** | étapes 8 et 9 ; `crates/ostena-core/tests/approval.rs::two_different_people_approve`, `crates/ostena-core/tests/approval.rs::the_strictest_requirement_wins_and_only_goes_up`, `crates/ostena-core/tests/approval.rs::a_ticket_follows_a_format_and_stays_out_of_the_chain`, `crates/ostena-core/tests/ticket_webhook.rs::only_the_expected_answer_counts`, `crates/ostena-core/tests/approval.rs::requests_are_withdrawn_and_expire` | aucun outil de tickets du commerce : un serveur de test répond |
| **F-08** | Droits suivis dans le temps : historique, revue périodique, arrivées et départs | **prouvé** | étapes 10 et 11 ; `crates/ostena-core/tests/access_history.rs::the_history_tells_what_the_audit_chain_tells`, `crates/ostena-core/tests/review.rs::a_campaign_from_its_opening_to_its_deadline`, `crates/ostena-core/tests/review.rs::unused_rights_are_flagged_then_suspended_if_asked`, `crates/ostena-core/tests/scim.rs::a_departure_cuts_the_open_sessions_in_less_than_a_minute` (job `core-db`) | aucun fournisseur d'identités du commerce en SCIM ; la revue n'est pas une étape de la démonstration |
| **NF-01** | Moins de 20 ms perçus ; part du bastion au p99 : 3 ms (SSH), 5 ms (RDP), 10 ms (navigateur) | **partiel** | bancs repassés, section 3 (job `bench`) | bureau RDP du portail par un agent Windows : non repassé dans l'exécution de référence |
| **NF-04** | Haute disponibilité : aucune session interrompue, aucun enregistrement d'audit acquitté perdu, une seule chaîne | **partiel** | étapes 12 à 15 et 21 ; `crates/ostena-cli/tests/pair.rs::nothing_acknowledged_is_lost_with_the_primary`, `crates/ostena-cli/tests/pair/active.rs::a_core_killed_between_a_write_and_its_acknowledgement_forks_nothing`, `crates/ostena-cli/tests/pair/recordings.rs::no_acknowledged_byte_is_lost_with_the_active_node`, `crates/ostena-cli/tests/pair/handover.rs::the_sessions_of_the_portal_survive_the_loss_of_the_active_node`, `crates/ostena-cli/tests/pair/witness.rs::the_witness_decides_and_nothing_acknowledged_is_lost` (job `pair-lab`) | deux vraies machines, latence entre sites, RDP avec un vrai Windows |
| **NF-06** | Toute altération détectable par un tiers, hors ligne | **prouvé** | déjà prouvé en M3 ; s'y ajoutent la chaîne du coffre, contrôlée aux étapes 5 et 18, et `crates/ostena-cli/tests/backup.rs::the_core_is_restored_and_its_chain_says_so` | même limite : la troncature après la dernière tête signée |
| **NF-07** | Fonctionnement complet sans Internet, mises à jour comprises | **partiel** | étapes 20 et 21 ; `crates/ostena-cli/tests/update.rs::nothing_altered_truncated_or_signed_by_another_is_opened` ; ajout du coffre sans réseau (job `vault-add`), restauration (job `backup`), mise à jour (job `all-in-one-update`) | clé de publication réelle ; paquets mis à jour sur une vraie paire |

## 3. La démonstration

`lab/demo-m4.sh`, en root, avec PostgreSQL 16 et OpenSSH. Elle joue le vrai binaire par les tests d'intégration du dépôt : chaque scénario est nommé, compté et chronométré ; un test qui se saute lui-même est dit « non joué ».

| Étape | Critère | Résultat | Durée |
|---|---|---|---|
| 1. Coffre ajouté sans réseau à un groupe de passerelles en service, par son [guide](exploitation/coffre-installation.md) | 1 | **non joué** localement (ni Docker ni bundle) ; réussi en CI, job `vault-add` | 22,5 s |
| 2. Coffre appairé au core et à un agent ; mots de passe VNC et web libérés, en direct et par le core | 1 | réussi, 3 scénarios | 189,2 s |
| 3. Les quatre refus : grant consommé, autre zone, autre compte, passerelle non enrôlée | 1 | réussi, 3 scénarios, par les deux chemins | 1,0 s |
| 4. Session SSH par un certificat éphémère du coffre | 1 | réussi, vrais `sshd` | 119,7 s |
| 5. Autorité SSH du coffre remplacée sous une session ouverte, coffre tué six fois | 1 | réussi, vrais `sshd` | 49,3 s |
| 6. Mot de passe changé, coffre tué à chaque moment | 1 | réussi : Linux réel ; **annuaire de test**, pas un Active Directory | 39,1 s |
| 7. Passerelle compromise : trois sessions, dix comptes | 2 | réussi | 1,7 s |
| 8. Demande approuvée par deux personnes, avec un ticket | 3 | réussi, 8 scénarios | 2,0 s |
| 9. Accès d'urgence, puis revue par une autre personne | 3 | réussi, 3 scénarios | 2,0 s |
| 10. « Qui avait le droit à cet instant ? » | 3 | réussi : 5 404 questions, mêmes réponses par la base et par la chaîne d'audit | 31,5 s |
| 11. Départ annoncé par SCIM | 3 | réussi | 25,9 s |
| 12. Perte brutale du nœud actif, reprise par une commande | 4 | réussi, 3 scénarios | 97,3 s |
| 13. Enregistrements et bureaux repris par l'autre nœud | 4 | réussi, 3 scénarios ; bureau de test, porte native | 116,8 s |
| 14. Sessions du portail (terminal, bureau VNC, application web) gardées | 4 | réussi, à la perte et à une bascule voulue | 43,0 s |
| 15. Bascule décidée par un témoin : trois machines simulées, pannes et partitions sous charge | 4 | réussi, 2 scénarios : aucun enregistrement acquitté perdu, jamais deux cores actifs | 544 s |
| 16. Redirection d'une ferme | 5 | réussi, 5 scénarios, **cibles de test** | 0,6 s |
| 17. Vraie ferme RDS : Broker, deux hôtes, serveur de licences | 5 | **non joué** | — |
| 18. Sauvegardes du core et du coffre, restaurées | 6 | réussi, 2 scénarios | 3,2 s |
| 19. Restauration par le [guide](exploitation/sauvegarde.md), sur des machines Debian 12 | 6 | **non joué** localement ; réussi en CI, job `backup` | — |
| 20. Mise à jour signée : altérée, mal signée ou plus ancienne, refusée | 6 | réussi, 4 scénarios | 1,7 s |
| 21. Mise à jour d'une paire, un nœud après l'autre | 6 | réussi, 2 scénarios | 44,9 s |
| 22. Mot de passe d'un vrai Active Directory changé après la session | 1 | **non joué** | — |
| 23. Bureau Windows ouvert avec un mot de passe du coffre, `mstsc` compris | 1 | **non joué** | — |

Les durées sont celles des scénarios entiers, préparation et attentes comprises. Elles ne disent rien de la vitesse du produit.

### Mesures

Relevés uniques, binaire de développement, machine partagée, tout sur la même machine.

| Mesure | Valeur | Objectif |
|---|---|---|
| Certificat SSH demandé par l'agent, en direct | p50 7,7 ms, p99 10,0 ms | 20 ms au p99 |
| Certificat SSH demandé par l'agent, par le core | p50 11,3 ms, p99 14,3 ms ; une série antérieure, machine chargée, avait donné **32,0 ms** | 20 ms au p99 |
| Compte désactivé par SCIM → session coupée | 0,06 s | < 60 s |
| Membre retiré d'un groupe par SCIM → session coupée | 25,1 s | < 60 s |
| Commande de reprise → l'autre core sert | 11,9 s | — |
| L'autre core sert → image d'un bureau de retour | 3,9 s | dans la grâce, 60 s par défaut |
| Portail : perte du nœud, reprise commandée aussitôt → terminal de retour | 15,0 s | dans la grâce |
| Mise à jour d'une paire : reprise demandée → l'autre core sert | 0,27 s | — |

Avec un témoin (étape 15, `pg_auto_failover` 2.1 ; les acquittés s'additionnent d'une panne à l'autre ; « perdus » : acquittés absents ensuite) :

| Panne | Relevé | Acquittés | Perdus | Deux cores actifs |
|---|---|---|---|---|
| actif isolé | core actif ailleurs après 24,8 s | 660 | 0 | 0 |
| perte du nœud actif | core actif après 25,5 s | 1 927 | 0 | 0 |
| perte du nœud passif | écritures en attente 10,0 s | 7 237 | 0 | 0 |
| perte du témoin | rien ne bascule | 10 006 | 0 | 0 |
| témoin puis actif perdus | core actif 25,9 s après le retour du témoin | 10 868 | 0 | 0 |
| lien entre nœuds coupé seul, 25 s | rien d'acquitté, reprise 0,1 s après son retour | 11 295 | 0 | 0 |
| PostgreSQL figé sur l'actif | écrit de nouveau après 10,9 s | 11 667 | 0 | 0 |
| bascule pendant un rapport de l'actif (section 5) | écrit par l'autre nœud après 5,3 s | 12 856 | 0 | 0 |
| fin du laboratoire | retour au mode manuel, sans copie | 27 106 | 0 | 0 |

En CI (exécution 51641269923) :

| Mesure | Valeur | Objectif |
|---|---|---|
| Ajout du coffre, étapes 1 à 12 du guide jouées par un script ; session SSH ouverte pendant tout ce temps, sans ligne perdue ni silence de plus de 2 s | 22,5 s | < 15 min |
| Coffre restauré, depuis la perte de sa base | 0,7 s | — |
| Core restauré, depuis la perte de sa base | 1,2 s | — |
| SSH natif, ajout au p99 (Linux / Windows) | 0,024 / 0,026 ms | ≤ 3 ms |
| RDP passthrough, trame de 31 Ko, ajout au p99 (Linux / Windows) | 0,190 / 0,217 ms | ≤ 5 ms |
| Terminal du portail, ajout au p99, dans la page | 0,920 ms | ≤ 10 ms |
| Bureau VNC du portail, ajout au p99, jusqu'au dessin | 1,495 ms | ≤ 8 ms |

Les bancs jouent contre des cibles de test, sans réseau réel ([méthode](bancs.md)). Les bases restaurées sont petites.

## 4. Remplacement de l'autorité SSH du coffre

Dernier reste de la ligne 10 du plan ([ADR-0038](adr/0038-coffre-fort.md), section 11 ; [guide](exploitation/coffre-fort.md#remplacer-lautorité-ssh)).

| Propriété | Preuve |
|---|---|
| Une étape qui fermerait un accès est refusée | `crates/ostena-vault/tests/ssh_authority.rs`, étape 5 |
| Une session ouverte n'est jamais coupée, une nouvelle s'ouvre à chaque étape | `crates/ostena-cli/tests/vault_ssh_ca.rs::the_ssh_authority_is_replaced_under_open_sessions_whatever_kills_the_vault` |
| Interrompu n'importe où (SIGKILL pendant et après chaque étape), rien n'est perdu | le même test |
| Réversible jusqu'au retrait | le même test, retour puis nouvelle bascule |

Joué avec deux `sshd` sur une machine, pas sur un parc.

## 5. Défauts trouvés

Tous corrigés. Les quatre premiers touchent la paire de nœuds ; ils étaient intermittents, et chacun a maintenant un essai qui le rejoue.

- **Des enregistrements d'audit acquittés perdus avec un témoin** (grave). L'outil de bascule décide sur un état lu avant d'avoir son verrou. Si l'ancien actif revient à l'instant où l'autre nœud est choisi, il ordonnait aux deux d'écrire. Vu une fois, après « PostgreSQL figé sur l'actif » : 1 226 perdus. Une garde dans la base du témoin refuse cette décision ([ADR-0041](adr/0041-haute-disponibilite.md), état après la PR 12d). Le laboratoire provoque la course à volonté : 1 716 perdus sans la garde, 0 avec. `crates/ostena-cli/tests/pair/witness.rs::the_witness_decides_and_nothing_acknowledged_is_lost`.
- **`ostena witness forget` acceptait d'oublier un nœud vivant**, juste après le redémarrage de son PostgreSQL. La commande l'observe maintenant 15 s. Même essai.
- **Session enregistrée coupée, ou bureau figé après la perte du nœud actif.** L'accusé d'un morceau reçu avant la fin de son écriture passait pour invalide, et l'agent abandonnait l'enregistrement. `crates/ostena-tunnel/tests/gateway.rs::a_piece_acknowledged_before_its_end_is_written_is_no_refusal`.
- **Fichier d'un segment absent d'un nœud** : pas un défaut du produit. Un segment scellé vide n'a pas de fichier ; l'essai le vérifie maintenant dans la base et refuse toute autre absence. `crates/ostena-cli/tests/pair/recordings.rs::a_core_stopped_at_each_step_of_a_takeover_goes_on`.
- PT-M4-01 et PT-M4-02, mise à jour signée, gravité moyenne ([rapport](securite/rapport-test-intrusion-m4.md)).

## 6. Ce qui n'est pas prouvé

À jouer avant de dire le jalon atteint :

- **ferme RDS réelle** : session sur l'hôte désigné par le Broker, pas de nouvelle licence à chaque connexion (critère 5) ;
- **Active Directory réel** : mot de passe changé après la session, politique de mot de passe du domaine ;
- **bureau Windows avec un secret du coffre**, et une session RDP gardée ouverte pendant l'ajout du coffre ;
- **perte d'un nœud** avec une session RDP d'un vrai Windows, et sur deux vraies machines ;
- **`mstsc`**, toujours pas joué, avant tout pilote ;
- les étapes 1 et 19 dans la démonstration elle-même ; elles sont jouées en CI (jobs `vault-add` et `backup`).

## 7. Historique des exécutions

| Exécution | Portée | Résultat |
|---|---|---|
| locale, 2026-12-24, première complète | tout ce qui se joue sans Docker ni Windows | échec du script aux étapes des enregistrements et de la mise à jour d'une paire : noms de scénarios faux, aucun test lancé, et l'étape l'a dit |
| locale, 2026-12-24, deuxième | la même, avec les sessions du portail | 16 étapes jouées réussies, 2 en échec (13 et 15), 5 non jouées |
| locale, 2026-12-24 | étape 13, deux scénarios seuls, cinq fois chacun, machine au repos | réussie dix fois |
| locale, 2026-12-24 | étapes 13 et 15 rejouées | étape 15 réussie en 415 s ; étape 13 en échec, fichier d'un segment absent |
| **locale, 2026-12-24, référence** (commit `1044b46`) | la même, défauts de la section 5 corrigés | 18 étapes jouées, 18 réussies ; 5 non jouées |
