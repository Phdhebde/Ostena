# Rapport du test d'intrusion interne du jalon M5

- **Lot** : `m5-pentest` (PR 20 du [plan M5](../plan-m5.md)).
- **Date** : 2026-12-25.
- **Grille** : [grille-test-intrusion-m5.md](grille-test-intrusion-m5.md), écrite avant le déroulé.
- **Conclusion** : **aucune vulnérabilité critique, haute ni moyenne relevée**. Trois constats de gravité faible, corrigés dans ce lot.

## 1. Méthode

Lecture de code cible par cible, puis un test automatisé par tentative : les suites existantes en jouaient déjà une partie et ont été relues contre la grille ; les manques ont été ajoutés. Les tests démarrent de vraies instances locales (core sur PostgreSQL, agent, navigateur isolé avec un vrai Chromium), sauf les remplaçants indiqués en section 4. Aucune attaque ne vise autre chose que ces instances.

## 2. Constats

| Constat | Cas | Gravité | CVSS 3.1 | État |
|---|---|---|---|---|
| PT-M5-01 | D1.5 | Faible | 3,1 | corrigé dans ce lot |
| PT-M5-02 | D2.4 | Faible | 3,5 | corrigé dans ce lot |
| PT-M5-03 | D6.7 | Faible | 3,1 | corrigé dans ce lot |

### PT-M5-01 — Une dernière image après le retrait du rôle de superviseur

- **Gravité** : faible, `CVSS:3.1/AV:N/AC:H/PR:L/UI:N/S:U/C:L/I:N/A:N` (3,1).
- **Description** : la page d'un superviseur attend la suite d'une session jusqu'à 10 s. Le rôle n'était contrôlé qu'au début de cette attente : s'il était retiré, ou si la session de connexion était révoquée, pendant ce temps, la demande déjà en attente rendait encore ce que la personne observée venait d'afficher. La demande suivante était refusée.
- **Preuve** : `a_withdrawn_role_ends_the_observation`, qui recevait le texte affiché après le retrait.
- **Correctif** : le rôle, le compte et la session de connexion sont contrôlés de nouveau juste avant la réponse. L'observation prend fin aussitôt et la personne observée en est prévenue, sans attendre la fin du bail.
- **Non-régression** : le même test.

### PT-M5-02 — Extrait de recherche affiché dans un autre ordre que le sien

- **Gravité** : faible, `CVSS:3.1/AV:N/AC:L/PR:L/UI:R/S:U/C:N/I:L/A:N` (3,5).
- **Description** : les extraits de la recherche perdaient leurs caractères de contrôle, pas les marques Unicode de sens d'écriture ni les caractères sans largeur. La sortie d'une session pouvait donc faire lire à un auditeur autre chose que ce qui avait été écrit, ou couper un mot pour qu'une recherche ne le trouve pas. Le fichier d'enregistrement n'est pas touché. Aucun code ne s'exécute : le portail affiche du texte.
- **Preuve** : `a_line_reads_as_it_was_written`.
- **Correctif** : ces caractères sont retirés des lignes extraites, donc de l'index et de l'affichage. Les enregistrements déjà indexés gardent leur index ; leurs extraits, relus dans le fichier, sont corrigés.
- **Non-régression** : le même test, et la cible de fuzz `recorder_search`.

### PT-M5-03 — Nom de fichier téléchargé qui cache son extension

- **Gravité** : faible, `CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:N/I:L/A:N` (3,1).
- **Description** : avec la fonction de téléchargement, une application hostile ouverte dans le navigateur isolé pouvait donner à un fichier un nom qui contient une marque de sens d'écriture : `factureexe.pdf` à l'écran pour un `.exe`. Il restait à la personne à l'ouvrir.
- **Preuve** : `a_file_has_the_name_its_response_gives`, étendu.
- **Correctif** : ces marques et les caractères sans largeur sont retirés du nom.
- **Non-régression** : le même test, et une propriété sur tout nom, `any_name_becomes_a_valid_one`.

## 3. Résultats par cas

« Nouveau » : test ajouté ou étendu par ce lot. Les fichiers sont sous `crates/`.

| Cas | Résultat | Preuve |
|---|---|---|
| D1.1 | conforme | `ostena-core/tests/web_gateway.rs` : `a_supervisor_writes_to_a_session_and_cuts_it`, `a_supervisor_watches_a_session_whose_user_is_told` |
| D1.2 | conforme | `a_supervised_session_waits_for_someone_else` (`SUP-E004`). Hors quatre yeux, un superviseur peut relire sa propre session : il n'y gagne rien |
| D1.3 | conforme par construction | l'observation est une lecture HTTP de l'enregistrement ; aucune route ni aucun message n'y porte de saisie (ADR-0045, section 5) |
| D1.4 | conforme | `a_supervisor_watches_a_session_whose_user_is_told` ; sans affichage possible, l'observation est refusée (`SUP-E002`) |
| D1.5 | **PT-M5-01**, corrigé | nouveau : `a_withdrawn_role_ends_the_observation` |
| D1.6 | conforme | `a_supervised_terminal_takes_nothing_while_nobody_watches`, `a_supervised_desktop_takes_nothing_while_nobody_watches` (RDP et VNC), `a_supervised_session_is_shut_while_nobody_watches` |
| D1.7 | conforme | nouveau : `ostena-core/tests/ssh_e2e.rs` : `a_web_journal_is_written_as_received_and_sealed` (`REC-E002`, rien n'est écrit) |
| D2.1 | conforme | `ostena-core/tests/web_pg.rs` : `the_history_is_searched_through_the_portal`. Sans le rôle, chacun ne cherche que dans ses sessions |
| D2.2 | conforme | `ostena-core/tests/search.rs` : `the_database_holds_no_word_and_an_altered_file_gives_nothing` |
| D2.3 | conforme | nouveau : `a_hostile_query_is_only_words`. Aucune expression régulière ; durée de la recherche bornée |
| D2.4 | **PT-M5-02**, corrigé | nouveau : `ostena-recorder/src/search/tests.rs` : `a_line_reads_as_it_was_written` |
| D2.5 | conforme | `the_history_is_searched_through_the_portal` : l'événement est écrit avant la réponse |
| D3.1 | conforme | nouveau : `ostena-core/tests/federation.rs` : `a_neighbouring_address_of_return_gets_nothing` |
| D3.2, D3.3 | conforme | nouveau : `a_stolen_code_gives_nothing_and_a_replay_revokes` |
| D3.4 | conforme | nouveau : `a_signed_proof_serves_once` |
| D3.5 | conforme | le numéro d'une demande ne se devine pas et ne sert qu'une fois ; il n'est lié à personne avant la réponse, par conception |
| D3.6 | conforme | `a_request_out_of_the_profile_opens_nothing` |
| D3.7 | conforme, code différent | nouveau : `a_hostile_page_answers_nothing_for_the_person` (`WEB-E002`) |
| D3.8 | conforme | nouveau : `too_many_requests_leave_the_open_sessions_alone` |
| D3.9 | conforme par lecture | `ostena-core/src/identity/https.rs` : adresses de métadonnées refusées, redirections non suivies ; `the_end_of_a_session_reaches_the_application` joue le cas normal |
| D4.1, D4.2 | conforme | `ostena-authn/src/saml_provider/tests.rs` : `a_signed_request_is_checked_with_the_declared_key_only`, `a_request_is_bounded_once_inflated`, `a_request_never_panics` |
| D4.3, D4.5 | conforme | `a_saml_request_that_does_not_fit_stays_at_ostena` ; nouveau : `a_hostile_saml_request_neither_moves_nor_writes_the_answer` |
| D4.4 | conforme | `a_saml_application_gets_the_account_of_the_person` |
| D4.6 | conforme | `the_response_passes_the_checks_of_an_application` : l'assertion entière est signée ; le contrôle revient à l'application |
| D5.1, D5.2, D5.4 | conforme | `an_agent_carries_the_assertion_of_its_session` |
| D5.3, D5.5 | conforme | `ostena-webproxy/tests/proxy.rs` : `the_assertion_never_reaches_the_browser` |
| D6.1 | conforme | nouveau : `ostena-cli/tests/webiso_browser` : `a_hostile_page_goes_nowhere`, treize tentatives (adresse de métadonnées, boucle locale, autre port, autre nom, redirection, WebSocket, WebRTC, image, fichier, réglages du navigateur) ; aucune connexion ni aucun paquet reçu dehors. Nom qui change d'adresse : `dns_rebinding_has_no_effect` |
| D6.2 | conforme | `ostena-cli/tests/webiso.rs` : `a_sandbox_holds_only_what_the_browser_reads`, `a_sandbox_is_never_root` ; fichiers : le test nouveau de D6.1 |
| D6.3 | conforme | `nothing_remains_of_a_session`, `nothing_survives_the_guardian` |
| D6.4 | conforme par lecture | mémoire, processeur et processus bornés par cgroup ; en production, le service refuse de démarrer sans ces bornes. L'épuisement n'est pas joué |
| D6.5 | conforme par lecture | le service et la sortie vérifient le compte qui se connecte (`webiso.stranger`) ; `the_directory_of_the_ways_out_is_ours_alone` |
| D6.6 | conforme | `nothing_passes_without_its_function` |
| D6.7 | **PT-M5-03**, corrigé | étendu : `ostena-webproxy/src/isolated/files.rs` : `a_file_has_the_name_its_response_gives` |
| D7.1, D7.2 | conforme | `ostena-rdp/src/entra.rs` : `the_answer_must_be_the_one_of_this_sign_in`, `only_a_bound_token_of_the_person_is_accepted` |
| D7.3 | conforme, sauf l'échéance | `ostena-cli/src/laps.rs` : `one_computer_and_the_account_it_manages`, `a_dead_controller_is_skipped_and_an_impostor_refused` ; annuaire en clair refusé par la configuration. L'échéance du mot de passe n'est pas lue : la cible refuse elle-même un mot de passe remplacé |
| D7.4 | conforme | `ostena-cli/src/upstream_gateway.rs` : `an_impostor_gets_no_authentication` ; `ostena-tsgu` : `refusals_of_the_gateway_are_told_apart`, `prop_upstream_never_panics` |
| D7.5 | conforme | `ostena-core/tests/access.rs` : `an_account_waits_for_the_target_to_end_the_session_of_someone_else` |
| D8.1 | conforme | `v032_metrics_stay_on_the_machine` |
| D8.2 | conforme | `ostena-common/src/metrics.rs` : `events_are_counted_by_name_and_never_by_value` |
| D8.3 | conforme | étendu (chemin, adresse démesurée) : `ostena-cli/src/metrics.rs` : `the_metrics_are_read_and_nothing_else` |
| D8.4 | conforme | `portal/tests/docs.test.mjs` : le guide est du texte, transformé au build, et une page hors de la liste n'existe pas |
| D9.1 | conforme | `ostena-audit/src/head/tests.rs` : `a_changed_byte_breaks_a_hybrid_head` ; `ostena-cli/tests/update.rs` : `nothing_altered_truncated_or_signed_by_another_is_opened` ; `ostena-grant/src/verify/tests.rs` : `both_signatures_are_required` |
| D9.2 | conforme | `a_classical_head_after_a_hybrid_one_is_refused`, `a_pinned_key_in_ecdsa_alone_is_refused` |
| D9.3 | conforme | `e015_a_compact_grant_only_passes_the_compact_doors` |
| D10.1 | conforme | job `appliance` (`tests/packaging/appliance.mjs`) : le noyau, sa ligne de commande et son image de démarrage sont un seul fichier signé ; un octet changé, le micrologiciel refuse (« Access Denied ») |
| D10.2 | conforme | même essai : le disque ne s'ouvre pas avec un autre TPM, et root ne peut plus redemander sa clé au TPM une fois la machine démarrée. La clé de secours l'ouvre |
| D10.3 | conforme | même essai : un service lancé sur un port non prévu répond sur la machine, pas depuis le réseau |
| D10.4 | conforme | même essai : sept saisies hostiles dans le menu, une interruption, `sudo` et `su` hors du menu : aucun interpréteur. L'intervention redemande le mot de passe et chaque commande est écrite par `auditd` |
| D10.5 | conforme, sauf le port | même essai, dans les profils du core et de l'agent, avec les droits de root : écrire dans `/etc`, lire `/etc/shadow` et lancer un programme sont refusés. Ouvrir un port n'est pas refusé par le profil, qui ne distingue pas les ports : c'est le pare-feu qui le ferme (D10.3) |
| D10.6 | conforme pour la mise à jour | même essai : un octet changé dans le bundle, `UPD-E006`, rien n'est écrit. **Le support d'installation n'est vérifié que par la personne**, qui compare son empreinte : la machine, sans clés de démarrage à ce moment, l'exécute tel quel |

## 4. Limites

- L'annuaire, la RD Gateway, Entra ID et les applications fédérées sont des remplaçants écrits pour les tests. Aucun essai n'a eu lieu contre les vrais produits.
- Le navigateur isolé est attaqué par une page, pas par une faille de Chromium. Ce qui suivrait une telle faille est limité par le bac à sable (D6.2), testé de l'intérieur.
- L'appliance est attaquée dans une machine virtuelle, avec un TPM logiciel : ni le bus d'un vrai TPM, ni la mémoire vive, ni le micrologiciel d'un fabricant.
- L'usure des ressources n'est pas jouée.
- L'équipe qui a écrit le code a conduit ce test : il ne remplace pas une évaluation indépendante.
