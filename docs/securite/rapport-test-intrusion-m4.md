# Rapport du test d'intrusion interne du jalon M4

- **Lot** : `m4-pentest` (PR 24 du [plan M4](../plan-m4.md)).
- **Date** : 2026-12-24.
- **Grille** : [grille-test-intrusion-m4.md](grille-test-intrusion-m4.md), écrite avant le déroulé.
- **Code testé** : commit `978dcd0`, avec les correctifs et les tests de ce lot.
- **Conclusion** : **aucune vulnérabilité critique ni haute relevée**. Deux constats de gravité moyenne, tous deux dans la mise à jour signée, corrigés dans ce lot. Le critère de sortie 2 du plan (une passerelle compromise n'expose que les secrets de ses sessions) est tenu dans l'essai D3.

## 1. Méthode

Lecture de code cible par cible, puis un test automatisé par tentative : les suites existantes en jouaient déjà la plupart et ont été relues contre la grille ; les manques ont été ajoutés. Les tests démarrent de vraies instances locales (coffre et core sur PostgreSQL, relais, paire de deux nœuds, binaire `ostena`), sauf les stand-ins indiqués en section 5. Aucune attaque ne vise autre chose que ces instances.

## 2. Constats

| Constat | Cas | Gravité | CVSS 3.1 | État |
|---|---|---|---|---|
| PT-M4-01 | D8.4 | Moyenne | 6,7 | corrigé dans ce lot |
| PT-M4-02 | D8.6 | Moyenne | 6,7 | corrigé dans ce lot |

### PT-M4-01 — Archive non encore vérifiée, déballée par root dans un dossier ouvert à tous

- **Gravité** : moyenne, `CVSS:3.1/AV:L/AC:H/PR:L/UI:R/S:U/C:H/I:H/A:H` (6,7).
- **Description** : `ostena update open` vérifie l'archive, puis la relit pour la déballer, et compare de nouveau son empreinte à la fin. Une archive échangée entre les deux était donc bien refusée (`UPD-E006`) et effacée, mais son contenu avait existé un instant dans un dossier en mode 0755. `tar` lancé par root garde le bit `setuid` : un compte local qui contrôle le support du bundle pouvait y placer un programme `setuid` root et le lancer avant l'effacement. Le parcours du guide (bundle copié dans `/root/ostena-maj`, en 0700) n'y est pas exposé.
- **Preuve** : `an_archive_swapped_after_its_check_is_never_reachable`, en échec avant le correctif (dossier en 755 pendant le déballage) ; la conservation du bit `setuid` a été constatée à la main avec les mêmes options de `tar`.
- **Correctif** : le dossier provisoire est en 0700, et n'est ouvert à la lecture qu'une fois chaque fichier vérifié.
- **Non-régression** : le même test, qui échange aussi l'archive entre la vérification et le déballage.

### PT-M4-02 — Bundle vérifié remplaçable en entier par un dossier parent

- **Gravité** : moyenne, `CVSS:3.1/AV:L/AC:H/PR:L/UI:R/S:U/C:H/I:H/A:H` (6,7).
- **Description** : `ostena update apt` vérifiait les droits du dossier du bundle et de tout ce qu'il contient, pas ceux des dossiers au-dessus. Déballé sous un dossier où un autre compte peut écrire, le bundle pouvait être renommé et remplacé entre sa vérification et sa lecture par `apt-get`, lancé par root sans autre contrôle d'origine. Le guide déballe dans `/opt`, réservé à root : ce parcours n'est pas exposé.
- **Preuve** : `a_bundle_that_a_parent_directory_can_swap_never_reaches_apt`, en échec avant le correctif.
- **Correctif** : `open` et `apt` refusent (`UPD-E009`) un chemin dont un dossier appartient à un autre compte ou lui est ouvert en écriture. Un dossier à bit collant, comme `/tmp`, reste admis : personne n'y renomme ce qui n'est pas à lui.
- **Non-régression** : le même test.

## 3. Résultats par cas

« Nouveau » : test ajouté ou étendu par ce lot. Les fichiers sont sous `crates/`.

| Cas | Résultat | Preuve |
|---|---|---|
| D1.1 | conforme | `ostena-vault/tests/release.rs` : `a_grant_that_no_confirmed_core_signed_releases_nothing` |
| D1.2 | conforme | `a_grant_serves_once` |
| D1.3 | conforme | `a_grant_for_something_else_releases_nothing`, `an_unknown_agent_gets_nothing` |
| D1.4 | conforme | `a_grant_for_something_else_releases_nothing`, `only_a_sheet_in_use_for_this_group_and_this_resource_serves` |
| D1.5 | conforme | `a_sealed_vault_releases_nothing`, `a_grant_older_than_the_unsealing_is_refused` |
| D1.6 | conforme | `an_unknown_agent_gets_nothing`, `an_isolated_agent_lives_through_the_core`, `a_secret_leaves_for_one_agent_by_either_path` |
| D1.7 | conforme | `a_grant_that_no_confirmed_core_signed_releases_nothing` |
| D1.8 | conforme | `only_a_sheet_in_use_for_this_group_and_this_resource_serves` |
| D1.9 | conforme | `ostena-vault/tests/peers.rs` : `only_a_certificate_of_this_vault_is_accepted`, `a_token_is_burnt_at_the_third_failure` |
| D2.1 | conforme | `ostena-vault/tests/checkout.rs` : `what_the_vault_refuses_by_itself` |
| D2.2 | conforme, code différent | `ostena-grant/src/checkout.rs` : `it_is_short_and_approved_by_others`. Un ordre ainsi signé par le core est refusé à la vérification (`GRT-E004`) ; c'est elle, pas la signature, qui fait le contrôle |
| D2.3 | conforme | nouveau : `simultaneous_orders_show_a_password_once` |
| D2.4 | conforme | `what_the_vault_refuses_by_itself` |
| D2.5, D2.6 | conforme | nouveau : `ostena-core/tests/checkout.rs` : `simultaneous_decisions_and_displays_count_once` |
| D3.1 à D3.4 | conforme | nouveau : `ostena-vault/tests/release.rs` : `a_compromised_gateway_gets_the_secrets_of_its_sessions_only` |
| D3.5 | conforme | `the_limits_hold_across_both_paths` |
| D3.6 | conforme | le test nouveau de D3.1, et `ostena-vault/tests/peers.rs` : `a_revocation_closes_the_connection_and_outlives_a_restart` |
| D4.1 | conforme | `ostena-pair/tests/relay.rs` : `only_the_named_certificates_pass` |
| D4.2 | conforme | `a_header_outside_the_list_is_answered_and_closed`, `each_machine_asks_only_for_what_is_its_own` |
| D4.3 | conforme | `ostena-tunnel/tests/link.rs` : `a_core_of_a_lower_term_is_refused_after_a_restart` |
| D4.4 | conforme | `ostena-cli/tests/pair/active.rs` : `two_cores_on_one_database_are_never_active_together` |
| D4.5 | conforme | `ostena-core/tests/copies.rs` : `the_passive_core_keeps_nothing_it_cannot_verify` |
| D4.6 | conforme | étendu (position jamais reçue) : `ostena-cli/tests/pair/update.rs` : `the_service_is_handed_over_and_back_without_losing_a_record` |
| D4.7 | conforme par lecture | `take` passe par le même contrôle que la promotion (`check_promote`), joué par `a_standby_left_behind_is_never_promoted` ; la combinaison exacte n'est pas jouée |
| D5.1 | conforme | `ostena-core/tests/scim.rs` : `tokens_expire_rotate_and_are_revoked` |
| D5.2 | conforme | `a_client_touches_its_source_only` |
| D5.3 | conforme | `people_arrive_change_and_leave`, `groups_follow_the_rules_of_the_source`, `a_client_touches_its_source_only` |
| D5.4 | conforme | `mass_departures_are_refused` ; nouveau, en parallèle : `simultaneous_departures_do_not_pass_the_guard` |
| D5.5 | conforme | `malformed_and_unsupported_requests_are_clean_errors` |
| D6.1 | conforme | `ostena-core/tests/ticket_webhook.rs` : `a_forbidden_address_is_never_reached` |
| D6.2 | conforme | `a_redirect_is_not_followed` |
| D6.3 | conforme | `slow_and_endless_answers_are_cut` |
| D6.4 | conforme | `only_the_expected_answer_counts`, `only_the_pinned_authority_and_the_name_are_trusted` |
| D7.1, D7.2 | conforme | étendu (un bit changé, en-tête compris, avec la somme qui lui va) : `ostena-cli/tests/backup.rs`. La sauvegarde d'un autre rôle n'est pas jouée |
| D7.3, D7.4 | conforme | `ostena-cli/tests/backup.rs` : `the_core_is_restored_and_its_chain_says_so` |
| D7.5 | conforme | `ostena-vault/tests/release.rs` : `a_grant_older_than_the_unsealing_is_refused` |
| D8.1 | conforme | `ostena-cli/tests/update.rs` : `nothing_altered_truncated_or_signed_by_another_is_opened` |
| D8.2 | conforme | le même (signature d'une autre version) ; nouveau : `two_authentic_versions_do_not_mix` |
| D8.3 | conforme | `an_older_version_is_refused_unless_asked_for_and_logged` |
| D8.4 | **PT-M4-01**, corrigé | nouveau : `an_archive_swapped_after_its_check_is_never_reachable` |
| D8.5 | conforme | `an_unpacked_bundle_changed_since_never_reaches_apt` |
| D8.6 | **PT-M4-02**, corrigé | nouveau : `a_bundle_that_a_parent_directory_can_swap_never_reaches_apt` |
| D8.7 | conforme | `a_test_key_never_updates_a_machine_in_production`, `a_key_is_pinned_by_its_fingerprint_or_by_the_one_before` |
| D9.1, D9.3 | conforme | nouveau : `ostena-audit/src/names/tests.rs` : `a_known_list_of_names_opens_nothing_and_a_forged_directory_neither` ; annuaire d'une autre chaîne : `ostena-cli/tests/audit.rs` : `an_export_is_read_offline_with_its_names` |
| D9.2 | conforme | `references_correlate_and_do_not_leak` |
| D9.4 | conforme | `ostena-core/tests/audit_names.rs` : `an_erased_person_is_named_by_nothing_any_more` |
| D10.1 | conforme | `ostena-core/tests/emergency.rs` : `an_emergency_never_goes_beyond_the_rule` |
| D10.2 | conforme | `the_openings_are_limited` |
| D10.3 | conforme | nouveau : `a_review_is_never_ones_own_and_is_made_once` |
| D10.4 | conforme | `ostena-core/tests/approval.rs` : `two_different_people_approve`, `simultaneous_approvals_count_once_each` |
| D10.5 | conforme | `an_approver_who_lost_the_role_or_the_account_no_longer_counts` |
| D10.6 | conforme | nouveau : `a_withdrawal_and_an_approval_do_not_both_win` |

## 4. Passerelle compromise : ce qu'elle obtient, et pour combien de temps

L'essai D3 donne à l'attaquant tout ce qu'a un agent : certificat, clé d'enveloppe et grants reçus. Dix comptes sont au coffre, trois sessions sont ouvertes.

- **Obtenu** : les trois mots de passe de ces trois sessions, une fois chacun. Ils restent valables jusqu'à leur rotation : un mot de passe lu en mémoire ne se reprend pas.
- **Obtenu au fil du temps** : le secret de chaque **nouvelle** session que le core confie à cet agent, tant qu'il n'est pas révoqué, dans les limites de débit du coffre. La révocation est donc la première mesure, puis la rotation des comptes servis depuis la compromission, que le journal du coffre nomme.
- **Hors d'atteinte** : les sept autres comptes, un second envoi du même secret, un grant fabriqué ou modifié (chaque octet essayé), l'affichage d'un mot de passe (même avec un ordre signé par le core), l'état des comptes, les clés de grant et les révocations.

## 5. Limites

- Les tests du core jouent la consultation contre un coffre simulé, et ceux du coffre contre des ordres signés par le test ; les deux moitiés parlent le même protocole.
- L'essai D3 part des clés d'un agent, pas d'une vraie prise de contrôle de sa machine.
- Le témoin d'une paire hostile, l'usure des ressources et le fuzz des nouveaux analyseurs n'ont pas été joués dans ce lot ; le fuzz reste celui de la CI de nuit.
- L'équipe qui a écrit le code a conduit ce test : il ne remplace pas une évaluation indépendante.
