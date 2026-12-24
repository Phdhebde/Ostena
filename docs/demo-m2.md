# Dossier de preuves du jalon M2

Le jalon M2 est l'**alpha interne** décrite dans le [plan](plan-m2.md). Ce document reprend ses cinq critères de sortie et donne, pour chacun, la preuve vérifiable : test (fichier et nom exact), job de la CI qui le lance, PR et ADR. `dev` n'est fusionnée dans `main` qu'une fois chaque critère prouvé ici.

Rien n'est arrondi en faveur du jalon : ce qui n'est pas mesuré est écrit « non mesuré », ce qui n'est pas tenu est écrit « non tenu », et les emplacements laissés à d'autres PR sont marqués **À COMPLÉTER**.

**Passage de référence.** Sauf mention contraire, l'état « vert » d'un test renvoie au dernier passage de la CI sur `dev` au moment de la rédaction : exécution [46526214034](https://github.com/Phdhebde/Ostena/actions/runs/46526214034), commit `9dd87bf` (fusion de la PR #117), 2026-11-30. Tous ses jobs ont réussi, `ci-ok` compris ; `lab-agent` est sauté (il ne tourne que chaque semaine ou à la demande).

**Vérification des références.** [`tests/docs/demo-m2-refs.sh`](../tests/docs/demo-m2-refs.sh) vérifie que chaque test Rust cité ici sous la forme `fichier.rs::nom` existe dans le code, et que chaque scénario `REG-*` présent dans le code figure dans ce document. Il est lancé par le job `checks`. Il ne vérifie pas les emplacements **À COMPLÉTER**.

## Résumé

| Critère de sortie | État | Ce qui manque |
|---|---|---|
| 1. L2, L3 (tous les modes d'authentification), L4 terminés | **prouvé** | LDAPS contre l'Active Directory du laboratoire et Kerberos contre son KDC : verts dans le laboratoire, lancés à la main (section 1.2) |
| 2. L5, L6, L7 fonctionnels, performances mesurées | **partiel** | parcours RDP portail → core → agent Windows → cible joué et vert dans la démonstration ([exécution 46925407163](https://github.com/Phdhebde/Ostena/actions/runs/46925407163), section 6) ; part du bastion dans la latence navigateur RDP non isolée (aller-retour complet mesuré, p99 tiré par une valeur isolée de 3,9 s non expliquée) ; latence navigateur SSH au-dessus de 10 ms dans Chromium (mesure dans la page) |
| 3. Installation de l'agent sur Windows Server 2016+ et Debian 12+ | **partiel** | **écart** : Windows Server 2016 retiré de la démo M2 et des tests du laboratoire (décision du chef de projet, 2026-12-01) ; le périmètre supporté reste Windows Server 2016+, non testé sur 2016 en M2 |
| 4. Tests `REG-RDP-*`, `REG-SEC-*`, `REG-PERF-*` en place et verts | **prouvé** pour le périmètre M2 | `REG-RDP-01` et `REG-RDP-05` hors M2 (RDPDR reporté), partie AVC444 de `REG-RDP-07` non traitée, `REG-SEC-04` jamais défini |
| 5. 72 h de fuzzing sans plantage | **tenu** | campagne du 2026-12-02 au 2026-12-06, 15 cibles, aucun plantage (exécution 46972110519) |

## 1. Lots L2, L3 et L4

### 1.1 L2 : agent passerelle

| Élément | Preuve | Job | PR | ADR |
|---|---|---|---|---|
| Gestionnaire de sessions, quotas atomiques | `crates/ostena-session/tests/reg_sec_06.rs::reg_sec_06_agent_quota_under_1000_concurrent_openings` et les quatre autres tests `REG-SEC-06` (section 4) | `linux`, `windows` | #54 | [0018](adr/0018-gestionnaire-de-sessions-et-trait-driver.md) |
| Repli TLS 1.3 sur TCP, mode `auto` | `crates/ostena-tunnel/tests/tunnel_tcp.rs::auto_mode_falls_back_to_tcp_when_udp_is_blocked`, `crates/ostena-tunnel/tests/tunnel_tcp.rs::connects_over_tcp_and_keeps_the_heartbeat` ; banc `bench-ssh` (tunnel en repli TCP) | `linux`, `windows`, `bench-ssh` | #55, #56, #67 | [0008](adr/0008-tunnel-agent-core-et-enrolement.md) |
| Grâce de reconnexion des sessions SSH | `crates/ostena-core/tests/ssh_e2e.rs::a_network_cut_shorter_than_the_grace_keeps_the_ssh_sessions` | `core-db` | #55 | 0008 |
| Service systemd et SCM (durcissement, arrêt propre, IPC refusé à un non-administrateur) | `tests/agent/linux-service.sh`, `tests/agent/windows-service.ps1` | `release-linux`, `windows` (2022 et 2025) | M1, #64 | [0007](adr/0007-service-agent-et-plan-de-controle.md) |
| Paquets MSI et `.deb`, signés avec une clé de test | jobs `package`, `msi-sign`, `release-sign` | idem | #64 | [0024](adr/0024-paquets-de-l-agent.md) |
| Installation validée | section 3 | `install-windows`, `install-debian` | #64 | 0024 |

### 1.2 L3 : core v0 et modes d'authentification

Les tests qui demandent PostgreSQL sont obligatoires dans le job `core-db` (`OSTENA_REQUIRE_DB=1`) ; ailleurs (`linux`, `windows`), ils sont sautés sans base. Les fournisseurs d'identité sont des serveurs de test lancés par les tests eux-mêmes (LDAP sur TLS 1.3, OIDC et SAML en HTTPS, KDC simulé, serveur RadSec), jamais un service extérieur.

| Mode | Tests qui le prouvent | Job | PR | ADR |
|---|---|---|---|---|
| **LDAPS** (plusieurs sources, groupes imbriqués, bascule, refus du clair et de StartTLS, coupure d'un compte désactivé) | `crates/ostena-core/tests/identity.rs::two_directories_route_and_read_nested_groups`, `crates/ostena-core/tests/identity.rs::failover_plain_ldap_and_foreign_certificates`, `crates/ostena-core/tests/identity.rs::same_identifier_in_two_sources_gives_two_users`, `crates/ostena-core/tests/identity.rs::directory_user_logs_in_and_is_cut_when_disabled`, `crates/ostena-core/tests/identity.rs::deleted_or_ungrouped_users_are_disabled` (serveur LDAP de test d'`ostena-ldap`) | `core-db` | #69, #70, #71 | [0021](adr/0021-identites-multi-sources.md) |
| LDAPS contre l'Active Directory du laboratoire | `crates/ostena-core/tests/identity_lab.rs::active_directory_of_the_lab` (`#[ignore]`, lancé par `identities-lab.yml`) | **vert** dans le laboratoire, lancé par `lab.yml` ([exécution 46681638067](https://github.com/Phdhebde/Ostena/actions/runs/46681638067)) ; TLS 1.2 admis pour cette source (CFG-P021), le contrôleur de domaine n'offrant pas TLS 1.3 ; le workflow planifié `identities-lab.yml` tourne depuis `main` | #71 | 0021, [0025](adr/0025-laboratoire-decrit-en-code.md) |
| **OIDC** (plusieurs fournisseurs, code + PKCE, second facteur, ré-authentification, déconnexion propagée) | `crates/ostena-core/tests/web_sso.rs::an_oidc_login_with_the_second_factor`, `crates/ostena-core/tests/web_sso.rs::a_strong_login_flows_and_refusals`, `crates/ostena-core/tests/web_sso.rs::a_provider_session_authenticates_again_at_its_provider`, `crates/ostena-core/tests/web_sso.rs::the_provider_propagates_its_logout` | `core-db` | #92, #96, #114, #115 | 0021, [0009](adr/0009-choix-cryptographiques.md) (RS256/PS256, CFG-P025) |
| **SAML 2.0** (lié au navigateur, assertion à usage unique, initié par l'IdP désactivé par défaut, déconnexions) | `crates/ostena-core/tests/web_saml.rs::a_saml_login_bound_to_its_browser`, `crates/ostena-core/tests/web_saml.rs::unsolicited_responses_are_used_once`, `crates/ostena-core/tests/web_saml.rs::a_saml_session_authenticates_again_with_force_authn`, `crates/ostena-core/tests/web_saml.rs::logouts_go_both_ways` | `core-db` | #98, #103 | 0021, 0009 |
| **WebAuthn / FIDO2** | `crates/ostena-core/tests/web_webauthn.rs::a_security_key_as_second_factor`, `crates/ostena-core/tests/web_webauthn.rs::authenticators_are_listed_and_removed`, `crates/ostena-core/tests/web_sso.rs::a_security_key_lifts_the_wait_of_a_provider_session` ; E2E `portal/e2e/tests/keys.spec.ts` « clé de sécurité : enregistrement, connexion, retrait après ré-authentification » | `core-db` ; `portal-e2e` (Chromium seulement : sauté dans Firefox, sans authentificateur virtuel) | #105, #115 | 0021, 0009 |
| **TOTP** | `crates/ostena-core/tests/login.rs::login_issues_a_certificate_and_opens_a_session`, `crates/ostena-core/tests/login.rs::one_code_opens_one_session_under_concurrency`, `crates/ostena-core/tests/login.rs::the_totp_key_is_a_key_of_its_own` ; E2E `portal/e2e/tests/portal.spec.ts` « connexion, client WebAssembly et déconnexion » ; démonstration M1 (étapes 5 et 6) | `core-db`, `portal-e2e`, `demo-m1` | M1, #100 | [0010](adr/0010-acces-ssh-natif.md), 0009 (HMAC-SHA-1) |
| **Kerberos SPNEGO** (plusieurs royaumes, NTLM refusé, RC4 et DES refusés, AES-SHA1 admis) | `crates/ostena-kerberos/tests/acceptor.rs::a_valid_token_is_accepted_with_mutual_authentication`, `crates/ostena-kerberos/tests/acceptor.rs::several_realms_each_with_its_keytab`, `crates/ostena-kerberos/tests/acceptor.rs::ntlm_is_refused`, `crates/ostena-kerberos/tests/acceptor.rs::a_replayed_authenticator_is_refused`, `crates/ostena-kerberos/tests/acceptor.rs::rc4_and_des_are_always_refused`, `crates/ostena-kerberos/tests/acceptor.rs::sha1_types_are_accepted_unless_sha2_is_required` (KDC simulé) ; `crates/ostena-core/tests/identity.rs::kerberos_ticket_opens_a_portal_session`, `crates/ostena-core/tests/web_api.rs::negotiate_asks_for_a_ticket_then_opens_a_session` | `linux`, `windows`, `core-db` | #94, #108 | 0021, 0009 (CFG-P027) |
| Kerberos contre un vrai KDC | `crates/ostena-kerberos/tests/real_kdc.rs::a_token_of_a_real_kdc_is_accepted` (sur demande, variables `OSTENA_TEST_KRB_*`) | **vert** contre le KDC du laboratoire (jeton SPNEGO obtenu par `kinit` et `curl --negotiate`), lancé par `lab.yml` ([exécution 46717522684](https://github.com/Phdhebde/Ostena/actions/runs/46717522684)) ; pas de job planifié | #94 | 0021 |
| **RADIUS** (RADIUS/1.1 sur RadSec, RADIUS classique refusé) | `crates/ostena-radius/tests/client.rs::the_server_decides`, `crates/ostena-radius/tests/client.rs::an_unreachable_server_is_skipped`, `crates/ostena-radius/tests/client.rs::classic_radius_is_refused`, `crates/ostena-radius/tests/client.rs::another_authority_is_refused` ; `crates/ostena-core/tests/identity.rs::radius_code_replaces_the_totp` | `linux`, `windows`, `core-db` | #99 | 0021, 0009 |
| **Device flow** (RFC 8628, CLI) | `crates/ostena-core/tests/device.rs::an_approved_device_opens_one_session_for_its_key`, `crates/ostena-core/tests/device.rs::denied_expired_and_unknown_codes_open_nothing`, `crates/ostena-core/tests/device.rs::pending_codes_are_bounded_and_need_a_portal`, `crates/ostena-core/tests/web_pg.rs::devices_are_confirmed_in_the_portal` | `core-db` | #104 | 0021 |

Autres éléments du lot L3 :

| Élément | Preuve | Job | PR | ADR |
|---|---|---|---|---|
| Rôles PostgreSQL séparés, pas d'`UPDATE`/`DELETE` sur l'audit | `crates/ostena-core/tests/roles.rs::the_service_role_cannot_change_or_remove_audit_records`, `crates/ostena-core/tests/roles.rs::production_refuses_weak_login_roles` ; étape « Production, two system accounts » | `core-db` | #53 | [0011](adr/0011-socle-du-core-et-postgresql.md) |
| Migrations N-1 → N → N-1 | `crates/ostena-core/tests/migrations.rs::every_reversible_migration_goes_down_and_up_without_loss` | `core-db` | #53 | 0011 |
| API REST : routes fermées, refus sans jeton, OpenAPI | `crates/ostena-core/tests/web_api.rs::every_route_refuses_what_it_must`, `crates/ostena-core/tests/web_openapi.rs::every_route_is_described_and_nothing_else` | `linux`, `core-db` | #59, #60, #68… | [0020](adr/0020-portail-web-et-passerelle-navigateur.md) |
| PDP compilé, règles sur groupes | `crates/ostena-core/tests/access.rs::access_rules_on_groups_allow_refuse_and_narrow`, `crates/ostena-policy/tests/properties.rs`, `crates/ostena-policy/tests/no_alloc.rs` ; banc `decision` (section 2.4) | `linux`, `core-db` | #73, #77, #90 | [0022](adr/0022-pdp-et-roles-d-administration.md) |

### 1.3 L4 : SSH natif et web

| Élément | Preuve | Job | PR | ADR |
|---|---|---|---|---|
| Accès natif de bout en bout, OpenSSH du poste | `lab/demo-m1.sh` (binaire signé) ; `crates/ostena-core/tests/ssh_e2e.rs::ssh_access_and_login_revocation_end_to_end` ; `tests/ssh/native-e2e.sh` | `demo-m1`, `core-db`, `ssh-interop` | M1 | 0010 |
| Interopérabilité OpenSSH, cible Debian 12 | `crates/ostena-ssh/tests/interop.rs`, `tests/ssh/debian12-target.sh` | `ssh-interop` | M1 | 0010 |
| Algorithmes réellement offerts (liste ANSSI figée, à la place d'un outil externe) | `crates/ostena-ssh/tests/algorithms.rs` | `ssh-interop` | #57 | 0010 |
| `scp`, `sftp`, `rsync` et redirections soumis aux droits | `crates/ostena-ssh/tests/transfers.rs::transfers_without_the_transfer_function_are_refused`, `crates/ostena-ssh/tests/transfers.rs::sftp_operations_are_noted_with_their_file_names`, `crates/ostena-ssh/tests/transfers.rs::stdio_forwarding_without_the_function_is_refused` ; `REG-SEC-03`, `REG-SEC-05` (section 4) | `ssh-interop`, `linux` | #57, #63, #72 | 0010 |
| Terminal SSH dans le navigateur, même transcript que le natif | `crates/ostena-ssh/tests/web.rs::a_terminal_session_is_relayed_and_recorded_as_the_native_access` ; E2E `portal/e2e/tests/terminal.spec.ts` (transcript scellé exigé par `tests/portal/e2e.sh`) | `linux`, `portal-e2e` | #93, #97 | [0006](adr/0006-framing-passerelle-navigateur.md), 0020 |

## 2. Lots L5, L6 et L7 au niveau « fonctionnel »

### 2.1 L5 : RDP par navigateur

| Élément | Preuve | Job | PR | ADR |
|---|---|---|---|---|
| Séquence de connexion durcie contre une vraie cible Windows (Restricted Admin en production, délégation en développement, signature SMB exigée, fermeture des sessions Windows) | `crates/ostena-rdp/tests/windows_target.rs` : 9 tests, dont `crates/ostena-rdp/tests/windows_target.rs::development_restricted_admin_with_ntlm`, `crates/ostena-rdp/tests/windows_target.rs::development_password_delegation`, `crates/ostena-rdp/tests/windows_target.rs::disconnected_session_is_logged_off_before_the_next_connection`, `crates/ostena-rdp/tests/windows_target.rs::the_target_requires_smb_signing` | `rdp-windows` (2022 et 2025) | #58, #62, #65, #75, #76, #88 | [0019](adr/0019-driver-rdp-et-passthrough-navigateur.md), [0026](adr/0026-fermeture-des-sessions-windows-des-cibles.md) |
| Passthrough EGFX, entrées prioritaires, pont navigateur | `crates/ostena-rdp/tests/browser.rs::graphics_pipeline_reaches_the_browser_and_inputs_the_target` (serveur de test d'IronRDP) | `linux`, `windows` | #95, #101 | 0019 |
| Presse-papiers soumis aux droits | `crates/ostena-rdp/tests/browser.rs::clipboard_text_goes_both_ways_with_both_functions`, `crates/ostena-rdp/tests/browser.rs::clipboard_channel_is_not_offered_without_a_function` | `linux`, `windows` | #107 | 0019 |
| Accès RDP du portail : règle, grant, paramètres de la cible | `crates/ostena-core/tests/access.rs::an_rdp_access_of_the_portal_carries_the_rdp_parameters` ; E2E `portal/e2e/tests/rdp.spec.ts` (jusqu'au refus attendu de l'agent Debian, `GTW-E006`) | `core-db`, `portal-e2e` | #110, #112, #113 | 0019 |
| Enregistrement des sessions RDP du portail par l'agent Windows | `crates/ostena-cli/tests/agent_rdp.rs::a_portal_session_is_recorded_and_reaches_the_core`, `crates/ostena-cli/tests/agent_rdp.rs::a_session_whose_recording_is_refused_is_cut` | **sautés en CI** : ils demandent une cible distincte de l'agent (`OSTENA_AGENT_RDP_TARGET_*`), que seul le laboratoire fournit ; branchement à faire | #117 | [0023](adr/0023-enregistrement-des-sessions-rdp.md) § 9 |
| Rejeu dans le portail | `crates/ostena-core/tests/web_pg.rs::recordings_are_served_to_their_user_and_the_audit_role` ; `REG-RDP-07` (section 4) | `core-db`, `linux` | #106, #109 | 0023 |

**Non prouvé au jalon M2.** Le parcours complet portail → core → agent Windows → cible Windows membre d'un domaine, qui est l'objectif de démonstration du plan, n'a jamais été joué : le core est Linux, l'agent RDP est Windows, et la CI ne les relie pas (ADR-0019 § 12, « Tests de bout en bout »). Il est laissé au laboratoire et au job de démonstration (section 6). Kerberos de bout en bout vers une cible RDP n'est pas non plus validé en CI : le serveur de test ne fait que NTLM, la cible des exécuteurs n'est pas dans un domaine.

### 2.2 L6 : audit scellé

| Élément | Preuve | Job | PR | ADR |
|---|---|---|---|---|
| Stockage en ajout seul puis immuable des fichiers scellés | `crates/ostena-platform/src/worm/tests.rs::append_only_then_immutable_forbid_rewriting_and_removal`, `crates/ostena-core/src/transcripts.rs::write_once_transcripts_are_append_only_then_immutable` | `linux`, `core-db` | #79 | [0012](adr/0012-chaine-d-audit-du-core.md) (PR 11a) |
| Horodatage RFC 3161 des têtes | `crates/ostena-core/tests/timestamping.rs::the_last_head_is_stamped_recorded_and_verified`, `crates/ostena-core/tests/timestamping.rs::failures_have_their_codes_and_are_recorded` | `core-db` | #80 | 0012 (PR 11b) |
| Export syslog TLS (RFC 5425) en OCSF | `crates/ostena-core/tests/forwarding.rs::the_chain_reaches_the_collector_in_order_and_resumes_after_its_position`, `crates/ostena-core/tests/forwarding.rs::an_untrusted_collector_is_refused_and_recorded_once` | `core-db` | #82 | 0012 (PR 11c) |
| File chiffrée de l'agent quand le core est injoignable | `crates/ostena-tunnel/src/reports/tests.rs::reports_survive_a_restart_encrypted_until_acknowledged`, `crates/ostena-tunnel/src/reports/tests.rs::a_full_queue_counts_and_reports_what_it_drops` | `linux`, `windows` | #83 | 0012 (PR 11d) |
| Enregistrements RDP scellés et vérifiés hors ligne | `REG-RDP-07` (section 4) ; `crates/ostena-core/tests/ssh_e2e.rs::an_rdp_recording_is_written_as_received_and_sealed` | `linux`, `core-db` | #106, #109 | 0023 |
| Vérification hors ligne et altérations | démonstration M1, étapes 8 à 11 | `demo-m1` | M1 | 0012 |

### 2.3 L7 : portail

E2E Playwright sur le binaire de release (`tests/portal/e2e.sh`, job `portal-e2e`), Chromium et Firefox : 27 tests passés, 1 sauté (clé de sécurité dans Firefox). Chaque test exige zéro requête externe, zéro violation de CSP, aucune erreur de console, et passe axe (WCAG 2.0/2.1 A et AA).

| Élément | Test E2E | PR |
|---|---|---|
| Connexion (mot de passe et TOTP), thèmes clair et sombre | `portal.spec.ts` « connexion, client WebAssembly et déconnexion », « thème imposé par l'utilisateur avant le premier affichage » | #100 |
| Catalogue, lancement en deux clics, mes sessions | `catalog.spec.ts` « catalogue : lancement en deux clics, puis mes sessions » | #100 |
| Français et anglais, clavier seul | `catalog.spec.ts` « seconde langue… », « clavier seul… » | #100 |
| Expiration et révocation | `catalog.spec.ts` « expiration… », « révocation par un administrateur… » | #100 |
| Administration minimale de l'inventaire | `admin.spec.ts` | #102 |
| Terminal SSH | `terminal.spec.ts` (deux tests) | #93, #97 |
| Bureau RDP depuis le catalogue | `rdp.spec.ts` (jusqu'au refus de l'agent Debian) | #113 |

Construction hors ligne du portail, deux fois dans deux copies propres, résultats identiques octet pour octet : job `portal` ([ADR-0020](adr/0020-portail-web-et-passerelle-navigateur.md) § 1).

### 2.4 Mesures de performance

Mesures du passage de référence (exécuteurs GitHub, boucle locale), sauf mention « locale » (machine de développement, valeur relevée dans l'ADR cité). Aucun banc n'est encore un seuil bloquant (ADR-0005), sauf l'empreinte (`xtask footprint`) et le budget du portail.

**Objectifs de CLAUDE.md**

| Objectif | Mesuré ? | Valeur | Tenu ? |
|---|---|---|---|
| Latence ajoutée SSH ≤ 3 ms (p99) | oui, `bench-ssh` (aller-retour de 64 octets, 3 000 échantillons) | +0,046 ms au p99 (direct 0,062 ms, via l'agent 0,108 ms) | **tenu** |
| Latence ajoutée RDP en passthrough ≤ 5 ms (p99) | **non mesuré** de bout en bout. Le RDP natif (client RDP de l'administrateur en passthrough) est reporté après M2. Seule la part de l'agent sur le chemin graphique du navigateur est mesurée, en mémoire (banc `cargo bench -p ostena-rdp --bench graphics`, locale, absent de la CI) | agent : +11 µs (trame P de 879 octets) et +115 µs (31 Ko) au p99 ; avec l'enregistrement : 15 µs et 176 µs (budget de l'agent : 0,5 ms) | non démontré |
| Latence ajoutée dans le navigateur ≤ 10 ms (p99) : SSH | partiellement. Dans la page (frappe → écho, cible locale, 200 frappes, `portal-e2e`) ; agent seul (`crates/ostena-ssh/tests/web.rs::keystroke_to_echo_latency`, locale) ; part du bastion sur les sockets (capture de paquets, locale, médiane seulement) | page : Chromium p50 10,97 ms, **p99 17,24 ms** ; Firefox p50 1,26 ms, p99 6,1 ms. Agent seul : p99 0,435 ms. Sockets : environ 2,3 ms à la médiane | **non tenu dans Chromium** mesuré dans la page ; l'ADR-0020 attribue l'écart à la remise des messages WebSocket au moteur JavaScript de Chromium, pas au bastion, mais la part du bastion au p99 sur les sockets n'est pas mesurée |
| Latence ajoutée dans le navigateur ≤ 10 ms (p99) : RDP | en partie : démonstration M2 ([exécution 46925407163](https://github.com/Phdhebde/Ostena/actions/runs/46925407163)), frappe → trame graphique suivante dans la page, 50 échantillons, aller-retour complet jusqu'à la cible (encodeur de la cible compris) ; part de l'agent Windows sur le relais (`rdp.web_ended`) | page : p50 3,7 ms, **p99 3 857,8 ms** (le p99 de 50 échantillons est leur maximum : une frappe dont l'image est arrivée près de 4 s plus tard, non expliqué ; exécution 46890541817 : p50 5,2 ms, p99 4 006,5 ms). Relais de l'agent : p99 0,93 ms (932 µs) | non démontré : la part du bastion n'est pas isolée et la valeur isolée n'est pas expliquée |
| Établissement d'une session < 5 s : SSH | oui, `bench-ssh` (30 établissements) et `demo-m1` | p99 4,57 ms via l'agent (+2,62 ms) ; démonstration : connexion et commande en 90 ms | **tenu** |
| Établissement d'une session < 5 s : RDP | oui : `connect` du driver contre la cible Windows des exécuteurs (`rdp-windows`, boucle locale, compte local, NTLM, hors domaine) ; de bout en bout dans la démonstration M2 ([exécution 46925407163](https://github.com/Phdhebde/Ostena/actions/runs/46925407163) : portail, core, agent Windows de la zone isolée, Kerberos, cible du domaine) | Démonstration : clic → session ouverte 131 ms, clic → **première image 1 334 ms** (exécution 46890541817 : 163 et 1 314 ms). Restricted Admin (production) : 63 à 69 ms (2025), 94 à 101 ms (2022) ; délégation : 366 ms (2025), 634 ms (2022). Avec la fermeture d'une session Windows laissée déconnectée (ADR-0026, cas rare) : **2 312 ms** (2025) et **10 459 ms** (2022), dont 2 255 et 10 377 ms de fermeture | **tenu** de bout en bout et pour le `connect` ordinaire ; **non tenu** quand une session laissée doit d'abord être fermée sur Windows Server 2022 |

**Autres mesures**

| Mesure | Source | Valeur | Objectif | État |
|---|---|---|---|---|
| Décision du PDP, 10 000 règles, 50 000 ressources (100 000 comptes) | `cargo bench -p ostena-policy` (job `linux`, sur `dev`) | p50 0,32 µs, **p99 0,50 µs**, 0 allocation ; compilation 27 ms ; politique tenue 4,4 Mio (pic 9,7 Mio) | p99 < 1 ms | tenu |
| Catalogue d'un utilisateur (35 457 entrées en moyenne) | idem | p50 6,6 ms, p99 7,7 ms | — | affiché |
| Tunnel agent-core (QUIC), aller-retour 64 octets | `bench-ssh` | +0,032 ms au p99 | < 1 ms (indicatif) | tenu |
| Tunnel en repli TCP | `bench-ssh` | +0,023 ms au p99 | < 1 ms (indicatif) | tenu |
| Décodage d'`ostena-frame` | `cargo bench -p ostena-frame` (job `linux`) | 19 à 23 ns par trame | — | affiché |
| Contrôle de périmètre | `cargo bench -p ostena-scope` (job `linux`) | 17 à 52 ns par décision | — | affiché |
| Enregistrement RDP : latence ajoutée | banc `graphics`, locale ([ADR-0023](adr/0023-enregistrement-des-sessions-rdp.md)) | p99 2,9 µs (879 octets), 51 µs (31 Ko) ; tampon de 64 Kio par session | budget agent 0,5 ms | tenu (local, hors CI) |
| Mémoire par session RDP côté agent | test `footprint` d'`ostena-rdp`, à la demande, locale (ADR-0019) | environ 40 Kio (sans tampons EGFX) | — | ordre de grandeur |
| Budget du portail | job `portal` | 189,4 Ko sur 400 Ko (brotli, polices comprises, sans WebAssembly) ; page de connexion 83,8 Ko ; WebAssembly 29,0 Ko | 400 Ko | tenu |

**Empreinte au repos de l'agent** (`cargo xtask footprint`, seuil bloquant ; mémoire résidente)

| Agent | Sans lien | Non connecté | Connecté | Coût accepté |
|---|---|---|---|---|
| Linux (musl), sans SSH / avec SSH | 5,94 / 7,80 Mio | 9,19 / 10,66 Mio | 9,93 / 11,34 Mio | SSH ≤ 2,75 Mio (ADR-0009) : tenu |
| Windows Server 2022, sans SSH / SSH / SSH et RDP | 5,92 / 7,12 / 7,40 Mio | 8,72 / 9,05 / 9,17 Mio | 9,19 / 9,64 / 9,84 Mio | SSH ≤ 1,47 Mio, RDP ≤ 0,54 Mio : tenus |
| Windows Server 2025, idem | 6,91 / 8,24 / 8,68 Mio | 10,04 / 10,44 / 10,55 Mio | 10,63 / 11,06 / 11,25 Mio | idem : tenus |

Toutes les mesures restent sous la cible indicative de 20 Mio. Binaire : RDP coûte +3,23 Mio à l'agent Windows (accepté le 2026-11-30, ADR-0019 § 12) ; l'agent Debian ne lie pas RDP.

## 3. Installation de l'agent

| Système | Job | Ce qui est vérifié | État |
|---|---|---|---|
| Windows Server 2022 | `install-windows` (exécuteur `windows-2022`) | MSI signé installé en silence face à un core de test : signatures, service, état, **aucun port en écoute** (dial-back), canal de contrôle refusé à un non-administrateur, réparation, adresse de core contradictoire refusée (1603), désinstallation (`tests/packaging/windows-msi.ps1`) | vert |
| Windows Server 2025 | `install-windows` (exécuteur `windows-2025`) | idem | vert |
| Debian 12 | `install-debian` (`debian:12`, conteneur dont le PID 1 est systemd) | `.deb` : postinst, configuration, service, état, aucun port TCP en écoute, socket de contrôle refusée à un non-root, réinstallation, suppression, purge (`tests/packaging/debian-install.sh`) | vert |
| Debian 13 | `install-debian` (`debian:13`) | idem | vert |
| **Windows Server 2016** | aucun | **écart** : Windows Server 2016 retiré de la démo M2 et des tests du laboratoire (décision du chef de projet, 2026-12-01) ; le périmètre supporté reste Windows Server 2016+, non testé sur 2016 en M2. L'ISO d'évaluation (14393) porte CredSSP 4, que le driver RDP refuse (`RDP-E007`) ; les machines 2016 restent décrites dans `lab/machines.json` (bloc `machines_2016`), avec les mises à jour qu'elles demanderaient (`lab/images.json`) | **écart** |

> **Laboratoire (Windows Server 2022, à la place de 2016).** [Exécution 46656723607](https://github.com/Phdhebde/Ostena/actions/runs/46656723607), job `lab-agent`, passerelle `gw2022` hors domaine dans la zone isolée, cible `srv2022` membre du domaine :
>
> - `lab/agent-rdp.sh` (`crates/ostena-cli/tests/agent_rdp.rs`) : **2 réussis sur 2**, session RDP du portail enregistrée et reçue par le core de test ;
> - `lab/agent-msi.sh` sans jeton : **échec**, deux défauts du produit corrigés depuis : MSI en 1603 (#123), service d'un agent non enrôlé relancé en boucle (#126).
>
> Le MSI **avec** jeton, enrôlé et en *dial-back* sans port en écoute, est joué par la démonstration (section 6).

Les exécuteurs Windows de la CI ne sont pas membres d'un domaine : l'installation y est validée, pas Kerberos.

## 4. Tests de non-régression nommés

Inventaire de tous les scénarios `REG-RDP-*`, `REG-SEC-*` et `REG-PERF-*`. « Vert » renvoie au passage de référence (journaux des jobs `linux` et `windows (windows-2025)` ; `core-db` pour les tests avec base ; `rdp-windows` pour la cible réelle).

| Scénario | Ce qu'il vérifie | Test | Job | Vert |
|---|---|---|---|---|
| `REG-SEC-01` | certificat de la cible différent de l'empreinte, ou hors PKI : refus avant tout identifiant | `crates/ostena-rdp/tests/connect.rs::reg_sec_01_certificate_refused_before_any_credential` ; `crates/ostena-rdp/tests/windows_target.rs::wrong_fingerprint_is_refused_at_tls` | `linux`, `windows` ; `rdp-windows` (2022, 2025) | oui |
| `REG-SEC-02` | délégation du mot de passe sans Kerberos : aucun repli NTLM, refus en production | `crates/ostena-rdp/tests/connect.rs::reg_sec_02_kerberos_only_never_falls_back_to_ntlm` ; `crates/ostena-rdp/tests/windows_target.rs::production_refuses_delegation_with_ntlm` | `linux`, `windows` ; `rdp-windows` | oui |
| `REG-SEC-03` | les paramètres de session SSH ne peuvent pas assouplir la vérification de la clé d'hôte | `crates/ostena-tunnel/src/control/tests.rs::reg_sec_03_session_params_cannot_loosen_the_host_key_check` | `linux`, `windows` | oui |
| `REG-SEC-04` | **jamais défini** dans le plan, les ADR ni le code | — | — | sans objet |
| `REG-SEC-05` | un grant déjà utilisé est refusé après un redémarrage de l'agent (anti-rejeu persistant) | `crates/ostena-tunnel/tests/gateway.rs::reg_sec_05_grant_replayed_after_an_agent_restart_is_refused` | `linux`, `windows` | oui |
| `REG-SEC-06` | 1 000 ouvertures simultanées au-delà des quotas n'en dépassent jamais la borne | `crates/ostena-session/tests/reg_sec_06.rs::reg_sec_06_agent_quota_under_1000_concurrent_openings`, `crates/ostena-session/tests/reg_sec_06.rs::reg_sec_06_user_quota_under_1000_concurrent_openings`, `crates/ostena-session/tests/reg_sec_06.rs::reg_sec_06_target_quota_under_1000_concurrent_openings`, `crates/ostena-session/tests/reg_sec_06.rs::reg_sec_06_duplicate_identifier_under_concurrent_openings`, `crates/ostena-session/tests/reg_sec_06.rs::reg_sec_06_bound_holds_while_sessions_come_and_go` | `linux`, `windows` | oui |
| `REG-RDP-01` | copie massive par le canal disque | — | — | **hors M2** : RDPDR reporté, scénario sorti des critères (décision du 2026-11-30) |
| `REG-RDP-02` | traits d'un pixel en RLE 16 bpp dans le repli tuiles, comparés pixel à pixel | `crates/ostena-web-client/src/rdp/tests.rs::reg_rdp_02_one_pixel_lines_in_16_bpp` | `linux`, `windows` | oui |
| `REG-RDP-03` | seuls les `earlyCapabilityFlags` de la table sont annoncés, chacun avec son module | `crates/ostena-rdp/tests/connect.rs::reg_rdp_03_only_table_flags_and_nla_without_cookie` | `linux`, `windows` | oui |
| `REG-RDP-04` | demandes Auto-Detect continues servies sans blocage | `crates/ostena-rdp/tests/connect.rs::reg_rdp_04_continuous_autodetect_is_served` | `linux`, `windows` | oui ; la partie « 1 Go depuis le lecteur redirigé » dépend de RDPDR, reportée |
| `REG-RDP-05` | réponses RDPDR d'erreur complètes | — | — | **hors M2** : RDPDR reporté avec la PR 17b |
| `REG-RDP-06` | licence capturée puis représentée, erreurs de licence traduites sans réessai | `crates/ostena-rdp/src/license/tests.rs::an_issued_licence_is_captured_then_presented`, `crates/ostena-rdp/tests/connect.rs::reg_rdp_06_licence_error_is_translated` | `linux`, `windows` | oui |
| `REG-RDP-07` | enregistrement jamais noir, égal à ce que le navigateur a reçu, scellé, toute modification détectée hors ligne | agent : `crates/ostena-rdp/tests/recording.rs::reg_rdp_07_the_recording_is_what_the_browser_saw_and_never_black` ; hors ligne : `crates/ostena-audit/src/transcripts.rs::reg_rdp_07_rdp_recordings_are_checked_against_their_seals` ; lecteur : `crates/ostena-core/tests/web_pg.rs::recordings_are_served_to_their_user_and_the_audit_role` | `linux`, `windows`, `core-db` | oui, pour **AVC420** ; la partie **AVC444 n'est pas traitée** (le portail ne décode pas AVC444, l'agent ne l'annonce pas) |
| `REG-PERF-01` | profil de la cible mémorisé : moins d'allers-retours à la seconde connexion, écart de profil détecté | `crates/ostena-rdp/tests/connect.rs::reg_perf_01_profile_is_remembered_and_changes_detected` | `linux`, `windows` | oui |

## 5. Fuzzing : 72 h cumulées

**État : tenu.** Campagne lancée le 2026-12-02 à 21:14 UTC depuis `main` (commit `1a3f94c3`, fusion de M2), terminée le 2026-12-06 à 05:53 UTC : [exécution 46972110519](https://github.com/Phdhebde/Ostena/actions/runs/46972110519). 14 tranches de 330 min par cible, soit 77 h cumulées par cible, pour les 15 cibles du critère ; 212 jobs verts, aucun plantage, donc aucun cas ajouté au corpus de régression. Le rapport par cible (exécutions, couverture, corpus) est l'artefact `fuzz-campaign-report` de l'exécution.

Ce qui tourne en continu, en plus de la campagne :

- `fuzz-smoke` : chaque cible de `FUZZ_TARGETS` (41) pendant 30 s à chaque PR ; vert sur le passage de référence ;
- corpus de chaque cible rejoué en CI stable (tests `fuzz_corpus.rs` des crates) ;
- `fuzz-nightly.yml` : une heure par cible chaque nuit, mais depuis `main`, donc avec le code et la liste de cibles du jalon M1 (15 cibles, sans aucune cible RDP).

Cibles concernées par le critère :

| Analyseur | Cibles |
|---|---|
| `ostena-frame` | `frame_decode`, `frame_reassembly` |
| SSH | `ssh_precheck`, `ssh_certificate`, `ssh_login`, `ssh_sftp` |
| RDP côté client (agent) | `rdp_x224`, `rdp_mcs_gcc`, `rdp_tsrequest`, `rdp_license`, `rdp_session`, `rdp_smb_negotiate`, `rdp_egfx`, `rdp_drdynvc`, `rdp_cliprdr` |
| RDP dans le navigateur et enregistrement | `web_rdp_bitmap`, `web_rdp_egfx`, `recorder_graphics` (utiles, hors de la lettre du critère) |

Les cibles du navigateur et de l'enregistrement (`web_rdp_bitmap`, `web_rdp_egfx`, `recorder_graphics`) n'étaient pas dans la campagne : elles restent couvertes par `fuzz-smoke` et la campagne nocturne, désormais à jour sur `main`.

## 6. Démonstration

Parcours prévu par le plan : depuis le portail, connexion RDP en navigateur à Windows Server 2016 et 2022 membres d'un domaine ; connexion SSH native et web ; agent Windows en dial-back dans la zone isolée du laboratoire ; rejeu de la session RDP enregistrée.

**Écart** : Windows Server 2016 retiré de la démo M2 et des tests du laboratoire (décision du chef de projet, 2026-12-01) ; le périmètre supporté reste Windows Server 2016+, non testé sur 2016 en M2. La démonstration joue Windows Server 2022 seul : passerelle de l'agent `gw2022` (hors domaine, zone isolée), cible RDP `srv2022`, contrôleur de domaine `dc01`.

Playwright pilote le portail et enregistre la vidéo, publiée avec le rapport du job.

> **Démonstration (`lab/demo-m2.sh`, job `demo-m2`) : verte au 2026-12-02**, [exécution 46925407163](https://github.com/Phdhebde/Ostena/actions/runs/46925407163), commit `e1737de` (branche `m2/lab-demo-b`, PR #127). Vidéo Playwright du parcours du portail (`demo-m2.webm`), captures, `results.md` et `measures.json` : artefact [`demo-m2`](https://github.com/Phdhebde/Ostena/actions/runs/46925407163/artifacts/15634657909) de l'exécution. `lab-agent` est vert dans la même exécution.
>
> | Étape | Résultat |
> |---|---|
> | 1-3 : signature, core en production, agent Linux, SSH | vert |
> | 4 : MSI signé installé en silence sur `gw2022`, enrôlé par jeton, *dial-back*, aucun port en écoute | vert (8,1 s jusqu'à la connexion) |
> | 5 : RDP de l'agent (Kerberos, secret chiffré par DPAPI) | vert |
> | 6 : inventaire et droits | vert |
> | 7 : SSH natif | vert (130 ms) |
> | 8 : terminal SSH du portail | vert (318 ms jusqu'à la session), transcript scellé |
> | 8 : bureau RDP de `srv2022` dans le navigateur (Server Core, sans H.264 : tuiles EGFX) | vert : session ouverte en 131 ms, **première image en 1 334 ms** après le clic, commande `hostname` tapée dans le navigateur |
> | 8 : rejeu de la session RDP enregistrée, jusqu'à « Fin de l'enregistrement. » | vert (enregistrement scellé 4,1 s après la fermeture) |
> | 9 : 2 transcripts SSH et 1 enregistrement RDP scellés, export de l'audit, `ostena audit verify` hors ligne | vert (code 0) |
> | 10 : mesures | voir ci-dessous |
>
> Mesures (non bloquantes) ; la valeur isolée de 3,9 s est depuis expliquée (attente de la cible, [bancs](bancs.md), section 6), et les bancs qui ont suivi M2 y sont décrits :
>
> | Mesure | Valeur |
> |---|---|
> | RDP navigateur : clic → première image | 1 334 ms (46890541817 : 1 314 ms) |
> | RDP navigateur : frappe → trame graphique suivante, aller-retour complet jusqu'à la cible, 50 échantillons | p50 3,7 ms ; p99 3 857,8 ms, soit le maximum des 50 : une valeur isolée, non expliquée (46890541817 : 5,2 et 4 006,5 ms) |
> | Relais de l'agent Windows, p99 (`rdp.web_ended`, `latency_p99_us`) | 932 µs (objectif passthrough ≤ 5 ms) |
> | SSH natif : connexion, session et commande | 130 ms |
>
> Les traces de la cible relevées pendant la mise au point ([exécution 46831234818](https://github.com/Phdhebde/Ostena/actions/runs/46831234818)) ne montrent ni RemoteFX ni RemoteFX progressif (`WireToSurface2`) : leur décodage reste à faire (ADR-0019 § 5, PR 13c). AVC444 n'est pas annoncé.
>
> Échecs rencontrés avant ce passage, et leurs causes :
>
> 1. Premier passage réel du chemin Kerberos de CredSSP. `sspi` 0.23.0 refuse le `mechListMIC` de Windows Server 2022, signé avec le numéro de séquence 0 (`RDP-E005`, [exécution 46656723607](https://github.com/Phdhebde/Ostena/actions/runs/46656723607)). Une correction d'une ligne, dans une copie de `sspi` (`third_party/sspi`, admise par le chef de projet le 2026-12-01, #129, ADR-0019 § 13), fait aboutir CredSSP et toute la séquence de connexion (`credssp=50ms`, activation 132 ms) : [exécution 46669112942](https://github.com/Phdhebde/Ostena/actions/runs/46669112942).
> 2. La session s'arrêtait alors 13 ms après l'activation, sans image : la cible envoyait le code d'erreur `0x112F` (`ERRINFO_GRAPHICSSUBSYSTEMFAILED`, [MS-RDPBCGR] 2.2.5.1.1), puis fermait (`RDP-E014`) : [exécution 46720527101](https://github.com/Phdhebde/Ostena/actions/runs/46720527101). **Cause trouvée et corrigée (#133)**. Une trace des PDU échangées avec la cible après CredSSP, prise dans les deux chemins au cours de la même exécution ([46812231612](https://github.com/Phdhebde/Ostena/actions/runs/46812231612), branche d'essai `m2/exp-demo-agent-dev`), montre que tout est identique jusqu'au premier acquittement : Client Info, Confirm Active (seule la taille diffère), ordre des canaux, `CapsAdvertise` (8.1 avec AVC420, puis 8.0). Seul l'acquittement de la trame 1 diffère : `totalFramesDecoded` = 1 pour `agent_rdp`, 0 pour le portail, et la cible envoie `0x112F` 2 ms plus tard. Le portail comptait les images H.264 dessinées et non les trames ([MS-RDPEGFX] 2.2.2.13) ; or la première trame ne porte aucune image. Les hypothèses écartées en chemin : taille du bureau, Kerberos contre NTLM, mode development de l'agent, binaire release, décodeur de Chrome.
> 3. Avec #133, la session reste ouverte et les trames sont acquittées ([exécution 46824226963](https://github.com/Phdhebde/Ostena/actions/runs/46824226963)), mais le bureau reste noir. La cible annonce « AVC available: 0 » (événement 162 de RdpCoreTS) et n'envoie aucun H.264 : ClearCodec (`codecId` 8), mises en cache et copies depuis le cache (`SurfaceToCache`, `CacheToSurface`) ([exécution 46831234818](https://github.com/Phdhebde/Ostena/actions/runs/46831234818), console du navigateur). L'agent les valide et les relaie, mais le portail ne décode encore que AVC420 et les remplissages : c'est le « repli tuiles » de l'ADR-0019 (§ 5), resté à faire (PR 13c). `agent_rdp` passait parce que son navigateur simulé compte les trames sans décoder les images. Installer Media Foundation (`Server-Media-Foundation`) et les stratégies AVC sur `srv2022` ne change pas « AVC available: 0 », que la cible redémarre ensuite ou non ([exécutions 46836389885](https://github.com/Phdhebde/Ostena/actions/runs/46836389885) et [46845094769](https://github.com/Phdhebde/Ostena/actions/runs/46845094769)). Une cible sans H.264, comme celle-ci, est un cas réel chez les clients : la démonstration RDP dans le navigateur attendait le décodage des tuiles. **Corrigé par #134** (repli tuiles : Planar, ClearCodec, non compressé et alpha, remplissages, copies et cache de surfaces, décodés dans le WebAssembly du portail ; ADR-0019 § 5).
> 4. Le bureau peint, le rejeu restait arrêté sur une image partielle : le bouton du lecteur affichait « Lecture » pendant la lecture, le parcours cliquait dessus et mettait le rejeu en pause ([exécution 46890541817](https://github.com/Phdhebde/Ostena/actions/runs/46890541817)). Le lecteur lisait son état dans le jeton de sa prochaine image d'animation, effacé pendant le dessin. **Corrigé par #135** (boucle `Ticker`, tests `portal/tests/ticker.test.mjs`).
> 5. L'étape 9 cherchait `rdp.recording_ended` dans le journal du core, alors que cet événement est journalisé par l'agent Windows qui enregistre la session. Le script le cherche désormais dans le journal de l'agent sur `gw2022`, un par cible RDP ; le journal du core est vérifié pour ses propres événements, `recording.viewed` compris.

En plus de ce job, la démonstration M1 (`demo-m1`, [demo-m1.md](demo-m1.md)) reste jouée à chaque PR et couvre l'accès SSH natif tracé de bout en bout.

## 7. Écarts et reports

### Écarts cryptographiques acceptés

Tous décrits et confinés dans l'[ADR-0009](adr/0009-choix-cryptographiques.md) :

- TOTP en HMAC-SHA-1 par défaut ;
- SHA-1 pour la seule valeur `Sec-WebSocket-Accept`, dans `ostena-crypto::websocket` ;
- groupe TLS `X25519MLKEM768` admis sur le seul écouteur du portail (`core.web`), pour les navigateurs ;
- SSO : vérification RSA (RS256, PS256) admise fournisseur par fournisseur pour OIDC et SAML, RS256 pour WebAuthn sous `core.web.webauthn_rs256` (CFG-P025) ; ES256 par défaut, EdDSA refusé ;
- annuaires LDAPS : TLS 1.3 à échange classique et certificats RSA, TLS 1.2 en option par source (CFG-P021) ;
- Kerberos SPNEGO du portail : aes256 et aes128-cts-hmac-sha1-96 admis (CFG-P027), RC4 et DES refusés ;
- driver RDP vers les cibles : TLS 1.2 si la cible n'offre pas TLS 1.3, RSA 2048 à 8192, primitives imposées par Kerberos, NTLM et les licences RDS (RC4, SHA-1), NTLM seulement en Restricted Admin ; ces primitives restent dans `ostena-rdp`, lié au seul agent Windows ;
- cryptographie de russh confinée à `ostena-ssh` (révision du 2026-11-13).

### Décisions du 2026-11-30

- **RDP lié au seul agent Windows** : l'agent Debian ne lie pas `ostena-rdp` et refuse `[agent.rdp]` (`AGT-E016`) ; +3,23 Mio de binaire acceptés pour l'agent Windows (ADR-0019 § 12).
- **Plafond mémoire de SSH sous Windows relevé** à 1 509 Kio (1,47 Mio), mesure la plus haute plus 10 % (ADR-0009, révision du 2026-11-30).
- **RDPDR reporté** après M2, avec le RDP natif : `REG-RDP-01` et `REG-RDP-05` sortent des critères M2.
- Secrets des comptes RDP chiffrés au repos sur l'agent (DPAPI portée machine) en attendant le coffre-fort.

### Limites connues

- **Rejeu SSH dans le portail** : non livré, après M2 ; seuls les enregistrements RDP se rejouent dans le portail (les transcripts SSH se vérifient par `ostena audit verify`).
- **Enregistrements de plus de 256 Mio** : refusés par le lecteur du portail (`WEB-E012`), après M2 (levé au jalon M3, PR 14b : lecture par fenêtres).
- **`mswsock.dll`** : l'agent SSH seul la charge sous Windows sans lien, contrairement à la référence ; la cause n'est pas trouvée (point ouvert de l'ADR-0019 § 12).
- **Fermeture d'une session Windows laissée** : jusqu'à 10,4 s mesurées sur Windows Server 2022 avant la connexion (section 2.4).
- **Laboratoire jamais exécuté avec le code de `dev`** : `lab-agent`, `identities-lab.yml` et le test de l'agent RDP attendent un passage sur la branche par défaut ou un déclenchement manuel.
- Pas de contrôle de révocation des certificats des cibles RDP en mode `pki` ; AVC444 et codecs de tuiles lourds non annoncés.
