# Dossier de preuves du jalon M5

Le jalon M5 est la **version 1.0** décrite dans le [plan](plan-m5.md). Ce document reprend ses critères de sortie, puis toutes les exigences, et donne pour chacun une preuve que l'on peut rejouer : test (fichier et nom exact), job de la CI, étape de la démonstration.

Quatre états, comme pour M3 et M4 : **prouvé** (tout ce que demande le critère a été joué), **partiel** (une part a été jouée, l'autre est nommée), **non tenu**, **non mesuré**. Ce qui n'a pas été joué est écrit « non joué ».

**Aucun vrai Windows, aucun vrai locataire Entra ID, aucune application du commerce dans cette démonstration.** Les étapes qui les demandent sont en section 5 ; la version 1.0 n'est pas éprouvée tant qu'elles ne sont pas jouées.

**Vérification des références.** `tests/docs/demo-refs.sh` vérifie que chaque test, fichier et job cité existe et que chaque exigence a son état.

## 1. Résumé

| Critère de sortie du plan | État | Ce qui manque |
|---|---|---|
| 1. Supervision et recherche | **partiel** | coupure : ordre reçu par l'agent en 5 ms, session coupée à l'écran en moins de 0,1 s. Un bureau ouvert depuis quelques secondes se rejoint en 0,5 s. **Une longue session RDP se rejoint plus lentement** : le superviseur la voit depuis son début, et ce délai n'est pas mesuré. Recherche sur 100 millions d'événements : 146 ms au p95 pour l'index, mesuré sur un prototype ([ADR-0046](adr/0046-recherche-dans-l-historique.md)) |
| 2. Applications web, trois modes | **partiel** | les trois sont livrés et joués contre des applications de test. Une application n'est fermée à tout autre chemin que si elle ne fait confiance qu'à Ostena : c'est un réglage de l'application |
| 3. Windows | **partiel** | RemoteApp, LAPS, RD Gateway amont et Entra ID sont écrits et joués contre des cibles de test. **Aucun vrai serveur** |
| 4. Double signature post-quantique | **prouvé** | sauf les clients natifs RDP et VNC, dont le protocole n'a pas la place : ECDSA P-256 seul, grant de 60 s ([ADR-0004](adr/0004-format-des-grants.md)) |
| 5. Appliance | **partiel** | installée sans réseau, durcie, mise à jour et ramenée en arrière sans perte dans une machine virtuelle avec démarrage sécurisé et TPM logiciel (job `appliance`). Deux constructions donnent la même image. **Aucune machine physique** |
| 6. Charge | **partiel** | 5 000 sessions SSH sur 4 vCPU et 50 sessions mêlées sur un tout-en-un, tenues 5 h, aucune perdue. **500 sessions RDP et tenue de 8 h : non mesurées** ([bancs](bancs.md), section 8) |
| 7. Toutes les exigences vérifiées, gel, branche LTS | **partiel** | matrice ci-dessous ; la branche LTS et sa durée de support attendent la décision du mainteneur du projet |

## 2. Matrice de traçabilité

Quand une ligne renvoie à un dossier antérieur, ses preuves y sont détaillées et rejouées par la CI.

| Exigence | Demande | État | Preuves | Ce qui n'est pas prouvé |
|---|---|---|---|---|
| **F-01** | SSH natif et par navigateur | **prouvé** | [M3](demo-m3.md) ; `crates/ostena-core/tests/ssh_e2e.rs::ssh_access_and_login_revocation_end_to_end` (jobs `ssh-interop`, `portal-e2e`) | — |
| **F-02** | RDP natif et par navigateur | **partiel** | [M3](demo-m3.md) ; `crates/ostena-rdp/tests/native_relay.rs::freerdp_opens_the_desktop_with_the_grant` (job `vnc-interop`), navigateur contre Windows Server (job `rdp-windows`) | **`mstsc`, Windows App et Remmina n'ont jamais été joués** |
| **F-03** | VNC natif et par navigateur | **prouvé** | [M3](demo-m3.md) ; `crates/ostena-rfb/tests/native.rs::tigervnc_viewer_joins_the_listener` (job `vnc-interop`) | aucun hyperviseur du commerce |
| **F-04** | Applications web : proxy, SSO fédéré, navigateur isolé | **prouvé** | étapes 5 à 9 ; proxy : [M3](demo-m3.md) ; `crates/ostena-core/tests/federation.rs::an_application_gets_the_account_of_the_person`, `crates/ostena-core/tests/federation.rs::a_saml_application_gets_the_account_of_the_person`, `crates/ostena-cli/tests/webiso_browser/main.rs::a_person_uses_an_application`, `crates/ostena-cli/tests/webiso_browser/files.rs::nothing_remains_of_a_session` | aucune application fédérée du commerce ; SAML : ni déconnexion, ni entrée par l'application, ni assertion chiffrée ; navigateur isolé : pas d'injection de mot de passe |
| **F-05** | Droits par personne, compte, ressource, protocole et fonctions | **prouvé** | [M3](demo-m3.md) ; `crates/ostena-core/tests/access.rs::access_rules_on_groups_allow_refuse_and_narrow`, `crates/ostena-cli/tests/webiso_browser/files.rs::nothing_passes_without_its_function` | la limite de taille porte sur chaque fichier |
| **F-06** | Fenêtres horaires, durée maximale, accès juste-à-temps | **prouvé** | [M3](demo-m3.md) ; `crates/ostena-core/tests/ssh_e2e.rs::sessions_are_cut_at_the_end_of_their_window_and_after_a_revocation` | coupure jouée en réel pour SSH seulement |
| **F-07** | Demande motivée, approbateurs, ticket, expiration | **prouvé** | [M4](demo-m4.md) ; `crates/ostena-core/tests/approval.rs::two_different_people_approve` | aucun outil de tickets du commerce |
| **F-08** | Droits suivis dans le temps | **prouvé** | [M4](demo-m4.md) ; `crates/ostena-core/tests/access_history.rs::the_history_tells_what_the_audit_chain_tells`, `crates/ostena-core/tests/review.rs::a_campaign_from_its_opening_to_its_deadline` | aucun fournisseur SCIM du commerce |
| **F-09** | Enregistrement de toutes les sessions | **partiel** | [M3](demo-m3.md) ; navigateur isolé : `crates/ostena-cli/tests/webiso_browser/agent.rs::the_agent_opens_an_application_and_records_it` | pas d'empreinte des fichiers de `rsync` ni des applications web du proxy ; **une application fédérée ouverte en accès direct n'est pas enregistrée** : la faire ouvrir par l'agent |
| **F-10** | Observation en direct, quatre yeux, coupure, message | **partiel** | étapes 1 et 2 ; `crates/ostena-core/tests/web_gateway.rs::a_supervisor_watches_a_session_whose_user_is_told`, `crates/ostena-core/tests/web_gateway.rs::a_supervised_session_waits_for_someone_else`, `portal/e2e/tests/supervision.spec.ts` (job `portal-e2e`) | clients natifs RDP et VNC et applications du proxy : ni observation ni message, par conception ; délai pour rejoindre une longue session RDP |
| **F-11** | Recherche dans les enregistrements et rejeu à l'instant trouvé | **partiel** | étape 3 ; `crates/ostena-core/tests/search.rs::what_the_sessions_showed_is_found`, `crates/ostena-core/tests/web_pg.rs::the_history_is_searched_through_the_portal` | **pas de titres de fenêtres RDP**, qui ne sont pas enregistrés ; pas d'OCR, optionnel ; pas de recherche dans une session en cours |
| **F-12** | Coffre-fort séparé, installable plus tard | **prouvé** | [M4](demo-m4.md) ; `crates/ostena-cli/tests/vault_pairing.rs::a_core_and_an_agent_are_paired_with_the_vault_then_cut_off` ; LAPS : étape 11 | rotation contre un vrai Active Directory |
| **F-13** | AD, RDS, RemoteApp, RD Gateway amont, postes Entra ID | **partiel** | étapes 10 à 14 ; `crates/ostena-rdp/tests/remote_app.rs::the_application_is_opened_and_its_window_kept_in_view`, `crates/ostena-rdp/tests/connect.rs::a_machine_of_entra_id_takes_the_assertion`, `crates/ostena-rdp/tests/driver.rs::a_target_behind_the_gateway_of_the_customer`, `crates/ostena-rdp/tests/farm.rs::a_redirection_to_a_member_is_followed` | **aucun vrai Connection Broker, serveur de licences, RD Gateway, serveur RemoteApp ni locataire Entra ID** ; RemoteApp montre une application agrandie, pas des fenêtres séparées |
| **F-14** | API, CLI, export SIEM | **partiel** | [M3](demo-m3.md) ; `crates/ostena-core/tests/web_openapi.rs::every_route_is_described_and_nothing_else` | **pas d'API gRPC publique** : REST seul ; aucun SIEM du commerce |
| **F-15** | Plusieurs annuaires et fournisseurs SSO en même temps | **prouvé** | `crates/ostena-core/tests/identity.rs::same_identifier_in_two_sources_gives_two_users`, `crates/ostena-core/tests/web_sso.rs::an_oidc_login_with_the_second_factor`, `crates/ostena-core/tests/web_saml.rs::a_saml_login_bound_to_its_browser` (job `core-db`) | aucun fournisseur d'identités du commerce |
| **NF-01** | Moins de 20 ms perçus ; part du bastion au p99 | **partiel** | [bancs](bancs.md) ; 5 000 sessions SSH : 0,48 ms au p99, contre 0,22 ms en direct | **navigateur isolé : 19 à 24 ms au p99 sur une page lourde**, objectif de 10 ms non tenu ; bureau VNC du portail : 12 ms au p99 de bout en bout sur un tout-en-un chargé pendant 5 h ; bureau RDP contre une cible de test |
| **NF-02** | Session établie en moins de 5 s au p95 | **partiel** | [M3](demo-m3.md), [bancs](bancs.md) | pas de p95 contre Windows en domaine |
| **NF-03** | Aucun agent sur les cibles, aucun plugin, une seule authentification forte | **partiel** | [M3](demo-m3.md) | poste Entra ID : la personne se connecte à Entra ID à chaque session |
| **NF-04** | Sessions non interrompues à la perte d'un nœud | **partiel** | [M4](demo-m4.md) ; `crates/ostena-cli/tests/pair/handover.rs::the_sessions_of_the_portal_survive_the_loss_of_the_active_node` | deux vraies machines ; RDP avec un vrai Windows |
| **NF-05** | 500 sessions RDP et 5 000 sessions SSH par passerelle | **partiel** | [bancs](bancs.md), section 8 ; `crates/ostena-tunnel/src/reports/tests.rs::thousands_of_sessions_end_at_once` | 5 h tenues ; **RDP non mesuré, 8 h non mesurées** |
| **NF-06** | Toute altération détectable par un tiers, hors ligne | **prouvé** | étape 16 ; `crates/ostena-audit/tests/chain_model.rs::prop_tampering_is_detected`, `crates/ostena-audit/src/verify/tests.rs::a_classical_head_after_a_hybrid_one_is_refused` | limite connue : la troncature après la dernière tête signée |
| **NF-07** | Fonctionnement complet sans Internet, documentation comprise | **partiel** | étape 17 ; guides embarqués : `portal/tests/docs.test.mjs` ; jobs `offline-build`, `all-in-one`, `all-in-one-update` | cérémonie de la clé de publication ; Entra ID demande Internet, par nature |
| **NF-08** | Nœud complet en moins de 30 min depuis une appliance ; une cible en deux clics | **partiel** | job `appliance`, temps machine : installation 35 s, premier démarrage 25 s, configuration jusqu'à l'agent 25 s ; deux clics : `portal/e2e/tests/catalog.spec.ts` (job `portal-e2e`) | **temps d'une personne** qui lit le guide et saisit les commandes : **non mesuré** ; machine physique |

## 3. La démonstration

`lab/demo-m5.sh`, en root, avec PostgreSQL 16 et un Chromium. Chaque scénario est nommé, compté et chronométré ; un test qui se saute lui-même est dit « non joué ». Exécution de référence : 2026-12-25, machine de développement partagée (4 processeurs), binaire de développement, 148 s en tout.

| Étape | Critère | Résultat |
|---|---|---|
| 1. Session observée, message, coupure | 1 | réussi, 3 scénarios |
| 2. Session à quatre yeux | 1 | réussi, 2 scénarios |
| 3. Commande retrouvée dans plus d'un an d'enregistrements | 1 | réussi, 5 scénarios |
| 4. Bureau d'un vrai Windows rejoint après plusieurs heures | 1 | **non joué** |
| 5. Application fédérée, OpenID Connect | 2 | réussi, 4 scénarios |
| 6. Application fédérée, SAML 2.0 | 2 | réussi, 2 scénarios |
| 7. Application fédérée ouverte par l'agent seul | 2 | réussi, 3 scénarios |
| 8. Navigateur isolé : une personne utilise une application | 2 | réussi, 6 scénarios, vrai Chromium |
| 9. Rien ne sort du navigateur isolé, rien n'y reste | 2 | réussi, 4 scénarios, treize tentatives de sortie |
| 10. RemoteApp | 3 | réussi, 2 scénarios, **cible de test** |
| 11. Windows LAPS | 3 | réussi, 3 scénarios, **annuaire de test** |
| 12. Poste joint à Entra ID | 3 | réussi, 3 scénarios, **cible de test** |
| 13. RD Gateway du client | 3 | réussi, 3 scénarios, **passerelle de test** |
| 14. Compte tenu par la session Windows d'une autre personne | 3 | réussi, 1 scénario |
| 15. Les mêmes avec de vrais serveurs, `mstsc` compris | 3 | **non joué** |
| 16. Double signature : grants et têtes d'audit | 4 | réussi, 5 scénarios |
| 17. Mise à jour hors ligne en double signature | 4 | réussi, 3 scénarios |
| 18. Appliance installée, mise à jour, ramenée en arrière | 5 | joué par la CI, pas par ce script (job `appliance`) |
| 19. Charge de 8 h | 6 | **partiel** : 5 h jouées, limite d'un job de CI ([bancs](bancs.md), section 8) |

Relevés uniques : coupure demandée → ordre reçu par l'agent, 5,4 ms ; affichage d'une session → vu par le superviseur, 4,0 ms au plus.

## 4. Défauts trouvés

Tous corrigés.

- **Le core coupait les sessions enregistrées au-delà de 512 à la fois**, tous agents confondus, et les connexions attendaient. Trouvé par le banc de charge.
- **Un agent s'arrêtait à environ 500 sessions SSH**, limite de fichiers ouverts de son service.
- **Des rapports de fin de session pouvaient se perdre** quand beaucoup de sessions finissaient ensemble. `crates/ostena-tunnel/src/reports/tests.rs::thousands_of_sessions_end_at_once`.
- **La racine de l'appliance était accessible en écriture à tous**, dans la première image construite. Trouvé par la mise à jour, qui refuse de s'installer dans ce cas (`UPD-E009`) ; aucune image n'a été publiée.
- **Un long collage dans le portail coupait la session**, défaut présent depuis M3.
- **Une requête abandonnée avant sa réponse manquait au journal des applications web**, défaut présent depuis M3 : la personne pouvait lancer une action et fermer aussitôt, sans trace de la requête. `crates/ostena-webproxy/tests/proxy.rs::a_request_left_without_its_response_is_written`, `crates/ostena-webproxy/src/isolated/control.rs::a_request_without_response_is_written_at_the_end`.
- PT-M5-01 à PT-M5-03, gravité faible ([rapport](securite/rapport-test-intrusion-m5.md)).

## 5. Ce qui n'est pas prouvé

À jouer avant de dire la version 1.0 éprouvée :

- **`mstsc`**, avant tout pilote ;
- **vrai Active Directory**, avec Windows LAPS, et **vraie ferme RDS** : Broker, licences, RD Gateway, RemoteApp ;
- **locataire Entra ID** : poste joint, stratégies Intune du [guide](exploitation/durcissement-windows.md) ;
- **500 sessions RDP et 8 h de charge**, sur une machine de 16 vCPU ;
- **appliance sur une machine physique**, avec son propre micrologiciel et son TPM ;
- **une application fédérée du commerce**, en OpenID Connect et en SAML ;
- **cérémonie de la clé de publication**, puis première mise à jour signée par elle.

## 6. Gel fonctionnel

À partir de la fusion de ce dossier, `dev` ne reçoit plus que des corrections, de la documentation et ce que montrent les essais de la section 5. Une fonction nouvelle attend la version suivante. La branche LTS se crée depuis `main`, au moment où la version 1.0 est publiée, avec une durée de support décidée par le mainteneur du projet.
