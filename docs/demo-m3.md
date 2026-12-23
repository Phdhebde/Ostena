# Dossier de preuves du jalon M3

Le jalon M3 est le **MVP pilote** décrit dans le [plan](plan-m3.md). Ce document reprend ses critères de sortie, puis chaque exigence qu'ils citent, et donne pour chacun une preuve que l'on peut rejouer : test (fichier et nom exact), job de la CI, exécution du laboratoire.

Quatre états, et pas d'autre : **prouvé** (tout ce que demande l'exigence au jalon M3 a été joué), **partiel** (une part a été jouée, l'autre est nommée), **non tenu**, **non mesuré**. Ce qui n'a pas été joué n'est jamais présenté comme acquis.

**Exécution de référence.** Exécution [51205262811](https://github.com/Phdhebde/Ostena/actions/runs/51205262811) du 2026-12-23, dans le laboratoire Windows, sur les binaires et le MSI construits et signés par la CI de `dev` ([51180351304](https://github.com/Phdhebde/Ostena/actions/runs/51180351304), commit `23e06da`, tous les jobs verts sauf la démonstration elle-même, dont le script était en retard sur le portail : section 7). Les douze étapes ont réussi. L'artefact `demo-m3` (30 jours) contient les vidéos, les captures, `results.md`, `siem-report.json` et `audit-verify.txt`.

**Vérification des références.** `tests/docs/demo-m3-refs.sh`, lancé par le job `checks`, vérifie que chaque test, fichier et job cité existe et que chaque exigence a son état.

## 1. Résumé

| Critère de sortie du plan | État | Ce qui manque |
|---|---|---|
| 1. Exigences F-01 à F-07, F-09, F-14, NF-01, NF-02, NF-03, NF-06, NF-07, NF-08 vérifiées | **partiel** | 5 prouvées, 10 partielles, aucune non tenue en entier (section 2). Le manque le plus lourd : `mstsc` n'a jamais ouvert de session |
| 2. Bancs : SSH ≤ 3 ms, RDP passthrough ≤ 5 ms, navigateur ≤ 10 ms au p99 ; connexion < 5 s au p95 | **partiel** | tenu pour SSH, RDP passthrough, VNC et le terminal du navigateur ([bancs](bancs.md)) ; bureaux RDP et VNC du navigateur non mesurés de bout en bout |
| 3. Test d'intrusion interne sans vulnérabilité critique ouverte | **prouvé** | aucune critique ni haute ouverte ; les trois failles moyennes ou basses trouvées (PT-M3-01 à 03) sont corrigées ([rapport](securite/rapport-test-intrusion-m3.md)) |
| 4. Guides d'installation et d'utilisation publiés | **prouvé** | [guide d'installation](guide-installation.md) publié et joué par la CI, [guide utilisateur](guide-utilisateur.md) publié |
| 5. Lot RGPD terminé | **prouvé** | lignes R1 à R8 et R10 à R12 du plan faites, [dossier de conformité](conformite/README.md) livré ; R9 est après M3 par décision. La mention avant un accès RDP natif (R12) est jouée à l'étape 7 ; l'effacement des comptes (R11) est prouvé par ses tests, pas par la démonstration |
| 6. Lots L8, L9, L10 et L11a terminés | **partiel** | code fusionné et joué ici ; le lot L10 demandait `mstsc` en CI, qui n'y est pas |

## 2. Matrice de traçabilité

Le texte des exigences vient du plan de conception ; il est résumé ici.

| Exigence | Demande | État | Preuves | Ce qui n'est pas prouvé |
|---|---|---|---|---|
| **F-01** | SSH natif (`ssh`, `scp`, `sftp`) et par navigateur | **prouvé** | natif : `crates/ostena-core/tests/ssh_e2e.rs::ssh_access_and_login_revocation_end_to_end`, `crates/ostena-ssh/tests/transfers.rs::scp_both_protocols_and_directions_are_relayed_and_noted`, `crates/ostena-ssh/tests/transfers.rs::sftp_operations_are_noted_with_their_file_names`, OpenSSH réel dans le job `ssh-interop`, étape 1 de la démonstration ; navigateur : `crates/ostena-ssh/tests/web.rs::a_terminal_session_is_relayed_and_recorded_as_the_native_access`, étape 10 | — |
| **F-02** | RDP natif (`mstsc`, Windows App, Remmina) et par navigateur | **partiel** | navigateur : étape 6 contre Windows Server 2022 ; natif : étape 7 avec FreeRDP, `crates/ostena-rdp/tests/native_relay.rs::freerdp_opens_the_desktop_with_the_grant`, `crates/ostena-rdp/tests/native_relay.rs::freerdp_opens_the_desktop_of_a_gateway_tunnel` (job `vnc-interop`) | **`mstsc`, Windows App et Remmina n'ont jamais été joués** (section 4) |
| **F-03** | VNC natif (RFB 3.8, VeNCrypt) et par navigateur | **prouvé** | navigateur : étape 8, console d'une machine QEMU en VeNCrypt ; natif : TigerVNC, `crates/ostena-rfb/tests/native.rs::tigervnc_viewer_joins_the_listener` (job `vnc-interop`), `crates/ostena-cli/tests/agent_vnc.rs::the_native_listener_checks_the_grant_then_joins_the_target` ; fuzzing : `fuzz-smoke` | aucun hyperviseur du commerce |
| **F-04** | Applications web, par proxy isolé au jalon M3 | **prouvé** | étape 9, console OPNsense ; `crates/ostena-core/tests/web_apps.rs::web_application_end_to_end`, `crates/ostena-webproxy/tests/proxy.rs::cookies_of_the_application_never_reach_the_browser`, `crates/ostena-webproxy/tests/proxy.rs::dns_rebinding_has_no_effect`, `crates/ostena-webproxy/tests/proxy.rs::read_only_refuses_unsafe_methods` | navigateur isolé et SSO fédéré : après M3, par décision (ADR-0030) ; une seule vraie console jouée |
| **F-05** | Droits par personne ou groupe, compte, ressource, protocole et fonctions (presse-papiers, fichiers, sens, taille) | **partiel** | `crates/ostena-core/tests/access.rs::access_rules_on_groups_allow_refuse_and_narrow`, `crates/ostena-core/tests/access.rs::the_functions_of_the_right_are_signed_and_kept`, `crates/ostena-policy/tests/properties.rs::granted_functions_never_exceed_the_rule_or_the_protocol`, `crates/ostena-rdp/tests/browser.rs::clipboard_to_the_target_needs_its_function`, `crates/ostena-rdp/tests/native_drives.rs::the_drive_of_the_client_is_served_under_the_functions_of_the_grant` | **aucun droit ne limite la taille** d'un transfert |
| **F-06** | Fenêtres horaires, dates de validité, durée maximale, accès juste-à-temps | **prouvé** | étape 10 (accès fermé à cette heure, ouvert sur demande, coupé à la fin) ; `crates/ostena-core/tests/access.rs::access_windows_bound_and_refuse`, `crates/ostena-core/tests/ssh_e2e.rs::sessions_are_cut_at_the_end_of_their_window_and_after_a_revocation`, `crates/ostena-policy/tests/decisions.rs::window_is_half_open_and_bounds_the_session`, `crates/ostena-policy/tests/windows.rs::end_of_february` | coupure jouée en réel pour SSH seulement |
| **F-07** | Demande motivée, un ou plusieurs approbateurs, ticket optionnel, expiration | **partiel** | étape 10 ; `crates/ostena-core/tests/approval.rs::a_request_out_of_its_window_is_approved_by_a_second_account`, `crates/ostena-core/tests/approval.rs::an_approval_never_lifts_a_refusal`, `crates/ostena-core/tests/approval.rs::requests_are_withdrawn_and_expire` | **plusieurs approbateurs et numéro de ticket : non faits**, le lot L11a ne prévoit que l'approbation simple (ADR-0031) |
| **F-09** | Enregistrement de toutes les sessions : vidéo, transcript, journal HTTP, fichiers avec empreinte | **partiel** | étapes 6, 8, 9 et 10, vérifiées à l'étape 12 ; `crates/ostena-rdp/tests/recording.rs::reg_rdp_07_the_recording_is_what_the_browser_saw_and_never_black`, `crates/ostena-rfb/tests/browser.rs::the_screen_is_recorded_after_the_browser`, `crates/ostena-webproxy/tests/proxy.rs::journal_has_one_line_per_request_without_values` | **empreinte des fichiers en RDP seulement** : en SSH, le nom est noté, pas l'empreinte |
| **F-14** | API REST et gRPC, CLI, export SIEM (syslog TLS, OCSF ou CEF) | **partiel** | `crates/ostena-core/tests/web_openapi.rs::every_route_is_described_and_nothing_else`, `crates/ostena-core/tests/forwarding.rs::the_chain_reaches_the_collector_in_order_and_resumes_after_its_position` ; étape 11 ; la CLI installe et règle tout le nœud de la démonstration | **pas d'API gRPC, pas de CEF** (OCSF seul), pas de fuzzing depuis l'OpenAPI, aucun SIEM du commerce : le collecteur est le nôtre |
| **NF-01** | Moins de 20 ms perçus ; part du bastion au p99 : 3 ms (SSH), 5 ms (RDP), 10 ms (navigateur) | **partiel** | [bancs](bancs.md), sur les exécuteurs GitHub : SSH 0,029 ms, RDP passthrough 0,047 ms (Windows), VNC 0,023 ms, terminal du navigateur 1,57 ms ; job `bench` | bureaux RDP et VNC du navigateur **de bout en bout**, vrai Windows en passthrough, réseau réel, charge |
| **NF-02** | Session établie en moins de 5 s au p95, cible Windows en domaine | **partiel** | au p95, cibles de test : 153 ms au plus ([bancs](bancs.md)) ; cible Windows en domaine : une valeur par exécution, section 3 | pas de p95 contre Windows en domaine ; 10,5 s relevées en M2 sur Windows Server 2022 quand une session laissée doit d'abord être fermée ([demo-m2](demo-m2.md)) |
| **NF-03** | Aucun agent sur les cibles, aucun plugin, une seule authentification forte, aucun secret de cible à saisir | **partiel** | étapes 6 à 10 : navigateur et clients ordinaires, sans module ajouté, un seul mot de passe et un seul code par connexion au portail, aucun secret de cible pour RDP, VNC et SSH | **la console OPNsense demande encore son mot de passe** : son formulaire change à chaque affichage et le proxy ne sait pas le remplir |
| **NF-06** | Toute altération détectable par un tiers, hors ligne | **prouvé** | étapes 11 (copie du collecteur altérée : refusée) et 12 ; `crates/ostena-audit/tests/chain_model.rs::prop_tampering_is_detected`, `crates/ostena-cli/tests/audit.rs::deleted_record_exits_1_with_its_code`, `crates/ostena-cli/tests/audit.rs::transcripts_are_checked_against_their_seals` | limite connue et signalée par l'outil : la troncature après la dernière tête signée ([ADR-0012](adr/0012-chaine-d-audit-du-core.md)) |
| **NF-07** | Fonctionnement complet sans Internet, mises à jour et documentation comprises | **partiel** | installation sur un Debian 12 sans réseau extérieur : étape 1 et job `all-in-one` ; portail construit deux fois hors ligne : job `portal` | aucun job ne construit le code Rust sans réseau ; mise à jour hors ligne d'un nœud existant non jouée |
| **NF-08** | Nœud complet en moins de 30 min ; une cible en deux clics ou une commande | **partiel** | étape 1 : temps machine en section 3 ; parcours en deux clics : `portal/e2e/tests/catalog.spec.ts` (job `portal-e2e`), étapes 6 et 8 | **temps d'une personne** qui lit le guide et saisit les commandes : **non mesuré** |

## 3. La démonstration

`lab/demo-m3.sh`, décrite dans [le laboratoire](exploitation/laboratoire.md) ; job `demo-m3`, chaque semaine et à la demande. Côté produit, tout est réel : binaires et MSI signés (clé de test), mode production sur le nœud, navigateur Chromium, trois Windows Server 2022 (contrôleur de domaine, cible, passerelle).

| Étape | Résultat | Où le voir dans l'artefact |
|---|---|---|
| 1. Nœud tout-en-un, installé hors ligne par les blocs du [guide](guide-installation.md) | réussi en 19 s de temps machine ; première session SSH native ouverte | `results.md` |
| 2. Applications web, écoute RDP, fichiers `.rdp` signés, SIEM | réussi, core redémarré en production | — |
| 3. Hyperviseur (QEMU) et pare-feu OPNsense 26.7 | réussi | — |
| 4. Agent Windows par le MSI, dans la zone isolée | réussi, porte directe et RD Gateway à l'écoute | — |
| 5. Inventaire, droits, comptes `alice` et `carole` | réussi | — |
| 6. **Bureau Windows Server 2022 dans le nouveau portail** : texte avec majuscules et symboles, retrouvé à l'identique dans un fichier de la cible ; image relue ; fenêtre plus basse, plus étroite, plus grande ; plein écran ; départ et retour ; fermeture ; rejeu | réussi | `demo-m3-desktop.webm`, captures `12-` à `23-` |
| 7. RDP natif par FreeRDP, trois portes, après la mention d'information du portail ; texte tapé retrouvé sur la cible à chaque fois | réussi | `native-*.webm`, captures `native-*` |
| 8. Console VNC de l'hyperviseur, puis rejeu | réussi | `demo-m3-vnc.webm`, captures `30-` à `32-` |
| 9. Console web du pare-feu par le proxy | réussi | `demo-m3-web.webm`, captures `40-` à `42-` |
| 10. Demande hors fenêtre, approbation par `carole`, session SSH, coupure à la fin des 15 minutes, destination refermée | réussi | `demo-m3-approval*.webm`, captures `50-` à `56-` |
| 11. SIEM : copie complète et prouvée, copie altérée refusée | réussi | `siem-check.txt`, `siem-report.json` |
| 12. Audit vérifié hors ligne avec ses fichiers : 2 transcripts SSH, 5 enregistrements RDP et VNC, 1 journal web | réussi, code 0 | `audit-verify.txt` |

### Mesures de l'exécution de référence

| Mesure | Valeur |
|---|---|
| Installation du nœud, blocs du guide joués par un script | 19 s |
| Bureau dans le portail : clic → première image | 1 674 ms |
| Bureau dans le portail : frappe → image, 50 frappes, aller-retour jusqu'à la cible | p50 4,7 ms, p99 9,6 ms |
| RDP natif : client lancé → première image (directe, fichier, RD Gateway) | 1 739, 1 013 et 482 ms |
| Console VNC : clic → première image | 735 ms |
| Page de la console web | 698 ms |
| Approbation → décision affichée chez le demandeur, sans action | 26 s (relevé toutes les 30 s) |
| Coupure, comparée à la fin des 15 minutes comptées depuis le clic d'approbation | à moins de 0,2 s |

Ces valeurs sont des relevés uniques sur des machines virtuelles partagées, cible comprise. Elles ne remplacent pas les bancs.

### Écarts entre la démonstration et le plan

- **`mstsc`** : absent de l'édition Server Core, celle du laboratoire. FreeRDP 3 est joué à sa place.
- **« Moins de 30 min depuis la documentation »** : les blocs de commandes du guide sont joués par un script, pas par une personne.
- **Hyperviseur** : le serveur VNC de QEMU, pas la console d'un produit du commerce.
- **Équipement réseau** : pare-feu OPNsense dans une machine virtuelle ; le mot de passe de la console est saisi par l'utilisateur.
- **Fenêtre horaire** : la durée approuvée est de 15 minutes, le minimum du produit, attendue en temps réel.

## 4. Clients RDP natifs × portes

La matrice demandée par l'[ADR-0028](adr/0028-rdp-natif-et-rd-gateway.md), section 8. Une case vide est un essai qui n'a pas eu lieu.

| Client | Porte directe, mot de passe unique | Porte directe, fichier `.rdp` | RD Gateway, fichier `.rdp` |
|---|---|---|---|
| FreeRDP 3 (Linux) | **réussi** | **réussi** | **réussi** |
| `mstsc` (Windows) | non joué | non joué | non joué |
| Windows App | non joué | non joué | non joué |
| Remmina | non joué | non joué | non joué |

- FreeRDP ne vérifie pas la signature des fichiers `.rdp` : la signature ECDSA P-256 reste **à valider avec `mstsc`**, comme l'ADR-0028 le demandait.
- Par la RD Gateway, FreeRDP réclame un nom et un mot de passe dans son terminal ; la démonstration lui donne deux valeurs sans objet, que personne ne lit. L'ouverture « sans aucune saisie » n'est donc pas démontrée.
- **À faire avant un pilote** : une heure sur un poste Windows, avec `mstsc` par les trois portes. C'est le premier risque restant du jalon.

## 5. Défauts trouvés par la démonstration

### Corrigés dans la PR de la démonstration, avec leur test

| Défaut | Effet | Test |
|---|---|---|
| **Porte RDP directe fermée aux clients réels** : NTLM sans enveloppe SPNEGO refusé (`RDP-E012`) | aucune session avec FreeRDP ; très probablement aucune avec `mstsc` | `crates/ostena-rdp/tests/native_relay.rs::freerdp_opens_the_desktop_with_the_grant`, `crates/ostena-rdp/src/server/nla.rs::a_bare_ntlm_client_is_answered_in_the_same_form` |
| **Images RemoteFX progressives ignorées** par le portail | trous noirs et texte manquant dans le bureau Windows, à l'écran et au rejeu, sans aucun message | `crates/ostena-web-client/src/rdp/egfx/tests.rs` |
| Bureau plus haut que la fenêtre du navigateur | bas de l'écran hors de vue | `portal/e2e/tests/vnc.spec.ts` |
| Connexion gardée ouverte puis fermée par l'équipement : page incomplète (`WPX-E008`) | scripts manquants dans la console OPNsense | `crates/ostena-webproxy/tests/proxy.rs::a_reused_connection_closed_by_the_application_is_replaced_once` |
| Destination encore offerte sur la page d'accueil après la fin du droit | une ouverture vouée au refus | `portal/e2e/tests/approval.spec.ts` |
| Demande « En attente » alors qu'elle est acceptée | la page ne se met pas à jour seule | `portal/e2e/tests/approval.spec.ts` |
| Disposition du clavier annoncée à la cible toujours à 0 : touches fausses si celle de la cible diffère de celle du poste (corrigé après la démonstration, [ADR-0019](adr/0019-driver-rdp-et-passthrough-navigateur.md) section 14) | caractères faux dans le bureau Windows | `crates/ostena-rdp/tests/windows_target.rs::the_session_has_the_keyboard_layout_announced` |

### Laissés ouverts

| Défaut ou limite | Effet |
|---|---|
| Client parti avant le bureau par la RD Gateway (mention d'information refusée, par exemple) | la session compte comme ouverte sans enregistrement : `ostena audit verify --transcripts` avertit (`AUD-W007`), puis donne une erreur (`AUD-E019`) une fois la durée de la session passée ; limite déjà écrite dans l'[ADR-0016](adr/0016-transcripts-des-sessions.md), atteinte ici par un geste ordinaire |
| Taille du bureau fixée à l'ouverture | agrandir la fenêtre agrandit l'image, pas le bureau |
| Formulaire de connexion à jeton changeant non rempli par le proxy | le mot de passe de l'équipement est connu de l'utilisateur |

## 6. Ce qui n'est pas prouvé

1. `mstsc`, Windows App et Remmina, par aucune porte ; la signature des fichiers `.rdp` chez un client qui la vérifie.
2. Windows Server 2016, 2019 et 2025 comme cibles de la démonstration (2022 et 2025 sont joués par le job `rdp-windows`, sans le portail), RDS, postes Entra ID ou Intune.
3. Latence des bureaux dans le navigateur de bout en bout, réseau réel, charge.
4. Temps d'installation par une personne.
5. Plein écran sur un vrai écran : le navigateur de la CI n'en a pas ; seul le passage dans ce mode, clavier compris, est joué.
6. Plusieurs approbateurs, ticket, limite de taille des transferts, CEF, gRPC : non faits.
7. Construction du code Rust et mise à jour d'un nœud sans réseau.
8. Un site pilote : hors du plan, il relève du mainteneur du projet.

## 7. Historique des exécutions

Les échecs sont gardés : ce sont eux qui ont montré les défauts de la section 5.

| Exécution | Contenu | Résultat |
|---|---|---|
| [51114096349](https://github.com/Phdhebde/Ostena/actions/runs/51114096349) | démonstration M2 sur le nouveau portail | réussie |
| [51116759813](https://github.com/Phdhebde/Ostena/actions/runs/51116759813), [51120280273](https://github.com/Phdhebde/Ostena/actions/runs/51120280273) | bureau Windows seul | échec : trous dans l'image |
| [51122943349](https://github.com/Phdhebde/Ostena/actions/runs/51122943349) | sans Windows | échec : demande jamais affichée « Acceptée » |
| [51125340520](https://github.com/Phdhebde/Ostena/actions/runs/51125340520), [51129474882](https://github.com/Phdhebde/Ostena/actions/runs/51129474882) | complète, puis sans l'approbation, anciens binaires | échec : mêmes défauts, puis porte RDP directe fermée à FreeRDP |
| [51136561124](https://github.com/Phdhebde/Ostena/actions/runs/51136561124) | complète, bureau corrigé | bureau, rejeu, VNC, web et SIEM réussis ; RDP natif, page d'accueil et vérification de l'audit en échec |
| [51146194188](https://github.com/Phdhebde/Ostena/actions/runs/51146194188) | sans l'approbation, porte directe corrigée | échec du seul fichier `.rdp` : le script donnait deux fois le nom |
| [51154287941](https://github.com/Phdhebde/Ostena/actions/runs/51154287941) | complète, première réussite, avant #193 et #194 | réussie |
| [51180351304](https://github.com/Phdhebde/Ostena/actions/runs/51180351304) | complète sur `dev`, avec #193 et #194 | échec du script : mention d'information non validée avant l'accès natif, deux connexions du même compte au même instant |
| **[51205262811](https://github.com/Phdhebde/Ostena/actions/runs/51205262811)** | **complète, script corrigé, mêmes binaires, référence** | **réussie** |
