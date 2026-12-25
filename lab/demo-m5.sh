#!/usr/bin/env bash
# Démonstration du jalon M5 (docs/plan-m5.md, « Objectif » ; preuves :
# docs/demo-m5.md), pour ce qui ne demande pas un vrai Windows.
#
# Chaque étape joue les tests d'intégration du dépôt, un par un, comptés et
# chronométrés : vrais PostgreSQL et processus d'Ostena, vrai Chromium pour
# le navigateur isolé. Les cibles RDP, la RD Gateway, l'annuaire, Entra ID et
# les applications fédérées sont des remplaçants écrits pour les tests. Un
# test qui se saute lui-même est dit « non joué », jamais réussi. Ce qui
# demande un vrai Windows, un vrai locataire Entra ID ou une machine de
# 16 vCPU est toujours écrit « non joué ».
#
# Usage, en root (espaces de noms réseau) : lab/demo-m5.sh
#
# Variables :
#   OSTENA_TEST_DB_SOCKET ou OSTENA_TEST_DB_TCP, OSTENA_TEST_DB_USER
#                      serveur PostgreSQL 16 des bases de test
#                      (ostena_core::testing) ; chaque base est supprimée
#   OSTENA_TEST_BROWSER
#                      Chromium du navigateur isolé (le programme, pas un
#                      script autour)
#   OSTENA_DEMO_OUT    résultats publiables (results.md, un journal par étape)
#   OSTENA_DEMO_STEPS  numéros des étapes à jouer (« 2 9 ») ; les autres sont
#                      écrites « non joué »
#
# Prérequis : la chaîne Rust du dépôt, jq, PostgreSQL 16, iproute2.
#
# Codes de sortie : 0 tout ce qui a été joué a réussi, 1 sinon.
set -euo pipefail

repo="$(cd "$(dirname "$0")/.." && pwd)"
demo=M5
packages=(ostena-cli ostena-core ostena-rdp ostena-tsgu ostena-authn ostena-webproxy ostena-grant ostena-audit)
# shellcheck source=lab/tools/demo.sh
source "$repo/lab/tools/demo.sh"

# --- 1 à 4. Supervision et recherche ------------------------------------------------
step 1 "Session observée par un superviseur, message, puis coupure"
play "la personne est prévenue avant toute image ; motif et actes dans l'audit" \
  ostena-core:web_gateway:a_supervisor_watches_a_session_whose_user_is_told,a_supervisor_writes_to_a_session_and_cuts_it,a_withdrawn_role_ends_the_observation
v="$(said 's/^.*ordre de coupure reçu par l.agent en (.*)$/\1/p')"
[ -z "$v" ] || measure "coupure demandée → ordre reçu par l'agent (objectif : session coupée en moins de 1 s)" "$v"
v="$(said 's/^.*affichage vu au plus tard ([^ ]+) après l.agent.*/\1/p')"
[ -z "$v" ] || measure "affichage de la session → vu par le superviseur, au plus" "$v"

step 1 "Session à quatre yeux : rien n'atteint la cible sans superviseur"
play "saisies jetées avant son arrivée et après son départ" \
  ostena-core:web_gateway:a_supervised_session_waits_for_someone_else \
  ostena-rdp:browser:a_supervised_desktop_takes_nothing_while_nobody_watches

step 1 "Commande retrouvée dans plus d'un an d'enregistrements"
play "rejeu à l'instant trouvé ; index sans un mot en clair, vidé par la purge" \
  ostena-core:search:what_the_sessions_showed_is_found,a_long_recording_is_searched_to_its_end,the_database_holds_no_word_and_an_altered_file_gives_nothing,the_purge_empties_the_index_and_destroys_the_keys \
  ostena-core:web_pg:the_history_is_searched_through_the_portal

step 1 "Bureau d'un vrai Windows rejoint après plusieurs heures de session"
skipped "demande un vrai Windows et une longue session"

# --- 5 à 9. Applications web -----------------------------------------------------------
step 2 "Application qui fait confiance à Ostena : OpenID Connect"
play "compte de la politique, code volé ou rejoué sans effet, déconnexion transmise" \
  ostena-core:federation:an_application_gets_the_account_of_the_person,a_request_out_of_the_profile_opens_nothing,the_end_of_a_session_reaches_the_application,a_stolen_code_gives_nothing_and_a_replay_revokes

step 2 "La même chose en SAML 2.0"
play "réponse signée, vérifiée comme le fait une application" \
  ostena-core:federation:a_saml_application_gets_the_account_of_the_person,a_saml_request_that_does_not_fit_stays_at_ostena

step 2 "Application fédérée ouverte par l'agent seul"
play "accès direct refusé ; l'assertion n'atteint jamais le navigateur" \
  ostena-core:federation:an_agent_carries_the_assertion_of_its_session,an_agent_carries_a_saml_assertion \
  ostena-webproxy:proxy:the_assertion_never_reaches_the_browser

step 2 "Navigateur isolé : une personne utilise une application"
play "vrai Chromium dans son bac à sable, fichiers et presse-papiers selon les droits" \
  "ostena-cli:webiso_browser:a_person_uses_an_application,an_application_trusts_ostena,files;the_clipboard_goes_both_ways,files;a_person_takes_the_files_of_an_application,files;a_person_gives_files_to_an_application,files;nothing_passes_without_its_function"

step 2 "Rien ne sort du navigateur isolé, et rien n'y reste"
play "treize tentatives de sortie d'une page hostile ; aucune trace après la session" \
  "ostena-cli:webiso_browser:a_hostile_page_goes_nowhere,files;nothing_remains_of_a_session" \
  ostena-cli:webiso:a_sandbox_holds_only_what_the_browser_reads,nothing_survives_the_guardian

# --- 10 à 15. Windows ---------------------------------------------------------------------
step 3 "Application publiée (RemoteApp) ouverte seule, contre une cible de test"
play "fenêtre gardée à l'écran, refus de la cible dit avec sa cause" \
  ostena-rdp:remote_app:the_application_is_opened_and_its_window_kept_in_view,a_refused_application_ends_the_session_with_its_cause

step 3 "Compte local dont Windows LAPS tient le mot de passe, contre un annuaire de test"
play "mot de passe du moment, un seul ordinateur, un seul compte" \
  "ostena-cli:ostena:laps;tests;the_password_of_the_moment_encrypted_first,laps;tests;one_computer_and_the_account_it_manages,laps;tests;a_dead_controller_is_skipped_and_an_impostor_refused"

step 3 "Poste joint à Entra ID, contre une cible de test"
play "assertion de la personne, sans repli" \
  ostena-core:access:a_machine_of_entra_id_opens_in_the_portal_only \
  ostena-rdp:connect:a_machine_of_entra_id_takes_the_assertion,a_refusal_of_entra_id_is_told

step 3 "Cible derrière la RD Gateway du client, contre une passerelle de test"
play "certificat épinglé, rien d'envoyé à un imposteur" \
  ostena-rdp:driver:a_target_behind_the_gateway_of_the_customer \
  "ostena-cli:ostena:upstream_gateway;tests;a_covered_target_is_joined_by_its_pinned_address,upstream_gateway;tests;an_impostor_gets_no_authentication"

step 3 "Compte tenu par la session Windows d'une autre personne"
play "attente imposée par le core" \
  ostena-core:access:an_account_waits_for_the_target_to_end_the_session_of_someone_else

step 3 "RemoteApp, LAPS, Entra ID et RD Gateway avec de vrais serveurs, mstsc compris"
skipped "demande un domaine Windows, un locataire Entra ID et un poste Windows"

# --- 16 et 17. Post-quantique ----------------------------------------------------------------
step 4 "Double signature ECDSA P-256 et ML-DSA-65 : grants et têtes d'audit"
play "une signature retirée ou changée est refusée ; les objets antérieurs restent lisibles" \
  "ostena-grant:ostena_grant:verify;tests;both_signatures_are_required,verify;tests;e015_a_compact_grant_only_passes_the_compact_doors" \
  "ostena-audit:ostena_audit:verify;tests;a_chain_goes_on_under_a_hybrid_key,verify;tests;a_classical_head_after_a_hybrid_one_is_refused" \
  ostena-core:access:a_hybrid_key_signs_the_grants_of_the_agents_that_verify_it

step 4 "Mise à jour hors ligne en double signature"
play "manifeste altéré, tronqué ou d'une clé classique refusé" \
  ostena-cli:update:a_signed_bundle_is_opened_then_given_to_apt_alone,nothing_altered_truncated_or_signed_by_another_is_opened,a_pinned_key_in_ecdsa_alone_is_refused

# --- 18 et 19. Appliance, charge ---------------------------------------------------------------
step 5 "Appliance installée, mise à jour, puis ramenée à la version précédente"
skipped "demande une machine virtuelle et l'image : job appliance de la CI"

step 6 "500 sessions RDP et 5 000 sessions SSH pendant 8 h, 50 sessions sur un tout-en-un"
skipped "bancs à part (tests/bench/capacity.sh, cargo xtask bench endurance) ; machine de 16 vCPU et agent Windows à fournir"

finish
