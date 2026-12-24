#!/usr/bin/env bash
# Démonstration du jalon M4 (docs/plan-m4.md, « Objectif » ; preuves :
# docs/demo-m4.md), pour ce qui ne demande pas un vrai Windows.
#
# Chaque étape joue le vrai binaire `ostena`, avec de vrais PostgreSQL et de
# vrais `sshd`, sur cette machine : processus et espaces de noms réseau. Les
# scénarios sont ceux des tests d'intégration, lancés un par un, comptés et
# chronométrés. Un test qui se saute lui-même est dit « non joué », jamais
# réussi. Ce qui demande Docker et le bundle est joué si on les donne ; ce
# qui demande une ferme RDS, un serveur de licences, un vrai Active
# Directory ou Windows est toujours écrit « non joué ».
#
# Usage, en root (espaces de noms réseau) : lab/demo-m4.sh
#
# Variables :
#   OSTENA_TEST_DB_SOCKET ou OSTENA_TEST_DB_TCP, OSTENA_TEST_DB_USER
#                      serveur PostgreSQL 16 des bases de test
#                      (ostena_core::testing) ; chaque base est supprimée
#   OSTENA_LAB_PG      arborescence qui tient lieu de /usr, avec
#                      pg_auto_failover (tests/pair/witness-lab.sh), s'il
#                      n'est pas installé
#   OSTENA_BUNDLE      bundle hors ligne signé : joue aussi, avec Docker,
#                      l'ajout du coffre et la restauration par les guides
#   OSTENA_DEMO_OUT    résultats publiables (results.md, un journal par étape)
#   OSTENA_DEMO_STEPS  numéros des étapes à jouer (« 2 9 ») ; les autres sont
#                      écrites « non joué »
#
# Prérequis : la chaîne Rust du dépôt, jq, PostgreSQL 16, OpenSSH (client et
# serveur), sudo, iproute2.
#
# Codes de sortie : 0 tout ce qui a été joué a réussi, 1 sinon.
set -euo pipefail

repo="$(cd "$(dirname "$0")/.." && pwd)"
[ "$(id -u)" -eq 0 ] || { echo "demo-m4 : à lancer en root" >&2; exit 1; }
work="$(mktemp -d "${TMPDIR:-/tmp}/ostena-demo-m4.XXXXXX")"
trap 'rm -rf "$work"' EXIT
out="${OSTENA_DEMO_OUT:-$repo/target/demo-m4}"
mkdir -p "$out"
rm -f "$out"/step-*.log
: > "$out/steps.md"

step_no=0
step_title=""
criterion=""
failures=()
measures=()
t_start=$(date +%s)
wanted() { [ -z "${OSTENA_DEMO_STEPS:-}" ] || [[ " $OSTENA_DEMO_STEPS " == *" $step_no "* ]]; }
step() { # <criterion> <title>
  step_no=$((step_no + 1))
  criterion="$1"
  step_title="$2"
  log="$out/step-$(printf %02d "$step_no").log"
  printf '\n\033[1m== %s. %s\033[0m\n' "$step_no" "$step_title"
}
row() { printf '| %s. %s | %s | %s |\n' "$step_no" "$step_title" "$criterion" "$*" >> "$out/steps.md"; }
ok() { printf '   \033[32mok\033[0m  %s\n' "$*"; row "réussi, $*"; }
failed() { printf '   \033[31mÉCHEC\033[0m  %s\n' "$*"; row "**ÉCHEC** : $*"; failures+=("$step_no. $step_title : $*"); }
skipped() { printf '   non joué : %s\n' "$*"; row "**non joué** : $*"; }
measure() { measures+=("| $1 | $2 |"); printf '   mesure : %s = %s\n' "$1" "$2"; }

# Lines by which a test says that it did not run.
not_run='(test skipped|^skipped):| : sauté \('

# play <what is proved> <package>:<test binary>:<test>[,<test>…]…
# Each test is named in full and must have run: a filter that matches nothing
# passes in silence.
play() {
  local proved="$1" group package target names name count binary dir began elapsed total=0 status
  shift
  wanted || { skipped "étape non demandée (OSTENA_DEMO_STEPS)"; return; }
  : > "$log"
  began=$(date +%s%N)
  for group in "$@"; do
    IFS=: read -r package target names <<< "$group"
    names="${names//;/::}"
    count=$(tr ',' '\n' <<< "$names" | wc -l)
    binary="$(binary_of "$package" "$target")"
    [ -x "$binary" ] || { failed "binaire de test absent : $package $target"; return; }
    dir="$repo/crates/$package"
    status=0
    # shellcheck disable=SC2046 # one test per word
    (cd "$dir" && "$binary" --exact --nocapture --test-threads=1 $(tr ',' ' ' <<< "$names")) \
      > "$work/one" 2>&1 || status=$?
    cat "$work/one" >> "$log"
    if [ "$status" -ne 0 ]; then
      name=$(sed -nE 's/^test (.*) \.\.\. .*FAILED$/\1/p' "$work/one" | head -1)
      tail -n 40 "$work/one" | cut -c1-300 >&2
      failed "$target ${name:-(code $status)}, voir $(basename "$log")"
      return
    fi
    if grep -qE "$not_run" "$work/one"; then
      skipped "$(grep -m1 -E "$not_run" "$work/one" | cut -c1-200)"
      return
    fi
    if ! grep -q "^test result: ok. $count passed; 0 failed; 0 ignored" "$work/one"; then
      failed "$target : $count test(s) attendu(s), $(grep -m1 '^test result' "$work/one" || echo aucun)"
      return
    fi
    total=$((total + count))
  done
  elapsed=$((($(date +%s%N) - began) / 100000000))
  ok "$total scénario(s), $((elapsed / 10)),$((elapsed % 10)) s : $proved"
}

# script <what is proved> <command…>: a script of tests/packaging.
script() {
  local proved="$1" began status=0
  shift
  wanted || { skipped "étape non demandée (OSTENA_DEMO_STEPS)"; return; }
  if [ -z "${OSTENA_BUNDLE:-}" ]; then skipped "bundle hors ligne non donné (OSTENA_BUNDLE)"; return; fi
  if ! docker info > /dev/null 2>&1; then skipped "pas de service Docker sur cette machine"; return; fi
  began=$(date +%s)
  "$@" > "$log" 2>&1 || status=$?
  if [ "$status" -ne 0 ]; then tail -n 40 "$log" >&2; failed "code $status"; return; fi
  ok "$(($(date +%s) - began)) s : $proved"
}
# said <sed expression>: what the log of this step says, or nothing.
said() { [ -f "$log" ] && sed -nE "$1" "$log" | tail -1 || true; }

# --- Construction -------------------------------------------------------------
packages=(ostena-cli ostena-core ostena-vault ostena-rdp)
echo "Ostena, démonstration M4 : construction des scénarios"
args=()
for p in "${packages[@]}"; do args+=(-p "$p"); done
(cd "$repo" && cargo test --locked "${args[@]}" --no-run --message-format=json 2> "$work/build.err") \
  > "$work/build.json" || { tail -n 30 "$work/build.err" >&2; exit 1; }
jq -r 'select(.executable != null and .profile.test)
       | [(.package_id | capture("/crates/(?<n>[^#/]+)").n), .target.name, .executable] | @tsv' \
  "$work/build.json" > "$work/binaries"
binary_of() { awk -F'\t' -v p="$1" -v t="$2" '$1 == p && $2 == t { print $3 }' "$work/binaries"; }
version="$("$repo/target/debug/ostena" --version 2> /dev/null || echo inconnue)"

# --- 1 à 6. Coffre --------------------------------------------------------------
step 1 "Coffre ajouté sans réseau à un groupe de passerelles en service, par son guide"
script "session SSH ouverte du début à la fin, aucune connexion commencée par le coffre" \
  bash "$repo/tests/packaging/vault-add.sh" "${OSTENA_BUNDLE:-}"

step 1 "Coffre appairé au core et à un agent, puis mots de passe VNC et web libérés, en direct et par le core"
play "appairage confirmé, libération, révocation" \
  ostena-cli:vault_pairing:a_core_and_an_agent_are_paired_with_the_vault_then_cut_off \
  ostena-cli:vault_release:a_vnc_password_comes_from_the_vault_directly_then_through_the_core \
  ostena-cli:vault_web:the_secret_of_an_application_comes_from_the_vault_directly_then_through_the_core

step 1 "Les quatre refus du coffre"
play "grant déjà consommé, autre zone, autre compte, passerelle non enrôlée" \
  ostena-vault:release:a_grant_serves_once,a_grant_for_something_else_releases_nothing,an_unknown_agent_gets_nothing

step 1 "Session SSH par un certificat éphémère du coffre"
play "deux vrais sshd, client OpenSSH, portail ; aucun repli sur la clé de l'agent" \
  ostena-cli:vault_ssh:ssh_sessions_open_with_a_certificate_of_the_vault_and_nothing_else
v="$(said 's/^  directly: +native \[([0-9.]+), ([0-9.]+), .*/\1 ms ; p99 \2 ms/p')"
[ -z "$v" ] || measure "certificat SSH demandé par l'agent, en direct (session native)" "p50 $v"
v="$(said 's/^  through the core: native \[([0-9.]+), ([0-9.]+), .*/\1 ms ; p99 \2 ms/p')"
[ -z "$v" ] || measure "certificat SSH demandé par l'agent, par le core (session native)" "p50 $v"

step 1 "Autorité SSH du coffre remplacée sous une session ouverte"
play "préparation, distribution, bascule, retour, retrait ; coffre tué six fois" \
  ostena-cli:vault_ssh_ca:the_ssh_authority_is_replaced_under_open_sessions_whatever_kills_the_vault

step 1 "Mot de passe changé après la session, sur Linux et sur un annuaire de test"
play "coffre tué à chaque moment d'une rotation ; l'annuaire est un serveur LDAPS de test" \
  ostena-cli:vault_rotation:an_account_of_a_linux_machine_is_rotated_whatever_kills_the_vault,an_account_of_a_directory_is_rotated_whatever_kills_the_vault

# --- 7. Passerelle compromise ------------------------------------------------------
step 2 "Passerelle compromise : trois sessions ouvertes, dix comptes au coffre"
play "les secrets des trois sessions, et eux seuls" \
  ostena-vault:release:a_compromised_gateway_gets_the_secrets_of_its_sessions_only

# --- 8 à 11. Accès dans le temps ----------------------------------------------------
step 3 "Demande approuvée par deux personnes, avec un numéro de ticket"
play "jamais le demandeur, un refus suffit, ticket au format et vérifié par l'outil de tickets" \
  ostena-core:approval:two_different_people_approve,one_denial_ends_a_request_already_approved_once,a_ticket_follows_a_format_and_stays_out_of_the_chain,the_ticket_system_is_asked_at_the_request_and_at_the_approval \
  ostena-core:ticket_webhook:a_question_is_signed_and_says_no_more_than_needed,only_the_expected_answer_counts,a_redirect_is_not_followed,a_forbidden_address_is_never_reached

step 3 "Accès d'urgence, puis revue par une autre personne"
play "ouvert tout de suite, annoncé jusqu'à la revue, borné par la règle" \
  ostena-core:emergency:an_emergency_opens_at_once_and_is_reviewed_by_someone_else,an_emergency_never_goes_beyond_the_rule,a_review_nobody_makes_is_announced_until_it_is_made

step 3 "« Qui avait le droit à cet instant ? »"
play "réponse identique à celle que l'on reconstitue depuis la chaîne d'audit" \
  ostena-core:access_history:the_history_tells_what_the_audit_chain_tells,the_service_does_not_rewrite_the_past
v="$(said 's/^.*questions: ([0-9]+).*/\1/p')"
[ -z "$v" ] || measure "questions posées aux deux sources, mêmes réponses" "$v"

step 3 "Départ annoncé par SCIM : sessions coupées"
play "compte désactivé, et retiré d'un groupe" \
  ostena-core:scim:a_departure_cuts_the_open_sessions_in_less_than_a_minute
v="$(said 's/^.*inactive: ([^,]+), out of the group: .*$/\1/p')"
[ -z "$v" ] || measure "compte désactivé par SCIM → session coupée (objectif : moins de 60 s)" "$v"
v="$(said 's/^.*out of the group: (.*)$/\1/p')"
[ -z "$v" ] || measure "membre retiré d'un groupe par SCIM → session coupée (objectif : moins de 60 s)" "$v"

# --- 12 à 15. Deux nœuds ------------------------------------------------------------
step 4 "Perte brutale du nœud actif : rien d'acquitté n'est perdu, une seule chaîne"
play "reprise par une commande, l'ancien nœud ne sert plus jamais seul" \
  "ostena-cli:pair:nothing_acknowledged_is_lost_with_the_primary,active;the_other_node_takes_over_and_the_former_one_never_serves_again_alone,active;a_core_killed_between_a_write_and_its_acknowledgement_forks_nothing"
v="$(said 's/^.*promoted and serving ([^ ]+) after the command.*/\1/p')"
[ -z "$v" ] || measure "commande de reprise → l'autre core sert" "$v"

step 4 "Sessions et enregistrements repris par l'autre nœud"
play "octets acquittés tous présents ; bureaux gelés, puis repris (porte native, bureau de test)" \
  "ostena-cli:pair:active;recordings;no_acknowledged_byte_is_lost_with_the_active_node,active;recordings;a_core_stopped_at_each_step_of_a_takeover_goes_on,active;recordings;desktops;a_desktop_freezes_then_goes_on_on_the_other_node"
v="$(said 's/^.*image back ([^ ]+) after the core.*/\1/p')"
[ -z "$v" ] || measure "l'autre core sert → image d'un bureau de retour" "$v"

step 4 "Sessions du portail gardées à la perte du nœud actif, et à une bascule voulue"
play "terminal, bureau et application web repris par l'autre nœud, avec le protocole de la page" \
  "ostena-cli:pair:active;recordings;handover;the_sessions_of_the_portal_survive_the_loss_of_the_active_node,active;recordings;handover;the_sessions_of_the_portal_survive_a_planned_handover"
# The loss is played after the planned handover: the last line is its own.
v="$(said 's/^.*b serves after ([^,]+), the terminal is back after .*/\1/p')"
[ -z "$v" ] || measure "portail : perte du nœud actif, reprise commandée aussitôt → l'autre core sert" "$v"
v="$(said 's/^.*the terminal is back after (.*)$/\1/p')"
[ -z "$v" ] || measure "portail : la même perte → terminal de retour" "$v"

step 4 "Bascule décidée par un témoin : trois machines, pannes et partitions sous charge"
if ! wanted; then
  skipped "étape non demandée (OSTENA_DEMO_STEPS)"
elif [ -z "${OSTENA_LAB_PG:-}" ] && ! command -v pg_autoctl > /dev/null; then
  skipped "pg_auto_failover absent (paquets pg-auto-failover-cli et postgresql-16-auto-failover, ou OSTENA_LAB_PG)"
else
  began=$(date +%s)
  if (cd "$repo/crates/ostena-cli" && bash "$repo/tests/pair/witness-lab.sh" "$(binary_of ostena-cli pair)") > "$log" 2>&1 \
    && grep -q '^test result: ok. 2 passed' "$log" && ! grep -qE "$not_run" "$log"; then
    ok "2 scénario(s), $(($(date +%s) - began)) s : aucun enregistrement acquitté perdu, jamais deux cores actifs"
  else
    tail -n 60 "$log" | cut -c1-300 >&2
    failed "tests/pair/witness-lab.sh, voir $(basename "$log")"
  fi
  # What was measured before a failure is worth reading too, in its order.
  grep -E '^\| ' "$log" | awk '!seen[$0]++' > "$out/witness.md" || true
fi

# --- 16 et 17. Ferme RDS --------------------------------------------------------------------
step 5 "Redirection d'une ferme RDS, contre des cibles de test"
play "suivie vers un membre déclaré seulement, refusée ailleurs ; ce ne sont pas de vrais hôtes Windows" \
  ostena-rdp:farm:a_redirection_to_a_member_is_followed,a_host_outside_the_farm_is_refused,an_address_out_of_scope_is_refused,a_member_with_a_wrong_certificate_gets_no_credential,routing_tokens_are_presented

step 5 "Vraie ferme RDS : Connection Broker, deux hôtes, serveur de licences"
skipped "demande la ferme Windows du laboratoire, qui n'existe pas encore"

# --- 18 à 21. Sauvegarde et mise à jour --------------------------------------------------
step 6 "Sauvegardes chiffrées du core et du coffre, restaurées"
play "chaîne d'audit contrôlée après la restauration, coffre rouvert avec ses parts" \
  ostena-cli:backup:the_core_is_restored_and_its_chain_says_so,the_vault_is_restored_and_opens_with_its_shares

step 6 "Restauration par le guide, sur des machines Debian 12"
script "bases détruites puis restaurées par les blocs du guide" \
  bash "$repo/tests/packaging/backup-restore.sh" "${OSTENA_BUNDLE:-}"

step 6 "Mise à jour signée : manifeste altéré, mal signé ou plus ancien refusé"
play "rien n'atteint apt avant le contrôle" \
  ostena-cli:update:a_signed_bundle_is_opened_then_given_to_apt_alone,nothing_altered_truncated_or_signed_by_another_is_opened,an_older_version_is_refused_unless_asked_for_and_logged,a_test_key_never_updates_a_machine_in_production

step 6 "Mise à jour d'une paire de nœuds, un nœud après l'autre"
play "service passé à l'autre nœud et rendu, sans perdre un enregistrement ; retour à l'ancienne version" \
  "ostena-cli:pair:active;update;the_service_is_handed_over_and_back_without_losing_a_record,active;update;a_newer_version_migrates_after_the_handover_and_can_go_back"
v="$(said 's/^.*handed over: .* to stop a, ([^ ]+) until b serves.*/\1/p')"
[ -z "$v" ] || measure "mise à jour d'une paire : reprise demandée → l'autre core sert" "$v"

# --- 22 et 23. Windows --------------------------------------------------------------------
step 1 "Mot de passe d'un compte d'un vrai Active Directory changé après la session"
skipped "demande un contrôleur de domaine"

step 1 "Bureau Windows ouvert avec un mot de passe du coffre, mstsc compris"
skipped "demande un Windows Server et un poste Windows"

# --- Résultats ------------------------------------------------------------------------------
{
  echo "## Démonstration M4 (lab/demo-m4.sh)"
  echo
  echo "Binaire : \`$version\` (profil de développement), $(nproc) processeurs, durée $(($(date +%s) - t_start)) s, construction comprise."
  echo
  echo "| Étape | Critère | Résultat |"
  echo "|---|---|---|"
  cat "$out/steps.md"
  if [ "${#measures[@]}" -gt 0 ]; then
    echo
    echo "| Mesure (non bloquante) | Valeur |"
    echo "|---|---|"
    printf '%s\n' "${measures[@]}"
  fi
} > "$out/results.md"
[ -z "${GITHUB_STEP_SUMMARY:-}" ] || cat "$out/results.md" >> "$GITHUB_STEP_SUMMARY"
echo
cat "$out/results.md"
if [ "${#failures[@]}" -gt 0 ]; then
  printf '\n\033[31mDémonstration M4 : %s échec(s)\033[0m\n' "${#failures[@]}" >&2
  printf ' - %s\n' "${failures[@]}" >&2
  exit 1
fi
printf '\n\033[1mDémonstration M4 : tout ce qui a été joué a réussi\033[0m. Résultats : %s\n' "$out"
