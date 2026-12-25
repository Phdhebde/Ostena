# shellcheck shell=bash
# Ce que partagent les démonstrations d'un jalon jouées sans Windows
# (demo-m4.sh, demo-m5.sh) : étapes, scénarios, mesures, tableau. À charger
# avec `source`, après avoir donné :
#   repo      racine du dépôt
#   demo      nom du jalon (« M5 »)
#   packages  crates dont les tests d'intégration sont les scénarios
#
# Variables lues : OSTENA_DEMO_OUT, OSTENA_DEMO_STEPS, OSTENA_BUNDLE.

id="${demo,,}"
[ "$(id -u)" -eq 0 ] || { echo "demo-$id : à lancer en root" >&2; exit 1; }
work="$(mktemp -d "${TMPDIR:-/tmp}/ostena-demo-$id.XXXXXX")"
trap 'rm -rf "$work"' EXIT
out="${OSTENA_DEMO_OUT:-$repo/target/demo-$id}"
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
not_run='(test skipped|^skipped):| : sauté \(|: test sauté'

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
echo "Ostena, démonstration $demo : construction des scénarios"
args=()
for p in "${packages[@]}"; do args+=(-p "$p"); done
(cd "$repo" && cargo test --locked "${args[@]}" --no-run --message-format=json 2> "$work/build.err") \
  > "$work/build.json" || { tail -n 30 "$work/build.err" >&2; exit 1; }
jq -r 'select(.executable != null and .profile.test)
       | [(.package_id | capture("/crates/(?<n>[^#/]+)").n), .target.name, .executable] | @tsv' \
  "$work/build.json" > "$work/binaries"
binary_of() { awk -F'\t' -v p="$1" -v t="$2" '$1 == p && $2 == t { print $3 }' "$work/binaries"; }
version="$("$repo/target/debug/ostena" --version 2> /dev/null || echo inconnue)"

# Écrit le tableau et sort : 0 si tout ce qui a été joué a réussi, 1 sinon.
finish() {
  {
    echo "## Démonstration $demo (lab/demo-$id.sh)"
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
    printf '\n\033[31mDémonstration %s : %s échec(s)\033[0m\n' "$demo" "${#failures[@]}" >&2
    printf ' - %s\n' "${failures[@]}" >&2
    exit 1
  fi
  printf '\n\033[1mDémonstration %s : tout ce qui a été joué a réussi\033[0m. Résultats : %s\n' "$demo" "$out"
}
