#!/usr/bin/env bash
# Laboratory SIEM (plan M3, line 12; docs/exploitation/siem.md): proves that
# the audit events and the signed heads of the core reached the collector
# of the container laboratory, complete and intact.
#
#   lab/siem-check.sh [--activity] [--tamper] [--cef] [--timeout <s>]
#
# The laboratory runs (packaging/docker/lab.sh, initialised with
# OSTENA_LAB_SIEM=1). The script:
#   1. with --activity, writes audit events through the core (a user
#      created, granted a role, then revoked), so that there is something
#      to prove;
#   2. notes the tip of the chain, then waits until the collector has
#      received a signed head covering it;
#   3. copies what the collector received, then exports the chain (ostena
#      core audit export) and runs ostena audit verify-siem on the copy, with
#      the public key of the audit and the key of the pseudonyms, in a
#      container without network. In this order: each export writes its own
#      event (audit.exported) after the records it holds, and the collector
#      gets it at once; read after the export, the file of the collector is
#      ahead of it;
#   4. with --tamper, also proves the verification is not blind: one event
#      of the copy altered must be refused (AUD-E025, AUD-E024);
#   5. with --cef (lab.sh siem-format cef), requires events in CEF in the
#      copy, and alters one of them rather than an OCSF one.
#
# Report (JSON) in packaging/docker/run/siem-report.json. Reused by the M3
# demonstration (lab/demo-m3.sh), which names its own installation in the
# file OSTENA_SIEM_HOOKS.
#
# Exit codes: 0 proved, 1 not proved (or the tampered copy accepted),
# 2 usage.
set -euo pipefail

repo="$(cd "$(dirname "$0")/.." && pwd)"
docker_dir="$repo/packaging/docker"
run="$docker_dir/run"
compose=(docker compose --project-directory "$docker_dir" -f "$docker_dir/compose.yaml")
die() { echo "siem-check: $*" >&2; exit 1; }
usage() { sed -n '6,6p' "$0" | sed 's/^# \{0,1\}//' >&2; exit 2; }

activity=0
tamper=0
cef=0
timeout=150
while [ $# -gt 0 ]; do
  case "$1" in
    --activity) activity=1; shift ;;
    --tamper) tamper=1; shift ;;
    --cef) cef=1; shift ;;
    --timeout) [ $# -ge 2 ] || usage; timeout="$2"; shift 2 ;;
    *) usage ;;
  esac
done

hooks="${OSTENA_SIEM_HOOKS:-}"
[ -n "$hooks" ] || [ -e "$run/siem.enabled" ] || die "laboratoire sans SIEM : OSTENA_LAB_SIEM=1 packaging/docker/lab.sh init"
# The state volume of the core, and the report.
state=/var/lib/ostena
report_file="$run/siem-report.json"
core() { "${compose[@]}" exec -T core ostena "$@"; }
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
chmod 755 "$tmp"
check() { "${compose[@]}" --profile siem run --rm --no-deps -T -v "$tmp:/check:ro" siem-check "$@"; }
collector() { "${compose[@]}" --profile siem ps -q siem | head -n 1; }
# Another installation than the container laboratory (lab/demo-m3.sh): the
# file redefines state, report_file, core, check and collector.
# shellcheck source=/dev/null
[ -z "$hooks" ] || . "$hooks"

if [ "$activity" = 1 ]; then
  echo "== Activité : événements d'audit"
  user="siem-demo-$(date +%s)"
  core core user add --display-name "Démo SIEM" "$user" > /dev/null
  core core user role-grant "$user" audit > /dev/null
  core core user role-revoke "$user" audit > /dev/null
fi

# An export of the chain in the state volume of the core (never
# overwritten: one name per call), and verify-siem on it.
export_chain() {
  local name
  name="siem-check-$(date +%s%N).ostaudit"
  core core audit export --out "$state/$name" > /dev/null
  echo "$state/$name"
}
# What the collector received up to now, frozen as $tmp/received.syslog.
copy_received() {
  local ctr
  ctr="$(collector)"
  [ -n "$ctr" ] || die "conteneur siem introuvable"
  docker cp -q "$ctr:/var/lib/siem/received.syslog" "$tmp/received.syslog" || return 1
  chmod 644 "$tmp/received.syslog"
}
verify() {
  local export="$1" received="$2"; shift 2
  check audit verify-siem --received "/check/$received" --export "$export" \
    --key /var/lib/ceremony/audit.pub \
    --pseudonym-key /etc/ostena/keys/siem-pseudonym.key "$@"
}
# The first number of the key $1 in a JSON report (the top level comes
# first: keys are sorted, "export" after "covered_seq").
field() { { grep -o "\"$1\":[0-9]*" || true; } | head -n 1 | cut -d: -f2; }

echo "== Bout de la chaîne"
first="$(export_chain)"
tip="$(check audit verify "$first" --key /var/lib/ceremony/audit.pub --json | field last_seq || true)"
[ -n "$tip" ] || die "export illisible"
echo "dernier enregistrement : n° $tip ; attente d'une tête qui le couvre chez le collecteur"

received=received.syslog
export=
report=
deadline=$((SECONDS + timeout))
code=1
while :; do
  # The file of the collector exists once it has received something.
  if copy_received; then
    export="$(export_chain)"
    set +e
    report="$(verify "$export" "$received" --json)"
    code=$?
    set -e
  fi
  covered="$(printf '%s' "$report" | field covered_seq)"
  if [ "$code" -eq 0 ] && [ -n "$covered" ] && [ "$covered" -ge "$tip" ]; then
    break
  fi
  if [ "$SECONDS" -ge "$deadline" ]; then
    printf '%s\n' "$report" > "$report_file"
    [ -z "$export" ] || verify "$export" "$received" || true
    die "non prouvé en ${timeout} s (code $code, dernière tête reçue : ${covered:-aucune})"
  fi
  sleep 5
done
printf '%s\n' "$report" > "$report_file"
echo "== Copie du collecteur"
verify "$export" "$received"

if [ "$cef" = 1 ]; then
  # Messages that follow a syslog header: "ostena - audit - CEF:0|".
  events="$({ grep -a -o ' ostena - audit - CEF:0|' "$tmp/received.syslog" || true; } | wc -l)"
  heads="$({ grep -a -o ' ostena - head - CEF:0|' "$tmp/received.syslog" || true; } | wc -l)"
  echo "en CEF : $events événements, $heads têtes"
  [ "$events" -gt 0 ] && [ "$heads" -gt 0 ] || die "aucun événement ou aucune tête en CEF"
  grep -a -o ' ostena - audit - CEF:0|[^<]*' "$tmp/received.syslog" | tail -n 1
fi

if [ "$tamper" = 1 ]; then
  echo "== Copie altérée : un événement modifié doit être refusé"
  cp "$tmp/received.syslog" "$tmp/altered.syslog"
  # Same length (the frame stays valid): the first success becomes a failure.
  if [ "$cef" = 1 ]; then
    sed -i '0,/ outcome=success /s// outcome=failure /' "$tmp/altered.syslog"
  else
    sed -i '0,/"status":"Success"/s//"status":"Failure"/' "$tmp/altered.syslog"
  fi
  ! cmp -s "$tmp/received.syslog" "$tmp/altered.syslog" || die "aucun événement à altérer"
  chmod 644 "$tmp/altered.syslog"
  set +e
  out="$(verify "$export" altered.syslog)"
  bad=$?
  set -e
  printf '%s\n' "$out" | grep -E 'AUD-E02[45]|Résultat' || true
  [ "$bad" -eq 1 ] && printf '%s' "$out" | grep -q AUD-E025 \
    || die "la copie altérée n'a pas été refusée (code $bad)"
  echo "copie altérée refusée (code 1)"
fi
echo "SIEM du laboratoire : copie complète et intègre jusqu'à l'enregistrement n° $covered"
