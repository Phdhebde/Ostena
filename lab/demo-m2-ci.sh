#!/usr/bin/env bash
# lab/demo-m2.sh on a GitHub runner, in the lab job (lab.yml, input
# `command`): PostgreSQL 16 and OpenSSH of the runner, Playwright and its
# browser (downloaded here, never part of the offline build), then the
# demonstration on the artifact ostena-test-signed. Its outputs (video,
# screenshots, measures, verification report) go to $LAB_OUTPUTS, uploaded
# by lab.yml as the artifact demo-m2.
set -euo pipefail
repo="$(cd "$(dirname "$0")/.." && pwd)"
: "${LAB_ARTIFACTS:?}" "${LAB_OUTPUTS:?}"
sudo systemctl start postgresql.service
psql --version | grep -q ' 16\.'
command -v sshd || test -x /usr/sbin/sshd \
  || (sudo apt-get update && sudo apt-get install -y --no-install-recommends openssh-server)
(
  cd "$repo/portal/e2e"
  npm ci --ignore-scripts --no-audit --no-fund
  # Chromium as a fallback; Google Chrome of the runner is preferred
  # (H.264 by WebCodecs).
  npx --no-install playwright install --with-deps chromium
)
status=0
OSTENA_SIGNED="$LAB_ARTIFACTS/ostena-test-signed" OSTENA_DEMO_OUT="$LAB_OUTPUTS" \
  OSTENA_DEMO_DIR="$RUNNER_TEMP/demo-m2" bash "$repo/lab/demo-m2.sh" || status=$?
# The measures as an annotation of the run: read without the artifact.
if [ -f "$LAB_OUTPUTS/portal-measures.json" ]; then
  echo "::notice title=demo-m2, portail::$(jq -c . "$LAB_OUTPUTS/portal-measures.json")"
fi
for log in rdp-web-ended rdp-session-ended; do
  if [ -s "$LAB_OUTPUTS/$log.jsonl" ]; then
    echo "::notice title=demo-m2, $log::$(grep '^{' "$LAB_OUTPUTS/$log.jsonl" | tail -n 1)"
  fi
done
exit "$status"
