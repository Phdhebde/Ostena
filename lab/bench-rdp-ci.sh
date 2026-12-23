#!/usr/bin/env bash
# lab/bench-rdp.sh on a GitHub runner, in the lab job (lab.yml, input
# `command`; job rdp of bench.yml). Artifacts expected in $LAB_ARTIFACTS:
# bench-ostena-linux and bench-ostena-windows, the optimised binaries.
# Outputs (samples and table, no secret) in $LAB_OUTPUTS. The browser is the
# Chrome of the runner, which decodes H.264.
set -euo pipefail
repo="$(cd "$(dirname "$0")/.." && pwd)"
: "${LAB_ARTIFACTS:?}" "${LAB_OUTPUTS:?}"

sudo systemctl start postgresql.service
psql --version | grep -q ' 16\.'
sudo -u postgres createuser --createdb --createrole "$USER"
sudo apt-get update -qq
sudo apt-get install -y -qq --no-install-recommends openssh-server > /dev/null
google-chrome --version
(cd "$repo/portal/e2e" && npm ci --ignore-scripts --no-audit --no-fund)

export OSTENA_TEST_DB_SOCKET=/var/run/postgresql OSTENA_TEST_DB_USER="$USER"
OSTENA_BIN="$(find "$LAB_ARTIFACTS/bench-ostena-linux" -type f -name ostena)"
OSTENA_BENCH_WINDOWS="$(find "$LAB_ARTIFACTS/bench-ostena-windows" -type f -name ostena.exe)"
export OSTENA_BIN OSTENA_BENCH_WINDOWS
chmod +x "$OSTENA_BIN"
status=0
(cd "$repo" && cargo xtask bench rdp) || status=$?
cp "$repo"/target/bench/rdp.* "$LAB_OUTPUTS/" 2> /dev/null || true
exit "$status"
