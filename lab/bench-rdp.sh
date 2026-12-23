#!/usr/bin/env bash
# The RDP desktop of the portal, end to end, through the real Windows agent
# (docs/bancs.md): `cargo xtask bench rdp` on the host of the laboratory
# (lab.yml, input `command`; ADR-0025).
#
#   host    core, PostgreSQL, Chromium (page of the portal), load, and the
#           scripted RDP target of the benches (H.264), on the address of
#           the isolated zone
#   gw2022  the agent, `ostena agent run`, on Windows Server 2022 (2 vCPU)
#
# Each key crosses the virtual network of the machine twice each way (core
# to agent, agent to target); all of it counts as added. The members of the
# domain are not used: a Windows desktop answers a key when it wants, up to
# tens of milliseconds, which would measure Windows.
#
# Environment: LAB_JSON, LAB_WORK (lab.yml), OSTENA_BIN (Linux binary with
# the portal), OSTENA_BENCH_WINDOWS (ostena.exe), OSTENA_BENCH_RDP_TARGET
# and OSTENA_E2E_BENCH (given by xtask), and those of tests/portal/e2e.sh.
set -euo pipefail

repo="$(cd "$(dirname "$0")/.." && pwd)"
: "${LAB_JSON:?LAB_JSON (lab.yml)}" "${LAB_WORK:?LAB_WORK (lab.yml)}"
: "${OSTENA_BENCH_WINDOWS:?ostena.exe}" "${OSTENA_BENCH_RDP_TARGET:?cible RDP des bancs (cargo xtask bench rdp)}"
# The zone of the gateway reaches these ports of the host, and no other
# (lab/machines.json): 8443 and 8444 for the core, 8445 for the target.
OSTENA_E2E_CORE_HOST="$(jq -r '.host.addresses.dmz' "$LAB_JSON")"
export OSTENA_E2E_CORE_HOST OSTENA_E2E_TUNNEL_PORT=8443 OSTENA_E2E_BENCH_LAB=1
# H.264 is decoded by WebCodecs: the Chromium of Playwright has no H.264.
export OSTENA_E2E_CHANNEL="${OSTENA_E2E_CHANNEL-chrome}"
bash "$repo/tests/portal/e2e.sh" --config bench.config.ts rdp.spec.ts
