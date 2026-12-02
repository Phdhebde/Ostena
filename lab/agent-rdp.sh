#!/usr/bin/env bash
# RDP sessions of the portal through the real Windows agent, in the lab
# (ADR-0019, ADR-0023, ADR-0025): the test crates/ostena-cli/tests/agent_rdp.rs,
# built on a Windows runner (artifact agent-rdp-test), runs on the gateway
# gw2022 of the isolated zone. It starts its test core on the loopback of
# the gateway and the real agent (`ostena agent run`), which opens the
# sessions towards a member of the domain: a machine distinct from the
# agent, as the scope control requires (it refuses the loopback and the
# addresses of the agent's host, without exception).
#
#   lab/agent-rdp.sh <directory of the agent-rdp-test artifact> [gateway] [target...]
#
# Defaults: gateway gw2022, target srv2022. Run on the lab host
# once the lab is up (lab.yml, input `command`), with LAB_WORK and LAB_JSON
# set. The account is LAB\ostena-admin (domain administrator: Restricted
# Admin and the logoff of its sessions need an administrator of the
# target); its profile is created on each target first, as on a target its
# administrators have already used. The measured lines go to the summary of
# the job.
set -euo pipefail

TESTS=$(cd "${1:?directory of the agent-rdp-test artifact}" && pwd)
GW=${2:-gw2022}
shift 2 2>/dev/null || shift $#
TARGETS=("$@")
[ ${#TARGETS[@]} -gt 0 ] || TARGETS=(srv2022)
here=$(cd "$(dirname "$0")" && pwd)
lab="$here/providers/qemu-ci/lab.sh"
: "${LAB_WORK:?LAB_WORK must name the lab work directory (lab.yml sets it)}"
: "${LAB_JSON:?LAB_JSON must name the lab entry point (lab.yml sets it)}"
files="$LAB_WORK/state/files"
mkdir -p "$files"
ACCOUNT=ostena-admin

exe=$(find "$TESTS" -maxdepth 1 -name 'agent_rdp-*.exe' | head -1)
[ -n "$exe" ] || { echo "no agent_rdp test binary in $TESTS" >&2; exit 1; }
[ -f "$TESTS/ostena.exe" ] || { echo "no ostena.exe in $TESTS" >&2; exit 1; }
# The path the test was built with (CARGO_BIN_EXE_ostena): the agent binary
# goes there on the gateway.
bin_path=$(tr -d '\r\n' <"$TESTS/bin-path.txt")
install -m 0644 "$exe" "$files/agent-rdp-test.exe"
# EXPERIMENT: the release agent of the signed package instead of the
# debug build of the test, when the run downloaded it.
if [ -f "${LAB_ARTIFACTS:-}/ostena-test-signed/ostena.exe" ]; then
  echo "agent: release binary of ostena-test-signed"
  install -m 0644 "$LAB_ARTIFACTS/ostena-test-signed/ostena.exe" "$files/agent-rdp-ostena.exe"
else
  install -m 0644 "$TESTS/ostena.exe" "$files/agent-rdp-ostena.exe"
fi

lab_get() { jq -r "$@" "$LAB_JSON"; }
user=$(lab_get --arg a "$ACCOUNT" '.accounts.domain[] | select(.user | endswith("\\" + $a)) | .user')
password=$(lab_get --arg a "$ACCOUNT" '.accounts.domain[] | select(.user | endswith("\\" + $a)) | .password')
[ -n "$user" ] && [ -n "$password" ] || { echo "account $ACCOUNT missing from lab.json" >&2; exit 1; }
gateway=$(lab_get --arg m "$GW" '.segments[.machines[$m].segment].gateway')
# Kerberos (experiment): the realm of the domain and its KDC.
realm=$(lab_get '.domain.realm')
dc_ip=$(lab_get '.domain.dc_ip')
dc_fqdn=$(lab_get '.machines[.domain.dc].fqdn')

tmp=$(mktemp -d)
chmod 700 "$tmp"
trap 'rm -rf "$tmp"' EXIT

summary() { [ -z "${GITHUB_STEP_SUMMARY:-}" ] || printf '%s\n' "$@" >>"$GITHUB_STEP_SUMMARY"; }
summary "### Agent Windows réel ($GW, zone isolée), sessions RDP du portail" "" \
  "| Cible | Mesure |" "|---|---|"

status=0
for target in "${TARGETS[@]}"; do
  fqdn=$(lab_get --arg m "$target" '.machines[$m].fqdn')
  ip=$(lab_get --arg m "$target" '.machines[$m].ip')
  sha256=$(lab_get --arg m "$target" '.machines[$m].rdp.certificate.sha256')
  os=$(lab_get --arg m "$target" '.machines[$m].os')
  echo "=== $target ($os): profile of $user"
  cat >"$tmp/profile.ps1" <<EOF
\$ErrorActionPreference = 'Stop'
\$sid = (New-Object System.Security.Principal.NTAccount('$user')).Translate([System.Security.Principal.SecurityIdentifier]).Value
function Get-Profile { Get-CimInstance Win32_UserProfile -Filter "SID='\$sid'" | Where-Object { \$_.LocalPath -and (Test-Path -LiteralPath (Join-Path \$_.LocalPath 'NTUSER.DAT')) } }
if (-not (Get-Profile)) {
    # A logon that loads the profile: a task run once as the account.
    \$action = New-ScheduledTaskAction -Execute 'cmd.exe' -Argument '/c exit 0'
    Register-ScheduledTask -TaskName OstenaLabProfile -Action \$action -User '$user' -Password '$password' -RunLevel Highest -Force | Out-Null
    Start-ScheduledTask -TaskName OstenaLabProfile
    for (\$i = 0; \$i -lt 180 -and -not (Get-Profile); \$i++) { Start-Sleep -Seconds 1 }
    Unregister-ScheduledTask -TaskName OstenaLabProfile -Confirm:\$false
}
\$p = Get-Profile
if (-not \$p) { Write-Output 'profile missing after 180 s'; exit 1 }
Write-Output "profile: \$(\$p.LocalPath)"
EOF
  "$lab" exec "$target" "$tmp/profile.ps1"

  echo "=== $target ($os): agent_rdp from $GW"
  cat >"$tmp/run.ps1" <<EOF
\$ErrorActionPreference = 'Stop'
\$ProgressPreference = 'SilentlyContinue'
\$base = 'http://$gateway:8089/files'
\$bin = '$bin_path'
\$dir = Join-Path \$env:TEMP 'ostena-agent-rdp'
New-Item -ItemType Directory -Force (Split-Path -Parent \$bin), \$dir | Out-Null
if (-not (Test-Path -LiteralPath \$bin)) {
    Invoke-WebRequest -UseBasicParsing -Uri "\$base/agent-rdp-ostena.exe" -OutFile \$bin
}
\$test = Join-Path \$dir 'agent-rdp-test.exe'
if (-not (Test-Path -LiteralPath \$test)) {
    Invoke-WebRequest -UseBasicParsing -Uri "\$base/agent-rdp-test.exe" -OutFile \$test
}
Write-Output "agent: Windows \$((Get-CimInstance Win32_OperatingSystem).Caption) \$([Environment]::OSVersion.Version), target $fqdn ($ip)"
\$env:OSTENA_REQUIRE_AGENT_RDP_TARGET = '1'
\$env:OSTENA_AGENT_RDP_TARGET_NAME = '$fqdn'
\$env:OSTENA_AGENT_RDP_TARGET_NETWORK = '$ip/32'
\$env:OSTENA_AGENT_RDP_TARGET_PORT = '3389'
\$env:OSTENA_AGENT_RDP_TARGET_USER = '$user'
\$env:OSTENA_AGENT_RDP_TARGET_PASSWORD = '$password'
\$env:OSTENA_AGENT_RDP_TARGET_SHA256 = '$sha256'
\$env:OSTENA_AGENT_RDP_TARGET_REALM = '$realm'
\$env:OSTENA_AGENT_RDP_TARGET_KDC = '$dc_fqdn:88'
\$env:OSTENA_AGENT_RDP_TARGET_KDC_NETWORK = '$dc_ip/32'
\$env:RUST_BACKTRACE = '1'
# Through cmd: in Windows PowerShell 5.1, native stderr redirected under
# ErrorActionPreference=Stop would become a terminating error.
& cmd.exe /c ('"' + \$test + '" --nocapture --test-threads=1 2>&1')
exit \$LASTEXITCODE
EOF
  code=0
  out=$(LAB_EXEC_TIMEOUT_S=${LAB_EXEC_TIMEOUT_S:-900} "$lab" exec "$GW" "$tmp/run.ps1") || code=$?
  rm -f "$tmp/run.ps1"
  printf '%s\n' "$out"
  # Why the target ended the sessions: its Remote Desktop journals.
  echo "=== $target: Remote Desktop journals"
  "$lab" exec "$target" "$here/rdp-target-events.ps1" || true
  if [ "$code" -eq 0 ]; then
    while IFS= read -r line; do
      summary "| $target ($os) | ${line#| }"
    done < <(printf '%s\n' "$out" | tr -d '\r' | grep '^| ' || true)
    summary "| $target ($os) | deux tests réussis (session enregistrée et reçue complète par le core ; session coupée si le core refuse l'enregistrement) |"
  else
    echo "::error::agent_rdp against $target: exit code $code"
    summary "| $target ($os) | ÉCHEC (code $code) |"
    status=1
  fi
done
exit $status
