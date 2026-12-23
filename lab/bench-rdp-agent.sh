# shellcheck shell=bash
# The Windows agent and the RDP target of lab/bench-rdp.sh, sourced by
# tests/bench/portal-setup.sh: uses the variables and functions of
# tests/portal/e2e.sh, fills bench_env and load_rdp.
#
# Development mode, for what production refuses and the scripted target
# needs: NTLM (no domain account on the target) even with a delegated
# password, that password in clear in its file, and no logoff through SMB.
# shellcheck disable=SC2154

lab="$repo/lab/providers/qemu-ci/lab.sh"
on_gateway() { LAB_EXEC_TIMEOUT_S="${2:-300}" "$lab" exec gw2022 "$1"; }
files="$LAB_WORK/state/files"
mkdir -p "$files"
rdp_port=8445

"$OSTENA_BENCH_RDP_TARGET" "$core_host:$rdp_port" > "$work/rdp-target.log" 2>&1 &
bench_pids+=($!)
for _ in $(seq 1 50); do grep -q listening "$work/rdp-target.log" && break; sleep 0.1; done
rdp_sha256="$(sed -n 's/^listening .* sha256=\([0-9a-f]*\) .*/\1/p' "$work/rdp-target.log")"
rdp_user="$(sed -n 's/^listening .* user=\([^ ]*\) .*/\1/p' "$work/rdp-target.log")"
rdp_password="$(sed -n 's/^listening .* password=//p' "$work/rdp-target.log")"
[ -n "$rdp_sha256" ] || die "la cible RDP des bancs n'a pas démarré : $(cat "$work/rdp-target.log")"

win_group="$(cat /proc/sys/kernel/random/uuid)"
core group add e2e-win --id "$win_group" > /dev/null
core agent token --group "$win_group" --out - > "$files/bench-token.txt"
install -m 0644 "$OSTENA_BENCH_WINDOWS" "$files/bench-ostena.exe"
install -m 0644 "$work/root.pem" "$files/bench-root.pem"
control="http://$core_host:$(jq -r '.host.control_port' "$LAB_JSON")/files"
cat > "$work/agent.ps1" <<EOF
\$ErrorActionPreference = 'Stop'
\$ProgressPreference = 'SilentlyContinue'
\$dir = 'C:\\ostena-bench'
New-Item -ItemType Directory -Force \$dir, "\$dir\\accounts" | Out-Null
Invoke-WebRequest -UseBasicParsing -Uri '$control/bench-ostena.exe' -OutFile "\$dir\\ostena.exe"
Invoke-WebRequest -UseBasicParsing -Uri '$control/bench-root.pem' -OutFile "\$dir\\root.pem"
Invoke-WebRequest -UseBasicParsing -Uri '$control/bench-token.txt' -OutFile "\$dir\\token.txt"
[IO.File]::WriteAllText("\$dir\\ostena.toml", @'
mode = "development"

[agent]
gateway_group = "$win_group"
core_address = "$core_host:$tunnel_port"
enrollment_address = "$core_host:$((tunnel_port + 1))"
tls_certificate = 'C:\\ostena-bench\\agent.crt'
tls_private_key = 'C:\\ostena-bench\\agent.key'
tls_core_ca = 'C:\\ostena-bench\\root.pem'
replay_journal = 'C:\\ostena-bench\\replay.journal'
control_endpoint = '\\\\.\\pipe\\ostena-bench'

[[agent.scope.allow]]
networks = ["$core_host/32"]
ports = ["$rdp_port"]

[agent.rdp]
accounts_dir = 'C:\\ostena-bench\\accounts'
secret_storage = "plain"

[rdp]
ntlm_fallback = true
password_delegation = true
disconnected_sessions = "keep"
'@)
\$ErrorActionPreference = 'Continue'
Write-Output "Windows \$([Environment]::OSVersion.Version), \$((Get-CimInstance Win32_Processor).NumberOfLogicalProcessors) vCPU"
& cmd.exe /c "\$dir\\ostena.exe agent enroll --timeout 60 --config \$dir\\ostena.toml --token-file \$dir\\token.txt 2>&1"
if (\$LASTEXITCODE -ne 0) { exit \$LASTEXITCODE }
Remove-Item "\$dir\\token.txt" -Force -ErrorAction SilentlyContinue
'$rdp_password' | & "\$dir\\ostena.exe" agent rdp-secret set --account '$rdp_user' --stdin --config "\$dir\\ostena.toml"
if (\$LASTEXITCODE -ne 0) { exit \$LASTEXITCODE }
# Out of this script, which the control channel waits for.
\$action = New-ScheduledTaskAction -Execute 'cmd.exe' -Argument "/c \$dir\\ostena.exe agent run --config \$dir\\ostena.toml > \$dir\\agent.log 2>&1"
# A scheduled task runs below the normal priority by default (7).
\$settings = New-ScheduledTaskSettingsSet -Priority 4 -ExecutionTimeLimit (New-TimeSpan -Hours 4)
Register-ScheduledTask -TaskName 'ostena-bench' -User 'SYSTEM' -Action \$action -Settings \$settings -Force | Out-Null
Start-ScheduledTask -TaskName 'ostena-bench'
for (\$i = 0; \$i -lt 60; \$i++) {
  if ((Get-Content "\$dir\\agent.log" -Raw -ErrorAction SilentlyContinue) -match 'agent.core_connected') { exit 0 }
  Start-Sleep -Seconds 1
}
Get-Content "\$dir\\agent.log" -Tail 30
exit 1
EOF
wait_log enroll.listener_opened
on_gateway "$work/agent.ps1" 600 || die "l'agent Windows n'a pas rejoint le core"
rm -f "$files/bench-token.txt" "$work/agent.ps1"

cat > "$work/usage.ps1" <<'EOF'
$p = Get-Process -Name ostena | Sort-Object WorkingSet64 -Descending | Select-Object -First 1
$cpu = [long]$p.TotalProcessorTime.TotalMilliseconds
$now = [DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds()
Write-Output "$cpu $([long]($p.WorkingSet64 / 1024)) $now"
EOF
cat > "$work/usage.sh" <<EOF
exec "$lab" exec gw2022 "$work/usage.ps1"
EOF
cat > "$work/agent-log.ps1" <<'EOF'
Get-Content 'C:\ostena-bench\agent.log' -Tail 40 -Encoding UTF8
EOF
bench_logs() {
  printf '\n--- fin du journal agent Windows ---\n'
  on_gateway "$work/agent-log.ps1" 60
  printf '\n--- cible RDP ---\n'
  # Not its first line, which holds the password of the scripted account.
  tail -n +2 "$work/rdp-target.log" | tail -n 30
}

printf '[[allow]]\nnetworks = ["%s/32"]\nports = ["%s"]\n' "$core_host" "$rdp_port" > "$work/policy-win.toml"
core group policy e2e-win "$work/policy-win.toml" > /dev/null
rdp_resource() {
  core resource add "$1" --host "$core_host" --group e2e-win --rdp-port "$rdp_port" \
    --rdp-name target.example.test --rdp-mode delegation --rdp-certificate-sha256 "$rdp_sha256" > /dev/null
  core account add --resource "$1" "$rdp_user" > /dev/null
}
rdp_rule() {
  core rule create --user "$1" --account "$rdp_user@$2" --protocol rdp --days 1 \
    --max-session-mins 120 > /dev/null
}
rdp_resource bench-rdp
rdp_rule e2e-chromium-14 bench-rdp
for i in 1 2 3 4; do
  rdp_resource "load-rdp-$i"
  load_rdp+=("load-rdp-$i")
done
bench_env+=(OSTENA_E2E_BENCH_RDP=bench-rdp OSTENA_E2E_BENCH_AGENT_USAGE="$work/usage.sh")
