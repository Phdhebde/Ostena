# Smoke check of an RDP target of the lab (lab.sh smoke): what the agent
# requires of a target (ADR-0019, ADR-0026), set by provision.ps1.
$ErrorActionPreference = 'Stop'
$ts = 'HKLM:\System\CurrentControlSet\Control\Terminal Server'
$bad = 0
function Expect([string]$What, $Got, $Want) {
    $ok = "$Got" -eq "$Want"
    if (-not $ok) { $script:bad++ }
    Write-Output ("{0} = {1} (expected {2}) {3}" -f $What, $Got, $Want, $(if ($ok) { 'ok' } else { 'WRONG' }))
}
Expect 'SMB signing required' (Get-SmbServerConfiguration).RequireSecuritySignature 'True'
Expect 'NLA' (Get-ItemProperty "$ts\WinStations\RDP-Tcp").UserAuthentication 1
Expect 'TLS security layer' (Get-ItemProperty "$ts\WinStations\RDP-Tcp").SecurityLayer 2
Expect 'Restricted Admin allowed' (Get-ItemProperty 'HKLM:\System\CurrentControlSet\Control\Lsa').DisableRestrictedAdmin 0
Expect 'remote session management' (Get-ItemProperty $ts).AllowRemoteRPC 1
exit $bad
