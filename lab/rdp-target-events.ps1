$ErrorActionPreference = 'Continue'
# The Remote Desktop journals of the target, with the data of each event
# (the messages are not rendered on Server Core).
foreach ($log in 'Microsoft-Windows-TerminalServices-RemoteConnectionManager/Operational',
                 'Microsoft-Windows-TerminalServices-LocalSessionManager/Operational',
                 'Microsoft-Windows-RemoteDesktopServices-RdpCoreTS/Operational',
                 'Microsoft-Windows-RemoteDesktopServices-RdpCoreTS/Admin') {
    Write-Output "===== $log"
    Get-WinEvent -LogName $log -MaxEvents 80 -ErrorAction SilentlyContinue | Sort-Object TimeCreated |
        ForEach-Object {
            $data = ($_.Properties | ForEach-Object { [string]$_.Value }) -join ' | '
            $msg = if ($_.Message) { ($_.Message -replace '\s+', ' ') } else { '' }
            "{0:o} id={1} {2} :: {3}" -f $_.TimeCreated, $_.Id, $msg, $data
        }
}
Write-Output "===== Security (logons; last 30 min)"
Get-WinEvent -FilterHashtable @{ LogName = 'Security'; Id = 4624, 4625, 4634, 4647; StartTime = (Get-Date).AddMinutes(-30) } -ErrorAction SilentlyContinue |
    Select-Object -First 30 | ForEach-Object { "{0:o} {1} {2}" -f $_.TimeCreated, $_.Id, (($_.Message -split "`n" | Select-String 'Logon Type|Account Name|Authentication Package|Failure Reason|Status') -join ' | ') }
exit 0
