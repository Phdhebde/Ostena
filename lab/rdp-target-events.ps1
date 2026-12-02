$ErrorActionPreference = 'Continue'
foreach ($log in 'Microsoft-Windows-TerminalServices-RemoteConnectionManager/Operational',
                 'Microsoft-Windows-TerminalServices-LocalSessionManager/Operational',
                 'Microsoft-Windows-RemoteDesktopServices-RdpCoreTS/Operational',
                 'Microsoft-Windows-RemoteDesktopServices-RdpCoreTS/Admin') {
    Write-Output "===== $log"
    & wevtutil.exe qe $log /c:60 /rd:true /f:text 2>&1
}
Write-Output "===== System (Remote Desktop, Winlogon, display; last 30 min)"
Get-WinEvent -FilterHashtable @{ LogName = 'System'; StartTime = (Get-Date).AddMinutes(-30) } -ErrorAction SilentlyContinue |
    Where-Object { $_.ProviderName -match 'TermService|TerminalServices|Winlogon|Display|User32|Rdp' } |
    Select-Object -First 40 | ForEach-Object { "{0:o} {1} {2} {3}" -f $_.TimeCreated, $_.ProviderName, $_.Id, ($_.Message -replace '\s+', ' ') }
Write-Output "===== Application (errors; last 30 min)"
Get-WinEvent -FilterHashtable @{ LogName = 'Application'; Level = 1, 2; StartTime = (Get-Date).AddMinutes(-30) } -ErrorAction SilentlyContinue |
    Select-Object -First 30 | ForEach-Object { "{0:o} {1} {2} {3}" -f $_.TimeCreated, $_.ProviderName, $_.Id, ($_.Message -replace '\s+', ' ') }
Write-Output "===== Security (logons; last 30 min)"
Get-WinEvent -FilterHashtable @{ LogName = 'Security'; Id = 4624, 4625, 4634, 4647; StartTime = (Get-Date).AddMinutes(-30) } -ErrorAction SilentlyContinue |
    Select-Object -First 30 | ForEach-Object { "{0:o} {1} {2}" -f $_.TimeCreated, $_.Id, (($_.Message -split "`n" | Select-String 'Logon Type|Account Name|Authentication Package|Failure Reason|Status') -join ' | ') }
exit 0
