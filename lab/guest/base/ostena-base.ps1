# Last step of a lab base image build (ADR-0025), run once at the first
# logon of the unattended installation (autounattend.xml).
#   1. installs boot.ps1 and the OstenaProvision startup task, which will run
#      the provisioning script of each machine created from this image;
#   2. generalizes the system with sysprep (new SID, name and password for
#      each machine) and powers it off: the provider then compresses the disk
#      into the base image.
param([Parameter(Mandatory = $true)][string]$Media)

$ErrorActionPreference = 'Stop'
# The root of the configuration medium (D:\), without quotes: a quoted
# "D:\" on a command line ends with an escaped quote.
$Media = $Media.Trim('"')
if ($Media -match '^[A-Za-z]:$') { $Media += '\' }
$root = 'C:\Ostena'
New-Item -ItemType Directory -Force -Path $root | Out-Null
$log = Join-Path $root 'base.log'
function Write-Log([string]$Message) {
    $line = '{0} {1}' -f (Get-Date).ToUniversalTime().ToString('o'), $Message
    Add-Content -Path $log -Value $line
    Write-Host $line
    # The build machine has no network: its first serial port, a file on
    # the host, is how the provider follows (and fails) the build.
    try {
        $port = New-Object System.IO.Ports.SerialPort 'COM1', 115200
        $port.Open(); $port.WriteLine($line); $port.Close()
    } catch { }
}

try {
    Write-Log "base: $([Environment]::OSVersion.VersionString)"

    # Quiet, predictable guests: high performance plan, no hibernation file.
    powercfg.exe /setactive 8c5e7fda-e8bf-4a96-9a85-a6e23a8c635c | Out-Null
    powercfg.exe /hibernate off | Out-Null

    # No automatic update attempt: the lab has no Internet access.
    $wu = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU'
    New-Item -Path $wu -Force | Out-Null
    Set-ItemProperty -Path $wu -Name NoAutoUpdate -Value 1 -Type DWord

    # Update packages listed in lab/images.json (SHA-256 checked on the
    # host; DISM checks the Microsoft signatures), one per boot: a package
    # installed asks for a restart, after which this script runs again
    # from the OstenaBase startup task, as SYSTEM, until none is left.
    $resume = 'OstenaBase'
    $updates = @(Get-ChildItem -Path (Join-Path $Media 'updates') -Filter '*.msu' -ErrorAction SilentlyContinue |
        Sort-Object { [int]($_.Name -split '-')[0] })
    foreach ($u in $updates) {
        $kb = ([regex]::Match($u.Name, 'kb\d+', 'IgnoreCase')).Value.ToUpperInvariant()
        if (Get-HotFix -Id $kb -ErrorAction SilentlyContinue) { Write-Log "base: $kb installed"; continue }
        # Staged and restarted: a servicing stack update is no longer listed
        # once the cumulative update has replaced it; the last one listed is
        # checked below.
        $marker = Join-Path $root "update-$kb.staged"
        if (Test-Path -LiteralPath $marker) { Write-Log "base: $kb staged before the restart"; continue }
        Set-Content -LiteralPath $marker -Value $kb
        Write-Log "base: installing $kb ($([math]::Round($u.Length / 1MB)) MiB)"
        # DISM of 14393 does not take an .msu (exit code 50): its update
        # cabinet is expanded first (the other cabinet is WSUS metadata).
        $expanded = Join-Path $root "update-$kb"
        New-Item -ItemType Directory -Force -Path $expanded | Out-Null
        & expand.exe -F:* $u.FullName $expanded | Out-Null
        if ($LASTEXITCODE -ne 0) { throw "expand $kb : exit code $LASTEXITCODE" }
        $cab = Get-ChildItem -Path $expanded -Filter '*.cab' | Where-Object Name -match $kb | Select-Object -First 1
        if (-not $cab) { throw "$kb : no update cabinet in $($u.Name)" }
        & dism.exe /English /Online /Add-Package "/PackagePath:$($cab.FullName)" /Quiet /NoRestart | Out-Null
        $code = $LASTEXITCODE
        Remove-Item -LiteralPath $expanded -Recurse -Force -ErrorAction SilentlyContinue
        if ($code -ne 0 -and $code -ne 3010) { throw "DISM $kb : exit code $code" }
        $action = New-ScheduledTaskAction -Execute 'powershell.exe' `
            -Argument "-NoProfile -ExecutionPolicy Bypass -File $(Join-Path $Media 'ostena-base.ps1') -Media $Media"
        $principal = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
        $settings = New-ScheduledTaskSettingsSet -ExecutionTimeLimit ([TimeSpan]::Zero)
        Register-ScheduledTask -TaskName $resume -Action $action -Trigger (New-ScheduledTaskTrigger -AtStartup) `
            -Settings $settings -Principal $principal -Force | Out-Null
        Write-Log "base: $kb staged (DISM $code), restarting"
        Restart-Computer -Force
        exit 0
    }
    # Servicing may ask for one more restart to finish (sysprep refuses to
    # run while one is pending); at most two.
    $pending = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending'
    $count = Join-Path $root 'update-restarts.staged'
    if ($updates -and (Test-Path $pending) -and @(Get-Content -LiteralPath $count -ErrorAction SilentlyContinue).Count -lt 2) {
        Add-Content -LiteralPath $count -Value 'restart'
        Write-Log 'base: servicing restart pending, restarting'
        Restart-Computer -Force
        exit 0
    }
    if ($updates) {
        $last = ([regex]::Match($updates[-1].Name, 'kb\d+', 'IgnoreCase')).Value.ToUpperInvariant()
        if (-not (Get-HotFix -Id $last -ErrorAction SilentlyContinue)) { throw "$last not installed after the restart" }
    }
    Unregister-ScheduledTask -TaskName $resume -Confirm:$false -ErrorAction SilentlyContinue
    Remove-Item -Path (Join-Path $root 'update-*.staged') -Force -ErrorAction SilentlyContinue
    $cv = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
    Write-Log "base: build $($cv.CurrentBuildNumber).$($cv.UBR)"

    Copy-Item -Path (Join-Path $Media 'boot.ps1') -Destination (Join-Path $root 'boot.ps1') -Force

    # Startup task, as SYSTEM, without time limit: boot.ps1 waits for the end
    # of the out-of-box experience, then runs the machine's provision.ps1.
    $action = New-ScheduledTaskAction -Execute 'powershell.exe' `
        -Argument "-NoProfile -ExecutionPolicy Bypass -File $root\boot.ps1"
    $trigger = New-ScheduledTaskTrigger -AtStartup
    $settings = New-ScheduledTaskSettingsSet -ExecutionTimeLimit ([TimeSpan]::Zero) `
        -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable
    $principal = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
    Register-ScheduledTask -TaskName 'OstenaProvision' -Action $action -Trigger $trigger `
        -Settings $settings -Principal $principal -Force | Out-Null
    Write-Log 'base: OstenaProvision task registered'

    # Forget the build-time logon: no stored password left in the image.
    $winlogon = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'
    Set-ItemProperty -Path $winlogon -Name AutoAdminLogon -Value '0'
    Remove-ItemProperty -Path $winlogon -Name DefaultPassword -ErrorAction SilentlyContinue

    # Only the sysprep answer file may drive the next out-of-box experience:
    # remove the copies of the installation answer file Setup keeps.
    $sysprepAnswer = 'C:\Windows\System32\Sysprep\ostena-unattend.xml'
    Copy-Item -Path (Join-Path $Media 'sysprep-unattend.xml') -Destination $sysprepAnswer -Force
    foreach ($f in @('C:\Windows\Panther\unattend.xml', 'C:\Windows\Panther\Unattend\unattend.xml',
            'C:\Windows\Panther\autounattend.xml')) {
        Remove-Item -Path $f -Force -ErrorAction SilentlyContinue
    }

    # Freed blocks reach the host (discard=unmap): smaller base image.
    try { Optimize-Volume -DriveLetter C -ReTrim -ErrorAction Stop } catch { Write-Log "base: retrim skipped: $_" }

    Write-Log 'base: running sysprep /generalize /oobe /shutdown'
    & "$env:SystemRoot\System32\Sysprep\sysprep.exe" /generalize /oobe /shutdown /quiet "/unattend:$sysprepAnswer"
} catch {
    Write-Log "base: FAILED: $_"
    throw
}
