# The window of the Windows agent (ADR-0061), as a person uses it: the MSI
# opened by hand, the window it opens at the end, a double-click on the
# invitation, « Relier la machine », then the state of the agent, a stopped
# service started again, and the silent installation with INVITATIONFILE. As
# an administrator with a desktop (the CI runners), against a test core.
#
#   tests/packaging/windows-gui.ps1 -Msi ostena-agent-0.0.0-x64.msi `
#       -CoreAddress 127.0.0.1:4433 -IdentityDir dir -Captures dir
#
# The test core enrols nobody: the identity it issued is put in place first,
# as in windows-msi.ps1, and the token of the invitation is never used. The
# enrolment itself is held by the tests of ostena-cli and of the portal.
#
# The buttons are pressed and the texts read through their controls, as a
# screen reader does.
param(
    [Parameter(Mandatory)] [string] $Msi,
    [Parameter(Mandatory)] [string] $CoreAddress,
    # root.pem, agent.crt and agent.key of the test core.
    [Parameter(Mandatory)] [string] $IdentityDir,
    [Parameter(Mandatory)] [string] $Captures,
    [string] $Group = '2f6c9a4e-1b2c-4d5e-8f90-a1b2c3d4e5f6'
)

$ErrorActionPreference = 'Stop'
try { [Console]::OutputEncoding = [Text.Encoding]::UTF8 } catch { }
$Service = 'OstenaAgent'
$Data = Join-Path $env:ProgramData 'Ostena'
$Dir = Join-Path $env:ProgramFiles 'Ostena'
$Shortcut = Join-Path $env:ProgramData 'Microsoft\Windows\Start Menu\Programs\Ostena - Passerelle.lnk'
$MsiLog = Join-Path $env:TEMP 'ostena-gui-msi.log'
$Msi = (Resolve-Path $Msi).Path
New-Item -ItemType Directory -Force $Captures | Out-Null
$Captures = (Resolve-Path $Captures).Path
# The numbers of the buttons (crates/ostena-agent-gui/src/assistant.rs, from
# 1000 in ostena-platform).
$Join = 1002; $Close = 1003; $Start = 1005

Add-Type -AssemblyName System.Drawing
Add-Type -TypeDefinition @'
using System;
using System.Collections.Generic;
using System.Runtime.InteropServices;
using System.Text;
public static class Win {
    delegate bool Each(IntPtr window, IntPtr data);
    [StructLayout(LayoutKind.Sequential)] public struct Rect { public int L, T, R, B; }
    [DllImport("user32.dll", CharSet = CharSet.Unicode)] public static extern IntPtr FindWindowW(string cls, string title);
    [DllImport("user32.dll")] static extern bool EnumChildWindows(IntPtr parent, Each each, IntPtr data);
    [DllImport("user32.dll", CharSet = CharSet.Unicode)] static extern IntPtr SendMessageTimeoutW(IntPtr w, uint m, IntPtr a, StringBuilder b, uint flags, uint ms, out IntPtr result);
    [DllImport("user32.dll")] public static extern bool PostMessageW(IntPtr w, uint m, IntPtr a, IntPtr b);
    [DllImport("user32.dll")] public static extern IntPtr GetDlgItem(IntPtr w, int id);
    [DllImport("user32.dll")] public static extern bool GetWindowRect(IntPtr w, out Rect r);
    [DllImport("user32.dll")] public static extern bool PrintWindow(IntPtr w, IntPtr dc, uint flags);
    [DllImport("user32.dll")] public static extern bool SetProcessDPIAware();
    public static string Text(IntPtr parent) {
        var all = new List<string>();
        EnumChildWindows(parent, (w, d) => {
            var text = new StringBuilder(4096);
            IntPtr n;
            SendMessageTimeoutW(w, 0x000D, (IntPtr)text.Capacity, text, 2, 2000, out n); // WM_GETTEXT
            if (text.Length > 0) all.Add(text.ToString());
            return true;
        }, IntPtr.Zero);
        return string.Join("\n", all);
    }
}
'@
[Win]::SetProcessDPIAware() | Out-Null

function Get-Window { return [Win]::FindWindowW('OstenaWindow', $null) }

function Save-Capture([string] $Name) {
    $w = Get-Window
    if ($w -eq [IntPtr]::Zero) { return }
    $r = New-Object Win+Rect
    [Win]::GetWindowRect($w, [ref] $r) | Out-Null
    $bitmap = New-Object Drawing.Bitmap ($r.R - $r.L), ($r.B - $r.T)
    $graphics = [Drawing.Graphics]::FromImage($bitmap)
    $dc = $graphics.GetHdc()
    [Win]::PrintWindow($w, $dc, 2) | Out-Null # PW_RENDERFULLCONTENT
    $graphics.ReleaseHdc($dc)
    $bitmap.Save((Join-Path $Captures "$Name.png"), [Drawing.Imaging.ImageFormat]::Png)
    $graphics.Dispose(); $bitmap.Dispose()
}

function Fail([string] $Message) {
    Write-Host "::error::$Message"
    $w = Get-Window
    if ($w -ne [IntPtr]::Zero) { Write-Host "--- the window"; Write-Host ([Win]::Text($w)); Save-Capture 'echec' }
    foreach ($f in (Join-Path $Data 'setup.log'), (Join-Path $Data 'state\agent.log')) {
        if (Test-Path $f) { Write-Host "--- $f"; Get-Content $f -Tail 40 }
    }
    if (Test-Path $MsiLog) {
        Write-Host "--- $MsiLog"
        Select-String -Path $MsiLog -Pattern 'Return value 3|error|Ostena(ByHand|Window|Open)|OSTENA_WINDOW|INSTALLDIR|ostena-agent-gui' | Select-Object -Last 60 | ForEach-Object { $_.Line }
    }
    Get-Process | Where-Object { $_.ProcessName -match 'ostena|msiexec|explorer|consent' } | Format-Table Id, SessionId, ProcessName
    if (Test-Path $MsiLog) {
        Write-Host '--- around the action that opens the window'
        Select-String -Path $MsiLog -Pattern 'Doing action: OstenaOpenWindow' -Context 5, 12 | Out-String -Width 400 | Write-Host
    }
    # A window that never opened: why Windows does not start the program.
    $exe = Join-Path $Dir 'ostena-agent-gui.exe'
    if ($w -eq [IntPtr]::Zero -and (Test-Path $exe)) {
        Write-Host "--- $exe started directly"
        Get-Item $exe | Format-List FullName, Length | Out-String | Write-Host
        try {
            $info = New-Object Diagnostics.ProcessStartInfo $exe
            $info.UseShellExecute = $false
            $p = [Diagnostics.Process]::Start($info)
            if ($p.WaitForExit(5000)) { Write-Host ('it ended at once: 0x{0:X8}' -f $p.ExitCode) }
            else { Write-Host 'it runs'; Save-Capture 'echec'; $p.Kill() }
        } catch { Write-Host $_.Exception.ToString() }
        # The same package outside the job object of the runner.
        Invoke-Msiexec @('/x', "`"$Msi`"", '/qn', '/norestart') | Out-Null
        $log = Join-Path $env:TEMP 'ostena-gui-task.log'
        $action = New-ScheduledTaskAction -Execute msiexec.exe -Argument "/i `"$Msi`" /l*v `"$log`""
        $principal = New-ScheduledTaskPrincipal -UserId "$env:USERDOMAIN\$env:USERNAME" -LogonType Interactive -RunLevel Highest
        Register-ScheduledTask -TaskName OstenaTry -Action $action -Principal $principal -Force | Out-Null
        Start-ScheduledTask -TaskName OstenaTry
        Start-Sleep -Seconds 40
        Get-ScheduledTaskInfo -TaskName OstenaTry | Format-List LastTaskResult | Out-String | Write-Host
        if (Test-Path $log) { Select-String -Path $log -Pattern 'Action ended.*OstenaOpenWindow' | ForEach-Object { Write-Host "task: $($_.Line)" } }
        Write-Host "task: window $(Get-Window)"
        Save-Capture 'tache'
        Get-WinEvent -FilterHashtable @{ LogName = 'Application'; StartTime = (Get-Date).AddMinutes(-10); Level = 1, 2 } -ErrorAction SilentlyContinue |
            Select-Object -First 10 | Format-List ProviderName, Id, Message | Out-String -Width 400 | Write-Host
    }
    exit 1
}

# Waits for a window that says $Text, and gives it.
function Wait-Window([string] $Text, [int] $Seconds, [string] $Capture) {
    $end = (Get-Date).AddSeconds($Seconds)
    while ((Get-Date) -lt $end) {
        $w = Get-Window
        if ($w -ne [IntPtr]::Zero -and [Win]::Text($w).Contains($Text)) {
            Start-Sleep -Milliseconds 500 # painted
            Save-Capture $Capture
            Write-Host "the window says « $Text »"
            return $w
        }
        Start-Sleep -Milliseconds 300
    }
    Fail "no window says « $Text »"
}

function Push-Button([IntPtr] $Window, [int] $Id) {
    $b = [Win]::GetDlgItem($Window, $Id)
    if ($b -eq [IntPtr]::Zero) { Fail "no button $Id" }
    [Win]::PostMessageW($b, 0x00F5, [IntPtr]::Zero, [IntPtr]::Zero) | Out-Null # BM_CLICK
}

function Close-Window([IntPtr] $Window) {
    Push-Button $Window $Close
    for ($i = 0; $i -lt 50; $i++) {
        if (-not (Get-Process ostena-agent-gui -ErrorAction SilentlyContinue)) { return }
        Start-Sleep -Milliseconds 200
    }
    Fail 'the window did not close'
}

function Invoke-Msiexec([string[]] $Arguments) {
    $p = Start-Process -FilePath msiexec.exe -ArgumentList $Arguments -PassThru
    $null = $p.Handle
    if (-not $p.WaitForExit(180000)) {
        $p.Kill()
        Fail "msiexec $($Arguments[0]) did not finish in 3 minutes"
    }
    return $p.ExitCode
}

# A machine that knows nothing of Ostena, but for the identity.
function Reset-Machine {
    if (Test-Path $Data) { Remove-Item -Recurse -Force $Data }
    New-Item -ItemType Directory -Force (Join-Path $Data 'state') | Out-Null
    Copy-Item (Join-Path $IdentityDir 'agent.crt'), (Join-Path $IdentityDir 'agent.key') (Join-Path $Data 'state')
}

function Remove-Package {
    $code = Invoke-Msiexec @('/x', "`"$Msi`"", '/qn', '/norestart', '/l*v', "`"$MsiLog`"")
    if ($code -ne 0) { Fail "msiexec /x: exit $code" }
    foreach ($path in (Join-Path $Dir 'ostena-agent-gui.exe'), $Shortcut, 'HKLM:\Software\Classes\.ostena', 'HKLM:\Software\Classes\Ostena.Invitation') {
        if (Test-Path $path) { Fail "$path left behind" }
    }
}

function Wait-Linked {
    for ($i = 0; $i -lt 30; $i++) {
        $status = & (Join-Path $Dir 'ostena.exe') agent status --json | Out-String | ConvertFrom-Json
        if ($status.enrolled -and $status.agent.core_link.state -eq 'connected') { return }
        Start-Sleep -Seconds 1
    }
    Fail 'the agent did not connect to the core'
}

# The invitation, as the portal writes it, with a token of the right shape.
$work = Join-Path $env:TEMP 'ostena invitation' # a space, as people have
New-Item -ItemType Directory -Force $work | Out-Null
$file = Join-Path $work 'site-de-lyon.ostena'
$invitation = [ordered]@{
    ostena_invitation = 1
    gateway = 'Site de Lyon'
    core_address = $CoreAddress
    enrollment_address = $CoreAddress
    gateway_group = $Group
    serve = @('rdp', 'vnc')
    reach = @('10.0.0.0/8')
    own_host = $true
    root_certificate = [IO.File]::ReadAllText((Join-Path $IdentityDir 'root.pem'))
    token = 'ostena-enroll-v1.' + ('A' * 22) + '.' + ('A' * 43)
    expires_at = [DateTimeOffset]::UtcNow.AddMinutes(30).ToUnixTimeSeconds()
}
[IO.File]::WriteAllText($file, ($invitation | ConvertTo-Json))

Write-Host '=== the package opened by hand'
Reset-Machine
$code = Invoke-Msiexec @('/i', "`"$Msi`"", '/l*v', "`"$MsiLog`"")
if ($code -ne 0) { Fail "msiexec /i: exit $code" }
$w = Wait-Window 'Relier cette machine à Ostena' 60 '1-accueil'
if (Get-Service $Service -ErrorAction SilentlyContinue) { Fail 'a service without configuration was registered' }
if (Test-Path (Join-Path $Data 'ostena.toml')) { Fail 'a configuration was written without an invitation' }
if (-not (Test-Path $Shortcut)) { Fail 'no shortcut in the Start menu' }
$gui = Get-AuthenticodeSignature (Join-Path $Dir 'ostena-agent-gui.exe')
if ($gui.Status -ne 'Valid') { Fail "ostena-agent-gui.exe signature: $($gui.Status) $($gui.StatusMessage)" }
Close-Window $w

Write-Host '=== a double-click on the invitation'
Invoke-Item $file
$w = Wait-Window 'Site de Lyon' 30 '2-invitation'
$said = [Win]::Text($w)
if (-not $said.Contains($CoreAddress) -or $said.Contains('ostena-enroll')) { Fail 'the page of the invitation is wrong' }
Push-Button $w $Join
$w = Wait-Window "C'est fait" 90 '3-reliee'
Wait-Linked
if ((Get-Content -Raw (Join-Path $Data 'ostena.toml')) -notmatch 'own_host = true') { Fail 'own_host was not written' }
$memory = [math]::Round((Get-Process ostena-agent-gui).PrivateMemorySize64 / 1MB, 1)
Write-Host "memory of the window, only while it is open: $memory MiB"
Close-Window $w
if ((Get-Service $Service).Status -ne 'Running') { Fail 'the service does not outlive the window' }

Write-Host '=== the state, from the Start menu; a stopped service started again'
Stop-Service $Service
Invoke-Item $Shortcut
$w = Wait-Window 'La passerelle est arrêtée' 30 '4-arretee'
Push-Button $w $Start
$w = Wait-Window 'Tout va bien' 60 '5-etat'

Write-Host '=== the package installed again while the window is open'
# As an update from the portal does. 3010: done, the old file goes at the
# next restart of the machine.
$code = Invoke-Msiexec @('/i', "`"$Msi`"", 'REINSTALL=ALL', 'REINSTALLMODE=amus', '/qn', '/norestart', '/l*v', "`"$MsiLog`"")
Write-Host "exit $code"
if ($code -notin 0, 3010) { Fail "msiexec with the window open: exit $code" }
if (-not (Test-Path (Join-Path $Dir 'ostena-agent-gui.exe'))) { Fail 'the window is gone from the disk' }
Wait-Linked
Close-Window (Wait-Window 'Tout va bien' 60 '6-reinstallee')
Remove-Package

Write-Host '=== silent installation with the invitation: no window'
Reset-Machine
$code = Invoke-Msiexec @('/i', "`"$Msi`"", '/qn', '/norestart', '/l*v', "`"$MsiLog`"", "INVITATIONFILE=`"$file`"")
if ($code -ne 0) { Fail "msiexec /i INVITATIONFILE: exit $code" }
Wait-Linked
Start-Sleep -Seconds 3
if (Get-Process ostena-agent-gui -ErrorAction SilentlyContinue) { Fail 'a silent installation opened the window' }
Remove-Package
Remove-Item -Recurse -Force $work
Write-Host 'OK'
exit 0
