#!/usr/bin/env bash
# Creates the profile of an account on an RDP target of the lab, as on a
# target its administrators have already used: the first logon of an
# account builds its profile, which takes longer than the RDP session
# setup allows on a small virtual machine. A scheduled task run once as
# the account loads the profile (lab/providers/qemu-ci/lab.sh exec, as
# SYSTEM). Nothing is left on the target but the profile.
#
#   lab/rdp-profile.sh <machine> <DOMAIN\account> <password>
#
# The password is drawn by the lab for the run: letters and digits only.
set -euo pipefail
vm=${1:?machine}
user=${2:?account}
password=${3:?password}
[[ "$password" =~ ^[A-Za-z0-9]+$ ]] || { echo "rdp-profile: unexpected characters in the password" >&2; exit 1; }
[[ "$user" =~ ^[A-Za-z0-9.-]+\\[A-Za-z0-9._-]+$ ]] || { echo "rdp-profile: account DOMAIN\\name expected" >&2; exit 1; }
here=$(cd "$(dirname "$0")" && pwd)
script=$(mktemp --suffix=.ps1)
trap 'rm -f "$script"' EXIT
cat >"$script" <<PS
\$ErrorActionPreference = 'Stop'
\$sid = (New-Object System.Security.Principal.NTAccount('$user')).Translate([System.Security.Principal.SecurityIdentifier]).Value
function Get-Profile { Get-CimInstance Win32_UserProfile -Filter "SID='\$sid'" | Where-Object { \$_.LocalPath -and (Test-Path -LiteralPath (Join-Path \$_.LocalPath 'NTUSER.DAT')) } }
if (-not (Get-Profile)) {
    \$action = New-ScheduledTaskAction -Execute 'cmd.exe' -Argument '/c exit 0'
    Register-ScheduledTask -TaskName OstenaLabProfile -Action \$action -User '$user' -Password '$password' -RunLevel Highest -Force | Out-Null
    Start-ScheduledTask -TaskName OstenaLabProfile
    for (\$i = 0; \$i -lt 180 -and -not (Get-Profile); \$i++) { Start-Sleep -Seconds 1 }
    Unregister-ScheduledTask -TaskName OstenaLabProfile -Confirm:\$false
}
\$p = Get-Profile
if (-not \$p) { Write-Output "$vm : profile of $user missing after 180 s"; exit 1 }
Write-Output "$vm : profile of $user in \$(\$p.LocalPath)"
PS
"$here/providers/qemu-ci/lab.sh" exec "$vm" "$script"
