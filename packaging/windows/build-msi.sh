#!/usr/bin/env bash
# Builds the MSI of the gateway agent (ADR-0024) with wixl (msitools), on
# Linux, offline: `apt-get install wixl msitools` (Debian and Ubuntu
# archives) is the only prerequisite. wixl is a build tool: nothing of it is
# linked to or shipped with Ostena.
#
#   packaging/windows/build-msi.sh <ostena.exe> <ostena-agent-gui.exe> <output directory>
#
# The executables should already be signed (Authenticode): the MSI embeds them
# as they are. The MSI itself is signed afterwards, on Windows (CI job msi-sign).
set -euo pipefail

exe=${1:?path to ostena.exe}
gui=${2:?path to ostena-agent-gui.exe}
out=${3:?output directory}
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../.." && pwd)

# MSI versions are numeric: major.minor.patch of the workspace version,
# without any pre-release suffix.
version=$(sed -n '/^\[workspace.package\]/,/^\[/s/^version = "\([0-9]*\.[0-9]*\.[0-9]*\).*"/\1/p' "$root/Cargo.toml")
[[ "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || { echo "workspace version not found" >&2; exit 1; }

# The serial is the time of the commit, as in the .deb: it only grows, and
# an update must exceed it (ADR-0063).
full=$(sed -n '/^\[workspace.package\]/,/^\[/s/^version = "\(.*\)"/\1/p' "$root/Cargo.toml")
SOURCE_DATE_EPOCH=${SOURCE_DATE_EPOCH:-$(git -C "$root" log -1 --format=%ct 2>/dev/null || date +%s)}
release=$(mktemp)
trap 'rm -f "$release"' EXIT
printf 'version: %s\nserial: %s\n' "${full/-/\~}" "$SOURCE_DATE_EPOCH" >"$release"
chmod 0644 "$release"

mkdir -p "$out"
msi="$out/ostena-agent-$version-x64.msi"
rm -f "$msi"
absolute() { echo "$(cd "$(dirname "$1")" && pwd)/$(basename "$1")"; }
wixl --arch x64 \
    -D "Version=$version" \
    -D "Exe=$(absolute "$exe")" \
    -D "Gui=$(absolute "$gui")" \
    -D "License=$root/LICENSE" \
    -D "Release=$release" \
    -o "$msi" "$here/ostena-agent.wxs"

# The tables that make the package what ADR-0024 says it is: the setup and
# removal run as deferred, non-impersonated actions (types 3090 and
# 3122: executable from the installed file, from a property), the old
# version is removed right after InstallInitialize.
if command -v msiinfo >/dev/null; then
    actions=$(msiinfo export "$msi" CustomAction)
    sequence=$(msiinfo export "$msi" InstallExecuteSequence)
    grep -q $'^OstenaSetup\t3090\tOstenaExe\tagent setup ' <<<"$actions" \
        || { echo "OstenaSetup is not a deferred, non-impersonated action" >&2; exit 1; }
    grep -q $'^OstenaUninstall\t3122\tOSTENA_EXE\tagent uninstall --quiet' <<<"$actions" \
        || { echo "OstenaUninstall is not a deferred, non-impersonated action" >&2; exit 1; }
    grep -q $'^OstenaExePath\t\t1001' <<<"$sequence" \
        || { echo "OstenaExePath is not right after CostFinalize" >&2; exit 1; }
    grep -q $'^OstenaUninstall\tREMOVE="ALL"\t3499' <<<"$sequence" \
        || { echo "OstenaUninstall is not right before RemoveFiles" >&2; exit 1; }
    grep -q $'^RemoveExistingProducts\t\t1501' <<<"$sequence" \
        || { echo "RemoveExistingProducts is not right after InstallInitialize" >&2; exit 1; }
    # The window, after the installation and only in the user interface
    # sequence (ADR-0061): from a property, waited for, its result ignored
    # (type 114): Windows Server 2022 refuses an asynchronous one.
    window=$(msiinfo export "$msi" InstallUISequence)
    grep -q $'^OstenaOpenWindow\t114\tOSTENA_WINDOW\t--open' <<<"$actions" \
        || { echo "OstenaOpenWindow is not a waited action whose result is ignored" >&2; exit 1; }
    grep -q $'^ExecuteAction\t.*\t1300' <<<"$window" && grep -q $'^OstenaOpenWindow\t.*\t1301' <<<"$window" \
        || { echo "OstenaOpenWindow is not right after ExecuteAction" >&2; exit 1; }
    ! grep -q '^OstenaOpenWindow' <<<"$sequence" \
        || { echo "a silent installation would open the window" >&2; exit 1; }
fi
echo "$msi"
