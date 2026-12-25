#!/usr/bin/env bash
# Resolves the lock of the offline bundle (ADR-0032): every Debian 12 and
# PostgreSQL (PGDG) package that PostgreSQL 16 needs, its whole dependency
# closure (not only what a given base system lacks: apt then upgrades a
# library from the bundle when a package needs a newer one), with their
# size and SHA-256 as the signed archives give them.
#
#   packaging/bundle/resolve.sh > packaging/bundle/debian12-amd64.lock
# The system of the appliance (ADR-0050), Debian itself included: what APT
# would install on an empty disk, and what builds its boot files.
#
#   SYSTEM=1 packaging/bundle/resolve.sh > packaging/appliance/appliance-debian12-amd64.lock
#
# Connected machine with Docker and gpg; run by a maintainer when the
# bundle must follow a PostgreSQL or Debian security update, then reviewed
# and committed. Building the bundle afterwards (cargo xtask
# offline-bundle) needs only the lock and a mirror, or a filled cache.
set -euo pipefail

IMAGE=${IMAGE:-debian:12}
# Signing key of the PGDG archive (postgresql.org), pinned by fingerprint.
PGDG_KEY_URL=https://www.postgresql.org/media/keys/ACCC4CF8.asc
PGDG_FINGERPRINT=B97B0AFCAA1A47F044F244A07FCC7D46ACCC4CF8
PACKAGES=${PACKAGES:-postgresql-16}
SYSTEM=${SYSTEM:-}
if [ -n "$SYSTEM" ]; then
    # What the package ostena-appliance depends on, besides Ostena itself, and
    # what packaging/appliance/build-debs.sh runs.
    appliance=$(cd "$(dirname "$0")/../appliance" && pwd)
    PACKAGES="postgresql-16 $(sed -n 's/^Depends: //p' "$appliance/debian/control" \
        | tr ',' '\n' | sed 's/^ *//; s/ .*//' | grep -v '^ostena' | tr '\n' ' ') \
linux-image-amd64 $(sed -n 's/^BUILDER=//p' "$appliance/build-debs.sh" | tr ',' ' ')"
fi

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
curl -fsSL --proto =https -o "$work/pgdg.asc" "$PGDG_KEY_URL"
fingerprints=$(gpg --show-keys --with-colons "$work/pgdg.asc" | awk -F: '$1 == "fpr" {print $10}')
grep -qx "$PGDG_FINGERPRINT" <<<"$fingerprints" \
    || { echo "PGDG key: fingerprint $PGDG_FINGERPRINT not found" >&2; exit 1; }

docker pull -q "$IMAGE" >/dev/null
digest=$(docker image inspect --format '{{index .RepoDigests 0}}' "$IMAGE")
snapshot=$(date -u +%Y%m%dT%H%M%SZ)

# The script runs from a file: apt-get would read a script given on its
# standard input.
cat >"$work/inner.sh" <<'IN'
set -euo pipefail
export DEBIAN_FRONTEND=noninteractive
cp /work/pgdg.asc /usr/share/keyrings/pgdg.asc
cat >/etc/apt/sources.list.d/pgdg.sources <<SRC
Types: deb
URIs: https://apt.postgresql.org/pub/repos/apt
Suites: bookworm-pgdg
Components: main
Signed-By: /usr/share/keyrings/pgdg.asc
SRC
# https for the PGDG source needs the certificates first.
mv /etc/apt/sources.list.d/pgdg.sources /tmp/
apt-get update -qq >/dev/null
apt-get install -qq -y --no-install-recommends ca-certificates >/dev/null
mv /tmp/pgdg.sources /etc/apt/sources.list.d/
apt-get update -qq >/dev/null
if [ -n "$SYSTEM" ]; then
    : >/tmp/empty
    # shellcheck disable=SC2086
    closure=$(apt-get -s -o Dir::State::status=/tmp/empty -o APT::Install-Recommends=false \
        install '?essential' $PACKAGES | awk '$1 == "Inst" {print $2}' | sort -u)
else
# shellcheck disable=SC2086
closure=$(apt-cache depends --recurse --no-recommends --no-suggests --no-conflicts \
    --no-breaks --no-replaces --no-enhances $PACKAGES | grep -E '^[a-z0-9][a-z0-9.+-]*$' | sort -u)
fi
# Virtual names have no candidate: keep the real packages only.
# (sed reads the whole output: grep -q would stop apt-cache with SIGPIPE,
# which pipefail turns into a failure.)
real=$(for p in $closure; do
    candidate=$(apt-cache policy "$p" | sed -n 's/^ *Candidate: //p')
    if [ -n "$candidate" ] && [ "$candidate" != "(none)" ]; then echo "$p"; fi
done)
# The candidate of each package: version, path in its archive, size, SHA-256.
for p in $real; do
    apt-cache show --no-all-versions "$p" | awk '
        /^Version:/ { v = $2 } /^Filename:/ { f = $2 } /^Size:/ { s = $2 } /^SHA256:/ { h = $2 }
        END { print v, f, s, h }'
done
IN
docker run --rm -v "$work:/work:ro" -e PACKAGES="$PACKAGES" -e SYSTEM="$SYSTEM" "$digest" bash /work/inner.sh </dev/null >"$work/uris"

{
    echo "# Paquets Debian 12 et PostgreSQL (PGDG) du bundle hors ligne (ADR-0032)."
    echo "# Résolu par packaging/bundle/resolve.sh ; ne pas modifier à la main."
    echo "# Image : $digest ; paquets : $PACKAGES"
    echo "# <origine> <chemin dans l'archive> <taille> <sha256>"
    echo "snapshot $snapshot"
    while read -r version path size sha; do
        case "$path" in
        pool/updates/*) origin=debian-security ;;
        *) case "$version" in *pgdg*) origin=pgdg ;; *) origin=debian ;; esac ;;
        esac
        echo "$origin $path $size $sha"
    done <"$work/uris" | sort -k2
}
[ "$(grep -c '' "$work/uris")" -gt 0 ] || { echo "no package resolved" >&2; exit 1; }
