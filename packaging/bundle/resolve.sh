#!/usr/bin/env bash
# Resolves the lock of the offline bundle (ADR-0032): every Debian 12 and
# PostgreSQL (PGDG) package that PostgreSQL 16 needs, its whole dependency
# closure (not only what a given base system lacks: apt then upgrades a
# library from the bundle when a package needs a newer one), with their
# size and SHA-256 as the signed archives give them.
#
#   packaging/bundle/resolve.sh > packaging/bundle/debian12-amd64.lock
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

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
curl -fsSL --proto =https -o "$work/pgdg.asc" "$PGDG_KEY_URL"
fingerprints=$(gpg --show-keys --with-colons "$work/pgdg.asc" | awk -F: '$1 == "fpr" {print $10}')
grep -qx "$PGDG_FINGERPRINT" <<<"$fingerprints" \
    || { echo "PGDG key: fingerprint $PGDG_FINGERPRINT not found" >&2; exit 1; }

docker pull -q "$IMAGE" >/dev/null
digest=$(docker image inspect --format '{{index .RepoDigests 0}}' "$IMAGE")
snapshot=$(date -u +%Y%m%dT%H%M%SZ)

docker run --rm -i -v "$work:/work:ro" -e PACKAGES="$PACKAGES" "$digest" bash -s >"$work/uris" <<'IN'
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
# shellcheck disable=SC2086
closure=$(apt-cache depends --recurse --no-recommends --no-suggests --no-conflicts \
    --no-breaks --no-replaces --no-enhances $PACKAGES | grep -E '^[a-z0-9][a-z0-9.+-]*$' | sort -u)
# Virtual names have no candidate: keep the real packages only.
real=$(for p in $closure; do
    if apt-cache policy "$p" | grep -q 'Candidate: [^(]'; then echo "$p"; fi
done)
cd /tmp
# shellcheck disable=SC2086
apt-get download --print-uris $real
IN

{
    echo "# Paquets Debian 12 et PostgreSQL (PGDG) du bundle hors ligne (ADR-0032)."
    echo "# Résolu par packaging/bundle/resolve.sh ; ne pas modifier à la main."
    echo "# Image : $digest ; paquets : $PACKAGES"
    echo "# <origine> <chemin dans l'archive> <taille> <sha256>"
    echo "snapshot $snapshot"
    sed -n "s|^'\([^']*\)' [^ ]* \([0-9]*\) SHA256:\([0-9a-f]\{64\}\)\$|\1 \2 \3|p" "$work/uris" \
        | while read -r url size sha; do
            case "$url" in
            https://deb.debian.org/debian-security/* | http://deb.debian.org/debian-security/*)
                echo "debian-security ${url#*/debian-security/} $size $sha" ;;
            https://deb.debian.org/debian/* | http://deb.debian.org/debian/*)
                echo "debian ${url#*/debian/} $size $sha" ;;
            https://apt.postgresql.org/pub/repos/apt/*)
                echo "pgdg ${url#https://apt.postgresql.org/pub/repos/apt/} $size $sha" ;;
            *) echo "unexpected origin: $url" >&2; exit 1 ;;
            esac
        done | sort -k2
}
[ "$(grep -c '' "$work/uris")" -gt 0 ] || { echo "no package resolved" >&2; exit 1; }
