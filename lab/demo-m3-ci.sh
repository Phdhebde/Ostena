#!/usr/bin/env bash
# lab/demo-m3.sh on a GitHub runner, in the lab job (lab.yml, input
# `command`; job demo-m3 of ci.yml). Prepares what the runner lacks, all of
# it tools of the laboratory, never part of the product nor of its offline
# build: Playwright and its browser, FreeRDP and a virtual display,
# tesseract, and the image of the firewall (OPNsense, pinned by its
# SHA-256). Builds the offline bundle of the node from the packages of the
# run, then plays the demonstration on it.
#
# Artifacts expected in $LAB_ARTIFACTS: ostena-test-signed and
# siem-collector-x86_64-unknown-linux-musl. Outputs (videos, screenshots,
# measures, reports, no secret) in $LAB_OUTPUTS.
set -euo pipefail
repo="$(cd "$(dirname "$0")/.." && pwd)"
: "${LAB_ARTIFACTS:?}" "${LAB_OUTPUTS:?}" "${RUNNER_TEMP:?}"
work="$RUNNER_TEMP/demo-m3"
mkdir -p "$work"

# https://docs.opnsense.org/releases/CE_26.7.html
version=26.7
image="OPNsense-$version-nano-amd64.img"
sha256=28d5e2f37e40d87468a924e3006ef10e2ddc6de485b85333d9e3958c84d0cb9d
if [ -z "${OSTENA_DEMO_FIREWALL:-}" ]; then
  for mirror in https://mirror.wdc1.us.leaseweb.net/opnsense https://opnsense.c0urier.net; do
    if curl -fsSL --retry 2 --connect-timeout 15 --max-time 600 -o "$work/$image.bz2" "$mirror/releases/$version/$image.bz2" \
      && echo "$sha256  $work/$image.bz2" | sha256sum --check --quiet; then
      break
    fi
    rm -f "$work/$image.bz2"
  done
  [ -s "$work/$image.bz2" ] || { echo "image du pare-feu : aucun miroir n'a donné le fichier attendu" >&2; exit 1; }
  bunzip2 "$work/$image.bz2"
  export OSTENA_DEMO_FIREWALL="$work/$image"
fi

sudo apt-get update -qq
sudo apt-get install -y -qq --no-install-recommends \
  freerdp3-x11 xvfb xauth xdotool xclip ffmpeg tesseract-ocr imagemagick qemu-system-x86 qemu-utils > /dev/null
(
  cd "$repo/portal/e2e"
  npm ci --ignore-scripts --no-audit --no-fund
  npx --no-install playwright install --with-deps chromium
)

signed="$LAB_ARTIFACTS/ostena-test-signed"
mkdir -p "$work/deb"
find "$signed" -name '*.deb' -exec cp {} "$work/deb/" \;
(cd "$repo" && cargo xtask offline-bundle --debs "$work/deb" --out "$work/bundle")

OSTENA_BUNDLE="$(ls "$work"/bundle/ostena-bundle-*-debian12-amd64.tar)" \
  OSTENA_SIGNED="$signed" \
  OSTENA_SIEM_COLLECTOR="$(find "$LAB_ARTIFACTS/siem-collector-x86_64-unknown-linux-musl" -type f | head -n 1)" \
  OSTENA_DEMO_OUT="$LAB_OUTPUTS" OSTENA_DEMO_DIR="$work/run" bash "$repo/lab/demo-m3.sh"
