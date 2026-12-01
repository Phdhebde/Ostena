#!/usr/bin/env bash
# Downloads one evaluation ISO listed in lab/images.json, and the update
# packages the image lists, and checks their SHA-256. A mismatch removes
# the file and fails: nothing is ever used unchecked.
#
# Usage: lab/providers/qemu-ci/fetch-iso.sh <image> <dest-dir>
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
lab=$(cd "$here/../.." && pwd)
image=${1:?image name, e.g. ws2022}
dest=${2:?destination directory}

field() { python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["images"][sys.argv[2]][sys.argv[3]])' "$lab/images.json" "$image" "$1"; }

# fetch <url> <file> <sha256> <label>
fetch() {
  local url=$1 file=$2 want=$3 label=$4 start got size path
  path="$dest/$file"
  start=$(date +%s)
  if [[ $url == catalog:* ]]; then
    # Not pinned yet: resolve from the Microsoft Update Catalog, print the
    # URL to pin (lab/tools/catalog_url.py), then check as usual.
    local spec=${url#catalog:}
    url=$(python3 "$lab/tools/catalog_url.py" "${spec%%|*}" "${spec#*|}" | head -1)
    echo "::notice title=Update URL::$label: $url"
  fi
  if [[ ! -f "$path" ]]; then
    curl --fail --location --silent --show-error --retry 5 --retry-delay 10 \
      --connect-timeout 30 --output "$path.part" "$url"
    mv "$path.part" "$path"
  fi
  got=$(sha256sum "$path" | cut -d' ' -f1)
  size=$(( $(stat -c %s "$path") / 1024 / 1024 ))
  # A package of download.windowsupdate.com is named after its SHA-1, as
  # the Microsoft Update Catalog publishes it: checked too, so that the
  # pinned SHA-256 is the one of the file Microsoft lists.
  if [[ $file =~ _([0-9a-f]{40})\.msu$ ]] && [[ $(sha1sum "$path" | cut -d' ' -f1) != "${BASH_REMATCH[1]}" ]]; then
    rm -f "$path"
    printf '::error title=Checksum::%s: SHA-1 differs from the catalog name %s\n' "$label" "$file"
    return 1
  fi
  if [[ "$got" != "$want" ]]; then
    rm -f "$path"
    printf '::error title=Checksum::%s: SHA-256 %s, expected %s (%s MiB)\n' "$label" "$got" "$want" "$size"
    return 1
  fi
  printf '[fetch-iso] %s: %s MiB in %s s, SHA-256 verified (%s)\n' "$label" "$size" "$(( $(date +%s) - start ))" "$got"
}

mkdir -p "$dest"
fetch "$(field url)" "$(field file)" "$(field sha256)" "$image"
mapfile -t updates < <(python3 -c '
import json, sys
for u in json.load(open(sys.argv[1]))["images"][sys.argv[2]].get("updates", []):
    print("\t".join((u["url"], u["file"], u["sha256"], u["kb"])))
' "$lab/images.json" "$image")
status=0
for line in "${updates[@]}"; do
  IFS=$'\t' read -r url file sha kb <<<"$line"
  fetch "$url" "$file" "$sha" "$image $kb" || status=1
done
exit $status
