#!/usr/bin/env bash
# Checks the references of docs/demo-m2.md against the code:
# - every Rust test cited as `path/to/file.rs::name` exists in that file;
# - every named regression scenario (REG-RDP-*, REG-SEC-*, REG-PERF-*)
#   found in the code is listed in the document.
# Placeholders left to other pull requests ("À COMPLÉTER") are not checked.
set -euo pipefail

root="$(cd "$(dirname "$0")/../.." && pwd)"
doc="$root/docs/demo-m2.md"
status=0

refs=$(grep -oE '`crates/[A-Za-z0-9_./-]+\.rs::[a-z0-9_]+`' "$doc" | tr -d '`' | sort -u)
count=0
for ref in $refs; do
  file="${ref%%::*}"
  name="${ref##*::}"
  count=$((count + 1))
  if [ ! -f "$root/$file" ]; then
    echo "::error::docs/demo-m2.md: $file does not exist ($ref)"
    status=1
  elif ! grep -Eq "fn ${name}\(" "$root/$file"; then
    echo "::error::docs/demo-m2.md: no fn $name in $file"
    status=1
  fi
done

scenarios=$(grep -rhoE 'REG-(RDP|SEC|PERF)-[0-9]+' "$root/crates" "$root/portal/src" "$root/portal/e2e/tests" \
  --include='*.rs' --include='*.ts' --include='*.svelte' 2>/dev/null | sort -u)
for id in $scenarios; do
  if ! grep -Fq "\`$id\`" "$doc"; then
    echo "::error::docs/demo-m2.md: scenario $id is in the code but not in the document"
    status=1
  fi
done

if [ "$status" -eq 0 ]; then
  echo "docs/demo-m2.md: $count test references and $(echo "$scenarios" | wc -w) scenarios checked"
fi
exit "$status"
