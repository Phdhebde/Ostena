#!/usr/bin/env bash
# Checks the references of the records of evidence (docs/demo-m4.md,
# docs/demo-m5.md, docs/demo-v1.1.md) against the repository:
# - every Rust test cited as `path/to/file.rs::name` exists in that file;
# - every other path cited (`crates/…`, `tests/…`, `lab/…`, `portal/…`,
#   `docs/…`, `.github/…`) and every relative link exists;
# - every job cited as « job `name` » exists in a workflow;
# - each requirement of the exit criterion has one line in the matrix, with
#   one of the admitted states: nothing is left without an answer.
set -euo pipefail

root="$(cd "$(dirname "$0")/../.." && pwd)"
status=0

# check <record> <requirements>
check() {
  local doc="$root/docs/$1" record="docs/$1" tests requirements lines ref file name path link job id
  bad() { echo "::error::$record: $*"; status=1; }

  tests=0
  while IFS= read -r ref; do
    [ -n "$ref" ] || continue
    tests=$((tests + 1))
    file="${ref%%::*}"
    name="${ref##*::}"
    if [ ! -f "$root/$file" ]; then
      bad "$file does not exist ($ref)"
    elif ! grep -Eq "fn ${name}\(" "$root/$file"; then
      bad "no fn $name in $file"
    fi
  done < <(grep -oE '`crates/[A-Za-z0-9_./-]+\.rs::[a-z0-9_]+`' "$doc" | tr -d '`' | sort -u)

  while IFS= read -r path; do
    [ -e "$root/$path" ] || bad "$path does not exist"
  done < <(grep -oE '`(crates|tests|lab|portal|docs|\.github)/[A-Za-z0-9_./-]+`' "$doc" | tr -d '`' | sort -u)

  while IFS= read -r link; do
    [ -e "$root/docs/$link" ] || bad "broken link $link"
  done < <(grep -oE '\]\([^)#: ]+(#[^)]*)?\)' "$doc" | sed -E 's/^\]\(//; s/(#[^)]*)?\)$//' | sort -u)

  while IFS= read -r job; do
    grep -qE "^  $job:\$" "$root"/.github/workflows/*.yml || bad "no job $job in the workflows"
  done < <(grep -oE 'jobs? (`[a-z0-9-]+`(, | et )?)+' "$doc" | grep -oE '`[a-z0-9-]+`' | tr -d '`' | sort -u)

  requirements=0
  for id in $2; do
    requirements=$((requirements + 1))
    lines=$(grep -cE "^\| \*\*$id\*\* \|" "$doc" || true)
    [ "$lines" = 1 ] || bad "$id: $lines lines in the matrix instead of one"
    grep -E "^\| \*\*$id\*\* \|" "$doc" | grep -qE '\| \*\*(prouvé|partiel|non tenu|non mesuré)\*\* \|' \
      || bad "$id: no admitted state (prouvé, partiel, non tenu, non mesuré)"
  done

  [ "$status" -ne 0 ] || echo "$record: $tests test references and $requirements requirements checked"
}

check demo-m4.md "F-07 F-08 NF-01 NF-04 NF-06 NF-07"
check demo-m5.md "$(printf 'F-%02d ' $(seq 1 15)) $(printf 'NF-%02d ' $(seq 1 8))"
check demo-v1.1.md "V11-1 V11-2 V11-3 V11-4 V11-5"
exit "$status"
