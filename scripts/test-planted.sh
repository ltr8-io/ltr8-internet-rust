#!/usr/bin/env bash
#
# Plants wrong answers in a copy of the hub's suite and runs the suite's reader on it. The reader
# has to fail, and to name every case planted. A reader that passes, or that misses one, is the
# fault. Three plantings are run: the hub's own four (an index, a value, a verdict, a written
# text), one wrong answer of each member the reader compares (scripts/plant-answers.py), and a
# fault of layout in two files. Needs python3 and the suite that scripts/fetch-references.sh
# fetches.

set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")/.."

HUB=".references/hubs/ltr8-internet"
CASES="$HUB/conformance/cases"
TOOLS="$HUB/conformance/tools/ltr8cases.py"
COPY="$(mktemp -d)"
trap 'rm -rf "$COPY"' EXIT

missed=0

# run <name>: the copy planted in $COPY/<name>/conformance/cases, and the list of what was planted
# in $COPY/<name>/planted, each line the id of a case or the name of a file that the output names.
run() {
  local name="$1"
  cp "$CASES/README.md" "$COPY/$name/conformance/cases/"
  if LTR8_HUB_INTERNET="$COPY/$name" cargo test --locked --test hub the_port_answers_every_case \
    >"$COPY/$name/output" 2>&1; then
    echo "the reader passed a suite with wrong answers in it ($name)" >&2
    missed=1
    return
  fi
  # A line is an id, and may be followed by a tab and the words that the reader's failure holds.
  while IFS=$'\t' read -r id words; do
    if ! grep -q "\"$id: .*${words}" "$COPY/$name/output"; then
      echo "the reader did not name $id${words:+ for $words} ($name)" >&2
      missed=1
    fi
  done <"$COPY/$name/planted"
}

# The hub's own plantings.
mkdir -p "$COPY/hub/conformance/cases"
python3 -I "$TOOLS" plant --kind answer --cases "$CASES" --out "$COPY/hub/conformance/cases" \
  | tee "$COPY/hub/planted"
run hub

# One of each member the reader compares.
mkdir -p "$COPY/members/conformance"
python3 -I scripts/plant-answers.py answers "$CASES" "$COPY/members/conformance/cases" "$TOOLS" \
  | tee "$COPY/members/planted"
run members

# A fault of layout is a fault of the suite, which the reader names with its file.
mkdir -p "$COPY/layout/conformance"
python3 -I scripts/plant-answers.py layout "$CASES" "$COPY/layout/conformance/cases" \
  | tee "$COPY/layout/planted"
sed -i.bak 's/^\([^:]*\): .*/\1.json/;s/\.json\.json/.json/' "$COPY/layout/planted"
run layout

[ "$missed" = 0 ] && echo "the reader failed, and named each planted case"
exit "$missed"
