#!/usr/bin/env bash
#
# Fetches the hub's conformance suite into the gitignored .references/ directory: the conformance/
# directory of ltr8-internet, the repository the ports of this library share, with the tools
# that plant a wrong answer in a copy of it, and the differences its docs/differences.md lists.
# tests/hub asks this library every case.
#
# It is pinned to a commit by its full SHA, never a branch or a tag: the cases this library is held
# to change with a deliberate commit here and with nothing else.
#
# Idempotent: re-running fetches only what changed. Pass --force to fetch from scratch.

set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
REF_DIR="$REPO_ROOT/.references"

HUB_REPO="https://github.com/ltr8-io/ltr8-internet"
HUB_PIN="63235313425824ca6c98b81191c8c371fe2c9ea7"

if [ "${1:-}" = "--force" ]; then
  echo "==> --force: removing $REF_DIR"
  rm -rf "$REF_DIR"
fi

# fetch_pinned <dir> <url> <commit> <path>...
# Shallow-fetches exactly one commit into a checkout at <dir> that holds the paths given alone:
# what else the repository holds is its own instructions and tools, and a copy of them inside this
# tree would be read as this repository's.
fetch_pinned() {
  local dir="$1" url="$2" ref="$3"
  shift 3
  local path="$REF_DIR/$dir"
  mkdir -p "$(dirname "$path")"

  if [ ! -d "$path/.git" ]; then
    echo "==> cloning $dir"
    rm -rf "$path"
    git init --quiet "$path"
    git -C "$path" remote add origin "$url"
    git -C "$path" sparse-checkout set --no-cone "$@"
  fi

  local head
  head="$(git -C "$path" rev-parse --verify --quiet HEAD || true)"
  if [ -n "$head" ] && [ "$head" = "$(git -C "$path" rev-parse --verify --quiet "$ref^{commit}" || true)" ]; then
    echo "==> $dir already at $ref"
    return
  fi

  echo "==> fetching $dir @ $ref"
  git -C "$path" fetch --depth 1 --quiet origin "$ref"
  git -C "$path" checkout --quiet --detach FETCH_HEAD
  echo "    $dir -> $(git -C "$path" rev-parse --short HEAD)"
}

fetch_pinned hubs/ltr8-internet "$HUB_REPO" "$HUB_PIN" /conformance/ /docs/differences.md

echo
echo "References ready in .references/"
