#!/usr/bin/env bash
#
# Runs the tests on the oldest dependencies that Cargo.toml and ltr8-unicode-identifier admit:
# ltr8-unicode-units 1.0.0, which its 1.0 admits and the lock holds at 1.0.1, serde_json, which
# reads the suite for the tests, and the two crates that the dependency brings, at the versions
# its own script holds. Cargo.lock holds the newest that build on Rust 1.85.
#
# It puts Cargo.lock back as it was.

set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")/.."

LOCK="$(mktemp)"
cp Cargo.lock "$LOCK"
trap 'cp "$LOCK" Cargo.lock; rm -f "$LOCK"' EXIT

cargo update --quiet ltr8-unicode-units --precise 1.0.0
cargo update --quiet serde_json --precise 1.0.30
cargo update --quiet unicode-normalization --precise 0.1.26
cargo update --quiet tinyvec --precise 1.6.0
cargo tree --locked --edges normal

cargo test --locked
