#!/usr/bin/env bash
# Run the release binary in a fresh TMPDIR and process group per scenario.
set -eu
cd "$(dirname "$0")/.."
cargo build --locked --release -q --message-format short
exec python3 scripts/lifecycle_test.py target/release/firestarter
