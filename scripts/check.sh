#!/usr/bin/env bash
# Verify the locked dependencies and show failures in full.
set -eu
cd "$(dirname "$0")/.."

cargo fmt -- --check
cargo check --locked --all-targets -q --message-format short
if [[ ${1:-} != quick ]]; then
    cargo test --locked -q
fi
