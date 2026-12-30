#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
command -v rustup >/dev/null || { echo 'Install Rust via https://rustup.rs first'; exit 1; }
rustup component add rustfmt clippy
cargo build --workspace --locked
cargo test --workspace --locked
