#!/usr/bin/env bash
# Build and run the standalone localhost-only core visualizer.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

if ! command -v cargo >/dev/null 2>&1 && [[ -f "$HOME/.cargo/env" ]]; then
  # shellcheck disable=SC1091
  . "$HOME/.cargo/env"
fi
if ! command -v cargo >/dev/null 2>&1; then
  printf 'Missing required tool: cargo\n' >&2
  exit 1
fi

cd "$ROOT"
printf 'Building standalone core-demo...\n'
cargo build --locked
printf 'Starting localhost-only demo; the server prints its URL below.\n'
exec cargo run --locked --quiet
