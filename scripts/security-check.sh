#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
python3 scripts/check-risk-policy.py
cargo audit --deny warnings
cargo deny --locked --offline check
