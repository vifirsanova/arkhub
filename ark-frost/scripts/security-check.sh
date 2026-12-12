#!/bin/sh
# Required CI entry point for this repository. For any consuming workspace,
# implement equivalent checks against the final workspace and its Cargo.lock.
set -eu
cd "$(dirname "$0")/.."
python3 scripts/check-risk-policy.py
python3 tests/test_risk_policy.py
python3 tests/test_build_guard.py
cargo audit --deny warnings
cargo deny --locked check
