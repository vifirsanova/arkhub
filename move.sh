#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"

for c in dlp ipc net sss storage; do
  [ -f "$c/examples/cli.rs" ] || continue
  if grep -q '^name = "cli"' "$c/Cargo.toml"; then
    sed -i "s/^name = \"cli\"/name = \"$c-cli\"/" "$c/Cargo.toml"
    echo "$c: renamed [[example]] cli -> $c-cli"
  elif ! grep -q '^\[\[example\]\]' "$c/Cargo.toml"; then
    printf '\n[[example]]\nname = "%s-cli"\npath = "examples/cli.rs"\n' "$c" >> "$c/Cargo.toml"
    echo "$c: added [[example]] $c-cli"
  else
    echo "$c: has [[example]] but not name=\"cli\" — check manually"
  fi
  grep -rl 'example cli' "$c" --include='*.md' 2>/dev/null | xargs -r sed -i "s/example cli/example $c-cli/g" || true
done

echo "== remaining name = cli =="
grep -rn 'name = "cli"' dlp ipc net sss storage --include=Cargo.toml || echo "none"
echo "== example cli refs in md =="
grep -rn 'example cli' dlp ipc net sss storage --include='*.md' 2>/dev/null || echo "none"
