#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"

# 1. создать demos/frost-tui
mkdir -p demos/frost-tui/src

# 2. перенести tui.rs
git mv frost/src/bin/tui.rs demos/frost-tui/src/main.rs
rmdir frost/src/bin 2>/dev/null || true

# 3. Cargo.toml для демо
cat > demos/frost-tui/Cargo.toml <<'EOF'
[package]
name = "frost-tui"
version = "0.1.0"
edition = "2024"
publish = false

[dependencies]
frost = { path = "../../frost" }
crossterm = "=0.29.0"
EOF

# 4. убрать [[bin]] и crossterm из frost/Cargo.toml
python3 - <<'PY'
from pathlib import Path
import re
p = Path('frost/Cargo.toml')
text = p.read_text()
text = re.sub(r'\n\[\[bin\]\]\nname = "tui"\npath = "src/bin/tui\.rs"\n', '\n', text)
text = re.sub(r'^crossterm = "=0\.29\.0"\n', '', text, flags=re.M)
p.write_text(text)
print("frost/Cargo.toml: removed [[bin]] tui and crossterm")
PY

# 5. tui_smoke.py — в demos/frost-tui, если есть
if [ -f frost/tests/tui_smoke.py ]; then
  git mv frost/tests/tui_smoke.py demos/frost-tui/smoke_test.py
fi

# 6. проверить, что в frost не осталось упоминаний tui/crossterm в Cargo.toml
echo "== frost/Cargo.toml crossterm/bin =="
grep -n 'crossterm\|\[\[bin\]\]\|bin/tui' frost/Cargo.toml || echo "clean"

echo "== demos/frost-tui =="
ls -1 demos/frost-tui demos/frost-tui/src
