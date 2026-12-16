#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")"

# --- 0. sanity ---
for d in ark-db ark-dlp ark-frost ark-ipc ark-net ark-sss; do
  [ -d "$d" ] || { echo "missing $d"; exit 1; }
done

# --- 1. demos/ ---
mkdir -p demos

# sss-demo (отдельный Cargo-крейт)
if [ -d ark-sss/sss-demo ]; then
  git mv ark-sss/sss-demo demos/sss-demo
fi

# net demos (shell + web + backend, не Cargo-крейт)
if [ -d ark-net/demos ]; then
  git mv ark-net/demos demos/net-demo
fi

# dlp demo (bash + python + web)
if [ -d ark-dlp/demo ]; then
  git mv ark-dlp/demo demos/dlp-demo
fi

# frost demo (index.html / WASM)
if [ -d ark-frost/demo ]; then
  git mv ark-frost/demo demos/frost-demo
fi

# sss GUIDE.md — в demos/sss-demo или в корень demos
if [ -f ark-sss/GUIDE.md ]; then
  git mv ark-sss/GUIDE.md demos/sss-demo/GUIDE.md
fi

# --- 2. крейты на плоский уровень ---
# storage
git mv ark-db storage
# dlp
git mv ark-dlp dlp
# frost
git mv ark-frost frost
# ipc (вложенный)
git mv ark-ipc/ipc ipc
# net (вложенный)
git mv ark-net/net net
# sss (вложенный)
git mv ark-sss/sss sss

# --- 3. удалить пустые обёртки ---
# ark-ipc: после переноса ipc/ внутри остаётся только Cargo.toml (workspace root) и Cargo.lock — удаляем
rm -rf ark-ipc ark-net ark-sss

# --- 4. переименовать пакет frost-demo -> frost ---
# Cargo.toml
sed -i 's/^name = "frost-demo"/name = "frost"/' frost/Cargo.toml
# импорты в src/, tests/, examples/, benches/
grep -rl 'frost_demo' frost/src frost/tests frost/examples 2>/dev/null | xargs -r sed -i 's/frost_demo/frost/g'
# README/доки — по желанию, не ломает сборку
grep -rl 'frost-demo' frost/README.md frost/AUDIT.md 2>/dev/null | xargs -r sed -i 's/frost-demo/frost/g'

# --- 5. проверка дерева ---
echo "== top level =="
ls -1
echo "== demos =="
ls -1 demos
echo "== crate names =="
for c in frost sss storage dlp ipc net; do
  printf '%-8s ' "$c"
  grep -m1 '^name = ' "$c/Cargo.toml" || true
done
