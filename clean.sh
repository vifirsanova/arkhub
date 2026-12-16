#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")"

echo "== before =="
du -sh . 2>/dev/null || true

# 1. target/ во всех папках
find . -type d -name target -prune -exec rm -rf {} +

# 2. локальные Cargo.lock (корневой создастся после workspace)
find . -type f -name Cargo.lock -delete

# 3. python / временные
find . -type d \( -name __pycache__ -o -name .pytest_cache -o -name cov \) -prune -exec rm -rf {} +
find . -type f \( -name '*.pyc' -o -name '*.profraw' -o -name '*.tmp' -o -name '*.log' -o -name '*.token' -o -name '.DS_Store' -o -name 'Thumbs.db' \) -delete

# 4. .gitignore
cat > .gitignore <<'EOF'
/target/
**/target/
Cargo.lock
*.profraw
cov/
__pycache__/
*.pyc
.pytest_cache/
*.tmp
*.log
*.token
.DS_Store
Thumbs.db
EOF

echo "== after =="
du -sh . 2>/dev/null || true
echo "== git status =="
git status --short | head -50
