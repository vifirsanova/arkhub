"""Mutation tests for scripts/check-risk-policy.py; no network required."""
import importlib.util
import shutil
import tempfile
from pathlib import Path
from datetime import date

root = Path(__file__).resolve().parent.parent
spec = importlib.util.spec_from_file_location('risk_policy', root / 'scripts/check-risk-policy.py')
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)

def must_fail(label):
    try:
        m.main()
    except ValueError as e:
        print(f'{label}: rejected: {e}')
    else:
        raise AssertionError(f'{label} unexpectedly passed')

with tempfile.TemporaryDirectory() as temp:
    t = Path(temp)
    (t / '.cargo').mkdir()
    for name in ('Cargo.lock', 'deny.toml', '.cargo/config.toml', '.cargo/audit.toml'):
        shutil.copyfile(root / name, t / name)
    m.ROOT = t
    m.main()
    m.REVIEW = date(2026, 1, 1)
    must_fail('expired')
    m.REVIEW = date(2027, 3, 1)
    p = t / '.cargo/config.toml'
    original = p.read_text()
    p.write_text(original.replace('serial', 'avx512'))
    must_fail('backend drift')
    p.write_text(original)
    p = t / 'Cargo.lock'
    original = p.read_text()
    p.write_text(original.replace('version = "5.1.0"', 'version = "5.0.0"', 1))
    must_fail('affected additional version')
    p.write_text(original)
    p = t / '.cargo/audit.toml'
    p.write_text(p.read_text().replace('"RUSTSEC-2026-0620"', '"RUSTSEC-2026-0620", "RUSTSEC-2025-0001"'))
    must_fail('unsynchronised ignore')
