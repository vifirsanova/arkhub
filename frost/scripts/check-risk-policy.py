#!/usr/bin/env python3
"""Fail closed on expired, widened or unsynchronised advisory acceptance.

Runs on Python 3.11+. Use in the consuming workspace, not only this library's
workspace. It checks lock/config policy; it cannot attest the shipped binary.
"""
from __future__ import annotations
from datetime import datetime, timezone, date
from pathlib import Path
import re
import sys
import tomllib

ID = "RUSTSEC-2026-0620"
REVIEW = date(2027, 3, 1)
ROOT = Path(__file__).resolve().parent.parent

def require(condition: bool, message: str) -> None:
    if not condition:
        raise ValueError(message)

def main() -> None:
    today = datetime.now(timezone.utc).date()
    require(today < REVIEW, f"{ID}: review deadline reached ({REVIEW})")
    deny = tomllib.loads((ROOT / "deny.toml").read_text())
    ignores = deny.get("advisories", {}).get("ignore", [])
    entries = [e for e in ignores if isinstance(e, dict) and e.get("id") == ID]
    require(len(entries) == 1, f"{ID}: exactly one deny exception required")
    require(entries[0].get("expiry") == REVIEW.isoformat(), "deny expiry changed")
    require(bool(entries[0].get("reason")), "deny exception requires reason")
    require(len(ignores) == 1, "unexpected cargo-deny advisory exception")
    audit = tomllib.loads((ROOT / ".cargo/audit.toml").read_text())
    require(audit.get("advisories", {}).get("ignore") == [ID], "cargo-audit ignore list changed")
    config = tomllib.loads((ROOT / ".cargo/config.toml").read_text())
    flags = config.get("build", {}).get("rustflags")
    require(flags == ["--cfg", 'curve25519_dalek_backend="serial"'], "serial backend config changed")
    lock = tomllib.loads((ROOT / "Cargo.lock").read_text())
    pkgs = lock.get("package", [])
    versions = {p["version"] for p in pkgs if p.get("name") == "curve25519-dalek"}
    require("4.1.3" in versions, "4.1.3 removed: review and remove the exception")
    for version in versions - {"4.1.3"}:
        match = re.fullmatch(r"(\d+)\.(\d+)\.(\d+)(?:\+[0-9A-Za-z.-]+)?", version)
        require(bool(match) and tuple(map(int, match.groups())) >= (5, 1, 0), f"unapproved curve25519-dalek: {version}")
    frost = [p for p in pkgs if p.get("name") == "frost-ed25519"]
    require(len(frost) == 1 and frost[0].get("version") == "3.0.0", "frost-ed25519 changed: review acceptance")
    require("curve25519-dalek 4.1.3" in frost[0].get("dependencies", []), "upstream dependency changed: review acceptance")
    users = [(p.get("name"), p.get("version")) for p in pkgs
             if "curve25519-dalek 4.1.3" in p.get("dependencies", [])]
    require(users == [("frost-ed25519", "3.0.0")], f"additional 4.1.3 users require separate review: {users}")
    print(f"Risk policy OK: {ID}; 4.1.3 allowed with serial backend; review before {REVIEW}; curve versions: {sorted(versions)}")

if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, KeyError, tomllib.TOMLDecodeError) as exc:
        print(f"Risk policy FAILED: {exc}", file=sys.stderr)
        raise SystemExit(1)
