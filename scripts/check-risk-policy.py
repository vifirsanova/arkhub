#!/usr/bin/env python3
"""Fail closed on expired, widened or unsynchronised advisory acceptance."""
from __future__ import annotations
from datetime import datetime, timezone, date
from pathlib import Path
import re
import sys
import tomllib

ID_620 = "RUSTSEC-2026-0620"
ID_436 = "RUSTSEC-2024-0436"
REVIEW_620 = date(2027, 3, 1)
REVIEW_436 = date(2027, 3, 1)
ROOT = Path(__file__).resolve().parent.parent

def require(condition: bool, message: str) -> None:
    if not condition:
        raise ValueError(message)

def main() -> None:
    today = datetime.now(timezone.utc).date()
    require(today < REVIEW_620, f"{ID_620}: review deadline reached ({REVIEW_620})")
    require(today < REVIEW_436, f"{ID_436}: review deadline reached ({REVIEW_436})")

    deny = tomllib.loads((ROOT / "deny.toml").read_text())
    ignores = deny.get("advisories", {}).get("ignore", [])
    by_id = {e["id"]: e for e in ignores if isinstance(e, dict) and "id" in e}
    require(ID_620 in by_id, f"{ID_620}: deny exception required")
    require(ID_436 in by_id, f"{ID_436}: deny exception required")
    require(by_id[ID_620].get("expiry") == REVIEW_620.isoformat(), f"{ID_620}: expiry changed")
    require(by_id[ID_436].get("expiry") == REVIEW_436.isoformat(), f"{ID_436}: expiry changed")
    require(bool(by_id[ID_620].get("reason")), f"{ID_620}: reason required")
    require(bool(by_id[ID_436].get("reason")), f"{ID_436}: reason required")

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
    frost = [p for p in pkgs if p.get("name") == "frost"]
    require(len(frost) == 1, "frost package changed")
    print(f"Risk policy OK: {ID_620} and {ID_436} accepted; review before {REVIEW_620}; curve versions: {sorted(versions)}")

if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, KeyError, tomllib.TOMLDecodeError) as exc:
        print(f"Risk policy FAILED: {exc}", file=sys.stderr)
        raise SystemExit(1)
