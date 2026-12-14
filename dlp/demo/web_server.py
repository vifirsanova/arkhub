#!/usr/bin/env python3
"""Localhost-only web demo for the real `dlp` Rust example CLI.

No third-party Python packages are used. This process is demonstration glue,
not part of the UI-free/network-free `dlp` library API.
"""

from __future__ import annotations

import argparse
import base64
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import threading
import time
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parent.parent
WEB_ROOT = ROOT / "demo" / "web"
DEFAULT_SECRET_HEX = "42" * 32
MAX_BODY_BYTES = 1_048_576
MAX_AUDIT_BYTES = 2_097_152
MAX_U64 = (1 << 64) - 1


class RequestError(Exception):
    def __init__(self, status: int, message: str) -> None:
        super().__init__(message)
        self.status = status


class DemoServer(ThreadingHTTPServer):
    """HTTP server with fixed demo paths and serialized state-changing work."""

    daemon_threads = True

    def __init__(
        self,
        address: tuple[str, int],
        *,
        root: Path,
        demo_dir: Path,
        dlp_bin: Path,
        secret_hex: str,
    ) -> None:
        self.root = root
        self.demo_dir = demo_dir
        self.dlp_bin = dlp_bin
        self.secret_hex = secret_hex
        self.audit_path = demo_dir / "audit.log"
        self.operation_lock = threading.Lock()
        super().__init__(address, DemoHandler)


class DemoHandler(BaseHTTPRequestHandler):
    """Serve fixed static files and a small JSON API."""

    server: DemoServer

    def log_message(self, _format: str, *args: Any) -> None:
        # Avoid request/response logging in this token-handling demo.
        return

    def end_headers(self) -> None:
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header(
            "Content-Security-Policy",
            "default-src 'self'; script-src 'self'; style-src 'self'; "
            "connect-src 'self'; img-src 'self'; object-src 'none'; "
            "base-uri 'none'; frame-ancestors 'none'; form-action 'self'",
        )
        super().end_headers()

    def do_GET(self) -> None:  # noqa: N802 (stdlib handler API)
        try:
            self._check_local_host()
            self._do_get()
        except RequestError as error:
            self._error(error.status, str(error))
        except (OSError, ValueError) as error:
            self._error(400, str(error))
        except Exception:
            self._error(500, "internal demo error")

    def do_POST(self) -> None:  # noqa: N802 (stdlib handler API)
        try:
            self._check_post_origin()
            payload = self._read_json()
            self._do_post(payload)
        except RequestError as error:
            self._error(error.status, str(error))
        except (OSError, ValueError) as error:
            self._error(400, str(error))
        except Exception:
            self._error(500, "internal demo error")

    def _do_get(self) -> None:
        path = urlsplit(self.path).path
        if path in {"/", "/index.html", "/app.js", "/style.css"}:
            self._static(path)
            return
        if path == "/api/demo":
            policy = json.loads(
                (self.server.root / "examples" / "policy.json").read_text(
                    encoding="utf-8"
                )
            )
            intent = json.loads(
                (self.server.root / "examples" / "intent.json").read_text(
                    encoding="utf-8"
                )
            )
            self._json_response(
                {
                    "ok": True,
                    "policy": policy,
                    "intent": intent,
                    "token_layout": "base64url(version || issued_at || expires_at || file_hash || mac)",
                    "audit_formula": "SHA-256(prev_hash || canonical_json_without_record_hash)",
                }
            )
            return
        if path == "/api/audit":
            self._json_response({"ok": True, "records": self._audit_records()})
            return
        self._error(404, "not found")

    def _do_post(self, payload: dict[str, Any]) -> None:
        path = urlsplit(self.path).path
        routes = {
            "/api/check": self._check,
            "/api/token/issue": self._token_issue,
            "/api/token/validate": self._token_validate,
            "/api/audit/append": self._audit_append,
            "/api/audit/verify": self._audit_verify,
            "/api/audit/tamper": self._audit_tamper,
            "/api/audit/reset": self._audit_reset,
        }
        operation = routes.get(path)
        if operation is None:
            self._error(404, "not found")
            return
        self._json_response(operation(payload))

    def _check_local_host(self) -> None:
        port = self.server.server_address[1]
        allowed_hosts = {
            f"127.0.0.1:{port}",
            f"localhost:{port}",
            f"[::1]:{port}",
        }
        if self.headers.get("Host", "") not in allowed_hosts:
            raise RequestError(403, "localhost Host header required")

    def _check_post_origin(self) -> None:
        self._check_local_host()
        host = self.headers.get("Host", "")
        origin = self.headers.get("Origin")
        if origin is not None and origin != f"http://{host}":
            raise RequestError(403, "same-origin request required")
        if self.headers.get("X-DLP-Demo") != "1":
            raise RequestError(403, "X-DLP-Demo header required")
        content_type = self.headers.get("Content-Type", "").split(";", 1)[0]
        if content_type != "application/json":
            raise RequestError(415, "application/json required")

    def _read_json(self) -> dict[str, Any]:
        length_header = self.headers.get("Content-Length")
        if length_header is None:
            raise ValueError("Content-Length required")
        try:
            length = int(length_header)
        except ValueError as error:
            raise ValueError("invalid Content-Length") from error
        if length < 0 or length > MAX_BODY_BYTES:
            raise ValueError("request body too large")
        raw = self.rfile.read(length)
        if len(raw) != length:
            raise ValueError("incomplete request body")
        value = json.loads(raw.decode("utf-8"))
        if not isinstance(value, dict):
            raise ValueError("JSON object required")
        return value

    def _static(self, path: str) -> None:
        name = "index.html" if path == "/" else path.removeprefix("/")
        content_types = {
            "index.html": "text/html; charset=utf-8",
            "app.js": "text/javascript; charset=utf-8",
            "style.css": "text/css; charset=utf-8",
        }
        content = (WEB_ROOT / name).read_bytes()
        self.send_response(200)
        self.send_header("Content-Type", content_types[name])
        self.send_header("Content-Length", str(len(content)))
        self.end_headers()
        self.wfile.write(content)

    def _check(self, payload: dict[str, Any]) -> dict[str, Any]:
        policy = payload.get("policy")
        intent = payload.get("intent")
        if not isinstance(policy, dict) or not isinstance(intent, dict):
            return {"ok": False, "output": "policy and intent JSON objects required"}
        with tempfile.TemporaryDirectory(
            prefix="policy-check-", dir=self.server.demo_dir
        ) as temporary:
            temporary_path = Path(temporary)
            policy_path = temporary_path / "policy.json"
            intent_path = temporary_path / "intent.json"
            policy_path.write_text(json.dumps(policy), encoding="utf-8")
            intent_path.write_text(json.dumps(intent), encoding="utf-8")
            result = self._run_cli(
                [
                    "check",
                    "--policy",
                    str(policy_path),
                    "--intent",
                    str(intent_path),
                ]
            )
        output = result["output"]
        if output == "allow":
            result["decision"] = "allow"
        elif output.startswith("block:"):
            result["decision"] = "block"
        elif output.startswith("ttl_link:"):
            result["decision"] = "ttl_link"
        return result

    def _token_issue(self, payload: dict[str, Any]) -> dict[str, Any]:
        file_hash = _hash_32(payload.get("hash_hex"))
        ttl = _u64(payload.get("ttl_seconds"), "ttl_seconds")
        result = self._run_cli(
            [
                "token-issue",
                "--secret-hex",
                self.server.secret_hex,
                "--hash-hex",
                file_hash,
                "--ttl",
                str(ttl),
            ]
        )
        if result["ok"]:
            token = result["output"].strip()
            result["token"] = token
            result["decoded"] = _decode_token(token)
        return result

    def _token_validate(self, payload: dict[str, Any]) -> dict[str, Any]:
        token = payload.get("token")
        if not isinstance(token, str) or not token or len(token) > 4096:
            return {"ok": False, "output": "a token of at most 4096 characters is required"}
        file_hash = _hash_32(payload.get("hash_hex"))
        result = self._run_cli(
            [
                "token-validate",
                "--secret-hex",
                self.server.secret_hex,
                "--token",
                token.strip(),
                "--hash-hex",
                file_hash,
            ]
        )
        output = result["output"]
        if output == "ok":
            result["state"] = "ok"
        elif output == "expired":
            result["state"] = "expired"
        else:
            result["state"] = "invalid"
        return result

    def _audit_append(self, payload: dict[str, Any]) -> dict[str, Any]:
        timestamp_value = payload.get("timestamp")
        timestamp = (
            int(time.time())
            if timestamp_value is None
            else _u64(timestamp_value, "timestamp")
        )
        intent_hash = _hash_32(payload.get("intent_hash"))
        decision = payload.get("decision")
        if decision not in {"allow", "block", "ttl_link"}:
            return {"ok": False, "output": "decision must be allow, block, or ttl_link"}
        channel = payload.get("channel")
        if channel not in {"Telegram", "Max", "Email", "Internal"}:
            return {"ok": False, "output": "unknown channel"}
        reason = payload.get("reason")
        if reason is not None and (not isinstance(reason, str) or len(reason) > 4096):
            return {"ok": False, "output": "reason must be a string of at most 4096 characters"}
        arguments = [
            "audit-append",
            "--path",
            str(self.server.audit_path),
            "--timestamp",
            str(timestamp),
            "--intent-hash",
            intent_hash,
            "--decision",
            decision,
            "--channel",
            channel,
        ]
        if reason:
            arguments.extend(["--reason", reason])
        return self._run_cli(arguments)

    def _audit_verify(self, _payload: dict[str, Any]) -> dict[str, Any]:
        if not self.server.audit_path.is_file():
            return {"ok": False, "output": "audit log does not exist; append an event first"}
        return self._run_cli(
            ["audit-verify", "--path", str(self.server.audit_path)]
        )

    def _audit_tamper(self, payload: dict[str, Any]) -> dict[str, Any]:
        if payload.get("confirm") is not True:
            return {"ok": False, "output": "confirmation required"}
        with self.server.operation_lock:
            if not self.server.audit_path.is_file():
                return {"ok": False, "output": "append an audit event first"}
            lines = self.server.audit_path.read_text(encoding="utf-8").splitlines()
            if not lines:
                return {"ok": False, "output": "audit log is empty"}
            record = json.loads(lines[0])
            record_hash = record.get("record_hash")
            if not isinstance(record_hash, str) or len(record_hash) != 64:
                return {"ok": False, "output": "first record has no valid record_hash field"}
            replacement = "1" if record_hash[0] == "0" else "0"
            record["record_hash"] = replacement + record_hash[1:]
            lines[0] = json.dumps(record, separators=(",", ":"), ensure_ascii=False)
            self.server.audit_path.write_text(
                "\n".join(lines) + "\n", encoding="utf-8"
            )
        return {
            "ok": True,
            "output": "first record_hash changed without recomputing the chain; verify now",
        }

    def _audit_reset(self, payload: dict[str, Any]) -> dict[str, Any]:
        if payload.get("confirm") is not True:
            return {"ok": False, "output": "confirmation required"}
        with self.server.operation_lock:
            self.server.audit_path.unlink(missing_ok=True)
        return {"ok": True, "output": "demo audit log removed"}

    def _audit_records(self) -> list[dict[str, Any]]:
        with self.server.operation_lock:
            path = self.server.audit_path
            if not path.is_file():
                return []
            if path.stat().st_size > MAX_AUDIT_BYTES:
                raise ValueError("demo audit log exceeds the 2 MiB display limit")
            records: list[dict[str, Any]] = []
            for line_number, line in enumerate(
                path.read_text(encoding="utf-8").splitlines(), start=1
            ):
                try:
                    record = json.loads(line)
                    records.append({"line": line_number, "record": record})
                except json.JSONDecodeError as error:
                    records.append(
                        {"line": line_number, "raw": line, "parse_error": str(error)}
                    )
            return records

    def _run_cli(self, arguments: list[str]) -> dict[str, Any]:
        with self.server.operation_lock:
            try:
                completed = subprocess.run(
                    [str(self.server.dlp_bin), *arguments],
                    capture_output=True,
                    text=True,
                    timeout=15,
                    check=False,
                )
            except subprocess.TimeoutExpired:
                return {"ok": False, "output": "Rust CLI timed out"}
            except OSError as error:
                return {"ok": False, "output": f"could not run Rust CLI: {error}"}
        output = completed.stdout
        if completed.stderr:
            output += completed.stderr
        return {"ok": completed.returncode == 0, "output": output.strip()}

    def _json_response(self, payload: dict[str, Any], status: int = 200) -> None:
        content = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(content)))
        self.end_headers()
        self.wfile.write(content)

    def _error(self, status: int, message: str) -> None:
        self._json_response({"ok": False, "error": message}, status=status)


def _hash_32(value: Any) -> str:
    if not isinstance(value, str) or len(value) != 64:
        raise ValueError("expected exactly 64 hexadecimal hash characters")
    try:
        decoded = bytes.fromhex(value)
    except ValueError as error:
        raise ValueError("expected exactly 64 hexadecimal hash characters") from error
    if len(decoded) != 32:
        raise ValueError("expected exactly 64 hexadecimal hash characters")
    return value.lower()


def _u64(value: Any, name: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or not 0 <= value <= MAX_U64:
        raise ValueError(f"{name} must be an unsigned 64-bit integer")
    return value


def _decode_token(token: str) -> dict[str, Any]:
    padded = token + "=" * (-len(token) % 4)
    raw = base64.b64decode(padded, altchars=b"-_", validate=True)
    if len(raw) != 81:
        raise ValueError("issued token has an unexpected binary length")
    return {
        "version": raw[0],
        "issued_at": struct.unpack(">Q", raw[1:9])[0],
        "expires_at": struct.unpack(">Q", raw[9:17])[0],
        "file_hash": raw[17:49].hex(),
        "mac_bytes": len(raw[49:]),
        "encoded_characters": len(token),
    }


def _validate_secret(secret_hex: str) -> None:
    if len(secret_hex) != 64:
        raise ValueError("DLP_DEMO_SECRET_HEX must contain exactly 32 bytes as hex")
    try:
        decoded = bytes.fromhex(secret_hex)
    except ValueError as error:
        raise ValueError("DLP_DEMO_SECRET_HEX must be hexadecimal") from error
    if len(decoded) != 32:
        raise ValueError("DLP_DEMO_SECRET_HEX must contain exactly 32 bytes as hex")


def _build_cli() -> None:
    subprocess.run(
        [
            os.environ.get("CARGO", "cargo"),
            "build",
            "--example",
            "dlp",
            "--manifest-path",
            str(ROOT / "Cargo.toml"),
        ],
        check=True,
    )


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--port", type=int, default=8765, help="localhost port (default: 8765)")
    parser.add_argument("--open", action="store_true", help="open the demo in a browser")
    parser.add_argument("--no-build", action="store_true", help="do not rebuild the Rust example CLI")
    arguments = parser.parse_args()
    if not 0 <= arguments.port <= 65535:
        parser.error("port must be between 0 and 65535")

    secret_hex = os.environ.get("DLP_DEMO_SECRET_HEX", DEFAULT_SECRET_HEX)
    try:
        _validate_secret(secret_hex)
    except ValueError as error:
        parser.error(str(error))

    os.umask(0o077)
    demo_dir = Path(
        os.environ.get("DLP_DEMO_DIR", str(ROOT / "demo" / "work"))
    ).expanduser().resolve()
    demo_dir.mkdir(parents=True, exist_ok=True)
    try:
        demo_dir.chmod(0o700)
    except OSError:
        pass

    binary_name = "dlp.exe" if os.name == "nt" else "dlp"
    dlp_bin = Path(
        os.environ.get("DLP_BIN", str(ROOT / "target" / "debug" / "examples" / binary_name))
    ).expanduser().resolve()
    try:
        if not arguments.no_build:
            _build_cli()
    except (OSError, subprocess.CalledProcessError) as error:
        print(f"could not build the Rust demo CLI: {error}", file=sys.stderr)
        return 1
    if not dlp_bin.is_file():
        print(f"Rust demo CLI not found: {dlp_bin}", file=sys.stderr)
        return 1

    server = DemoServer(
        ("127.0.0.1", arguments.port),
        root=ROOT,
        demo_dir=demo_dir,
        dlp_bin=dlp_bin,
        secret_hex=secret_hex,
    )
    url = f"http://127.0.0.1:{server.server_address[1]}"
    print(f"DLP demo: {url}")
    print("Localhost only. Press Ctrl+C to stop. Demo secret is not for production.")
    if arguments.open:
        webbrowser.open(url)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nStopping DLP demo.")
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
