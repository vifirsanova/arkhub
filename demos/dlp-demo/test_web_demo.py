#!/usr/bin/env python3
"""Integration tests for the localhost web demo and the real Rust CLI."""

from __future__ import annotations

import copy
import json
from pathlib import Path
import subprocess
import tempfile
import threading
import unittest
from urllib.error import HTTPError
from urllib.request import Request, urlopen

import web_server


class WebDemoTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        subprocess.run(
            ["cargo", "build", "--example", "dlp", "--manifest-path", str(web_server.ROOT / "Cargo.toml")],
            check=True,
        )
        cls.temporary = tempfile.TemporaryDirectory(prefix="dlp-web-tests-")
        cls.demo_dir = Path(cls.temporary.name)
        cls.server = web_server.DemoServer(
            ("127.0.0.1", 0),
            root=web_server.ROOT,
            demo_dir=cls.demo_dir,
            dlp_bin=web_server.ROOT / "target" / "debug" / "examples" / "dlp",
            secret_hex=web_server.DEFAULT_SECRET_HEX,
        )
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()
        cls.base_url = f"http://127.0.0.1:{cls.server.server_address[1]}"

    @classmethod
    def tearDownClass(cls) -> None:
        cls.server.shutdown()
        cls.server.server_close()
        cls.thread.join(timeout=5)
        cls.temporary.cleanup()

    def setUp(self) -> None:
        self.server.audit_path.unlink(missing_ok=True)

    def api(
        self,
        path: str,
        body: dict | None = None,
        *,
        extra_headers: dict[str, str] | None = None,
        demo_header: bool = True,
    ) -> tuple[int, dict]:
        headers = {}
        data = None
        method = "GET"
        if body is not None:
            data = json.dumps(body).encode("utf-8")
            method = "POST"
            headers["Content-Type"] = "application/json"
            headers["Origin"] = self.base_url
            if demo_header:
                headers["X-DLP-Demo"] = "1"
        if extra_headers:
            headers.update(extra_headers)
        request = Request(self.base_url + path, data=data, headers=headers, method=method)
        try:
            with urlopen(request, timeout=10) as response:
                return response.status, json.loads(response.read().decode("utf-8"))
        except HTTPError as error:
            return error.code, json.loads(error.read().decode("utf-8"))

    def demo_data(self) -> dict:
        status, data = self.api("/api/demo")
        self.assertEqual(status, 200)
        self.assertTrue(data["ok"])
        return data

    def test_static_page_and_bootstrap(self) -> None:
        with urlopen(self.base_url + "/", timeout=10) as response:
            page = response.read().decode("utf-8")
            self.assertEqual(response.status, 200)
            self.assertIn("DLP mechanism lab", page)
            self.assertIn("default-src 'self'", response.headers["Content-Security-Policy"])
        data = self.demo_data()
        self.assertEqual(len(data["policy"]["rules"]), 3)
        self.assertNotIn(web_server.DEFAULT_SECRET_HEX, json.dumps(data))

    def test_policy_scenarios_use_rust_decisions(self) -> None:
        demo = self.demo_data()
        scenarios = [
            ({"tags": ["NDA"], "channel": "Telegram", "mime_type": "application/pdf"}, "block"),
            ({"tags": ["NDA"], "channel": "Internal", "mime_type": "application/pdf"}, "ttl_link"),
            ({"tags": [], "channel": "Max", "mime_type": "text/plain"}, "allow"),
            ({"tags": [], "channel": "Email", "mime_type": "application/octet-stream"}, "block"),
        ]
        for changes, expected in scenarios:
            with self.subTest(expected=expected, changes=changes):
                intent = copy.deepcopy(demo["intent"])
                intent.update(changes)
                status, result = self.api(
                    "/api/check", {"policy": demo["policy"], "intent": intent}
                )
                self.assertEqual(status, 200)
                self.assertTrue(result["ok"], result)
                self.assertEqual(result["decision"], expected)

    def test_token_valid_wrong_hash_and_expired(self) -> None:
        file_hash = "11" * 32
        status, issued = self.api(
            "/api/token/issue", {"hash_hex": file_hash, "ttl_seconds": 3600}
        )
        self.assertEqual(status, 200)
        self.assertTrue(issued["ok"], issued)
        self.assertEqual(len(issued["token"]), 108)
        self.assertEqual(issued["decoded"]["file_hash"], file_hash)
        self.assertEqual(issued["decoded"]["mac_bytes"], 32)

        _, valid = self.api(
            "/api/token/validate", {"hash_hex": file_hash, "token": issued["token"]}
        )
        self.assertEqual(valid["state"], "ok", valid)
        _, wrong = self.api(
            "/api/token/validate", {"hash_hex": "22" * 32, "token": issued["token"]}
        )
        self.assertEqual(wrong["state"], "invalid", wrong)
        self.assertIn("hash mismatch", wrong["output"])

        _, expired_issue = self.api(
            "/api/token/issue", {"hash_hex": file_hash, "ttl_seconds": 0}
        )
        _, expired = self.api(
            "/api/token/validate",
            {"hash_hex": file_hash, "token": expired_issue["token"]},
        )
        self.assertEqual(expired["state"], "expired", expired)

    def test_audit_linkage_tamper_detection_and_reset(self) -> None:
        for timestamp in (1_700_000_000, 1_700_000_001):
            _, appended = self.api(
                "/api/audit/append",
                {
                    "timestamp": timestamp,
                    "intent_hash": "11" * 32,
                    "decision": "block",
                    "reason": "demo policy decision",
                    "channel": "Telegram",
                },
            )
            self.assertTrue(appended["ok"], appended)
        _, verified = self.api("/api/audit/verify", {})
        self.assertTrue(verified["ok"], verified)
        _, listing = self.api("/api/audit")
        self.assertEqual(len(listing["records"]), 2)
        first = listing["records"][0]["record"]
        second = listing["records"][1]["record"]
        self.assertEqual(second["prev_hash"], first["record_hash"])

        _, refused = self.api("/api/audit/tamper", {})
        self.assertFalse(refused["ok"])
        _, tampered = self.api("/api/audit/tamper", {"confirm": True})
        self.assertTrue(tampered["ok"], tampered)
        _, broken = self.api("/api/audit/verify", {})
        self.assertFalse(broken["ok"])
        self.assertIn("line 1", broken["output"])

        _, reset = self.api("/api/audit/reset", {"confirm": True})
        self.assertTrue(reset["ok"], reset)
        _, empty = self.api("/api/audit")
        self.assertEqual(empty["records"], [])

    def test_post_requires_demo_header_and_local_host(self) -> None:
        status, _ = self.api("/api/audit/verify", {}, demo_header=False)
        self.assertEqual(status, 403)
        status, _ = self.api(
            "/api/audit/verify", {}, extra_headers={"Host": "example.com"}
        )
        self.assertEqual(status, 403)
        status, _ = self.api("/api/audit", extra_headers={"Host": "example.com"})
        self.assertEqual(status, 403)


if __name__ == "__main__":
    unittest.main()
