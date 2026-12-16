#!/usr/bin/env python3
"""Optional Flask web GUI for the net transport demo.

Serves a static, dependency-free HTML/JS page and proxies /api/* to the local
Rust demo API. No database, no persistent storage, no external network calls,
and no UI code inside the net/ crate.
"""

from __future__ import annotations

import json
import os
import urllib.error
import urllib.request

from flask import Flask, Response, jsonify, render_template, request

BACKEND = os.environ.get("NET_DEMO_BACKEND", "http://127.0.0.1:8787").rstrip("/")
HOST = os.environ.get("NET_DEMO_WEB_HOST", "127.0.0.1")
PORT = int(os.environ.get("NET_DEMO_WEB_PORT", "8080"))

app = Flask(__name__, static_folder="static", template_folder="templates")


@app.get("/")
def index():
    return render_template("index.html")


@app.route("/api/<path:subpath>", methods=["GET", "POST", "OPTIONS"])
def proxy(subpath: str):
    if request.method == "OPTIONS":
        return _cors(Response("", status=204))

    query = request.query_string.decode("utf-8", "replace")
    url = f"{BACKEND}/api/{subpath}"
    if query:
        url = f"{url}?{query}"

    data = request.get_data()
    headers = {
        "Content-Type": request.headers.get("Content-Type", "application/json"),
        "Accept": "application/json",
    }
    backend_request = urllib.request.Request(
        url,
        data=data if data else None,
        headers=headers,
        method=request.method,
    )

    try:
        with urllib.request.urlopen(backend_request, timeout=5) as response:
            body = response.read()
            status = response.status
            content_type = response.headers.get("Content-Type", "application/json")
    except urllib.error.HTTPError as error:
        body = error.read()
        status = error.code
        content_type = "application/json"
    except Exception as error:  # local demo proxy: report, do not crash
        return _cors(jsonify({"error": f"demo API unavailable: {error}"}), 502)

    return _cors(Response(body, status=status, content_type=content_type))


def _cors(response: Response, status: int | None = None):
    if status is not None:
        response.status_code = status
    response.headers["Cache-Control"] = "no-store"
    response.headers["Access-Control-Allow-Origin"] = "*"
    response.headers["Access-Control-Allow-Methods"] = "GET, POST, OPTIONS"
    response.headers["Access-Control-Allow-Headers"] = "Content-Type"
    return response


if __name__ == "__main__":
    print(f"net-demo-web listening on http://{HOST}:{PORT}; backend={BACKEND}")
    app.run(host=HOST, port=PORT, debug=False, use_reloader=False, threaded=True)
