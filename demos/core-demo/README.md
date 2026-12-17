# Core protocol visualizer

Standalone educational demo outside the root workspace. It drives the core
protocol APIs over paired local test streams and returns an ordered JSON trace
for Noise XX, the three DKG rounds, FROST signing, encrypted storage, and
expected rejection paths.

## Run

```bash
cd demos/core-demo
cargo run
# or: ./run.sh
```

The server prints a URL such as `http://127.0.0.1:PORT`; open it in a browser.
It always binds to loopback on an OS-selected port. No port override or external
web resource is used.

The default scenario is `n=5`, `k=3`. The page allows `3 <= n <= 8` and
`2 <= k <= n`.

## Smoke check

With the server running, replace `PORT` with the printed port:

```bash
curl -fsS http://127.0.0.1:PORT/ >/dev/null
curl -fsS -X POST http://127.0.0.1:PORT/api/run \
  -H 'Content-Type: application/json' \
  -d '{"n":5,"k":3}'
```

A successful response has `"ok":true`, `"all_ok":true`, and ordered `steps`
ending with `Summary / ALL OK`.

See [`AUDIT.md`](AUDIT.md) for the mock-transport boundary, the DKG tracing
approach, and the `K_session` display-fingerprint caveat. This is not a
production service, real QUIC/WSS, or VPN test.
