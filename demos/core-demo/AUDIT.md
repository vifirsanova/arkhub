# Audit notes — `demos/core-demo`

## Scope and intended use

This is an educational **visualization of a mock/local scenario**, not a
production service or protocol implementation. It binds its HTTP server only to
`127.0.0.1` on an OS-selected port. Do not expose it to a LAN, reverse proxy, or
the public internet. The API has no authentication; its safety boundary is the
loopback bind.

The test channels are paired plain WebSockets over ephemeral loopback TCP
sockets, patterned after `core/src/test_support.rs`. The fixture is duplicated
inside this standalone demo because `core::test_support` is private and
`#[cfg(test)]`; it does not change `core` or `net`. `net::MockTransport` is not
used for the DKG mesh: it provides an echo stream, not a pair of independently
addressed endpoints. No real QUIC transport, remote WSS server, VPN interface,
or VPN routing is used.

## What runs

- Noise XX sessions are established using `core::noise` and pinned demo peer
  identities. DKG payloads, share bridge traffic, and confirmations travel over
  those local Noise sessions.
- `core::dkg::run_dkg` does not expose per-round trace callbacks. To render the
  requested artifacts, the demo orchestrates the public
  `core::frost::dkg::{dkg_part1,dkg_part2,dkg_part3}` primitives directly and
  records the canonical package hashes/transmissions. This is demo-local
  orchestration, not a replacement for the production core orchestration or
  its complete DKG frame validation.
- Message creation, FROST signing, verification, SSS bridge operations,
  `TransportConfig` verification, and encrypted LMDB `Storage::put/get` use the
  real public core APIs. The tampered-share case changes the record's threshold
  metadata before sending it through Noise; the bridge rejects it as a
  threshold mismatch. LMDB and nonce registries are created under a unique
  temporary directory and deleted when the scenario ends.
- The fixed demo master key and demo peer identities are ephemeral test values.
  Never copy them into an application or use them to protect real data.

## `K_session` display

The core intentionally does not expose Noise AEAD traffic keys. The page's
16-byte `k_session_hex` value is a deterministic SHA-256 **display fingerprint**
bound to the demo peer IDs, their public identity keys, and the successful
post-handshake probe. It is **not** the raw `K_session`, a traffic key, or a
cryptographic export from the live `NoiseSession`.

## Browser and HTTP boundary

The page is a single HTML file with embedded CSS and JavaScript. It loads no
CDN, external script, font, image, API, or analytics. The minimal HTTP parser
accepts only the demo routes, bounds request bodies, checks the loopback Host
and same-origin Origin where present, and closes each connection after one
response. The HTTP listener is `std::net::TcpListener::bind(("127.0.0.1", 0))`; the separate test-stream fixture also binds only ephemeral `127.0.0.1` sockets.
