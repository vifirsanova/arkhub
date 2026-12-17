# Internal security review — `core`

**Scope.** This is a code-level review of the internal protocol core in this
workspace, not an independent cryptographic audit, penetration test, or
certification. The crate binds authenticated `net::Stream`s to Noise XX,
orchestrates FROST DKG/refresh and signed messages, and adapts SSS shares to
Noise and encrypted storage. Transport establishment, UI, DLP policy, key
provisioning, deployment, and operating-system protections are outside this
crate's scope.

## Assets and trust boundaries

- Noise static private keys and FROST participant key packages.
- DKG/refresh round packages, SSS shares, signed protocol payloads, and stored
  message values.
- The trusted peer-ID-to-static-key mapping, participant roster, group public
  package, epoch, and storage master key supplied or managed by the caller.
- Network and storage inputs, which are treated as untrusted until the
  corresponding Noise, signature, canonical-format, or storage-AEAD checks
  succeed.

## Controls and residual risk

| Area / threat | Implemented controls | Residual risk / caller responsibility |
|---|---|---|
| Peer impersonation or channel tampering | Noise XX uses pinned X25519 static public keys; peer IDs are bound into the Noise prologue. A session is exposed only after the remote static key matches `ExpectedPeer`. Transport messages use Noise AEAD; plaintext receive buffers are zeroizing and frames are bounded. | The caller must provision and rotate the peer-ID-to-key mapping securely. Noise XX does not establish trust by itself. Network DoS and traffic analysis are outside the protocol core. |
| Roster/session confusion in DKG or refresh | `ParticipantRoster` rejects invalid sizes, duplicate peer IDs, and malformed IDs. Session maps must cover exactly the remote roster entries; both local and remote Noise peer IDs are checked against the roster. DKG/refresh frames bind protocol kind, epoch, and sender identifier, with full-roster consistency checks. | The caller remains responsible for selecting the authoritative roster and coordinating durable epoch/key-package changes across participants. The crate does not provide a distributed transaction or recovery service. |
| Forged or replayed protocol messages | Messages use RFC 8785/JCS canonicalization and a domain-separated signing preimage. FROST signatures are checked against the current group key and epoch. Noise receive binds the sender to the authenticated remote peer. `MessageStore` verifies before storing/returning and uses a domain-separated opaque key. The core-level `insert_if_absent` helper serializes check-and-write operations within this process. | The updated `storage` API has no atomic no-overwrite operation; cross-process concurrent writers can race between `get` and `put`. Use one core writer or external coordination until storage exposes a transactional conditional insert. Callers must also manage group-key rotation, monotonic epochs, replay windows, expiry enforcement, and authorization policy. |
| Malformed or oversized inputs | Strict canonical parsing, `deny_unknown_fields` on protocol structures, payload depth/node/integer checks, version/length/index/threshold checks, and bounded message/frame sizes return errors rather than panicking on ordinary malformed input. | Limits do not replace rate limiting, connection quotas, or CPU/memory budgets at the application edge. |
| Secret disclosure through logs or object destruction | `ProtocolMessage` redacts payload/signature in `Debug` and wipes owned strings and nested JSON values on drop. Signing/serialization buffers and Noise plaintext use `Zeroizing`; `sss::Share` payloads zeroize on drop. | `Clone`, serialization copies outside the crate, allocator behavior, crash dumps, swap, debuggers, and compiler optimizations can leave additional copies. Zeroization is best-effort memory hygiene, not a process-memory isolation guarantee. |
| SSS threshold substitution or share-record tampering | `TrustedThreshold` is supplied independently of record bytes. The bridge checks threshold, participant index, length, and format. Public reconstruction accepts only `AuthenticatedShare`, created by the Noise receive or encrypted-storage load path. Noise transport AEAD protects in-flight records; the existing storage AEAD protects values at rest. | “Authenticated” means the transport/storage protected the record; it is not a verifiable-secret-sharing proof that the share is algebraically consistent with a commitment or the intended secret. Use a higher-level verified share protocol where malicious share correctness must be proven. The storage master key and peer trust remain external responsibilities. |
| Opaque storage-key leakage | Message and share keys are domain-separated SHA-256 digests; raw message IDs and peer names are not used as LMDB key names. Stored values are encrypted by the existing `Storage` layer. | Hashing hides direct identifiers but does not hide access patterns, record counts, timing, or equality of a repeated opaque key. Filesystem permissions, backups, and master-key custody are deployment concerns. |
| Unsafe duplicate authentication logic | Share envelopes rely on Noise transport AEAD rather than a second HMAC keyed from an exported session key. `core` has no direct `hmac` or `hkdf` dependency for this path. | This assumes all share transfer occurs on the authenticated `NoiseSession` APIs; do not expose internal record-decoding helpers or bypass the bridge in future changes. |

## Review conclusion

The reviewed paths fail closed on identity, epoch, signature, threshold, and
storage errors, and avoid logging secret payloads through their custom `Debug`
implementations. The current workspace checks found no RustSec vulnerability
advisories for the locked dependency graph. These results are not a substitute
for an independent review of the FROST/Noise/SSS protocol composition or of the
runtime and deployment environment.

## Operational limitations

- The caller provisions Noise identities, trusted peer mappings, rosters,
  group-key state, and storage keys; there is no trust-on-first-use policy.
- `AuthenticatedShare` verifies provenance/integrity of the transport or
  encrypted record, not a VSS commitment relation.
- Secure key persistence, memory protection, backup handling, process
  isolation, and recovery from partial DKG/refresh failures are outside scope.
- Actual VPN routing, kill-switch behavior, and the network perimeter must be
  verified on the deployment host; the workspace tests cannot establish them.
