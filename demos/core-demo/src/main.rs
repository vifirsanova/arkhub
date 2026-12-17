//! Standalone localhost visualizer for the `core` protocol APIs.
//!
//! The HTTP listener is deliberately `std::net`-only and loopback-only. The
//! protocol trace uses paired loopback WebSockets, mirroring core's test fixture;
//! it never opens QUIC, WSS-to-a-server, or VPN connections.

use ark_core::{
    CoreError,
    config_verify::GroupPublicState,
    dkg::ParticipantRoster,
    frost::{
        self, Identifier, KeyPackage, PublicKeyPackage, Signature, SigningNonces, SigningPackage,
    },
    message::{ProtocolMessage, TimestampOrExpiry},
    net::{PeerId, Stream, TransportError, TransportType},
    noise::{ExpectedPeer, NoiseIdentity, NoiseSession, handshake_initiator, handshake_responder},
    sss_bridge::{self, TrustedThreshold},
    storage::Storage,
    store::opaque_message_key,
};
use serde::Serialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    io::{BufRead, BufReader, Read, Write},
    net::{TcpListener as StdTcpListener, TcpStream as StdTcpStream},
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
    },
    thread,
    time::Duration,
};
use tokio::{
    net::{TcpListener, TcpStream},
    sync::Semaphore,
};
use tokio_tungstenite::{MaybeTlsStream, accept_async, client_async};
use zeroize::Zeroizing;

const INDEX_HTML: &str = include_str!("../web/index.html");
const DEFAULT_N: usize = 5;
const DEFAULT_K: usize = 3;
const DEMO_EPOCH: u64 = 7;
const MAX_REQUEST_BODY: usize = 16 * 1024;
const NOISE_PREVIEW_DOMAIN: &[u8] = b"arkhub:core-demo:noise-session-preview:v1\0";

static NEXT_TEMP_ID: AtomicU64 = AtomicU64::new(1);
static SCENARIO_LOCK: Mutex<()> = Mutex::new(());

fn main() -> std::io::Result<()> {
    // Acceptance requirement: bind only to loopback, and let the OS choose a port.
    let listener = StdTcpListener::bind(("127.0.0.1", 0))?;
    let address = listener.local_addr()?;
    println!("core-demo listening on http://{address}");
    println!("Only 127.0.0.1 is bound. POST /api/run runs the local mock scenario.");

    for incoming in listener.incoming() {
        match incoming {
            Ok(stream) => {
                let port = address.port();
                let _ = thread::Builder::new()
                    .name("core-demo-http-client".to_owned())
                    .spawn(move || handle_client(stream, port));
            }
            Err(error) => eprintln!("HTTP accept failed: {error}"),
        }
    }
    Ok(())
}

#[derive(Debug)]
struct HttpRequest {
    method: String,
    path: String,
    headers: BTreeMap<String, String>,
    body: Vec<u8>,
}

fn handle_client(mut stream: StdTcpStream, port: u16) {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(8)));
    let request = match read_request(&stream) {
        Ok(request) => request,
        Err(error) => {
            write_json(
                &mut stream,
                400,
                &json!({"ok": false, "error": error}),
                port,
            );
            return;
        }
    };

    if let Err((status, message)) = validate_local_request(&request, port) {
        write_json(
            &mut stream,
            status,
            &json!({"ok": false, "error": message}),
            port,
        );
        return;
    }

    match (request.method.as_str(), request.path.as_str()) {
        ("GET", "/" | "/index.html") => write_response(
            &mut stream,
            200,
            "text/html; charset=utf-8",
            INDEX_HTML.as_bytes(),
            port,
        ),
        ("POST", "/api/run") => {
            let params = match parse_params(&request.body) {
                Ok(params) => params,
                Err(error) => {
                    write_json(
                        &mut stream,
                        400,
                        &json!({"ok": false, "error": error}),
                        port,
                    );
                    return;
                }
            };
            match run_scenario(params.n, params.k) {
                Ok(result) => write_json(&mut stream, 200, &result, port),
                Err(error) => write_json(
                    &mut stream,
                    500,
                    &json!({"ok": false, "error": error}),
                    port,
                ),
            }
        }
        _ => write_json(
            &mut stream,
            404,
            &json!({
                "ok": false,
                "error": "not found",
                "method": request.method,
                "path": request.path
            }),
            port,
        ),
    }
}

fn read_request(stream: &StdTcpStream) -> Result<HttpRequest, String> {
    let reader_stream = stream.try_clone().map_err(|error| error.to_string())?;
    let mut reader = BufReader::new(reader_stream);
    let mut request_line = String::new();
    reader
        .read_line(&mut request_line)
        .map_err(|error| error.to_string())?;
    let mut parts = request_line.split_whitespace();
    let method = parts
        .next()
        .ok_or_else(|| "missing HTTP method".to_owned())?
        .to_owned();
    let target = parts
        .next()
        .ok_or_else(|| "missing request target".to_owned())?;
    let path = target.split('?').next().unwrap_or(target).to_owned();

    let mut headers = BTreeMap::new();
    loop {
        let mut line = String::new();
        let read = reader
            .read_line(&mut line)
            .map_err(|error| error.to_string())?;
        if read == 0 {
            return Err("incomplete HTTP headers".to_owned());
        }
        if line == "\r\n" || line == "\n" {
            break;
        }
        let (name, value) = line
            .split_once(':')
            .ok_or_else(|| "malformed HTTP header".to_owned())?;
        headers.insert(name.trim().to_ascii_lowercase(), value.trim().to_owned());
    }

    if headers
        .get("transfer-encoding")
        .is_some_and(|value| !value.eq_ignore_ascii_case("identity"))
    {
        return Err("chunked request bodies are not supported".to_owned());
    }
    let content_length = headers
        .get("content-length")
        .map(|value| {
            value
                .parse::<usize>()
                .map_err(|_| "invalid Content-Length".to_owned())
        })
        .transpose()?
        .unwrap_or(0);
    if content_length > MAX_REQUEST_BODY {
        return Err("request body is too large".to_owned());
    }
    let mut body = vec![0_u8; content_length];
    reader
        .read_exact(&mut body)
        .map_err(|error| format!("incomplete request body: {error}"))?;

    Ok(HttpRequest {
        method,
        path,
        headers,
        body,
    })
}

fn validate_local_request(request: &HttpRequest, port: u16) -> Result<(), (u16, String)> {
    let expected_host = format!("127.0.0.1:{port}");
    let localhost_host = format!("localhost:{port}");
    let host = request
        .headers
        .get("host")
        .ok_or((400, "Host header required".to_owned()))?;
    if host != &expected_host && host != &localhost_host {
        return Err((403, "loopback Host header required".to_owned()));
    }
    if let Some(origin) = request.headers.get("origin") {
        let expected_origin = format!("http://{host}");
        if origin != &expected_origin {
            return Err((403, "same-origin request required".to_owned()));
        }
    }
    if request.method == "POST"
        && request.headers.get("content-type").is_none_or(|value| {
            !value
                .split(';')
                .next()
                .unwrap_or("")
                .eq_ignore_ascii_case("application/json")
        })
    {
        return Err((415, "application/json required".to_owned()));
    }
    Ok(())
}

fn write_json(stream: &mut StdTcpStream, status: u16, value: &Value, port: u16) {
    let body = serde_json::to_vec(value)
        .unwrap_or_else(|_| br#"{"ok":false,"error":"JSON encoding failed"}"#.to_vec());
    write_response(
        stream,
        status,
        "application/json; charset=utf-8",
        &body,
        port,
    );
}

fn write_response(
    stream: &mut StdTcpStream,
    status: u16,
    content_type: &str,
    body: &[u8],
    _port: u16,
) {
    let reason = match status {
        200 => "OK",
        400 => "Bad Request",
        403 => "Forbidden",
        404 => "Not Found",
        415 => "Unsupported Media Type",
        500 => "Internal Server Error",
        _ => "Response",
    };
    let csp = "default-src 'self'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'; img-src 'self' data:; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'";
    let header = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\nX-Frame-Options: DENY\r\nContent-Security-Policy: {csp}\r\n\r\n",
        body.len()
    );
    let _ = stream.write_all(header.as_bytes());
    let _ = stream.write_all(body);
    let _ = stream.flush();
}

#[derive(Clone, Copy)]
struct RunParams {
    n: usize,
    k: usize,
}

fn parse_params(body: &[u8]) -> Result<RunParams, String> {
    let value = if body.is_empty() {
        json!({})
    } else {
        serde_json::from_slice::<Value>(body).map_err(|error| format!("invalid JSON: {error}"))?
    };
    if !value.is_object() {
        return Err("request body must be a JSON object".to_owned());
    }
    let n = json_usize(&value, "n", DEFAULT_N)?;
    let k = json_usize(&value, "k", DEFAULT_K)?;
    if !(3..=8).contains(&n) {
        return Err("n must be between 3 and 8 for the local demo".to_owned());
    }
    if k < 2 || k > n {
        return Err("k must satisfy 2 <= k <= n".to_owned());
    }
    Ok(RunParams { n, k })
}

fn json_usize(value: &Value, field: &str, default: usize) -> Result<usize, String> {
    match value.get(field) {
        None => Ok(default),
        Some(value) => value
            .as_u64()
            .and_then(|number| usize::try_from(number).ok())
            .ok_or_else(|| format!("{field} must be an unsigned integer")),
    }
}

fn run_scenario(n: usize, k: usize) -> Result<Value, String> {
    let _guard = SCENARIO_LOCK
        .lock()
        .map_err(|_| "scenario lock was poisoned".to_owned())?;
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .map_err(|error| format!("cannot create Tokio runtime: {error}"))?;
    runtime.block_on(run_scenario_async(n, k))
}

struct Participant {
    identifier: Identifier,
    peer_id: PeerId,
    identity: NoiseIdentity,
    round1_secret: Option<frost::dkg::Round1Secret>,
    round1_package: frost::dkg::Round1Package,
    round2_secret: Option<frost::dkg::Round2Secret>,
    round2_local: BTreeMap<Identifier, frost::dkg::Round2Package>,
}

type SessionMesh = BTreeMap<Identifier, BTreeMap<Identifier, NoiseSession>>;

#[derive(Serialize)]
struct ManifestEntry {
    identifier: Vec<u8>,
    digest: [u8; 32],
}

async fn run_scenario_async(n: usize, k: usize) -> Result<Value, String> {
    let temp = DemoTempDir::create()?;
    let n_u16 = u16::try_from(n).map_err(|_| "n does not fit u16".to_owned())?;
    let k_u16 = u16::try_from(k).map_err(|_| "k does not fit u16".to_owned())?;
    let n_u8 = u8::try_from(n).map_err(|_| "n does not fit u8".to_owned())?;
    let k_u8 = u8::try_from(k).map_err(|_| "k does not fit u8".to_owned())?;
    let mut steps = Vec::new();
    let mut participants = Vec::with_capacity(n);
    let mut roster_members = BTreeMap::new();

    for number in 1..=n_u16 {
        let identifier = Identifier::try_from(number).map_err(|error| error.to_string())?;
        let peer_id = PeerId::new(format!("core-demo-peer-{number}"));
        let identity = NoiseIdentity::generate().map_err(|error| error.to_string())?;
        let mut rng = frost::FallibleOsRng;
        let (round1_secret, round1_package) =
            frost::dkg::dkg_part1(identifier, n_u16, k_u16, &mut rng)
                .map_err(|error| format!("FROST DKG round 1 failed: {error}"))?;
        roster_members.insert(identifier, peer_id.clone());
        participants.push(Participant {
            identifier,
            peer_id,
            identity,
            round1_secret: Some(round1_secret),
            round1_package,
            round2_secret: None,
            round2_local: BTreeMap::new(),
        });
    }
    let roster = ParticipantRoster::new(roster_members).map_err(|error| error.to_string())?;
    if roster.len() != n {
        return Err("participant roster count changed unexpectedly".to_owned());
    }
    steps.push(step(
        "setup",
        "Setup",
        format!("Prepared a {k}-of-{n} FROST roster for epoch {DEMO_EPOCH}."),
        json!({
            "n": n,
            "k": k,
            "epoch_id": DEMO_EPOCH,
            "participants": participants.iter().map(|peer| peer.peer_id.as_str()).collect::<Vec<_>>(),
            "transport": "local test-only paired WebSocket streams"
        }),
    ));

    let mut sessions = SessionMesh::new();
    for participant in &participants {
        sessions.insert(participant.identifier, BTreeMap::new());
    }
    let mut stream_to_close: Option<Stream> = None;
    for left_index in 0..n {
        for right_index in (left_index + 1)..n {
            let (left_stream, right_stream) = stream_pair().await?;
            if left_index == 0 && right_index == 1 {
                stream_to_close = Some(left_stream.clone());
            }
            let left = &participants[left_index];
            let right = &participants[right_index];
            let expected_left =
                ExpectedPeer::new(right.peer_id.clone(), *right.identity.public_key())
                    .map_err(|error| error.to_string())?;
            let expected_right =
                ExpectedPeer::new(left.peer_id.clone(), *left.identity.public_key())
                    .map_err(|error| error.to_string())?;
            let (left_session, right_session) = tokio::join!(
                handshake_initiator(
                    left_stream,
                    &left.identity,
                    left.peer_id.clone(),
                    &expected_left,
                ),
                handshake_responder(
                    right_stream,
                    &right.identity,
                    right.peer_id.clone(),
                    &expected_right,
                ),
            );
            let left_session =
                left_session.map_err(|error| format!("Noise XX initiator: {error}"))?;
            let right_session =
                right_session.map_err(|error| format!("Noise XX responder: {error}"))?;
            sessions
                .get_mut(&left.identifier)
                .ok_or_else(|| "missing left session map".to_owned())?
                .insert(right.identifier, left_session);
            sessions
                .get_mut(&right.identifier)
                .ok_or_else(|| "missing right session map".to_owned())?
                .insert(left.identifier, right_session);
        }
    }

    let pair_left = participants
        .first()
        .ok_or_else(|| "empty participant list".to_owned())?;
    let pair_right = participants
        .get(1)
        .ok_or_else(|| "second participant is missing".to_owned())?;
    let left_session = get_session(&sessions, pair_left.identifier, pair_right.identifier)?;
    let right_session = get_session(&sessions, pair_right.identifier, pair_left.identifier)?;
    let probe = b"core-demo-noise-session-probe-v1";
    left_session
        .send(probe)
        .await
        .map_err(|error| format!("Noise probe send failed: {error}"))?;
    let echoed_probe = right_session
        .recv()
        .await
        .map_err(|error| format!("Noise probe receive failed: {error}"))?;
    if echoed_probe.as_slice() != probe {
        return Err("Noise XX post-handshake probe differed at the recipient".to_owned());
    }
    let fingerprint = session_preview(
        &pair_left.peer_id,
        pair_left.identity.public_key(),
        &pair_right.peer_id,
        pair_right.identity.public_key(),
        probe,
    );
    steps.push(step(
        "noise",
        "Noise XX handshake",
        format!("{} pinned, encrypted peer sessions established.", sessions.len() * (n - 1) / 2),
        json!({
            "pattern": "Noise_XX_25519_ChaChaPoly_SHA256",
            "authenticated_pair_count": n * (n - 1) / 2,
            "probe_roundtrip": "verified",
            "sample_pair": [pair_left.peer_id.as_str(), pair_right.peer_id.as_str()],
            "k_session_hex": hex(&fingerprint[..16]),
            "k_session_is_raw_key": false,
            "k_session_note": "Demo fingerprint only: core intentionally does not expose the Noise AEAD key."
        }),
    ));

    // Round 1: each participant sends the exact same canonical package bytes to
    // every other peer. Each receiver re-hashes and records the sender's package.
    let mut round1_bytes = Vec::with_capacity(n);
    let mut round1_hashes = BTreeMap::new();
    for participant in &participants {
        let bytes = canonical_json_bytes(&participant.round1_package)?;
        let digest = sha256(&bytes);
        round1_hashes.insert(participant.identifier, digest);
        round1_bytes.push(bytes);
    }
    let mut round1_remote: Vec<BTreeMap<Identifier, frost::dkg::Round1Package>> =
        (0..n).map(|_| BTreeMap::new()).collect();
    for sender_index in 0..n {
        let sender_id = participants[sender_index].identifier;
        for recipient_index in 0..n {
            if sender_index == recipient_index {
                continue;
            }
            let recipient_id = participants[recipient_index].identifier;
            get_session(&sessions, sender_id, recipient_id)?
                .send(&round1_bytes[sender_index])
                .await
                .map_err(|error| format!("round1 broadcast send failed: {error}"))?;
            let received = get_session(&sessions, recipient_id, sender_id)?
                .recv()
                .await
                .map_err(|error| format!("round1 broadcast receive failed: {error}"))?;
            let package: frost::dkg::Round1Package = serde_json::from_slice(&received)
                .map_err(|error| format!("round1 package decode failed: {error}"))?;
            if package != participants[sender_index].round1_package
                || sha256(&received) != round1_hashes[&sender_id]
            {
                return Err(format!(
                    "round1 broadcast from {} changed for recipient {}",
                    participants[sender_index].peer_id.as_str(),
                    participants[recipient_index].peer_id.as_str()
                ));
            }
            round1_remote[recipient_index].insert(sender_id, package);
        }
    }

    let manifest_entries = participants
        .iter()
        .map(|participant| ManifestEntry {
            identifier: participant.identifier.serialize(),
            digest: round1_hashes[&participant.identifier],
        })
        .collect::<Vec<_>>();
    let manifest_bytes = canonical_json_bytes(&manifest_entries)?;
    let manifest_hash = sha256(&manifest_bytes);
    let mut manifests_match = true;
    for sender_index in 0..n {
        let sender_id = participants[sender_index].identifier;
        for recipient_index in 0..n {
            if sender_index == recipient_index {
                continue;
            }
            let recipient_id = participants[recipient_index].identifier;
            get_session(&sessions, sender_id, recipient_id)?
                .send(&manifest_bytes)
                .await
                .map_err(|error| format!("round1 manifest send failed: {error}"))?;
            let received = get_session(&sessions, recipient_id, sender_id)?
                .recv()
                .await
                .map_err(|error| format!("round1 manifest receive failed: {error}"))?;
            manifests_match &= received.as_slice() == manifest_bytes.as_slice();
        }
    }
    for recipient_index in 0..n {
        for sender_index in 0..n {
            if recipient_index != sender_index
                && !round1_remote[recipient_index]
                    .contains_key(&participants[sender_index].identifier)
            {
                manifests_match = false;
            }
        }
    }
    if !manifests_match {
        return Err("round1 package manifests did not match across the roster".to_owned());
    }
    let package_hashes: Vec<Value> = participants
        .iter()
        .map(|participant| {
            json!({
                "peer": participant.peer_id.as_str(),
                "package_sha256": hex(&round1_hashes[&participant.identifier])
            })
        })
        .collect();
    steps.push(step(
        "dkg-round1",
        "DKG round 1 · broadcast + manifest",
        "Every peer received identical bytes per sender; the full-roster manifest hash matches.",
        json!({
            "broadcast_transmissions": n * (n - 1),
            "manifest_hash_sha256": hex(&manifest_hash),
            "manifest_matches_all_peers": true,
            "per_sender_package_hashes": package_hashes
        }),
    ));

    // Round 2: FROST produces a different package for every recipient. The
    // payloads travel on the already-authenticated Noise channels.
    for index in 0..n {
        let secret = participants[index]
            .round1_secret
            .take()
            .ok_or_else(|| "round1 secret was already consumed".to_owned())?;
        let (round2_secret, round2_local) = frost::dkg::dkg_part2(secret, &round1_remote[index])
            .map_err(|error| format!("FROST DKG round 2 failed: {error}"))?;
        participants[index].round2_secret = Some(round2_secret);
        participants[index].round2_local = round2_local;
    }
    let mut round2_remote: Vec<BTreeMap<Identifier, frost::dkg::Round2Package>> =
        (0..n).map(|_| BTreeMap::new()).collect();
    let mut round2_deliveries = Vec::with_capacity(n * (n - 1));
    let mut round2_hashes_by_sender: BTreeMap<Identifier, BTreeSet<String>> = BTreeMap::new();
    for sender_index in 0..n {
        let sender_id = participants[sender_index].identifier;
        let packages = &participants[sender_index].round2_local;
        for (recipient_id, package) in packages {
            let recipient_index = participants
                .iter()
                .position(|participant| participant.identifier == *recipient_id)
                .ok_or_else(|| "round2 recipient is not in the roster".to_owned())?;
            let bytes = canonical_json_bytes(package)?;
            let digest = sha256(&bytes);
            let digest_hex = hex(&digest);
            round2_hashes_by_sender
                .entry(sender_id)
                .or_default()
                .insert(digest_hex.clone());
            get_session(&sessions, sender_id, *recipient_id)?
                .send(&bytes)
                .await
                .map_err(|error| format!("round2 send failed: {error}"))?;
            let received = get_session(&sessions, *recipient_id, sender_id)?
                .recv()
                .await
                .map_err(|error| format!("round2 receive failed: {error}"))?;
            let remote_package: frost::dkg::Round2Package = serde_json::from_slice(&received)
                .map_err(|error| format!("round2 package decode failed: {error}"))?;
            if remote_package != *package || sha256(&received) != digest {
                return Err(format!(
                    "round2 package from {} to {} changed in transit",
                    participants[sender_index].peer_id.as_str(),
                    participants[recipient_index].peer_id.as_str()
                ));
            }
            round2_remote[recipient_index].insert(sender_id, remote_package);
            round2_deliveries.push(json!({
                "from": participants[sender_index].peer_id.as_str(),
                "to": participants[recipient_index].peer_id.as_str(),
                "package_sha256": digest_hex
            }));
        }
    }
    let recipient_specific = round2_hashes_by_sender
        .values()
        .all(|hashes| hashes.len() == n.saturating_sub(1));
    if !recipient_specific {
        return Err("round2 did not produce distinct per-recipient packages".to_owned());
    }
    steps.push(step(
        "dkg-round2",
        "DKG round 2 · per recipient",
        "Confidential Noise sessions delivered distinct FROST packages to each intended recipient.",
        json!({
            "deliveries": round2_deliveries.len(),
            "recipient_specific_for_each_sender": recipient_specific,
            "packages": round2_deliveries
        }),
    ));

    // Round 3: every participant combines the received packages locally, then
    // confirms the same public-package digest with all peers.
    let mut key_packages = BTreeMap::<Identifier, KeyPackage>::new();
    let mut public_packages = Vec::<PublicKeyPackage>::with_capacity(n);
    for index in 0..n {
        let round2_secret = participants[index]
            .round2_secret
            .take()
            .ok_or_else(|| "round2 secret was already consumed".to_owned())?;
        let (key_package, public_package) =
            frost::dkg::dkg_part3(round2_secret, &round1_remote[index], &round2_remote[index])
                .map_err(|error| format!("FROST DKG round 3 failed: {error}"))?;
        if public_package.min_signers() != Some(k_u16) {
            return Err("DKG returned an unexpected minimum signer count".to_owned());
        }
        key_packages.insert(participants[index].identifier, key_package);
        public_packages.push(public_package);
    }
    let public_package = public_packages
        .first()
        .ok_or_else(|| "DKG did not produce a public key package".to_owned())?
        .clone();
    let group_key_bytes = public_package
        .verifying_key()
        .serialize()
        .map_err(|error| format!("cannot serialize FROST group key: {error}"))?;
    let public_package_bytes = canonical_json_bytes(&public_package)?;
    let public_package_hash = sha256(&public_package_bytes);
    let mut public_packages_match = true;
    for (index, package) in public_packages.iter().enumerate() {
        public_packages_match &= package == &public_package;
        let sender_hash = sha256(&canonical_json_bytes(package)?);
        public_packages_match &= sender_hash == public_package_hash;
        let sender_id = participants[index].identifier;
        for recipient_index in 0..n {
            if index == recipient_index {
                continue;
            }
            let recipient_id = participants[recipient_index].identifier;
            get_session(&sessions, sender_id, recipient_id)?
                .send(&sender_hash)
                .await
                .map_err(|error| format!("round3 confirmation send failed: {error}"))?;
            let received = get_session(&sessions, recipient_id, sender_id)?
                .recv()
                .await
                .map_err(|error| format!("round3 confirmation receive failed: {error}"))?;
            public_packages_match &= received.as_slice() == sender_hash;
        }
    }
    if !public_packages_match {
        return Err("DKG round3 public package confirmation did not match".to_owned());
    }
    let group = GroupPublicState::new(DEMO_EPOCH, public_package.clone())
        .map_err(|error| format!("invalid FROST group public state: {error}"))?;
    steps.push(step(
        "dkg-round3",
        "DKG round 3 · group key confirmation",
        "All participants derived the same FROST public package and verifying key.",
        json!({
            "group_public_key_hex": hex(&group_key_bytes),
            "public_package_sha256": hex(&public_package_hash),
            "equal_for_all_participants": true,
            "confirmation_transmissions": n * (n - 1)
        }),
    ));

    // Sign a real core ProtocolMessage with k FROST participants.
    let nonce_dir = temp.path().join("nonce-registries");
    fs::create_dir_all(&nonce_dir).map_err(|error| error.to_string())?;
    let mut message = ProtocolMessage::new(
        "demo",
        participants[0].peer_id.as_str(),
        DEMO_EPOCH,
        TimestampOrExpiry::Expiry(1_900_000_000_000),
        json!({
            "body": "signed by the demo FROST group",
            "purpose": "core protocol visualizer",
            "n": n,
            "k": k
        }),
    )
    .map_err(|error| format!("cannot build ProtocolMessage: {error}"))?;
    let signing_bytes = message
        .signing_bytes()
        .map_err(|error| format!("cannot canonicalize message for signing: {error}"))?;
    let signature = sign_bytes(
        &key_packages,
        &public_package,
        &nonce_dir,
        "protocol-message",
        &signing_bytes,
    )?;
    message
        .attach_signature(&signature, &group)
        .map_err(|error| format!("cannot attach FROST signature: {error}"))?;
    group
        .verify_message(&message)
        .map_err(|error| format!("ProtocolMessage signature failed verification: {error}"))?;
    steps.push(step(
        "sign",
        "Sign · ProtocolMessage",
        "The k-of-n FROST aggregate signature verified against the DKG group key.",
        json!({
            "epoch_id": message.epoch_id,
            "message_id": message.message_id.to_hex(),
            "signature_hex": message.signature,
            "signature_bytes": 64,
            "verified": true
        }),
    ));

    // Write through storage::Storage: the LMDB key is the core's opaque H(id),
    // while the raw value is nonce || ciphertext || Poly1305 tag.
    let storage_path = temp.path().join("message-lmdb");
    let storage = Storage::open(&storage_path, &[0x42; 32])
        .map_err(|error| format!("cannot open temporary encrypted LMDB: {error}"))?;
    let storage_key = opaque_message_key(&message.message_id);
    let plaintext = message
        .canonical_bytes()
        .map_err(|error| format!("cannot encode signed message: {error}"))?;
    storage
        .put(&storage_key, &plaintext)
        .map_err(|error| format!("Storage::put failed: {error}"))?;
    let raw_value = storage
        .get_raw(&storage_key)
        .map_err(|error| format!("Storage::get_raw failed: {error}"))?
        .ok_or_else(|| "Storage::get_raw returned no record after put".to_owned())?;
    let loaded_plaintext = storage
        .get(&storage_key)
        .map_err(|error| format!("Storage::get failed: {error}"))?
        .ok_or_else(|| "Storage::get returned no plaintext after put".to_owned())?;
    let storage_roundtrip_ok = loaded_plaintext.as_slice() == plaintext.as_slice();
    if !storage_roundtrip_ok {
        return Err("Storage::get plaintext differed from the original message".to_owned());
    }
    let plaintext_text = String::from_utf8_lossy(&loaded_plaintext).into_owned();
    steps.push(step(
        "storage",
        "Storage · encrypted LMDB",
        "Storage::put/get round-tripped the signed message; the raw record is encrypted at rest.",
        json!({
            "key_label": "H(message_id) via core::store::opaque_message_key",
            "key_hex": hex(&storage_key),
            "raw_value_layout": "nonce (24 B) || ciphertext || tag (16 B)",
            "raw_value_bytes": raw_value.len(),
            "nonce_ciphertext_tag_hex": hex(&raw_value),
            "get_returns_plaintext": storage_roundtrip_ok,
            "plaintext_utf8": plaintext_text
        }),
    ));

    let trusted = TrustedThreshold::new(k_u8, n_u8)
        .map_err(|error| format!("cannot construct trusted SSS threshold: {error}"))?;
    let secret = b"mock shares are still validated by the real core bridge";
    let shares = sss_bridge::split_secret(secret, trusted, &mut rand::rng())
        .map_err(|error| format!("SSS split failed: {error}"))?;
    let share_sender = participants[0].identifier;
    let share_receiver = participants[1].identifier;
    let mut authenticated_shares = Vec::with_capacity(k.saturating_sub(1));
    for share in shares.iter().take(k.saturating_sub(1)) {
        let (sent, received) = tokio::join!(
            sss_bridge::send_share(
                get_session(&sessions, share_sender, share_receiver)?,
                share,
                trusted,
            ),
            sss_bridge::receive_share(
                get_session(&sessions, share_receiver, share_sender)?,
                trusted,
                Some(secret.len()),
            )
        );
        sent.map_err(|error| format!("SSS share send failed: {error}"))?;
        authenticated_shares
            .push(received.map_err(|error| format!("SSS share receive failed: {error}"))?);
    }
    let insufficient_result = sss_bridge::reconstruct_secret(authenticated_shares, trusted);
    let insufficient_ok = matches!(
        insufficient_result,
        Err(CoreError::Sss(ark_core::sss::SssError::InsufficientShares))
    );
    if !insufficient_ok {
        return Err("k-1 authenticated shares did not produce InsufficientShares".to_owned());
    }
    steps.push(step(
        "failure-insufficient-shares",
        "Failure · k−1 shares",
        "Reconstruction rejected fewer than the trusted threshold.",
        json!({
            "provided_shares": k - 1,
            "required_shares": k,
            "error": "InsufficientShares",
            "rejected": true
        }),
    ));

    let tampered_share = shares
        .first()
        .ok_or_else(|| "SSS split returned no shares".to_owned())?;
    let mut tampered_record = Vec::with_capacity(9 + tampered_share.data().len());
    tampered_record.extend_from_slice(b"ASSS");
    tampered_record.push(1); // share record version
    tampered_record.push(trusted.threshold());
    tampered_record.push(tampered_share.index());
    let share_len = u16::try_from(tampered_share.data().len())
        .map_err(|_| "share is too large for the demo record".to_owned())?;
    tampered_record.extend_from_slice(&share_len.to_be_bytes());
    tampered_record.extend_from_slice(tampered_share.data());
    // Corrupt trusted-threshold metadata in an otherwise well-formed record.
    tampered_record[5] = trusted.threshold().saturating_add(1);
    let (sent, tampered_receive) = tokio::join!(
        get_session(&sessions, share_sender, share_receiver)?.send(&tampered_record),
        sss_bridge::receive_share(
            get_session(&sessions, share_receiver, share_sender)?,
            trusted,
            Some(secret.len()),
        )
    );
    sent.map_err(|error| format!("tampered-record transport send failed: {error}"))?;
    let tampered_share_error = match tampered_receive {
        Err(CoreError::ThresholdMismatch { expected, actual })
            if expected == trusted.threshold() && actual != expected =>
        {
            "ThresholdMismatch"
        }
        Err(CoreError::InvalidShareRecord) => "InvalidShareRecord",
        Err(error) => {
            return Err(format!(
                "tampered share failed for an unexpected reason: {error}"
            ));
        }
        Ok(_) => return Err("tampered share was unexpectedly accepted".to_owned()),
    };
    steps.push(step(
        "failure-tampered-share",
        "Failure · tampered share",
        "The share record's changed threshold metadata was rejected by the core bridge.",
        json!({
            "error": tampered_share_error,
            "rejected": true,
            "transport": "Noise-authenticated mock channel"
        }),
    ));

    let config_bytes = serde_json::to_vec(&ark_core::net::TransportConfig::default())
        .map_err(|error| format!("cannot serialize TransportConfig: {error}"))?;
    let config_signature = sign_bytes(
        &key_packages,
        &public_package,
        &nonce_dir,
        "transport-config",
        &config_bytes,
    )?;
    let valid_envelope = json!({
        "payload": hex(&config_bytes),
        "signature": hex(config_signature.as_ref())
    });
    let valid_envelope_bytes = serde_json::to_vec(&valid_envelope)
        .map_err(|error| format!("cannot serialize signed config envelope: {error}"))?;
    group
        .verify_transport_config(&valid_envelope_bytes)
        .map_err(|error| format!("freshly signed TransportConfig was rejected: {error}"))?;

    let mut tampered_config_bytes = config_bytes;
    let last_byte = tampered_config_bytes
        .last_mut()
        .ok_or_else(|| "TransportConfig serialization was empty".to_owned())?;
    *last_byte ^= 1;
    let tampered_envelope = json!({
        "payload": hex(&tampered_config_bytes),
        "signature": hex(config_signature.as_ref())
    });
    let tampered_envelope_bytes = serde_json::to_vec(&tampered_envelope)
        .map_err(|error| format!("cannot serialize tampered config envelope: {error}"))?;
    let config_rejected = matches!(
        group.verify_transport_config(&tampered_envelope_bytes),
        Err(CoreError::InvalidConfigSignature)
    );
    if !config_rejected {
        return Err("tampered TransportConfig did not return InvalidConfigSignature".to_owned());
    }
    steps.push(step(
        "failure-tampered-config",
        "Failure · tampered TransportConfig",
        "A changed signed payload was rejected before configuration deserialization.",
        json!({
            "error": "InvalidConfigSignature",
            "valid_config_signature_accepted": true,
            "tampered_payload_rejected": true
        }),
    ));

    let close_target = stream_to_close
        .take()
        .ok_or_else(|| "no mock stream was retained for the close test".to_owned())?;
    close_target.close().await;
    let close_result = get_session(&sessions, share_sender, share_receiver)?
        .send(b"send-after-stream-close")
        .await;
    let stream_closed = matches!(
        close_result,
        Err(CoreError::Transport(TransportError::StreamClosed))
    );
    if !stream_closed {
        return Err(format!(
            "send after closing net::Stream did not return StreamClosed: {close_result:?}"
        ));
    }
    steps.push(step(
        "failure-stream-closed",
        "Failure · send after close()",
        "A send through the closed underlying net::Stream returned StreamClosed.",
        json!({
            "error": "StreamClosed",
            "rejected": true
        }),
    ));

    drop(storage);
    for peer_sessions in sessions.values() {
        for session in peer_sessions.values() {
            session.close().await;
        }
    }
    drop(temp);

    steps.push(step(
        "summary",
        "Summary",
        "ALL OK",
        json!({
            "all_ok": true,
            "scenario": format!("FROST {k}-of-{n}, epoch {DEMO_EPOCH}"),
            "checks_passed": steps.len()
        }),
    ));
    Ok(json!({
        "ok": true,
        "all_ok": true,
        "demo_only": true,
        "n": n,
        "k": k,
        "epoch_id": DEMO_EPOCH,
        "steps": steps
    }))
}

fn step(id: &str, title: &str, summary: impl Into<String>, details: Value) -> Value {
    json!({
        "id": id,
        "title": title,
        "ok": true,
        "summary": summary.into(),
        "details": details
    })
}

fn get_session(
    sessions: &SessionMesh,
    from: Identifier,
    to: Identifier,
) -> Result<&NoiseSession, String> {
    sessions
        .get(&from)
        .and_then(|peers| peers.get(&to))
        .ok_or_else(|| format!("missing Noise session from {from:?} to {to:?}"))
}

fn canonical_json_bytes<T: Serialize>(value: &T) -> Result<Zeroizing<Vec<u8>>, String> {
    let mut bytes = Zeroizing::new(Vec::new());
    serde_json_canonicalizer::to_writer(value, &mut *bytes)
        .map_err(|error| format!("JCS serialization failed: {error}"))?;
    Ok(bytes)
}

fn sign_bytes(
    keys: &BTreeMap<Identifier, KeyPackage>,
    public: &PublicKeyPackage,
    nonce_root: &Path,
    registry_label: &str,
    message: &[u8],
) -> Result<Signature, String> {
    let threshold = public
        .min_signers()
        .ok_or_else(|| "FROST public package has no threshold".to_owned())?
        as usize;
    if threshold < 2 || keys.len() < threshold {
        return Err("not enough FROST key packages to sign".to_owned());
    }
    let mut nonces = BTreeMap::<Identifier, SigningNonces>::new();
    let mut commitments = BTreeMap::new();
    for (slot, (identifier, key)) in keys.iter().take(threshold).enumerate() {
        let path = nonce_root.join(format!("{registry_label}-signer-{slot}.registry"));
        if !path.exists() {
            frost::initialize_nonce_registry(&path, key)
                .map_err(|error| format!("cannot initialize nonce registry: {error}"))?;
        }
        let mut rng = frost::FallibleOsRng;
        let (nonce, commitment) = frost::commit_persistent(key, &mut rng, &path)
            .map_err(|error| format!("persistent FROST commitment failed: {error}"))?;
        nonces.insert(*identifier, nonce);
        commitments.insert(*identifier, commitment);
    }
    let package = SigningPackage::new(commitments, message);
    let mut shares = BTreeMap::new();
    for (identifier, nonce) in nonces {
        let share = frost::sign(&package, nonce, &keys[&identifier])
            .map_err(|error| format!("FROST signing share failed: {error}"))?;
        shares.insert(identifier, share);
    }
    frost::aggregate(&package, shares, public)
        .map_err(|error| format!("FROST signature aggregation failed: {error}"))
}

fn session_preview(
    initiator_id: &PeerId,
    initiator_key: &[u8; 32],
    responder_id: &PeerId,
    responder_key: &[u8; 32],
    probe: &[u8],
) -> [u8; 32] {
    let mut hash = Sha256::new();
    hash.update(NOISE_PREVIEW_DOMAIN);
    for (peer, key) in [(initiator_id, initiator_key), (responder_id, responder_key)] {
        let peer_bytes = peer.as_str().as_bytes();
        hash.update((peer_bytes.len() as u16).to_be_bytes());
        hash.update(peer_bytes);
        hash.update(key);
    }
    hash.update(probe);
    hash.finalize().into()
}

fn sha256(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}

fn hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut output = String::with_capacity(bytes.len().saturating_mul(2));
    for byte in bytes {
        output.push(HEX[(byte >> 4) as usize] as char);
        output.push(HEX[(byte & 0x0f) as usize] as char);
    }
    output
}

struct DemoTempDir {
    path: PathBuf,
}

impl DemoTempDir {
    fn create() -> Result<Self, String> {
        let root = std::env::temp_dir();
        for _ in 0..100 {
            let sequence = NEXT_TEMP_ID.fetch_add(1, Ordering::Relaxed);
            let path = root.join(format!(
                "arkhub-core-demo-{}-{sequence}",
                std::process::id()
            ));
            match fs::create_dir(&path) {
                Ok(()) => return Ok(Self { path }),
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(error) => {
                    return Err(format!("cannot create temporary demo directory: {error}"));
                }
            }
        }
        Err("could not allocate a unique temporary demo directory".to_owned())
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for DemoTempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

async fn stream_pair() -> Result<(Stream, Stream), String> {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .map_err(|error| format!("mock stream listener bind failed: {error}"))?;
    let address = listener
        .local_addr()
        .map_err(|error| format!("mock stream listener address failed: {error}"))?;
    let (client_socket, server_result) =
        tokio::join!(TcpStream::connect(address), listener.accept());
    let client_socket =
        client_socket.map_err(|error| format!("mock stream connect failed: {error}"))?;
    let server_socket = server_result
        .map_err(|error| format!("mock stream accept failed: {error}"))?
        .0;

    let client_io = MaybeTlsStream::Plain(client_socket);
    let server_io = MaybeTlsStream::Plain(server_socket);
    let (client_result, server_result) = tokio::join!(
        client_async("ws://127.0.0.1/", client_io),
        accept_async(server_io)
    );
    let client = client_result
        .map_err(|error| format!("mock WebSocket client handshake failed: {error}"))?
        .0;
    let server = server_result
        .map_err(|error| format!("mock WebSocket server handshake failed: {error}"))?;

    let permits = Arc::new(Semaphore::new(2));
    let client_permit = Arc::clone(&permits)
        .acquire_owned()
        .await
        .map_err(|error| format!("mock client stream permit failed: {error}"))?;
    let server_permit = Arc::clone(&permits)
        .acquire_owned()
        .await
        .map_err(|error| format!("mock server stream permit failed: {error}"))?;
    Ok((
        Stream::from_web_socket(TransportType::WebTunnel, client, client_permit),
        Stream::from_web_socket(TransportType::WebTunnel, server, server_permit),
    ))
}
