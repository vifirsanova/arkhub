//! Web GUI demo for the `storage` crate — a tiny synchronous HTTP server on
//! `std::net` (no async runtime, no web framework, no new dependencies).
//!
//! ```text
//! cargo run --example web -- --db ./demo-db --port 8080
//! ```
//!
//! The page walks through the mechanism: HKDF key derivation, the
//! `nonce ‖ ciphertext ‖ tag` record, nonce uniqueness, AEAD tamper detection,
//! the wrong-key case, and the fact that **key names are plaintext** while
//! values are not.
//!
//! How it uses the crate — deliberately boring:
//!
//! * The server keeps **only the master key** in memory (`Zeroizing`), per
//!   browser "session". It is never written to disk.
//! * Every API request opens the environment with `Storage::open`, performs one
//!   operation through the public API and drops the `Storage` again.
//! * `keys`, `tamper` and `scan` open LMDB directly through `heed` (no key) to
//!   show what is *really stored* — the same thing `examples/cli.rs` does.
//!
//! **Demo only.** The master key travels in a request body to a local server
//! and is held in that server's memory. The API requires the custom header
//! `X-Requested-With`, which a third-party web page cannot add without a CORS
//! preflight (never answered here), so cross-site requests cannot mutate the DB.

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use getrandom::SysRng;
use heed::types::Bytes;
use heed::{CommitOrAbort, Env, EnvOpenOptions};
use rand_core::TryRng;
use sha2::{Digest, Sha256};
use storage::{HKDF_INFO, HKDF_SALT, KEY_LEN, NONCE_LEN, Storage, StorageError, TAG_LEN};
use zeroize::Zeroizing;

const INDEX_HTML: &str = include_str!("web/index.html");
const MAX_BODY: usize = 1024 * 1024;
const REQUIRED_HEADER: &str = "ark-storage-demo";

fn main() {
    let mut db = PathBuf::from("./demo-db");
    let mut port: u16 = 8080;
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--db" => db = PathBuf::from(args.next().unwrap_or_default()),
            "--port" => port = args.next().and_then(|p| p.parse().ok()).unwrap_or(port),
            other => {
                eprintln!("unknown argument '{other}'");
                eprintln!("usage: cargo run --example web -- [--db DIR] [--port N]");
                std::process::exit(2);
            }
        }
    }

    let app = Arc::new(App {
        db,
        session: Mutex::new(None),
        db_lock: Mutex::new(()),
    });

    let listener = match TcpListener::bind(("0.0.0.0", port)) {
        Ok(l) => l,
        Err(e) => {
            eprintln!("cannot listen on port {port}: {e}");
            std::process::exit(2);
        }
    };
    eprintln!(
        "«Арк» storage demo — DB at '{}', listening on http://0.0.0.0:{port}  (Ctrl-C to stop)",
        app.db.display()
    );
    for stream in listener.incoming() {
        match stream {
            Ok(stream) => {
                let app = Arc::clone(&app);
                std::thread::spawn(move || {
                    serve(&app, stream);
                });
            }
            Err(e) => eprintln!("accept error: {e}"),
        }
    }
}

struct App {
    db: PathBuf,
    /// Master key of the current browser session; nothing else is retained.
    session: Mutex<Option<Arc<Session>>>,
    /// Serialises every DB access: heed allows one open environment per path,
    /// and `Storage::open` / direct `heed` opens must never overlap.
    db_lock: Mutex<()>,
}

struct Session {
    master: Zeroizing<Vec<u8>>,
    fingerprint: String,
    derived_hex: Zeroizing<String>,
}

/// One DB access: take the global lock, run `f`, release.
fn with_db<T, E>(app: &App, f: impl FnOnce(&Path) -> Result<T, E>) -> Result<T, E> {
    let _guard = app
        .db_lock
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    f(&app.db)
}

// ---------------------------------------------------------------------------
// HTTP plumbing
// ---------------------------------------------------------------------------

struct Request {
    method: String,
    path: String,
    has_marker: bool,
    body: Vec<u8>,
}

fn serve(app: &App, mut stream: TcpStream) {
    let Some(req) = read_request(&mut stream) else {
        respond(
            &mut stream,
            "400 Bad Request",
            "application/json",
            b"{\"error\":\"bad request\"}",
        );
        return;
    };
    if req.method == "GET" && req.path == "/" {
        respond(
            &mut stream,
            "200 OK",
            "text/html; charset=utf-8",
            INDEX_HTML.as_bytes(),
        );
        return;
    }
    if req.method == "GET" && req.path == "/api/health" {
        respond(&mut stream, "200 OK", "application/json", b"{\"ok\":true}");
        return;
    }
    let (status, body) = if !req.path.starts_with("/api/") {
        ("404 Not Found", "{\"error\":\"not found\"}".to_string())
    } else if !req.has_marker {
        // Cross-site requests from a browser cannot attach this header without a
        // CORS preflight, which this server never grants.
        (
            "403 Forbidden",
            "{\"error\":\"missing X-Requested-With header\"}".to_string(),
        )
    } else {
        route(app, &req)
    };
    respond(&mut stream, status, "application/json", body.as_bytes());
}

fn read_request(stream: &mut TcpStream) -> Option<Request> {
    let mut buf: Vec<u8> = Vec::with_capacity(4096);
    let mut chunk = [0u8; 4096];
    let header_end = loop {
        let n = stream.read(&mut chunk).ok()?;
        if n == 0 {
            return None;
        }
        buf.extend_from_slice(&chunk[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos;
        }
        if buf.len() > 64 * 1024 {
            return None;
        }
    };
    let head = String::from_utf8_lossy(&buf[..header_end]).into_owned();
    let mut lines = head.split("\r\n");
    let mut parts = lines.next()?.split_whitespace();
    let method = parts.next()?.to_string();
    let path = parts.next()?.split('?').next()?.to_string();

    let mut content_length = 0usize;
    let mut has_marker = false;
    for line in lines {
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        let name = name.trim().to_ascii_lowercase();
        let value = value.trim();
        match name.as_str() {
            "content-length" => content_length = value.parse().ok()?,
            "x-requested-with" if value.eq_ignore_ascii_case(REQUIRED_HEADER) => has_marker = true,
            _ => {}
        }
    }
    if content_length > MAX_BODY {
        return None;
    }
    let mut body = buf[header_end + 4..].to_vec();
    while body.len() < content_length {
        let n = stream.read(&mut chunk).ok()?;
        if n == 0 {
            return None;
        }
        body.extend_from_slice(&chunk[..n]);
    }
    body.truncate(content_length);
    Some(Request {
        method,
        path,
        has_marker,
        body,
    })
}

fn respond(stream: &mut TcpStream, status: &str, content_type: &str, body: &[u8]) {
    let head = format!(
        "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\n\
         Cache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\nConnection: close\r\n\r\n",
        body.len()
    );
    let _ = stream.write_all(head.as_bytes());
    let _ = stream.write_all(body);
    let _ = stream.flush();
}

/// `application/x-www-form-urlencoded` → decoded `(name, value)` pairs.
fn parse_form(body: &[u8]) -> Vec<(String, String)> {
    String::from_utf8_lossy(body)
        .split('&')
        .filter(|s| !s.is_empty())
        .map(|pair| {
            let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
            (percent_decode(k), percent_decode(v))
        })
        .collect()
}

fn percent_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b'%' if i + 2 < b.len() => {
                if let Ok(v) = u8::from_str_radix(&s[i + 1..i + 3], 16) {
                    out.push(v);
                    i += 3;
                } else {
                    out.push(b[i]);
                    i += 1;
                }
            }
            c => {
                out.push(c);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn field<'a>(form: &'a [(String, String)], name: &str) -> Option<&'a str> {
    form.iter()
        .find(|(k, _)| k == name)
        .map(|(_, v)| v.as_str())
}

/// JSON string literal with the minimal escaping needed for text/hex output.
fn jstr(s: &str) -> String {
    use std::fmt::Write;
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn to_hex(bytes: &[u8]) -> String {
    use std::fmt::Write;
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(s, "{b:02x}");
    }
    s
}

fn unhex(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) {
        return None;
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).ok())
        .collect()
}

// ---------------------------------------------------------------------------
// Routing
// ---------------------------------------------------------------------------

struct ApiError {
    status: &'static str,
    message: String,
}

impl ApiError {
    fn bad_request(msg: impl Into<String>) -> Self {
        Self {
            status: "400 Bad Request",
            message: msg.into(),
        }
    }
    fn lmdb(msg: String) -> Self {
        Self {
            status: "409 Conflict",
            message: msg,
        }
    }
    fn from_storage(e: &StorageError) -> Self {
        Self::lmdb(e.to_string())
    }
}

fn route(app: &App, req: &Request) -> (&'static str, String) {
    let form = parse_form(&req.body);
    let result: Result<String, ApiError> = match (req.method.as_str(), req.path.as_str()) {
        ("GET", "/api/state") => state(app),
        ("POST", "/api/session/open") => session_open(app, &form),
        ("POST", "/api/session/generate") => session_generate(app),
        ("POST", "/api/session/reveal") => session_reveal(app),
        ("POST", "/api/session/close") => session_close(app),
        ("POST", "/api/put") => put(app, &form),
        ("POST", "/api/get") => get(app, &form, false),
        ("POST", "/api/get-wrong-key") => get(app, &form, true),
        ("POST", "/api/delete") => delete(app, &form),
        ("POST", "/api/raw") => raw(app, &form),
        ("GET", "/api/keys") => keys(app),
        ("POST", "/api/tamper") => tamper(app, &form),
        ("POST", "/api/scan") => scan(app, &form),
        (m, p) => Err(ApiError::bad_request(format!("no route for {m} {p}"))),
    };
    match result {
        Ok(body) => ("200 OK", body),
        Err(e) => (e.status, format!("{{\"error\":{}}}", jstr(&e.message))),
    }
}

fn session(app: &App) -> Result<Arc<Session>, ApiError> {
    app.session
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clone()
        .ok_or_else(|| ApiError::bad_request("no session — open or generate a master key first"))
}

fn open_storage(db: &Path, master: &[u8]) -> Result<Storage, ApiError> {
    Storage::open(db, master).map_err(|e| ApiError::from_storage(&e))
}

/// Snapshot of everything the UI shows about the session and the DB.
fn state(app: &App) -> Result<String, ApiError> {
    let (open, fingerprint) = {
        let guard = app
            .session
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        match guard.as_ref() {
            Some(s) => (true, s.fingerprint.clone()),
            None => (false, String::new()),
        }
    };
    let (keys, data_file_bytes) = if app.db.is_dir() {
        with_db(app, |db| {
            let keys = keys_list(db).map(|k| k.len()).map_err(ApiError::lmdb)?;
            let size = std::fs::metadata(db.join("data.mdb")).map_or(0, |m| m.len());
            Ok::<_, ApiError>((keys, size))
        })?
    } else {
        (0, 0)
    };
    Ok(format!(
        "{{\"open\":{open},\"fingerprint\":{},\"db\":{},\"map_size\":{},\"keys\":{keys},\
         \"data_file_bytes\":{data_file_bytes},\"record_overhead\":{},\"nonce_len\":{NONCE_LEN},\
         \"tag_len\":{TAG_LEN},\"key_len\":{KEY_LEN},\"salt\":{},\"info\":{}}}",
        jstr(&fingerprint),
        jstr(&app.db.display().to_string()),
        storage::DEFAULT_MAP_SIZE,
        NONCE_LEN + TAG_LEN,
        jstr(std::str::from_utf8(HKDF_SALT).unwrap_or("")),
        jstr(std::str::from_utf8(HKDF_INFO).unwrap_or("")),
    ))
}

fn install_session(app: &App, master: Vec<u8>) -> Result<(), ApiError> {
    if master.len() < KEY_LEN {
        return Err(ApiError::bad_request(
            format!(
                "master key must be at least {KEY_LEN} bytes ({})",
                KEY_LEN * 2
            ) + " hex characters",
        ));
    }
    let derived = storage::derive_key(&master).map_err(|e| ApiError::from_storage(&e))?;
    let digest = Sha256::digest(&derived[..]);
    *app.session
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(Arc::new(Session {
        master: Zeroizing::new(master),
        fingerprint: to_hex(&digest[..8]),
        derived_hex: Zeroizing::new(to_hex(&derived[..])),
    }));
    Ok(())
}

fn session_open(app: &App, form: &[(String, String)]) -> Result<String, ApiError> {
    let hex = field(form, "key_hex").ok_or_else(|| ApiError::bad_request("missing key_hex"))?;
    let master =
        unhex(hex.trim()).ok_or_else(|| ApiError::bad_request("key_hex is not valid hex"))?;
    install_session(app, master)?;
    state(app)
}

/// Generate a fresh random 32-byte demo key with the OS CSPRNG and open the
/// session with it. The key is returned exactly once so the user can reuse it.
fn session_generate(app: &App) -> Result<String, ApiError> {
    let mut master = Zeroizing::new(vec![0u8; KEY_LEN]);
    SysRng
        .try_fill_bytes(&mut master[..])
        .map_err(|e| ApiError::bad_request(format!("OS random source failed: {e}")))?;
    let hex = to_hex(&master);
    install_session(app, master.to_vec())?;
    let mut body = state(app)?;
    body.insert_str(1, &format!("\"master_hex\":{},", jstr(&hex)));
    Ok(body)
}

fn session_reveal(app: &App) -> Result<String, ApiError> {
    let s = session(app)?;
    Ok(format!("{{\"derived_hex\":{}}}", jstr(&s.derived_hex)))
}

fn session_close(app: &App) -> Result<String, ApiError> {
    *app.session
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner) = None;
    state(app)
}

fn record_json(key: &str, raw: &[u8]) -> Result<String, ApiError> {
    if raw.len() < NONCE_LEN + TAG_LEN {
        return Err(ApiError::lmdb(
            "stored value is not a record of this crate".into(),
        ));
    }
    let (nonce, rest) = raw.split_at(NONCE_LEN);
    let (ciphertext, tag) = rest.split_at(rest.len() - TAG_LEN);
    Ok(format!(
        "{{\"found\":true,\"key\":{},\"record_hex\":{},\"record_len\":{},\"nonce_hex\":{},\
         \"ciphertext_hex\":{},\"tag_hex\":{}}}",
        jstr(key),
        jstr(&to_hex(raw)),
        raw.len(),
        jstr(&to_hex(nonce)),
        jstr(&to_hex(ciphertext)),
        jstr(&to_hex(tag)),
    ))
}

fn put(app: &App, form: &[(String, String)]) -> Result<String, ApiError> {
    let session = session(app)?;
    let key = field(form, "key").ok_or_else(|| ApiError::bad_request("missing key"))?;
    let value_hex =
        field(form, "value_hex").ok_or_else(|| ApiError::bad_request("missing value_hex"))?;
    let plaintext =
        unhex(value_hex).ok_or_else(|| ApiError::bad_request("value_hex is not valid hex"))?;

    with_db(app, |db| {
        let storage = open_storage(db, &session.master)?;
        let replaced = storage
            .get_raw(key.as_bytes())
            .map_err(|e| ApiError::from_storage(&e))?
            .is_some();
        storage
            .put(key.as_bytes(), &plaintext)
            .map_err(|e| ApiError::from_storage(&e))?;
        let raw = storage
            .get_raw(key.as_bytes())
            .map_err(|e| ApiError::from_storage(&e))?
            .ok_or_else(|| ApiError::lmdb("record vanished after put".into()))?;
        Ok(format!(
            "{{\"replaced\":{replaced},\"plaintext_hex\":{},\"plaintext_len\":{},{}}}",
            jstr(&to_hex(&plaintext)),
            plaintext.len(),
            record_json(key, &raw)?[1..].trim_end_matches('}'),
        ))
    })
}

fn get(app: &App, form: &[(String, String)], wrong_key: bool) -> Result<String, ApiError> {
    let session = session(app)?;
    let key = field(form, "key").ok_or_else(|| ApiError::bad_request("missing key"))?;
    // For the wrong-key demo, open with a different master key (every byte flipped).
    let master = if wrong_key {
        let mut m = session.master.to_vec();
        for b in &mut m {
            *b ^= 0xff;
        }
        Zeroizing::new(m)
    } else {
        session.master.clone()
    };
    with_db(app, |db| {
        let storage = open_storage(db, &master)?;
        match storage
            .get(key.as_bytes())
            .map_err(|e| ApiError::from_storage(&e))?
        {
            None => Ok("{\"found\":false}".to_string()),
            Some(pt) => Ok(format!(
                "{{\"found\":true,\"wrong_key\":{wrong_key},\"plaintext_hex\":{},\"plaintext_utf8\":{}}}",
                jstr(&to_hex(&pt)),
                jstr(&String::from_utf8_lossy(&pt)),
            )),
        }
    })
}

fn delete(app: &App, form: &[(String, String)]) -> Result<String, ApiError> {
    let session = session(app)?;
    let key = field(form, "key").ok_or_else(|| ApiError::bad_request("missing key"))?;
    with_db(app, |db| {
        let storage = open_storage(db, &session.master)?;
        let deleted = storage
            .delete(key.as_bytes())
            .map_err(|e| ApiError::from_storage(&e))?;
        Ok(format!("{{\"deleted\":{deleted}}}"))
    })
}

/// The stored record without decryption (`storage::read_raw`), split into parts.
fn raw(app: &App, form: &[(String, String)]) -> Result<String, ApiError> {
    let key = field(form, "key").ok_or_else(|| ApiError::bad_request("missing key"))?;
    with_db(app, |db| {
        match storage::read_raw(db, key.as_bytes()).map_err(|e| ApiError::from_storage(&e))? {
            None => Ok("{\"found\":false}".to_string()),
            Some(raw) => record_json(key, &raw),
        }
    })
}

struct KeyInfo {
    name: String,
    hex: String,
    record_len: usize,
}

fn keys_list(db: &Path) -> Result<Vec<KeyInfo>, String> {
    with_raw_db(db, |db, env| {
        let mut out = Vec::new();
        if let Some(db) = db {
            let rtxn = env.read_txn().map_err(|e| e.to_string())?;
            for item in db.iter(&rtxn).map_err(|e| e.to_string())? {
                let (name, record) = item.map_err(|e| e.to_string())?;
                out.push(KeyInfo {
                    name: String::from_utf8_lossy(name).into_owned(),
                    hex: to_hex(name),
                    record_len: record.len(),
                });
            }
        }
        Ok(out)
    })
}

/// Every LMDB key name — plaintext, no master key required.
fn keys(app: &App) -> Result<String, ApiError> {
    if !app.db.is_dir() {
        return Ok("[]".to_string());
    }
    with_db(app, |db| {
        let list = keys_list(db).map_err(ApiError::lmdb)?;
        let items: Vec<String> = list
            .iter()
            .map(|k| {
                format!(
                    "{{\"name_utf8\":{},\"name_hex\":{},\"record_len\":{}}}",
                    jstr(&k.name),
                    jstr(&k.hex),
                    k.record_len
                )
            })
            .collect();
        Ok(format!("[{}]", items.join(",")))
    })
}

/// Flip one bit of a stored record directly in LMDB (no key, no decryption).
fn tamper(app: &App, form: &[(String, String)]) -> Result<String, ApiError> {
    let key = field(form, "key").ok_or_else(|| ApiError::bad_request("missing key"))?;
    let index: usize = match field(form, "index") {
        None | Some("") => NONCE_LEN,
        Some(s) => s
            .parse()
            .map_err(|_| ApiError::bad_request("index must be a non-negative integer"))?,
    };
    with_db(app, |db| {
        let out = with_raw_db(db, |db, env| {
            let db = db.ok_or_else(|| "no database".to_string())?;
            let rtxn = env.read_txn().map_err(|e| e.to_string())?;
            let raw = db
                .get(&rtxn, key.as_bytes())
                .map_err(|e| e.to_string())?
                .map(<[u8]>::to_vec);
            let Some(raw) = raw else {
                return Ok(None);
            };
            if index >= raw.len() {
                return Err(format!(
                    "index {index} is outside the record ({} bytes)",
                    raw.len()
                ));
            }
            let mut tampered = raw.clone();
            tampered[index] ^= 0x01;
            let mut wtxn = env.write_txn().map_err(|e| e.to_string())?;
            db.put(&mut wtxn, key.as_bytes(), &tampered)
                .map_err(|e| e.to_string())?;
            wtxn.commit().map_err(|e| e.to_string())?;
            Ok::<Option<(Vec<u8>, Vec<u8>)>, String>(Some((raw, tampered)))
        })
        .map_err(|msg| {
            if msg.starts_with("index ") {
                ApiError::bad_request(msg)
            } else {
                ApiError::lmdb(msg)
            }
        })?;
        let Some((raw, tampered)) = out else {
            return Ok("{\"found\":false}".to_string());
        };
        let region = match index {
            i if i < NONCE_LEN => "nonce",
            i if i >= raw.len() - TAG_LEN => "tag",
            _ => "ciphertext",
        };
        Ok(format!(
            "{{\"found\":true,\"index\":{index},\"region\":{},\"old\":\"{:02x}\",\"new\":\"{:02x}\",{}}}",
            jstr(region),
            raw[index],
            tampered[index],
            record_json(key, &tampered)?[1..].trim_end_matches('}'),
        ))
    })
}

/// Search the raw LMDB data file for the plaintext of a value and for a key
/// name. Expected: 0 hits for the plaintext, ≥ 1 for the name.
fn scan(app: &App, form: &[(String, String)]) -> Result<String, ApiError> {
    let value_hex = field(form, "value_hex").unwrap_or("");
    let key = field(form, "key").unwrap_or("");
    let plaintext =
        unhex(value_hex).ok_or_else(|| ApiError::bad_request("value_hex is not valid hex"))?;
    let data = std::fs::read(app.db.join("data.mdb"))
        .map_err(|e| ApiError::bad_request(format!("cannot read data.mdb: {e}")))?;
    let hits = |needle: &[u8]| -> usize {
        if needle.is_empty() {
            0
        } else {
            data.windows(needle.len()).filter(|w| *w == needle).count()
        }
    };
    Ok(format!(
        "{{\"file_bytes\":{},\"plaintext_hits\":{},\"key_name_hits\":{}}}",
        data.len(),
        hits(&plaintext),
        hits(key.as_bytes()),
    ))
}

/// Open the environment directly through heed (no master key) and hand the
/// default database to `f`. Mirrors the helper in `examples/cli.rs`.
fn with_raw_db<T>(
    db: &Path,
    f: impl FnOnce(Option<heed::Database<'static, Bytes, Bytes>>, &Env) -> Result<T, String>,
) -> Result<T, String> {
    if !db.is_dir() {
        return Err(format!(
            "environment directory '{}' does not exist",
            db.display()
        ));
    }
    // SAFETY: all access is serialised by `App::db_lock`, so the environment is
    // never open twice in this process; it is only touched through LMDB.
    let env = unsafe { EnvOpenOptions::new().open(db) }.map_err(|e| e.to_string())?;
    let rtxn = env.read_txn().map_err(|e| e.to_string())?;
    let db = env
        .open_databases_and_commit(rtxn, |dbo, rtxn| {
            dbo.open_database::<Bytes, Bytes>(rtxn, None)
                .map(CommitOrAbort::<_, ()>::Commit)
        })
        .map_err(|e| e.to_string())?
        .commit()
        .ok_or_else(|| "database open aborted".to_string())?;
    f(db, &env)
}
