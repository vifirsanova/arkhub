//! Manual demo CLI for the `storage` crate.
//!
//! ```text
//! cargo run --example cli -- put        --db ./demo-db --key-hex <64 hex chars> --key k1 --value "hello"
//! cargo run --example cli -- get        --db ./demo-db --key-hex <64 hex chars> --key k1
//! cargo run --example cli -- delete     --db ./demo-db --key-hex <64 hex chars> --key k1
//! cargo run --example cli -- dump-raw   --db ./demo-db --key k1
//! cargo run --example cli -- list       --db ./demo-db
//! cargo run --example cli -- tamper-raw --db ./demo-db --key k1 [--byte 24]     # DEMO: corrupts a record
//! ```
//!
//! `--key-hex` is a 32-byte master key in hex. **Demo only**: a key passed on
//! the command line is visible in the process list and the shell history.
//! Real callers derive `K_master` in-process and never write it anywhere.
//!
//! `list`, `dump-raw` and `tamper-raw` bypass `Storage` on purpose: they open
//! LMDB directly (no master key) to show *what is really stored* — key names in
//! plaintext, values as `nonce || ciphertext || tag` — and to let you break a
//! record and watch the AEAD reject it.
//!
//! Exit codes: `0` success · `1` key not found · `2` usage / crypto / LMDB error.
//! No interactive screens; every failure is a message on stderr.

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use heed::types::Bytes;
use heed::{CommitOrAbort, Env, EnvOpenOptions};
use storage::{NONCE_LEN, Storage, TAG_LEN};

const USAGE: &str = "storage — encrypted local KV demo for «Арк»

USAGE:
    storage put        --db <DIR> --key-hex <HEX> --key <KEY> --value <VALUE>
    storage get        --db <DIR> --key-hex <HEX> --key <KEY>
    storage delete     --db <DIR> --key-hex <HEX> --key <KEY>
    storage dump-raw   --db <DIR> --key <KEY>
    storage list       --db <DIR>
    storage tamper-raw --db <DIR> --key <KEY> [--byte <N>]        [DEMO: corrupts one byte]
    storage help

    --db       directory holding the LMDB environment (created on first use by put)
    --key-hex  master key, exactly 32 bytes as 64 hex characters  [DEMO ONLY]
    --key      LMDB key name (stored in plaintext — do not use sensitive names)
    --value    plaintext to store (UTF-8)
    --byte     index of the byte to flip in the stored record (default: 24 = first ciphertext byte)

EXIT CODES:
    0  success            1  key not found            2  error";

const KEY_HEX_LEN: usize = 64;

/// Usage mistakes print the usage text; runtime failures print only the error.
enum CliError {
    Usage(String),
    Runtime(String),
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match run(&args) {
        Ok(code) => code,
        Err(CliError::Usage(msg)) => {
            eprintln!("error: {msg}\n\n{USAGE}");
            ExitCode::from(2)
        }
        Err(CliError::Runtime(msg)) => {
            eprintln!("error: {msg}");
            ExitCode::from(2)
        }
    }
}

type CliResult<T> = Result<T, CliError>;

fn usage(msg: impl Into<String>) -> CliError {
    CliError::Usage(msg.into())
}

fn runtime(msg: impl Into<String>) -> CliError {
    CliError::Runtime(msg.into())
}

fn run(args: &[String]) -> CliResult<ExitCode> {
    match args.first().map(String::as_str) {
        None => Err(usage("missing command")),
        Some("put") => cmd_put(&args[1..]),
        Some("get") => cmd_get(&args[1..]),
        Some("delete") => cmd_delete(&args[1..]),
        Some("dump-raw") => cmd_dump_raw(&args[1..]),
        Some("list") => cmd_list(&args[1..]),
        Some("tamper-raw") => cmd_tamper_raw(&args[1..]),
        Some("-h" | "--help" | "help") => {
            println!("{USAGE}");
            Ok(ExitCode::SUCCESS)
        }
        Some(other) => Err(usage(format!("unknown command '{other}'"))),
    }
}

struct Opts<'a> {
    db: PathBuf,
    key_hex: Option<&'a str>,
    key: Option<&'a str>,
    value: Option<&'a str>,
    byte: Option<&'a str>,
}

impl Opts<'_> {
    fn key(&self) -> CliResult<&str> {
        self.key.ok_or_else(|| usage("missing --key"))
    }
}

/// Parse `--flag value` pairs. `need_value` makes `--value` mandatory.
fn parse_opts(args: &[String], need_value: bool) -> CliResult<Opts<'_>> {
    let mut db = None;
    let mut key_hex = None;
    let mut key = None;
    let mut value = None;
    let mut byte = None;

    let mut it = args.iter();
    while let Some(flag) = it.next() {
        let val = it
            .next()
            .ok_or_else(|| usage(format!("missing value for {flag}")))?
            .as_str();
        match flag.as_str() {
            "--db" => db = Some(PathBuf::from(val)),
            "--key-hex" => key_hex = Some(val),
            "--key" => key = Some(val),
            "--byte" => byte = Some(val),
            "--value" if need_value => value = Some(val),
            "--value" => return Err(usage("--value is not accepted by this command")),
            other => return Err(usage(format!("unknown option '{other}'"))),
        }
    }

    Ok(Opts {
        db: db.ok_or_else(|| usage("missing --db"))?,
        key_hex,
        key,
        value: if need_value {
            Some(value.ok_or_else(|| usage("missing --value"))?)
        } else {
            None
        },
        byte,
    })
}

/// Decode `--key-hex`: exactly 32 bytes, hex-encoded, ASCII only.
fn master_key(hex: Option<&str>) -> CliResult<[u8; 32]> {
    let hex =
        hex.ok_or_else(|| usage("missing --key-hex (demo only; 32 bytes as 64 hex chars)"))?;
    if hex.len() != KEY_HEX_LEN {
        return Err(usage(format!(
            "--key-hex must be exactly {KEY_HEX_LEN} hex characters (32 bytes), got {}",
            hex.len()
        )));
    }
    let mut key = [0u8; 32];
    for (i, byte) in key.iter_mut().enumerate() {
        let pair = &hex[i * 2..i * 2 + 2];
        *byte = u8::from_str_radix(pair, 16)
            .map_err(|_| usage(format!("invalid hex in --key-hex: '{pair}'")))?;
    }
    Ok(key)
}

fn to_hex(bytes: &[u8]) -> String {
    use std::fmt::Write;
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(out, "{b:02x}"); // writing to a String cannot fail
    }
    out
}

fn open_storage(db: &Path, master: &[u8; 32]) -> CliResult<Storage> {
    Storage::open(db, master).map_err(|e| runtime(format!("open: {e}")))
}

/// Open the LMDB environment **directly through heed** — no master key, no
/// `Storage` — and hand the default database to `f`. Used only by the
/// diagnostic commands that deliberately show or alter the raw stored bytes.
fn with_raw_db<T>(
    db: &Path,
    f: impl FnOnce(Option<heed::Database<'static, Bytes, Bytes>>, &Env) -> CliResult<T>,
) -> CliResult<T> {
    if !db.is_dir() {
        return Err(runtime(format!(
            "environment directory '{}' does not exist",
            db.display()
        )));
    }
    // SAFETY: one-shot demo tool; the directory is not open elsewhere in this
    // process and is only touched through LMDB itself.
    let env =
        unsafe { EnvOpenOptions::new().open(db) }.map_err(|e| runtime(format!("open: {e}")))?;
    let rtxn = env
        .read_txn()
        .map_err(|e| runtime(format!("read txn: {e}")))?;
    let db = env
        .open_databases_and_commit(rtxn, |dbo, rtxn| {
            dbo.open_database::<Bytes, Bytes>(rtxn, None)
                .map(CommitOrAbort::<_, ()>::Commit)
        })
        .map_err(|e| runtime(format!("open database: {e}")))?
        .commit()
        .ok_or_else(|| runtime("database open aborted"))?;
    f(db, &env)
}

fn cmd_put(args: &[String]) -> CliResult<ExitCode> {
    let o = parse_opts(args, true)?;
    let master = master_key(o.key_hex)?;
    let key = o.key()?;
    let value = o.value.ok_or_else(|| usage("missing --value"))?;

    let storage = open_storage(&o.db, &master)?;
    let before = storage
        .get_raw(key.as_bytes())
        .map_err(|e| runtime(format!("read: {e}")))?
        .is_some();
    storage
        .put(key.as_bytes(), value.as_bytes())
        .map_err(|e| runtime(format!("put: {e}")))?;
    let raw_len = storage
        .get_raw(key.as_bytes())
        .map_err(|e| runtime(format!("read: {e}")))?
        .map_or(0, |v| v.len());

    eprintln!(
        "warning: --key-hex exposes the master key via the process list / shell history; demo only"
    );
    println!(
        "ok: {} {key:?} ({} plaintext bytes -> {raw_len} encrypted bytes at {})",
        if before { "replaced" } else { "stored" },
        value.len(),
        o.db.display()
    );
    Ok(ExitCode::SUCCESS)
}

fn cmd_get(args: &[String]) -> CliResult<ExitCode> {
    let o = parse_opts(args, false)?;
    let master = master_key(o.key_hex)?;
    let key = o.key()?;
    let storage = open_storage(&o.db, &master)?;
    if let Some(plaintext) = storage
        .get(key.as_bytes())
        .map_err(|e| runtime(format!("get: {e}")))?
    {
        // Plaintext is arbitrary bytes; show it as UTF-8 where possible.
        println!("{}", String::from_utf8_lossy(&plaintext));
        Ok(ExitCode::SUCCESS)
    } else {
        println!("not found");
        Ok(ExitCode::from(1))
    }
}

fn cmd_delete(args: &[String]) -> CliResult<ExitCode> {
    let o = parse_opts(args, false)?;
    let master = master_key(o.key_hex)?;
    let key = o.key()?;
    let storage = open_storage(&o.db, &master)?;
    if storage
        .delete(key.as_bytes())
        .map_err(|e| runtime(format!("delete: {e}")))?
    {
        println!("deleted {key:?}");
        Ok(ExitCode::SUCCESS)
    } else {
        println!("not found");
        Ok(ExitCode::from(1))
    }
}

fn cmd_dump_raw(args: &[String]) -> CliResult<ExitCode> {
    let o = parse_opts(args, false)?;
    let key = o.key()?;
    if o.key_hex.is_some() {
        eprintln!("note: --key-hex is ignored by dump-raw (no decryption is performed)");
    }
    let raw =
        storage::read_raw(&o.db, key.as_bytes()).map_err(|e| runtime(format!("dump-raw: {e}")))?;

    let Some(raw) = raw else {
        println!("not found");
        return Ok(ExitCode::from(1));
    };
    let body = raw.len().saturating_sub(NONCE_LEN + TAG_LEN);
    println!(
        "key={key:?} record={} bytes = nonce({NONCE_LEN}) | ciphertext({body}) | tag({TAG_LEN})",
        raw.len()
    );
    println!("{}", to_hex(&raw));
    eprintln!("note: these are the bytes LMDB stores — ciphertext, not the plaintext");
    Ok(ExitCode::SUCCESS)
}

/// `list` — every LMDB key with its record length. No master key required:
/// this is the demonstration that **key names are plaintext** while values are
/// opaque records.
fn cmd_list(args: &[String]) -> CliResult<ExitCode> {
    let o = parse_opts(args, false)?;
    if o.key_hex.is_some() {
        eprintln!("note: --key-hex is ignored by list (names are not encrypted)");
    }
    with_raw_db(&o.db, |db, env| {
        let Some(db) = db else {
            println!("0 keys");
            return Ok(ExitCode::SUCCESS);
        };
        let rtxn = env
            .read_txn()
            .map_err(|e| runtime(format!("read txn: {e}")))?;
        let mut count = 0usize;
        for item in db
            .iter(&rtxn)
            .map_err(|e| runtime(format!("iterate: {e}")))?
        {
            let (name, record) = item.map_err(|e| runtime(format!("iterate: {e}")))?;
            count += 1;
            println!(
                "{count:>4}  key={:?}  hex={}  record={} bytes",
                String::from_utf8_lossy(name),
                to_hex(name),
                record.len()
            );
        }
        eprintln!("note: {count} key names are stored in plaintext; only the values are encrypted");
        Ok(ExitCode::SUCCESS)
    })
}

/// `tamper-raw` — flip one bit of a stored record directly in LMDB. **Demo**:
/// exists so you can watch `get` reject a modified record with
/// `decryption failed`. Default byte index is 24 (the first ciphertext byte);
/// 0–23 are the nonce, the last 16 are the tag.
fn cmd_tamper_raw(args: &[String]) -> CliResult<ExitCode> {
    let o = parse_opts(args, false)?;
    let key = o.key()?;
    if o.key_hex.is_some() {
        eprintln!("note: --key-hex is ignored by tamper-raw (no decryption is performed)");
    }
    let index = match o.byte {
        None => NONCE_LEN,
        Some(b) => b
            .parse::<usize>()
            .map_err(|_| usage(format!("--byte must be a non-negative integer, got '{b}'")))?,
    };
    with_raw_db(&o.db, |db, env| {
        let Some(db) = db else {
            println!("not found");
            return Ok(ExitCode::from(1));
        };
        let rtxn = env
            .read_txn()
            .map_err(|e| runtime(format!("read txn: {e}")))?;
        let Some(raw) = db
            .get(&rtxn, key.as_bytes())
            .map_err(|e| runtime(format!("get: {e}")))?
        else {
            println!("not found");
            return Ok(ExitCode::from(1));
        };
        if index >= raw.len() {
            return Err(usage(format!(
                "--byte {index} is outside the record ({} bytes)",
                raw.len()
            )));
        }
        let mut tampered = raw.to_vec();
        tampered[index] ^= 0x01;
        let mut wtxn = env
            .write_txn()
            .map_err(|e| runtime(format!("write txn: {e}")))?;
        db.put(&mut wtxn, key.as_bytes(), &tampered)
            .map_err(|e| runtime(format!("put: {e}")))?;
        wtxn.commit().map_err(|e| runtime(format!("commit: {e}")))?;

        let region = match index {
            i if i < NONCE_LEN => "nonce",
            i if i >= raw.len() - TAG_LEN => "tag",
            _ => "ciphertext",
        };
        println!(
            "tampered: key={key:?} byte {index} ({region}) {old:02x} -> {new:02x}; record is {} bytes",
            raw.len(),
            old = raw[index],
            new = tampered[index]
        );
        eprintln!(
            "hint: `storage get` with the correct master key must now fail with `decryption failed`"
        );
        Ok(ExitCode::SUCCESS)
    })
}
