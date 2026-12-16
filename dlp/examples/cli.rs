use std::{collections::BTreeMap, env, fs, path::Path, process::ExitCode, time::SystemTime};

use dlp::{AuditEvent, AuditLog, Decision, DlpError, Intent, Interceptor, Policy, TtlToken};

const USAGE: &str = "Usage:\n  dlp check --policy policy.json --intent intent.json\n  dlp token-issue --secret-hex <hex> --hash-hex <hex> --ttl 3600\n  dlp token-validate --secret-hex <hex> --token <tok> --hash-hex <hex>\n  dlp audit-append --path audit.log --timestamp <unix> --intent-hash <hex> --decision <allow|block|ttl_link> --channel <channel> [--reason <text>]\n  dlp audit-verify --path audit.log";

type CliResult<T> = Result<T, String>;

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("error: {error}");
            eprintln!("{USAGE}");
            ExitCode::from(2)
        }
    }
}

fn run() -> CliResult<()> {
    let mut arguments = env::args().skip(1);
    let command = arguments.next().ok_or_else(|| USAGE.to_owned())?;
    let options = parse_options(&arguments.collect::<Vec<_>>())?;

    match command.as_str() {
        "check" => check(&options),
        "token-issue" => token_issue(&options),
        "token-validate" => token_validate(&options),
        "audit-append" => audit_append(&options),
        "audit-verify" => audit_verify(&options),
        _ => Err(format!("unknown command: {command}")),
    }
}

fn check(options: &BTreeMap<String, String>) -> CliResult<()> {
    require_exact_options(options, &["policy", "intent"])?;
    let policy_path = required(options, "policy")?;
    let intent_path = required(options, "intent")?;
    let policy_bytes = fs::read(policy_path)
        .map_err(|error| format!("failed to read policy {policy_path}: {error}"))?;
    let intent_bytes = fs::read(intent_path)
        .map_err(|error| format!("failed to read intent {intent_path}: {error}"))?;
    let policy = Policy::from_json(&policy_bytes).map_err(|error| error.to_string())?;
    let intent: Intent = serde_json::from_slice(&intent_bytes)
        .map_err(|error| format!("invalid intent JSON: {error}"))?;

    match Interceptor::check(&intent, &policy) {
        Decision::Allow => println!("allow"),
        Decision::Block { reason } => println!("block: {reason}"),
        Decision::AllowWithTtlLink { ttl_seconds } => {
            println!("ttl_link: ttl_seconds={ttl_seconds}")
        }
    }
    Ok(())
}

fn token_issue(options: &BTreeMap<String, String>) -> CliResult<()> {
    require_exact_options(options, &["secret-hex", "hash-hex", "ttl"])?;
    let secret = decode_hex_32(required(options, "secret-hex")?)?;
    let file_hash = decode_hex_32(required(options, "hash-hex")?)?;
    let ttl = required(options, "ttl")?
        .parse::<u64>()
        .map_err(|_| "ttl must be an unsigned 64-bit integer".to_owned())?;
    let token = TtlToken::new(&secret).map_err(|error| error.to_string())?;
    let encoded = token
        .issue(&file_hash, ttl, SystemTime::now())
        .map_err(|error| error.to_string())?;
    println!("{encoded}");
    Ok(())
}

fn token_validate(options: &BTreeMap<String, String>) -> CliResult<()> {
    require_exact_options(options, &["secret-hex", "token", "hash-hex"])?;
    let secret = decode_hex_32(required(options, "secret-hex")?)?;
    let file_hash = decode_hex_32(required(options, "hash-hex")?)?;
    let encoded = required(options, "token")?;
    let token = TtlToken::new(&secret).map_err(|error| error.to_string())?;

    match token.validate(encoded, &file_hash, SystemTime::now()) {
        Ok(()) => println!("ok"),
        Err(DlpError::TokenExpired) => println!("expired"),
        Err(error) => println!("invalid: {error}"),
    }
    Ok(())
}

fn audit_append(options: &BTreeMap<String, String>) -> CliResult<()> {
    require_options(
        options,
        &["path", "timestamp", "intent-hash", "decision", "channel"],
        &["reason"],
    )?;
    let path = required(options, "path")?;
    let timestamp = required(options, "timestamp")?
        .parse::<u64>()
        .map_err(|_| "timestamp must be an unsigned 64-bit integer".to_owned())?;
    let intent_hash = decode_hex_32(required(options, "intent-hash")?)?;
    let event = AuditEvent {
        timestamp,
        intent_hash,
        decision: required(options, "decision")?.to_owned(),
        reason: options.get("reason").cloned(),
        channel: required(options, "channel")?.to_owned(),
    };
    let mut log = AuditLog::open(Path::new(path)).map_err(|error| error.to_string())?;
    log.append(event).map_err(|error| error.to_string())?;
    println!("appended");
    Ok(())
}

fn audit_verify(options: &BTreeMap<String, String>) -> CliResult<()> {
    require_exact_options(options, &["path"])?;
    let path = required(options, "path")?;
    let metadata = fs::metadata(path)
        .map_err(|error| format!("failed to access audit log {path}: {error}"))?;
    if !metadata.is_file() {
        return Err(format!("audit path is not a file: {path}"));
    }
    let log = AuditLog::open(Path::new(path)).map_err(|error| error.to_string())?;
    log.verify_chain().map_err(|error| error.to_string())?;
    println!("chain valid");
    Ok(())
}

fn parse_options(arguments: &[String]) -> CliResult<BTreeMap<String, String>> {
    let mut options = BTreeMap::new();
    let mut arguments = arguments.iter();
    while let Some(flag) = arguments.next() {
        let name = flag
            .strip_prefix("--")
            .ok_or_else(|| format!("expected an option, got: {flag}"))?;
        if name.is_empty() {
            return Err("empty option name".to_owned());
        }
        let value = arguments
            .next()
            .ok_or_else(|| format!("missing value for --{name}"))?;
        if options.insert(name.to_owned(), value.clone()).is_some() {
            return Err(format!("duplicate option: --{name}"));
        }
    }
    Ok(options)
}

fn require_exact_options(options: &BTreeMap<String, String>, expected: &[&str]) -> CliResult<()> {
    require_options(options, expected, &[])
}

fn require_options(
    options: &BTreeMap<String, String>,
    required_options: &[&str],
    optional_options: &[&str],
) -> CliResult<()> {
    for name in options.keys() {
        if !required_options.contains(&name.as_str()) && !optional_options.contains(&name.as_str())
        {
            return Err(format!("unknown option: --{name}"));
        }
    }
    for name in required_options {
        required(options, name)?;
    }
    Ok(())
}

fn required<'a>(options: &'a BTreeMap<String, String>, name: &str) -> CliResult<&'a str> {
    options
        .get(name)
        .map(String::as_str)
        .ok_or_else(|| format!("missing required option: --{name}"))
}

fn decode_hex_32(value: &str) -> CliResult<[u8; 32]> {
    if value.len() != 64 || !value.is_ascii() {
        return Err("expected exactly 64 ASCII hexadecimal characters".to_owned());
    }

    let mut output = [0u8; 32];
    for (pair, slot) in value
        .as_bytes()
        .as_chunks::<2>()
        .0
        .iter()
        .zip(output.iter_mut())
    {
        let high = hex_nibble(pair[0])?;
        let low = hex_nibble(pair[1])?;
        *slot = (high << 4) | low;
    }
    Ok(output)
}

fn hex_nibble(byte: u8) -> CliResult<u8> {
    match byte {
        b'0'..=b'9' => Ok(byte - b'0'),
        b'a'..=b'f' => Ok(byte - b'a' + 10),
        b'A'..=b'F' => Ok(byte - b'A' + 10),
        _ => Err("invalid hexadecimal character".to_owned()),
    }
}
