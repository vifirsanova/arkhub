use std::{
    error::Error,
    fs::{self, OpenOptions},
    path::{Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering},
    time::{Duration, UNIX_EPOCH},
};

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use dlp::{
    AuditEvent, AuditLog, Channel, Decision, DlpError, Intent, Interceptor, Policy, TtlToken,
};
use fs2::FileExt;

const POLICY_JSON: &str = r#"
{
  "rules": [
    {
      "match": { "tags_any": ["NDA", "confidential"] },
      "channel": "Telegram",
      "action": "block",
      "reason": "confidential via external channel"
    },
    {
      "match": { "tags_any": ["NDA"] },
      "channel": "Internal",
      "action": "ttl_link",
      "ttl_seconds": 86400
    },
    {
      "match": { "mime_type_prefix": "text/" },
      "channel": "Max",
      "action": "allow"
    }
  ],
  "default": "block"
}
"#;

type TestResult = Result<(), Box<dyn Error>>;

fn intent(channel: Channel) -> Intent {
    Intent {
        file_hash: [0x11; 32],
        file_name: "contract.txt".to_owned(),
        mime_type: "text/plain".to_owned(),
        size_bytes: 128,
        tags: vec!["NDA".to_owned()],
        channel,
    }
}

#[test]
fn t1_policy_nda_telegram_blocks_with_reason() -> TestResult {
    let policy = Policy::from_json(POLICY_JSON.as_bytes())?;
    let decision = Interceptor::check(&intent(Channel::Telegram), &policy);
    assert_eq!(
        decision,
        Decision::Block {
            reason: "confidential via external channel".to_owned()
        }
    );
    Ok(())
}

#[test]
fn t2_policy_nda_internal_allows_ttl_link() -> TestResult {
    let policy = Policy::from_json(POLICY_JSON.as_bytes())?;
    let decision = Interceptor::check(&intent(Channel::Internal), &policy);
    assert_eq!(
        decision,
        Decision::AllowWithTtlLink {
            ttl_seconds: 86_400
        }
    );
    Ok(())
}

#[test]
fn t3_policy_text_max_allows() -> TestResult {
    let policy = Policy::from_json(POLICY_JSON.as_bytes())?;
    let mut intent = intent(Channel::Max);
    intent.tags.clear();
    assert_eq!(Interceptor::check(&intent, &policy), Decision::Allow);
    Ok(())
}

#[test]
fn t4_policy_default_blocks_unknown_combination() -> TestResult {
    let policy = Policy::from_json(POLICY_JSON.as_bytes())?;
    let mut intent = intent(Channel::Email);
    intent.tags.clear();
    intent.mime_type = "application/octet-stream".to_owned();
    assert_eq!(
        Interceptor::check(&intent, &policy),
        Decision::Block {
            reason: "blocked by policy default".to_owned()
        }
    );
    Ok(())
}

#[test]
fn t5_policy_malformed_json_is_rejected() {
    let result = Policy::from_json(br#"{ "rules": ["#);
    assert!(matches!(result, Err(DlpError::PolicyParseFailed(_))));
}

#[test]
fn policy_matches_size_and_uses_first_matching_rule() -> TestResult {
    let policy = Policy::from_json(
        br#"{
          "rules": [
            {
              "match": { "min_size_bytes": 10, "max_size_bytes": 20 },
              "channel": "Email",
              "action": "ttl_link",
              "ttl_seconds": 60
            },
            {
              "match": {},
              "channel": "Email",
              "action": "allow"
            }
          ],
          "default": "block"
        }"#,
    )?;
    let mut intent = intent(Channel::Email);
    intent.size_bytes = 15;
    assert_eq!(
        Interceptor::check(&intent, &policy),
        Decision::AllowWithTtlLink { ttl_seconds: 60 }
    );
    intent.size_bytes = 21;
    assert_eq!(Interceptor::check(&intent, &policy), Decision::Allow);
    Ok(())
}

#[test]
fn t6_token_issue_and_validate() -> TestResult {
    let token = TtlToken::new(&[0x42; 32])?;
    let issued_at = UNIX_EPOCH + Duration::from_secs(1_000);
    let encoded = token.issue(&[0x11; 32], 3_600, issued_at)?;
    token.validate(&encoded, &[0x11; 32], issued_at + Duration::from_secs(60))?;
    Ok(())
}

#[test]
fn t7_token_expires_at_expiration_boundary() -> TestResult {
    let token = TtlToken::new(&[0x42; 32])?;
    let issued_at = UNIX_EPOCH + Duration::from_secs(1_000);
    let encoded = token.issue(&[0x11; 32], 3_600, issued_at)?;
    let result = token.validate(
        &encoded,
        &[0x11; 32],
        issued_at + Duration::from_secs(3_600),
    );
    assert!(matches!(result, Err(DlpError::TokenExpired)));
    Ok(())
}

#[test]
fn t8_token_rejects_wrong_file_hash() -> TestResult {
    let token = TtlToken::new(&[0x42; 32])?;
    let now = UNIX_EPOCH + Duration::from_secs(1_000);
    let encoded = token.issue(&[0x11; 32], 3_600, now)?;
    let result = token.validate(&encoded, &[0x22; 32], now);
    assert!(matches!(result, Err(DlpError::TokenHashMismatch)));
    Ok(())
}

#[test]
fn t9_token_rejects_tampered_mac() -> TestResult {
    let token = TtlToken::new(&[0x42; 32])?;
    let now = UNIX_EPOCH + Duration::from_secs(1_000);
    let encoded = token.issue(&[0x11; 32], 3_600, now)?;
    let mut bytes = URL_SAFE_NO_PAD.decode(encoded)?;
    let last = bytes.last_mut().ok_or("issued token must not be empty")?;
    *last ^= 1;
    let tampered = URL_SAFE_NO_PAD.encode(bytes);
    let result = token.validate(&tampered, &[0x11; 32], now);
    assert!(matches!(result, Err(DlpError::TokenMacInvalid)));
    Ok(())
}

#[test]
fn t10_token_rejects_malformed_base64() -> TestResult {
    let token = TtlToken::new(&[0x42; 32])?;
    let result = token.validate(
        "not*base64",
        &[0x11; 32],
        UNIX_EPOCH + Duration::from_secs(1_000),
    );
    assert!(matches!(result, Err(DlpError::TokenMalformed)));
    Ok(())
}

#[test]
fn token_rejects_short_secret_and_timestamp_overflow() {
    assert!(matches!(
        TtlToken::new(&[0x42; 31]),
        Err(DlpError::InvalidTokenSecret)
    ));

    let Ok(token) = TtlToken::new(&[0x42; 32]) else {
        panic!("32-byte secret must be accepted");
    };
    let result = token.issue(&[0x11; 32], u64::MAX, UNIX_EPOCH + Duration::from_secs(1));
    assert!(matches!(result, Err(DlpError::TokenTimestampOverflow)));
}

fn event(timestamp: u64) -> AuditEvent {
    AuditEvent {
        timestamp,
        intent_hash: [0x33; 32],
        decision: "block".to_owned(),
        reason: Some("original reason".to_owned()),
        channel: "Telegram".to_owned(),
    }
}

#[test]
fn t11_audit_append_and_verify() -> TestResult {
    let directory = TestDir::new()?;
    let path = directory.path().join("audit.log");
    let mut log = AuditLog::open(&path)?;
    log.append(event(1))?;
    log.append(event(2))?;
    log.verify_chain()?;
    Ok(())
}

#[test]
fn t12_audit_detects_tampered_record() -> TestResult {
    let directory = TestDir::new()?;
    let path = directory.path().join("audit.log");
    let mut log = AuditLog::open(&path)?;
    log.append(event(1))?;

    let mut contents = fs::read_to_string(&path)?;
    let offset = contents
        .find("original reason")
        .ok_or("audit record must contain the original reason")?;
    contents.replace_range(offset..offset + 1, "X");
    fs::write(&path, contents)?;

    let result = log.verify_chain();
    assert!(matches!(
        result,
        Err(DlpError::AuditChainInvalid { line: 1, .. })
    ));
    Ok(())
}

#[test]
fn t13_audit_append_after_reopen_continues_chain() -> TestResult {
    let directory = TestDir::new()?;
    let path = directory.path().join("audit.log");
    let mut log = AuditLog::open(&path)?;
    log.append(event(1))?;
    drop(log);

    let mut reopened = AuditLog::open(&path)?;
    reopened.append(event(2))?;
    reopened.verify_chain()?;
    assert_eq!(fs::read_to_string(&path)?.lines().count(), 2);
    Ok(())
}

#[test]
fn t14_audit_lock_contention_is_nonblocking() -> TestResult {
    let directory = TestDir::new()?;
    let path = directory.path().join("audit.log");
    let mut log = AuditLog::open(&path)?;
    let guard = OpenOptions::new().read(true).write(true).open(&path)?;
    FileExt::try_lock_exclusive(&guard)?;

    let result = log.append(event(1));
    assert!(matches!(result, Err(DlpError::AuditLockFailed)));
    FileExt::unlock(&guard)?;
    Ok(())
}

static NEXT_TEST_DIRECTORY: AtomicU64 = AtomicU64::new(0);

struct TestDir {
    path: PathBuf,
}

impl TestDir {
    fn new() -> std::io::Result<Self> {
        let id = NEXT_TEST_DIRECTORY.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!("dlp-tests-{}-{id}", std::process::id()));
        fs::create_dir(&path)?;
        Ok(Self { path })
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}
