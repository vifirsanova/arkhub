use std::{
    fs::{File, OpenOptions},
    io::{BufRead, BufReader, Write},
    path::{Path, PathBuf},
};

use fs2::FileExt;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::DlpError;

/// One caller-supplied audit event. `intent_hash` is the SHA-256 of the
/// caller's canonical intent representation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuditEvent {
    pub timestamp: u64,
    #[serde(with = "crate::hex::hash_hex")]
    pub intent_hash: [u8; 32],
    pub decision: String,
    pub reason: Option<String>,
    pub channel: String,
}

/// An append-only JSON-lines audit log with a SHA-256 hash chain.
///
/// `fs2` provides nonblocking, cross-platform whole-file locks. Lock contention
/// returns [`DlpError::AuditLockFailed`] instead of waiting. The lock is held
/// while the current chain is checked and the new line is written and fsynced.
pub struct AuditLog {
    path: PathBuf,
    last_hash: [u8; 32],
}

impl AuditLog {
    /// Opens or creates a log and verifies all existing records before use.
    pub fn open(path: &Path) -> Result<Self, DlpError> {
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(path)?;
        FileExt::try_lock_exclusive(&file).map_err(|_| DlpError::AuditLockFailed)?;
        let last_hash = read_chain(&file)?;

        Ok(Self {
            path: path.to_path_buf(),
            last_hash,
        })
    }

    /// Revalidates the current file under an exclusive lock, appends one JSON
    /// line, fsyncs it, and only then updates the in-memory last hash.
    pub fn append(&mut self, event: AuditEvent) -> Result<(), DlpError> {
        if !valid_decision(&event.decision) {
            return Err(DlpError::InvalidAuditDecision(event.decision));
        }

        let mut file = OpenOptions::new()
            .read(true)
            .append(true)
            .create(true)
            .open(&self.path)?;
        FileExt::try_lock_exclusive(&file).map_err(|_| DlpError::AuditLockFailed)?;

        // Another instance may have appended since this one was opened.
        self.last_hash = read_chain(&file)?;
        let record = AuditRecord::new(event, self.last_hash)?;
        let mut line = serde_json::to_vec(&record)
            .map_err(|error| DlpError::AuditSerializationFailed(error.to_string()))?;
        line.push(b'\n');
        file.write_all(&line)?;
        file.sync_all()?;
        self.last_hash = record.record_hash;
        Ok(())
    }

    /// Recomputes every record hash and checks every `prev_hash` link.
    /// An empty file is a valid empty chain.
    pub fn verify_chain(&self) -> Result<(), DlpError> {
        let file = File::open(&self.path)?;
        FileExt::try_lock_shared(&file).map_err(|_| DlpError::AuditLockFailed)?;
        read_chain(&file).map(|_| ())
    }
}

fn valid_decision(decision: &str) -> bool {
    matches!(decision, "allow" | "block" | "ttl_link")
}

fn read_chain(file: &File) -> Result<[u8; 32], DlpError> {
    let mut expected_previous = [0u8; 32];

    for (index, line) in BufReader::new(file).lines().enumerate() {
        let line_number = index + 1;
        let line = line.map_err(|error| DlpError::AuditChainInvalid {
            line: line_number,
            reason: format!("failed to read line: {error}"),
        })?;
        if line.is_empty() {
            return Err(DlpError::AuditChainInvalid {
                line: line_number,
                reason: "empty line".to_owned(),
            });
        }

        let record: AuditRecord =
            serde_json::from_str(&line).map_err(|error| DlpError::AuditChainInvalid {
                line: line_number,
                reason: format!("invalid JSON record: {error}"),
            })?;
        if !valid_decision(&record.decision) {
            return Err(DlpError::AuditChainInvalid {
                line: line_number,
                reason: format!("invalid decision: {}", record.decision),
            });
        }
        if record.prev_hash != expected_previous {
            return Err(DlpError::AuditChainInvalid {
                line: line_number,
                reason: "previous-hash linkage mismatch".to_owned(),
            });
        }

        let expected_record_hash = record.compute_hash()?;
        if record.record_hash != expected_record_hash {
            return Err(DlpError::AuditChainInvalid {
                line: line_number,
                reason: "record hash mismatch".to_owned(),
            });
        }
        expected_previous = record.record_hash;
    }

    Ok(expected_previous)
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct AuditRecord {
    timestamp: u64,
    #[serde(with = "crate::hex::hash_hex")]
    intent_hash: [u8; 32],
    decision: String,
    reason: Option<String>,
    channel: String,
    #[serde(with = "crate::hex::hash_hex")]
    prev_hash: [u8; 32],
    #[serde(with = "crate::hex::hash_hex")]
    record_hash: [u8; 32],
}

impl AuditRecord {
    fn new(event: AuditEvent, prev_hash: [u8; 32]) -> Result<Self, DlpError> {
        let mut record = Self {
            timestamp: event.timestamp,
            intent_hash: event.intent_hash,
            decision: event.decision,
            reason: event.reason,
            channel: event.channel,
            prev_hash,
            record_hash: [0u8; 32],
        };
        record.record_hash = record.compute_hash()?;
        Ok(record)
    }

    fn compute_hash(&self) -> Result<[u8; 32], DlpError> {
        let canonical = CanonicalAuditRecord {
            timestamp: self.timestamp,
            intent_hash: self.intent_hash,
            decision: &self.decision,
            reason: &self.reason,
            channel: &self.channel,
            prev_hash: self.prev_hash,
        };
        let canonical = serde_json::to_vec(&canonical)
            .map_err(|error| DlpError::AuditSerializationFailed(error.to_string()))?;

        let mut hasher = Sha256::new();
        hasher.update(self.prev_hash);
        hasher.update(canonical);
        Ok(hasher.finalize().into())
    }
}

/// Field order is part of the canonical encoding. Hashes are lowercase hex.
#[derive(Serialize)]
struct CanonicalAuditRecord<'a> {
    timestamp: u64,
    #[serde(with = "crate::hex::hash_hex")]
    intent_hash: [u8; 32],
    decision: &'a str,
    reason: &'a Option<String>,
    channel: &'a str,
    #[serde(with = "crate::hex::hash_hex")]
    prev_hash: [u8; 32],
}
