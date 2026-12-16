//! Token generation, `0600` token files, and constant-time comparison.
//!
//! The token is the primary gate of the channel: Origin/Host checks are only
//! defense-in-depth for browsers. Nothing in this module prints or logs the
//! token value.

use std::{fmt, path::Path};

use rand_core::TryRng;
use getrandom::SysRng;
use zeroize::Zeroizing;

use crate::IpcError;

/// Token length in bytes (32 bytes = 64 hex characters).
pub const TOKEN_BYTES: usize = 32;

/// Fill a byte array from the OS CSPRNG.
pub(crate) fn random_bytes<const N: usize>() -> Result<[u8; N], IpcError> {
    let mut buf = [0u8; N];
    let mut rng = SysRng;
    rng.try_fill_bytes(&mut buf)
        .map_err(|e| IpcError::Io(format!("os random generator failed: {e}")))?;
    Ok(buf)
}

/// Lower-case hex encoding.
pub fn encode_hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len().saturating_mul(2));
    for &b in bytes {
        out.push(DIGITS[usize::from(b >> 4)] as char);
        out.push(DIGITS[usize::from(b & 0x0f)] as char);
    }
    out
}

/// Strict decoder for exactly 32 bytes of hex. Returns `None` on any invalid
/// character or wrong length; no panics on malformed input.
pub fn decode_hex_32(input: &str) -> Option<[u8; 32]> {
    let bytes = input.as_bytes();
    if bytes.len() != TOKEN_BYTES.saturating_mul(2) {
        return None;
    }
    let mut out = [0u8; TOKEN_BYTES];
    for (index, slot) in out.iter_mut().enumerate() {
        let &high_byte = bytes.get(index * 2)?;
        let &low_byte = bytes.get(index * 2 + 1)?;
        let high = hex_value(high_byte)?;
        let low = hex_value(low_byte)?;
        *slot = (high << 4) | low;
    }
    Some(out)
}

fn hex_value(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

/// Constant-time byte-slice comparison.
///
/// No early return on the first differing byte; `black_box` prevents the
/// accumulator from being optimized away. A length mismatch is folded into the
/// same accumulator. Callers compare fixed-length tokens, so the length is not
/// secret.
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    let length = a.len().max(b.len());
    let mut diff: u8 = u8::from(a.len() != b.len());
    for index in 0..length {
        let left = a.get(index).copied().unwrap_or(0);
        let right = b.get(index).copied().unwrap_or(0);
        diff |= left ^ right;
    }
    std::hint::black_box(diff) == 0
}

/// The 32-byte channel token, zeroized on drop.
///
/// [`fmt::Debug`] is redacted so the token cannot leak into logs accidentally.
pub struct AuthToken(Zeroizing<[u8; TOKEN_BYTES]>);

impl AuthToken {
    /// Generate a fresh token with `SysRng`.
    pub fn generate() -> Result<Self, IpcError> {
        Ok(Self(Zeroizing::new(random_bytes::<TOKEN_BYTES>()?)))
    }

    /// Use a caller-supplied token (from `IpcConfig::token`).
    pub fn from_bytes(bytes: Zeroizing<[u8; TOKEN_BYTES]>) -> Self {
        Self(bytes)
    }

    /// Hex representation, wrapped in `Zeroizing` so the string is wiped too.
    pub fn to_hex(&self) -> Zeroizing<String> {
        Zeroizing::new(encode_hex(self.0.as_slice()))
    }

    /// Verify a client-supplied hex token in constant time.
    ///
    /// Invalid hex or a wrong length is rejected without a timing-relevant
    /// branch on token content.
    pub fn verify(&self, candidate_hex: &str) -> bool {
        let Some(candidate) = decode_hex_32(candidate_hex) else {
            return false;
        };
        let candidate = Zeroizing::new(candidate);
        constant_time_eq(candidate.as_slice(), self.0.as_slice())
    }

    /// Write the hex token (plus a trailing newline) to `path` and fsync it.
    ///
    /// On Unix the file is opened with `O_NOFOLLOW | O_CREAT | O_TRUNC`, mode
    /// `0600`, and `fchmod(0600)` is applied to the descriptor so an existing
    /// file with wider permissions is tightened as well. The parent directory is
    /// fsynced best-effort. On other platforms this is a plain file write.
    pub fn write_to_file(&self, path: &Path) -> Result<(), IpcError> {
        let hex = self.to_hex();
        let line = Zeroizing::new(format!("{}\n", hex.as_str()));
        write_secret_file(path, line.as_bytes())
    }
}

impl fmt::Debug for AuthToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("AuthToken([REDACTED])")
    }
}

#[cfg(unix)]
fn write_secret_file(path: &Path, contents: &[u8]) -> Result<(), IpcError> {
    use std::{
        ffi::CString,
        fs::File,
        io::Write,
        os::{fd::FromRawFd, unix::ffi::OsStrExt},
    };

    let c_path = CString::new(path.as_os_str().as_bytes())
        .map_err(|_| IpcError::TokenFileError("path contains a NUL byte".to_owned()))?;
    let flags = libc::O_WRONLY | libc::O_CREAT | libc::O_TRUNC | libc::O_CLOEXEC | libc::O_NOFOLLOW;

    // SAFETY: `c_path` is a valid NUL-terminated C string; `flags`/mode are
    // valid open(2) arguments; a non-negative result is a fresh owned fd.
    let fd = unsafe { libc::open(c_path.as_ptr(), flags, 0o600 as libc::mode_t) };
    if fd < 0 {
        return Err(IpcError::TokenFileError(format!(
            "open failed: {}",
            std::io::Error::last_os_error()
        )));
    }
    // SAFETY: `fd` was just returned by open(2) and is owned by this function.
    let mut file = unsafe { File::from_raw_fd(fd) };

    // Enforce 0600 even if the file pre-existed with broader permissions, and
    // regardless of the process umask.
    // SAFETY: `fd` is valid until `file` is dropped at the end of this scope.
    if unsafe { libc::fchmod(fd, 0o600) } != 0 {
        return Err(IpcError::TokenFileError(format!(
            "chmod 0600 failed: {}",
            std::io::Error::last_os_error()
        )));
    }

    file.write_all(contents)
        .map_err(|e| IpcError::TokenFileError(format!("write failed: {e}")))?;
    file.sync_all()
        .map_err(|e| IpcError::TokenFileError(format!("fsync failed: {e}")))?;

    if let Some(parent) = path.parent()
        && let Ok(dir) = File::open(parent)
    {
        let _ = dir.sync_all();
    }
    Ok(())
}

#[cfg(not(unix))]
fn write_secret_file(path: &Path, contents: &[u8]) -> Result<(), IpcError> {
    std::fs::write(path, contents)
        .map_err(|e| IpcError::TokenFileError(format!("write failed: {e}")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hex_roundtrip_and_strict_decoding() {
        let bytes = [0xABu8; TOKEN_BYTES];
        let hex = encode_hex(&bytes);
        assert_eq!(hex.len(), 64);
        assert_eq!(decode_hex_32(&hex), Some(bytes));
        assert_eq!(decode_hex_32(&hex.to_uppercase()), Some(bytes));
        assert_eq!(decode_hex_32(&hex[..63]), None);
        assert_eq!(decode_hex_32("zz"), None);
        assert_eq!(decode_hex_32(""), None);
    }

    #[test]
    fn constant_time_compare_is_correct() {
        assert!(constant_time_eq(b"secret", b"secret"));
        assert!(!constant_time_eq(b"secret", b"secreT"));
        assert!(!constant_time_eq(b"secret", b"secret!"));
        assert!(!constant_time_eq(b"", b"x"));
        assert!(constant_time_eq(b"", b""));
    }

    #[test]
    fn generated_tokens_are_unique_and_verify() {
        let first = AuthToken::generate().expect("os rng");
        let second = AuthToken::generate().expect("os rng");
        let first_hex = first.to_hex();
        let second_hex = second.to_hex();
        assert_ne!(first_hex.as_str(), second_hex.as_str());
        assert!(first.verify(first_hex.as_str()));
        assert!(!first.verify(second_hex.as_str()));
        assert!(!first.verify("deadbeef"));
        assert!(!first.verify(""));
        assert!(!format!("{first:?}").contains(first_hex.as_str()));
    }

    #[cfg(unix)]
    #[test]
    fn token_file_is_0600_even_if_it_pre_existed() {
        use std::os::unix::fs::PermissionsExt;

        let dir = std::env::temp_dir().join(format!("ipc-auth-test-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let path = dir.join("token");
        std::fs::write(&path, b"old").expect("pre-create");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).expect("chmod");

        let token = AuthToken::generate().expect("os rng");
        token.write_to_file(&path).expect("write token");

        let mode = std::fs::metadata(&path)
            .expect("metadata")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);
        assert_eq!(
            std::fs::read_to_string(&path).expect("read").trim(),
            token.to_hex().as_str()
        );
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_dir(&dir);
    }
}
