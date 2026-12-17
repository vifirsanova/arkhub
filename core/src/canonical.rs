use crate::CoreError;
use serde::{Serialize, de::DeserializeOwned};
use std::io::{self, Write};
use zeroize::Zeroizing;

/// A writer that keeps all intermediate serialized plaintext in a buffer
/// zeroized when dropped, including partial output on serialization failure.
struct ZeroizingWriter(Zeroizing<Vec<u8>>);

impl Write for ZeroizingWriter {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0.extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Encode a serializable value as RFC 8785 / JCS canonical JSON directly into
/// a zeroizing buffer. This avoids leaving a temporary plaintext `Vec` behind
/// if a serializer fails partway through.
pub(crate) fn to_zeroizing_vec<T: Serialize>(value: &T) -> Result<Zeroizing<Vec<u8>>, CoreError> {
    let mut writer = ZeroizingWriter(Zeroizing::new(Vec::new()));
    serde_json_canonicalizer::to_writer(value, &mut writer)
        .map_err(|error| CoreError::Serialization(error.to_string()))?;
    Ok(writer.0)
}

/// Parse canonical JSON and reject non-canonical wire encodings, including
/// duplicate object keys that a permissive JSON parser would otherwise fold.
pub(crate) fn parse_canonical<T>(bytes: &[u8], maximum: usize) -> Result<T, CoreError>
where
    T: DeserializeOwned + Serialize,
{
    if bytes.len() > maximum {
        return Err(CoreError::FrameTooLarge {
            actual: bytes.len(),
            maximum,
        });
    }
    let value: T = serde_json::from_slice(bytes)
        .map_err(|error| CoreError::Serialization(error.to_string()))?;
    let canonical = to_zeroizing_vec(&value)?;
    if canonical.as_slice() != bytes {
        return Err(CoreError::NonCanonicalMessage);
    }
    Ok(value)
}
