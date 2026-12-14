use serde::{Deserialize, Deserializer, Serializer};

pub(crate) fn encode(bytes: &[u8; 32]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";

    let mut output = String::with_capacity(64);
    for byte in bytes {
        output.push(char::from(DIGITS[usize::from(byte >> 4)]));
        output.push(char::from(DIGITS[usize::from(byte & 0x0f)]));
    }
    output
}

pub(crate) fn decode(value: &str) -> Result<[u8; 32], String> {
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
        let high = nibble(pair[0])?;
        let low = nibble(pair[1])?;
        *slot = (high << 4) | low;
    }
    Ok(output)
}

fn nibble(byte: u8) -> Result<u8, String> {
    match byte {
        b'0'..=b'9' => Ok(byte - b'0'),
        b'a'..=b'f' => Ok(byte - b'a' + 10),
        b'A'..=b'F' => Ok(byte - b'A' + 10),
        _ => Err("invalid hexadecimal character".to_owned()),
    }
}

/// Serde representation for hashes: lowercase hex when serializing, and either
/// a hex string or a 32-element byte array when deserializing.
pub(crate) mod hash_hex {
    use super::*;

    pub(crate) fn serialize<S>(hash: &[u8; 32], serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(&encode(hash))
    }

    pub(crate) fn deserialize<'de, D>(deserializer: D) -> Result<[u8; 32], D::Error>
    where
        D: Deserializer<'de>,
    {
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum Representation {
            Hex(String),
            Bytes(Vec<u8>),
        }

        match Representation::deserialize(deserializer)? {
            Representation::Hex(value) => decode(&value).map_err(serde::de::Error::custom),
            Representation::Bytes(value) => value
                .as_slice()
                .try_into()
                .map_err(|_| serde::de::Error::custom("expected exactly 32 hash bytes")),
        }
    }
}
