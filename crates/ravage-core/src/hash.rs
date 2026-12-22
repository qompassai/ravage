//! Digests and canonical JSON.
//!
//! The operator approves an RoE by its canonical sha256: two
//! serialisations of the same document must hash identically, and
//! any semantic difference must change the hash. Canonical JSON is
//! the estate form of that contract: object keys sorted, no
//! insignificant whitespace, integers only on the hashed paths.

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use sha2::{Digest, Sha256};

/// A sha256 digest, serialised as lowercase hex.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Sha256Digest(pub [u8; 32]);

impl Sha256Digest {
    pub const ZERO: Sha256Digest = Sha256Digest([0u8; 32]);

    pub fn of(bytes: &[u8]) -> Sha256Digest {
        let mut hasher = Sha256::new();
        hasher.update(bytes);
        let out = hasher.finalize();
        let mut digest = [0u8; 32];
        digest.copy_from_slice(&out);
        Sha256Digest(digest)
    }

    pub fn to_hex(&self) -> String {
        let mut s = String::with_capacity(64);
        for byte in self.0 {
            s.push_str(&format!("{byte:02x}"));
        }
        s
    }

    pub fn from_hex(s: &str) -> Option<Sha256Digest> {
        if s.len() != 64 {
            return None;
        }
        let mut digest = [0u8; 32];
        for (i, byte) in digest.iter_mut().enumerate() {
            *byte = u8::from_str_radix(s.get(i * 2..i * 2 + 2)?, 16).ok()?;
        }
        Some(Sha256Digest(digest))
    }
}

impl std::fmt::Display for Sha256Digest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "sha256:{}", self.to_hex())
    }
}

impl Serialize for Sha256Digest {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.to_hex())
    }
}

impl<'de> Deserialize<'de> for Sha256Digest {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let s = String::deserialize(deserializer)?;
        Sha256Digest::from_hex(&s).ok_or_else(|| serde::de::Error::custom("invalid sha256 hex"))
    }
}

/// Serialise a JSON value canonically: object keys sorted
/// lexicographically at every depth, no whitespace.
///
/// The input is expected to contain only nulls, booleans, strings,
/// integers, arrays, and objects; that is all any hashed ravage
/// type produces. (Non-integer numbers are rendered by
/// `serde_json`'s own formatting and are not used on hashed paths.)
pub fn canonical_json(value: &serde_json::Value) -> String {
    let mut out = String::new();
    write_canonical(value, &mut out);
    out
}

fn write_canonical(value: &serde_json::Value, out: &mut String) {
    match value {
        serde_json::Value::Null => out.push_str("null"),
        serde_json::Value::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        serde_json::Value::Number(n) => out.push_str(&n.to_string()),
        serde_json::Value::String(s) => {
            out.push_str(&serde_json::to_string(s).expect("string serialisation is infallible"));
        }
        serde_json::Value::Array(items) => {
            out.push('[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_canonical(item, out);
            }
            out.push(']');
        }
        serde_json::Value::Object(map) => {
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort();
            out.push('{');
            for (i, key) in keys.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                out.push_str(&serde_json::to_string(key).expect("key serialisation is infallible"));
                out.push(':');
                write_canonical(&map[*key], out);
            }
            out.push('}');
        }
    }
}

/// Canonical bytes of any serialisable value: the value is first
/// rendered to a JSON value (fixing field names), then canonically
/// serialised.
pub fn canonical_bytes<T: Serialize>(value: &T) -> Vec<u8> {
    let json = serde_json::to_value(value).expect("ravage types serialise to JSON values");
    canonical_json(&json).into_bytes()
}

pub fn digest_of<T: Serialize>(value: &T) -> Sha256Digest {
    Sha256Digest::of(&canonical_bytes(value))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hex_round_trips() {
        let d = Sha256Digest::of(b"ravage");
        assert_eq!(Sha256Digest::from_hex(&d.to_hex()), Some(d));
        assert_eq!(Sha256Digest::from_hex("zz"), None);
        assert_eq!(Sha256Digest::from_hex(&"a".repeat(63)), None);
    }

    #[test]
    fn canonical_json_sorts_keys_at_every_depth() {
        let v = serde_json::json!({"b": {"d": 1, "c": 2}, "a": [3, {"f": 4, "e": 5}]});
        assert_eq!(
            canonical_json(&v),
            "{\"a\":[3,{\"e\":5,\"f\":4}],\"b\":{\"c\":2,\"d\":1}}"
        );
    }

    #[test]
    fn digest_is_stable_and_content_sensitive() {
        let a = serde_json::json!({"x": 1, "y": "scope"});
        let b = serde_json::json!({"y": "scope", "x": 1});
        let c = serde_json::json!({"x": 1, "y": "other"});
        assert_eq!(digest_of(&a), digest_of(&b));
        assert_ne!(digest_of(&a), digest_of(&c));
    }
}
