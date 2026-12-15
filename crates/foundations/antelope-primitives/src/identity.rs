//! Canonical persisted storage identity (`PersistedIdentity`) shared across the state database,
//! SHiP history archive, and future block-log/fork-DB stores.
//!
//! Every persistent store stamps a versioned binary `PersistedIdentity` record describing which
//! protocol profile, module, schema version, and chain ID owns its on-disk data. Opening a store
//! with a conflicting or corrupt identity fails closed before any state or log mutation occurs.
//!
//! IMPORTANT: [`SPRING_MODULE_VERSION`] is a schema/consensus identity version constant (`"1"`),
//! **NOT** `CARGO_PKG_VERSION`, so routine node releases (e.g. `0.2.0-beta.2 -> 0.2.0-beta.3`)
//! never lock operators out of existing Spring databases.

use std::fmt;

use flate2::Crc;
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::Checksum256;

/// Canonical profile identifier for the built-in Spring protocol family.
pub const SPRING_PROFILE_ID: &str = "spring";

/// Canonical module name for the built-in Spring profile module.
pub const SPRING_MODULE_NAME: &str = "spring";

/// Canonical schema/consensus identity version for the built-in Spring profile module.
///
/// Deliberately decoupled from `CARGO_PKG_VERSION` so routine patch/beta releases never
/// invalidate existing Spring databases.
pub const SPRING_MODULE_VERSION: &str = "1";

/// Profile module interface contract version supported by this node build.
pub const PROFILE_INTERFACE_VERSION: u32 = 1;

/// Physical storage schema version for the built-in Spring state/SHiP layout.
pub const SPRING_STORAGE_SCHEMA_VERSION: u32 = 1;

/// Explicit 8-byte wire magic prefixing every canonical [`PersistedIdentity`] record.
pub const PERSISTED_IDENTITY_MAGIC: [u8; 8] = *b"ANTIDENT";

/// Canonical binary wire format version for [`PersistedIdentity`].
pub const PERSISTED_IDENTITY_FORMAT_VERSION: u16 = 1;

/// Strict upper bound (in UTF-8 bytes) for each string field inside [`PersistedIdentity`].
pub const MAX_PERSISTED_IDENTITY_STRING_LEN: usize = 128;

/// Minimum encoded size in bytes:
/// 8B magic + 2B format_version + 3*(2B len) + 4B interface_version + 4B storage_schema_version
/// + 32B chain_id + 4B CRC-32 = 60 bytes (and >= 63 with non-empty strings).
const MIN_HEADER_AND_TRAILER_BYTES: usize = 8 + 2 + 4;

/// Maximum encoded size in bytes for format v1:
/// 60 + 3 * 128 = 444 bytes.
pub const MAX_PERSISTED_IDENTITY_ENCODED_BYTES: usize = 60 + 3 * MAX_PERSISTED_IDENTITY_STRING_LEN;

/// Errors returned when validating, encoding, or decoding a [`PersistedIdentity`].
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum PersistedIdentityError {
    /// A required string field is empty.
    #[error("persisted identity field '{field}' must not be empty")]
    EmptyField {
        /// Field name.
        field: &'static str,
    },
    /// A string field exceeded [`MAX_PERSISTED_IDENTITY_STRING_LEN`].
    #[error(
        "persisted identity field '{field}' length {len} exceeds maximum {MAX_PERSISTED_IDENTITY_STRING_LEN} bytes"
    )]
    FieldTooLong {
        /// Field name.
        field: &'static str,
        /// Observed byte length.
        len: usize,
    },
    /// A string field contained forbidden ASCII control characters (e.g. NUL or newline).
    #[error("persisted identity field '{field}' contains invalid control characters")]
    InvalidCharacters {
        /// Field name.
        field: &'static str,
    },
    /// `chain_id` was all zeros.
    #[error("persisted identity chain_id must not be all zeros")]
    ZeroChainId,
    /// Input buffer was shorter than required.
    #[error("truncated persisted identity record ({len} bytes)")]
    Truncated {
        /// Observed buffer length.
        len: usize,
    },
    /// Input buffer exceeded the maximum legal record size.
    #[error(
        "oversized persisted identity record ({len} bytes, max {MAX_PERSISTED_IDENTITY_ENCODED_BYTES})"
    )]
    Oversized {
        /// Observed buffer length.
        len: usize,
    },
    /// 8-byte magic header did not match [`PERSISTED_IDENTITY_MAGIC`].
    #[error("invalid persisted identity magic header")]
    InvalidMagic,
    /// Trailing IEEE 802.3 CRC-32 checksum did not match payload bytes.
    #[error(
        "persisted identity checksum mismatch (expected 0x{expected:08x}, computed 0x{computed:08x})"
    )]
    ChecksumMismatch {
        /// Stored checksum read from trailer.
        expected: u32,
        /// Recomputed checksum over header + payload.
        computed: u32,
    },
    /// Wire format version is not supported by this build.
    #[error(
        "unsupported persisted identity format version {found} (supported: {PERSISTED_IDENTITY_FORMAT_VERSION})"
    )]
    UnsupportedFormatVersion {
        /// Decoded format version.
        found: u16,
    },
    /// Length-prefixed string field was not valid UTF-8.
    #[error("persisted identity field '{field}' is not valid UTF-8")]
    InvalidUtf8 {
        /// Field name.
        field: &'static str,
    },
    /// Unexpected trailing bytes remained after decoding all fields.
    #[error("persisted identity record has {extra} unexpected trailing byte(s)")]
    TrailingBytes {
        /// Count of unconsumed bytes before the CRC-32 trailer.
        extra: usize,
    },
}

/// Canonical persistent store identity stamped outside consensus tables/streams to bind a state
/// database or SHiP archive to one profile module, schema version, and chain ID.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct PersistedIdentity {
    /// Protocol profile identifier (e.g. `"spring"`).
    pub profile_id: String,
    /// Profile module name (e.g. `"spring"`).
    pub module_name: String,
    /// Schema/consensus identity version of the profile module (e.g. `"1"`).
    pub module_version: String,
    /// Profile module interface contract version (e.g. `1`).
    pub interface_version: u32,
    /// Storage layout schema version (e.g. `1`).
    pub storage_schema_version: u32,
    /// 256-bit consensus chain ID.
    pub chain_id: Checksum256,
}

impl fmt::Display for PersistedIdentity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "profile='{}', module='{}@{}', interface_version={}, storage_schema_version={}, chain_id={}",
            self.profile_id,
            self.module_name,
            self.module_version,
            self.interface_version,
            self.storage_schema_version,
            self.chain_id,
        )
    }
}

impl PersistedIdentity {
    /// Constructs the canonical built-in Spring [`PersistedIdentity`] for `chain_id`.
    #[must_use]
    pub fn spring(chain_id: Checksum256) -> Self {
        Self {
            profile_id: SPRING_PROFILE_ID.to_owned(),
            module_name: SPRING_MODULE_NAME.to_owned(),
            module_version: SPRING_MODULE_VERSION.to_owned(),
            interface_version: PROFILE_INTERFACE_VERSION,
            storage_schema_version: SPRING_STORAGE_SCHEMA_VERSION,
            chain_id,
        }
    }

    /// Returns `true` iff all non-`chain_id` fields match the built-in Spring identity constants.
    ///
    /// Used to enforce the Spring-only migration rule for existing unstamped `beta.2` stores.
    #[must_use]
    pub fn is_builtin_spring(&self) -> bool {
        self.profile_id == SPRING_PROFILE_ID
            && self.module_name == SPRING_MODULE_NAME
            && self.module_version == SPRING_MODULE_VERSION
            && self.interface_version == PROFILE_INTERFACE_VERSION
            && self.storage_schema_version == SPRING_STORAGE_SCHEMA_VERSION
    }

    /// Validates that all string fields are non-empty, within [`MAX_PERSISTED_IDENTITY_STRING_LEN`],
    /// free of ASCII control characters, and that `chain_id` is non-zero.
    pub fn validate(&self) -> Result<(), PersistedIdentityError> {
        validate_field("profile_id", &self.profile_id)?;
        validate_field("module_name", &self.module_name)?;
        validate_field("module_version", &self.module_version)?;
        if self.chain_id.is_zero() {
            return Err(PersistedIdentityError::ZeroChainId);
        }
        Ok(())
    }

    /// Encodes `self` into its deterministic canonical binary representation:
    /// - `[0..8]`   `PERSISTED_IDENTITY_MAGIC` (`b"ANTIDENT"`)
    /// - `[8..10]`  `format_version: u16 LE` (`1`)
    /// - `profile_id`: `u16 LE len` + UTF-8 bytes
    /// - `module_name`: `u16 LE len` + UTF-8 bytes
    /// - `module_version`: `u16 LE len` + UTF-8 bytes
    /// - `interface_version`: `u32 LE`
    /// - `storage_schema_version`: `u32 LE`
    /// - `chain_id`: `[u8; 32]`
    /// - trailing `crc32: u32 LE` (IEEE 802.3 CRC-32 over all preceding bytes)
    pub fn encode(&self) -> Result<Vec<u8>, PersistedIdentityError> {
        self.validate()?;

        let capacity = 8
            + 2
            + 2
            + self.profile_id.len()
            + 2
            + self.module_name.len()
            + 2
            + self.module_version.len()
            + 4
            + 4
            + 32
            + 4;
        let mut out = Vec::with_capacity(capacity);
        out.extend_from_slice(&PERSISTED_IDENTITY_MAGIC);
        out.extend_from_slice(&PERSISTED_IDENTITY_FORMAT_VERSION.to_le_bytes());
        write_len_prefixed_str(&mut out, &self.profile_id);
        write_len_prefixed_str(&mut out, &self.module_name);
        write_len_prefixed_str(&mut out, &self.module_version);
        out.extend_from_slice(&self.interface_version.to_le_bytes());
        out.extend_from_slice(&self.storage_schema_version.to_le_bytes());
        out.extend_from_slice(self.chain_id.as_bytes());

        let checksum = crc32_ieee(&out);
        out.extend_from_slice(&checksum.to_le_bytes());
        debug_assert_eq!(out.len(), capacity);
        Ok(out)
    }

    /// Decodes a canonical binary [`PersistedIdentity`] record, strictly verifying the magic
    /// header, trailing CRC-32 checksum, format version, bounded UTF-8 strings, non-zero
    /// `chain_id`, and absence of trailing bytes.
    pub fn decode_exact(bytes: &[u8]) -> Result<Self, PersistedIdentityError> {
        if bytes.len() > MAX_PERSISTED_IDENTITY_ENCODED_BYTES {
            return Err(PersistedIdentityError::Oversized { len: bytes.len() });
        }
        if bytes.len() < 8 {
            return Err(PersistedIdentityError::Truncated { len: bytes.len() });
        }
        if bytes[..8] != PERSISTED_IDENTITY_MAGIC {
            return Err(PersistedIdentityError::InvalidMagic);
        }
        if bytes.len() < MIN_HEADER_AND_TRAILER_BYTES {
            return Err(PersistedIdentityError::Truncated { len: bytes.len() });
        }

        let body_len = bytes.len() - 4;
        let body = &bytes[..body_len];
        let expected_crc =
            u32::from_le_bytes(bytes[body_len..].try_into().expect("4-byte CRC-32 trailer"));
        let computed_crc = crc32_ieee(body);
        if computed_crc != expected_crc {
            return Err(PersistedIdentityError::ChecksumMismatch {
                expected: expected_crc,
                computed: computed_crc,
            });
        }

        let format_version =
            u16::from_le_bytes(body[8..10].try_into().expect("2-byte format_version"));
        if format_version != PERSISTED_IDENTITY_FORMAT_VERSION {
            return Err(PersistedIdentityError::UnsupportedFormatVersion {
                found: format_version,
            });
        }

        let mut cursor = 10usize;
        let profile_id = read_len_prefixed_str(body, &mut cursor, "profile_id")?;
        let module_name = read_len_prefixed_str(body, &mut cursor, "module_name")?;
        let module_version = read_len_prefixed_str(body, &mut cursor, "module_version")?;

        if body.len().saturating_sub(cursor) < 4 + 4 + 32 {
            return Err(PersistedIdentityError::Truncated { len: bytes.len() });
        }
        let interface_version = u32::from_le_bytes(
            body[cursor..cursor + 4]
                .try_into()
                .expect("4-byte interface_version"),
        );
        cursor += 4;
        let storage_schema_version = u32::from_le_bytes(
            body[cursor..cursor + 4]
                .try_into()
                .expect("4-byte storage_schema_version"),
        );
        cursor += 4;
        let chain_id_bytes: [u8; 32] = body[cursor..cursor + 32]
            .try_into()
            .expect("32-byte chain_id");
        cursor += 32;

        if cursor != body.len() {
            return Err(PersistedIdentityError::TrailingBytes {
                extra: body.len() - cursor,
            });
        }

        let identity = Self {
            profile_id,
            module_name,
            module_version,
            interface_version,
            storage_schema_version,
            chain_id: Checksum256::from_bytes(chain_id_bytes),
        };
        identity.validate()?;
        Ok(identity)
    }

    /// Formats a human-readable mismatch summary naming every differing field between `self`
    /// (expected) and `found` (persisted on disk), or `None` if all fields match identically.
    #[must_use]
    pub fn describe_mismatch(&self, found: &Self) -> Option<String> {
        let mut diffs = Vec::new();
        if found.profile_id != self.profile_id {
            diffs.push(format!(
                "profile_id (expected '{}', found '{}')",
                self.profile_id, found.profile_id
            ));
        }
        if found.module_name != self.module_name {
            diffs.push(format!(
                "module_name (expected '{}', found '{}')",
                self.module_name, found.module_name
            ));
        }
        if found.module_version != self.module_version {
            diffs.push(format!(
                "module_version (expected '{}', found '{}')",
                self.module_version, found.module_version
            ));
        }
        if found.interface_version != self.interface_version {
            diffs.push(format!(
                "interface_version (expected {}, found {})",
                self.interface_version, found.interface_version
            ));
        }
        if found.storage_schema_version != self.storage_schema_version {
            diffs.push(format!(
                "storage_schema_version (expected {}, found {})",
                self.storage_schema_version, found.storage_schema_version
            ));
        }
        if found.chain_id != self.chain_id {
            diffs.push(format!(
                "belongs to chain_id {} (expected {})",
                found.chain_id, self.chain_id
            ));
        }
        if diffs.is_empty() {
            None
        } else {
            Some(diffs.join(", "))
        }
    }
}

fn validate_field(field: &'static str, value: &str) -> Result<(), PersistedIdentityError> {
    if value.is_empty() {
        return Err(PersistedIdentityError::EmptyField { field });
    }
    if value.len() > MAX_PERSISTED_IDENTITY_STRING_LEN {
        return Err(PersistedIdentityError::FieldTooLong {
            field,
            len: value.len(),
        });
    }
    if value.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err(PersistedIdentityError::InvalidCharacters { field });
    }
    Ok(())
}

fn write_len_prefixed_str(out: &mut Vec<u8>, s: &str) {
    let len = u16::try_from(s.len()).expect("validated string length <= 128 fits in u16");
    out.extend_from_slice(&len.to_le_bytes());
    out.extend_from_slice(s.as_bytes());
}

fn read_len_prefixed_str(
    body: &[u8],
    cursor: &mut usize,
    field: &'static str,
) -> Result<String, PersistedIdentityError> {
    if body.len().saturating_sub(*cursor) < 2 {
        return Err(PersistedIdentityError::Truncated {
            len: body.len() + 4,
        });
    }
    let len = usize::from(u16::from_le_bytes(
        body[*cursor..*cursor + 2]
            .try_into()
            .expect("2-byte string len"),
    ));
    *cursor += 2;
    if len == 0 {
        return Err(PersistedIdentityError::EmptyField { field });
    }
    if len > MAX_PERSISTED_IDENTITY_STRING_LEN {
        return Err(PersistedIdentityError::FieldTooLong { field, len });
    }
    if body.len().saturating_sub(*cursor) < len {
        return Err(PersistedIdentityError::Truncated {
            len: body.len() + 4,
        });
    }
    let slice = &body[*cursor..*cursor + len];
    *cursor += len;
    let s = std::str::from_utf8(slice)
        .map_err(|_| PersistedIdentityError::InvalidUtf8 { field })?
        .to_owned();
    Ok(s)
}

fn crc32_ieee(bytes: &[u8]) -> u32 {
    let mut crc = Crc::new();
    crc.update(bytes);
    crc.sum()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_chain_id() -> Checksum256 {
        Checksum256::from_bytes([0xAB; 32])
    }

    #[test]
    fn spring_identity_uses_schema_constant_not_cargo_pkg_version() {
        let id = PersistedIdentity::spring(sample_chain_id());
        assert_eq!(id.profile_id, "spring");
        assert_eq!(id.module_name, "spring");
        assert_eq!(id.module_version, "1");
        assert_ne!(
            id.module_version,
            env!("CARGO_PKG_VERSION"),
            "SPRING_MODULE_VERSION must remain a consensus/schema version constant, not CARGO_PKG_VERSION"
        );
        assert_eq!(id.interface_version, 1);
        assert_eq!(id.storage_schema_version, 1);
        assert_eq!(id.chain_id, sample_chain_id());
        assert!(id.is_builtin_spring());
    }

    #[test]
    fn encode_decode_roundtrip_is_deterministic() {
        let id = PersistedIdentity::spring(sample_chain_id());
        let bytes_a = id.encode().expect("encode A");
        let bytes_b = id.encode().expect("encode B");
        assert_eq!(bytes_a, bytes_b);
        assert_eq!(&bytes_a[..8], b"ANTIDENT");
        assert_eq!(u16::from_le_bytes([bytes_a[8], bytes_a[9]]), 1);

        let decoded = PersistedIdentity::decode_exact(&bytes_a).expect("decode");
        assert_eq!(decoded, id);
    }

    #[test]
    fn validate_rejects_empty_oversized_control_and_zero_chain_id() {
        let base = PersistedIdentity::spring(sample_chain_id());

        let mut zero_cid = base.clone();
        zero_cid.chain_id = Checksum256::ZERO;
        assert_eq!(
            zero_cid.validate(),
            Err(PersistedIdentityError::ZeroChainId)
        );
        assert_eq!(zero_cid.encode(), Err(PersistedIdentityError::ZeroChainId));

        let mut empty_profile = base.clone();
        empty_profile.profile_id.clear();
        assert_eq!(
            empty_profile.validate(),
            Err(PersistedIdentityError::EmptyField {
                field: "profile_id"
            })
        );

        let mut empty_module = base.clone();
        empty_module.module_name.clear();
        assert_eq!(
            empty_module.validate(),
            Err(PersistedIdentityError::EmptyField {
                field: "module_name"
            })
        );

        let mut empty_version = base.clone();
        empty_version.module_version.clear();
        assert_eq!(
            empty_version.validate(),
            Err(PersistedIdentityError::EmptyField {
                field: "module_version"
            })
        );

        let mut too_long = base.clone();
        too_long.profile_id = "x".repeat(MAX_PERSISTED_IDENTITY_STRING_LEN + 1);
        assert_eq!(
            too_long.validate(),
            Err(PersistedIdentityError::FieldTooLong {
                field: "profile_id",
                len: MAX_PERSISTED_IDENTITY_STRING_LEN + 1
            })
        );

        let mut ctrl = base;
        ctrl.module_name = "bad\0name".to_owned();
        assert_eq!(
            ctrl.validate(),
            Err(PersistedIdentityError::InvalidCharacters {
                field: "module_name"
            })
        );
    }

    #[test]
    fn decode_rejects_bad_magic_truncation_corruption_trailing_bytes_and_unknown_version() {
        let id = PersistedIdentity::spring(sample_chain_id());
        let encoded = id.encode().expect("encode");

        // Truncated
        assert!(matches!(
            PersistedIdentity::decode_exact(&encoded[..4]),
            Err(PersistedIdentityError::Truncated { .. })
        ));
        assert!(matches!(
            PersistedIdentity::decode_exact(&encoded[..encoded.len() - 1]),
            Err(PersistedIdentityError::ChecksumMismatch { .. })
        ));

        // Bad magic
        let mut bad_magic = encoded.clone();
        bad_magic[0] ^= 0xFF;
        assert_eq!(
            PersistedIdentity::decode_exact(&bad_magic),
            Err(PersistedIdentityError::InvalidMagic)
        );

        // Single-bit flip in payload fails CRC-32
        let mut flipped = encoded.clone();
        flipped[15] ^= 0x01;
        assert!(matches!(
            PersistedIdentity::decode_exact(&flipped),
            Err(PersistedIdentityError::ChecksumMismatch { .. })
        ));

        // Trailing bytes (even with recomputed CRC-32) must fail closed
        let mut trailing_body = encoded[..encoded.len() - 4].to_vec();
        trailing_body.push(0x42);
        let trailing_crc = crc32_ieee(&trailing_body);
        trailing_body.extend_from_slice(&trailing_crc.to_le_bytes());
        assert_eq!(
            PersistedIdentity::decode_exact(&trailing_body),
            Err(PersistedIdentityError::TrailingBytes { extra: 1 })
        );

        // Unknown format version (with valid CRC-32) must fail closed
        let mut v2_body = encoded[..encoded.len() - 4].to_vec();
        v2_body[8..10].copy_from_slice(&2u16.to_le_bytes());
        let v2_crc = crc32_ieee(&v2_body);
        v2_body.extend_from_slice(&v2_crc.to_le_bytes());
        assert_eq!(
            PersistedIdentity::decode_exact(&v2_body),
            Err(PersistedIdentityError::UnsupportedFormatVersion { found: 2 })
        );
    }

    #[test]
    fn describe_mismatch_lists_every_differing_field() {
        let expected = PersistedIdentity::spring(Checksum256::from_bytes([0x11; 32]));
        assert_eq!(expected.describe_mismatch(&expected), None);

        let found = PersistedIdentity {
            profile_id: "alt".to_owned(),
            module_name: "alt-mod".to_owned(),
            module_version: "2".to_owned(),
            interface_version: 9,
            storage_schema_version: 3,
            chain_id: Checksum256::from_bytes([0x22; 32]),
        };
        let desc = expected
            .describe_mismatch(&found)
            .expect("mismatch description");
        assert!(desc.contains("profile_id"), "{desc}");
        assert!(desc.contains("module_name"), "{desc}");
        assert!(desc.contains("module_version"), "{desc}");
        assert!(desc.contains("interface_version"), "{desc}");
        assert!(desc.contains("storage_schema_version"), "{desc}");
        assert!(desc.contains("belongs to chain_id"), "{desc}");
    }

    #[test]
    fn spring_persisted_identity_bytes_match_pre_pr2_pinned_fixtures() {
        use sha2::{Digest, Sha256};

        // Exact pre-PR-2 wire bytes & SHA-256 captured directly from unmodified base `06494482`
        // (Step 3 PR 1a/PR 1b) before introducing the dynamic ProfileId and ProfileRegistry.
        const PRE_PR2_FIXED_0X11_HEX: &str = "414e544944454e5401000600737072696e670600737072696e67010031010000000100000011111111111111111111111111111111111111111111111111111111111111115b8c4e52";
        const PRE_PR2_FIXED_0X11_SHA256: &str =
            "c26dee6b794f141a7a3a06533a2b39e99305ecb9048a767d952620f9bc6d2398";

        const PRE_PR2_VAULTA_HEX: &str = "414e544944454e5401000600737072696e670600737072696e670100310100000001000000aca376f206b8fc25a6ed44dbdc66547c36c6c33e3a119ffbeaef943642f0e906d386ea50";
        const PRE_PR2_VAULTA_SHA256: &str =
            "9a136e88097f3ff400cfbe9771cd38f433ccafb10745a3b610aa23a76f6d6a5b";

        const PRE_PR2_TELOS_HEX: &str = "414e544944454e5401000600737072696e670600737072696e6701003101000000010000004667b205c6838ef70ff7988f6e8257e8be0e1284a2f59699054a018f743b1d1179a36de3";
        const PRE_PR2_TELOS_SHA256: &str =
            "2b85bff9dc266c9cb8c9de059da46c4ca05511158e4ed8c1e42ac22e31eab0e4";

        let cases: [(&str, Checksum256, &str, &str); 3] = [
            (
                "fixed_0x11",
                Checksum256::from_bytes([0x11; 32]),
                PRE_PR2_FIXED_0X11_HEX,
                PRE_PR2_FIXED_0X11_SHA256,
            ),
            (
                "vaulta",
                "aca376f206b8fc25a6ed44dbdc66547c36c6c33e3a119ffbeaef943642f0e906"
                    .parse()
                    .expect("vaulta chain_id"),
                PRE_PR2_VAULTA_HEX,
                PRE_PR2_VAULTA_SHA256,
            ),
            (
                "telos",
                "4667b205c6838ef70ff7988f6e8257e8be0e1284a2f59699054a018f743b1d11"
                    .parse()
                    .expect("telos chain_id"),
                PRE_PR2_TELOS_HEX,
                PRE_PR2_TELOS_SHA256,
            ),
        ];

        for (label, chain_id, expected_hex, expected_sha256) in cases {
            let encoded = PersistedIdentity::spring(chain_id)
                .encode()
                .expect("encode spring identity");
            assert_eq!(encoded.len(), 73, "{label} encoded length");
            assert_eq!(hex::encode(&encoded), expected_hex, "{label} exact bytes");
            assert_eq!(
                hex::encode(Sha256::digest(&encoded)),
                expected_sha256,
                "{label} sha256"
            );
            let decoded = PersistedIdentity::decode_exact(&encoded).expect("decode pinned fixture");
            assert_eq!(decoded, PersistedIdentity::spring(chain_id));
        }
    }
}
