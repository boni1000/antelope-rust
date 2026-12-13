//! Data-driven chain specification loaded from `specs/*.toml`.

use std::fs;
use std::path::Path;

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::{Checksum256, Name, TimeError, TimingSpec};

/// Error returned when loading or validating a [`ChainSpec`].
#[derive(Debug, Error)]
pub enum SpecError {
    /// Failed to read the spec file from disk.
    #[error("failed to read chain spec: {0}")]
    Io(#[from] std::io::Error),
    /// Failed to deserialize TOML into [`ChainSpec`].
    #[error("failed to parse chain spec TOML: {0}")]
    Toml(#[from] toml::de::Error),
    /// Timing specification failed validation.
    #[error("invalid timing spec: {0}")]
    Timing(#[from] TimeError),
    /// Required string field was empty.
    #[error("chain spec field '{field}' must not be empty")]
    EmptyField {
        /// Name of the empty field.
        field: &'static str,
    },
    /// Chain ID was all zeros.
    #[error("chain spec network.chain_id must not be all zeros")]
    ZeroChainId,
    /// System account was empty.
    #[error("chain spec identity.system_account must not be empty")]
    EmptySystemAccount,
    /// Derived system account/permission name (e.g. `<prefix>prods`) is not a valid Antelope name.
    #[error("chain spec identity.system_account_prefix produces invalid name '{name}'")]
    InvalidDerivedSystemName {
        /// Invalid derived name string.
        name: String,
    },
    /// `identity.system_account_prefix` does not match `<system_account>.` or conflicts with profile.
    #[error("chain spec identity conflicts with profile: {reason}")]
    ConflictingIdentity {
        /// Reason the identity configuration is invalid.
        reason: String,
    },
    /// The profile fixes the FC variant order and protocol registry.
    #[error("wire_sysio_v1 requires K1,R1,WA,EM,ED,BLS in order and cannot mix Spring extensions")]
    ConflictingProfile,
    /// A Spring-only operation was requested for a different protocol.
    #[error("this operation requires the Spring profile")]
    SpringRequired,
}

/// Selects a coherent wire protocol. Never infer it from a network name or a peer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProtocolProfile {
    /// Existing Spring and compatible fork codecs.
    #[default]
    Spring,
    /// Native Savanna headers, per-action receipts and inline QCs.
    WireSysioV1,
}

/// Public network identity metadata (`[network]`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NetworkSpec {
    /// Human-readable public network identifier (e.g. `"vaulta"`, `"telos"`, `"alcor-testnet"`).
    pub name: String,
    /// 256-bit consensus chain ID.
    pub chain_id: Checksum256,
}

/// Chain account and key prefix conventions (`[identity]`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IdentitySpec {
    /// Privileged system account name (e.g. `"eosio"`, `"sysio"`).
    pub system_account: Name,
    /// Privileged account name prefix (e.g. `"eosio."`, `"sysio."`).
    pub system_account_prefix: String,
    /// Default legacy/public key display prefix (e.g. `"EOS"`, `"PUB_"`, `"SYS"`).
    pub default_key_prefix: String,
}

impl IdentitySpec {
    /// Derives `<system_account_prefix><suffix>` as a validated Antelope [`Name`].
    pub fn derived_system_name(&self, suffix: &str) -> Result<Name, SpecError> {
        let candidate = format!("{}{suffix}", self.system_account_prefix);
        candidate
            .parse::<Name>()
            .map_err(|_| SpecError::InvalidDerivedSystemName { name: candidate })
    }

    /// Derives the active-producers virtual account (`eosio.prods` / `sysio.prods`).
    pub fn prods_account(&self) -> Result<Name, SpecError> {
        self.derived_system_name("prods")
    }

    /// Derives the null system account (`eosio.null` / `sysio.null`).
    pub fn null_account(&self) -> Result<Name, SpecError> {
        self.derived_system_name("null")
    }

    /// Derives the wildcard permission name (`eosio.any` / `sysio.any`).
    pub fn any_permission(&self) -> Result<Name, SpecError> {
        self.derived_system_name("any")
    }

    /// Derives the inline-code virtual permission name (`eosio.code` / `sysio.code`).
    pub fn code_permission(&self) -> Result<Name, SpecError> {
        self.derived_system_name("code")
    }

    /// Derives the read-only-actions system account (`eosio.roa` / `sysio.roa`).
    pub fn roa_account(&self) -> Result<Name, SpecError> {
        self.derived_system_name("roa")
    }

    /// Returns `true` iff `account` is this chain's configured privileged system account.
    #[must_use]
    pub const fn is_system_account(&self, account: Name) -> bool {
        account.as_u64() == self.system_account.as_u64()
    }
}

/// Fork-specific protocol extensions (`[extensions]`).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ForkExtensions {
    /// Block, transport and execution dialect selected before parsing input.
    #[serde(default, skip_serializing_if = "ProtocolProfile::is_spring")]
    pub profile: ProtocolProfile,
    /// Supported key types in variant order (e.g. `["K1", "R1", "WA", "BLS"]` or with `"EM"`, `"ED"`).
    #[serde(default)]
    pub key_types: Vec<String>,
    /// Optional non-standard genesis/fork host intrinsics (e.g. `verify_rsa_sha256_sig`).
    #[serde(default)]
    pub custom_intrinsics: Vec<String>,
    /// Optional non-standard protocol features (e.g. `priority_actions`, `em_ed_keys`).
    #[serde(default)]
    pub custom_features: Vec<String>,
}

impl ProtocolProfile {
    #[must_use]
    pub const fn is_spring(&self) -> bool {
        matches!(self, Self::Spring)
    }
}

fn canonical_key_type_alias(key_type: &str) -> Option<&'static str> {
    match key_type.to_ascii_uppercase().as_str() {
        "WA" | "WEBAUTHN" => Some("WA"),
        "MLDSA" | "ML-DSA-87" | "MLDSA87" => Some("MLDSA"),
        "MLDSA65" | "ML-DSA-65" => Some("MLDSA65"),
        "FNDSA512" | "FN-DSA-512" | "FALCON512" | "FALCON-512" => Some("FNDSA512"),
        "FNDSA1024" | "FN-DSA-1024" | "FALCON1024" | "FALCON-1024" => Some("FNDSA1024"),
        "LMS" | "HSS" => Some("LMS"),
        _ => None,
    }
}

impl ForkExtensions {
    /// Returns `true` iff `key_type` (e.g. `"K1"`, `"R1"`, `"WA"`, `"BLS"`, `"EM"`, `"ED"`,
    /// `"MLDSA"` / `"ML-DSA-87"`, `"LMS"` / `"HSS"`) is enabled by this chain specification.
    ///
    /// When `key_types` is empty (default `[extensions]`), only the 4 core Antelope key types
    /// (`K1`, `R1`, `WA`, `BLS`) are enabled; fork extensions (`EM`, `ED`) and post-quantum key
    /// types (`MLDSA` / `ML-DSA-87`, `LMS` / `HSS`) require explicit listing in
    /// `extensions.key_types` (preserving Non-Goal #2 for all existing chain specs).
    #[must_use]
    pub fn supports_key_type(&self, key_type: &str) -> bool {
        if self.key_types.is_empty() {
            matches!(
                key_type.to_ascii_uppercase().as_str(),
                "K1" | "R1" | "WA" | "WEBAUTHN" | "BLS"
            )
        } else {
            let query_alias = canonical_key_type_alias(key_type);
            self.key_types.iter().any(|k| {
                k.eq_ignore_ascii_case(key_type)
                    || matches!(
                        (query_alias, canonical_key_type_alias(k)),
                        (Some(a), Some(b)) if a == b
                    )
            })
        }
    }
}

/// Complete public consensus chain specification (`specs/*.toml`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChainSpec {
    /// Network name and consensus chain ID.
    pub network: NetworkSpec,
    /// Slot interval, epoch, and round length.
    pub timing: TimingSpec,
    /// System account and prefix conventions.
    pub identity: IdentitySpec,
    /// Fork-specific key types, custom intrinsics, and protocol features.
    #[serde(default)]
    pub extensions: ForkExtensions,
}

impl ChainSpec {
    /// Reject non-Spring protocols before opening Spring state or processing input.
    pub fn require_spring_profile(&self) -> Result<(), SpecError> {
        if self.extensions.profile.is_spring() {
            Ok(())
        } else {
            Err(SpecError::SpringRequired)
        }
    }

    /// Parses a [`ChainSpec`] from a TOML string and validates its invariants.
    pub fn from_toml_str(input: &str) -> Result<Self, SpecError> {
        let spec: Self = toml::from_str(input)?;
        spec.validate()?;
        Ok(spec)
    }

    /// Loads and validates a [`ChainSpec`] from a TOML file on disk.
    pub fn from_toml_file(path: impl AsRef<Path>) -> Result<Self, SpecError> {
        let raw = fs::read_to_string(path)?;
        Self::from_toml_str(&raw)
    }

    /// Returns `true` iff `key_type` (`"K1"`, `"R1"`, `"WA"`, `"BLS"`, `"EM"`, `"ED"`) is
    /// enabled under [`ForkExtensions::key_types`].
    #[must_use]
    pub fn supports_key_type(&self, key_type: &str) -> bool {
        self.extensions.supports_key_type(key_type)
    }

    /// Validates consensus-critical spec invariants.
    pub fn validate(&self) -> Result<(), SpecError> {
        if self.network.name.trim().is_empty() {
            return Err(SpecError::EmptyField {
                field: "network.name",
            });
        }
        if self.network.chain_id.is_zero() {
            return Err(SpecError::ZeroChainId);
        }
        self.timing.validate()?;
        if self.identity.system_account.is_empty() {
            return Err(SpecError::EmptySystemAccount);
        }
        if self.identity.system_account_prefix.trim().is_empty() {
            return Err(SpecError::EmptyField {
                field: "identity.system_account_prefix",
            });
        }
        let expected_prefix = format!("{}.", self.identity.system_account);
        if self.identity.system_account_prefix != expected_prefix {
            return Err(SpecError::ConflictingIdentity {
                reason: format!(
                    "system_account_prefix '{}' must equal '{expected_prefix}'",
                    self.identity.system_account_prefix
                ),
            });
        }
        let (profile_account, profile_prefix) = match self.extensions.profile {
            ProtocolProfile::Spring => ("eosio", "eosio."),
            ProtocolProfile::WireSysioV1 => ("sysio", "sysio."),
        };
        if self.identity.system_account.to_string() != profile_account
            || self.identity.system_account_prefix != profile_prefix
        {
            return Err(SpecError::ConflictingIdentity {
                reason: format!(
                    "profile {:?} requires system_account='{profile_account}' and system_account_prefix='{profile_prefix}', got '{}' / '{}'",
                    self.extensions.profile,
                    self.identity.system_account,
                    self.identity.system_account_prefix
                ),
            });
        }
        for suffix in ["prods", "null", "any", "code", "roa"] {
            self.identity.derived_system_name(suffix)?;
        }
        if self.identity.default_key_prefix.trim().is_empty() {
            return Err(SpecError::EmptyField {
                field: "identity.default_key_prefix",
            });
        }
        if self.extensions.profile == ProtocolProfile::WireSysioV1
            && (self.extensions.key_types != ["K1", "R1", "WA", "EM", "ED", "BLS"]
                || !self.extensions.custom_features.is_empty()
                || !self.extensions.custom_intrinsics.is_empty())
        {
            return Err(SpecError::ConflictingProfile);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_inline_chain_spec() {
        let toml_src = r#"
            [network]
            name = "alcor-testnet"
            chain_id = "a23b0ec475262075fa3b99a38614e243c00275f777fce93e2d70a4f8d367e3fb"

            [timing]
            block_interval_ms = 200
            epoch_ms = 1735689600000
            blocks_per_round = 30

            [identity]
            system_account = "eosio"
            system_account_prefix = "eosio."
            default_key_prefix = "EOS"

            [extensions]
            key_types = ["K1", "R1", "WA", "EM", "ED"]
            custom_intrinsics = []
            custom_features = ["em_ed_keys", "priority_actions"]
        "#;
        let spec = ChainSpec::from_toml_str(toml_src).expect("valid spec");
        assert_eq!(spec.network.name, "alcor-testnet");
        assert_eq!(spec.timing.block_interval_ms, 200);
        assert_eq!(spec.timing.blocks_per_round, 30);
        assert_eq!(spec.identity.system_account.to_string(), "eosio");
        assert_eq!(spec.extensions.key_types.len(), 5);
    }

    #[test]
    fn default_fork_extensions_exclude_pq_keys_until_explicitly_listed() {
        let default_ext = ForkExtensions::default();
        assert!(default_ext.supports_key_type("K1"));
        assert!(default_ext.supports_key_type("R1"));
        assert!(default_ext.supports_key_type("WA"));
        assert!(default_ext.supports_key_type("WEBAUTHN"));
        assert!(default_ext.supports_key_type("BLS"));
        assert!(!default_ext.supports_key_type("EM"));
        assert!(!default_ext.supports_key_type("ED"));
        assert!(!default_ext.supports_key_type("MLDSA"));
        assert!(!default_ext.supports_key_type("ML-DSA-87"));
        assert!(!default_ext.supports_key_type("LMS"));
        assert!(!default_ext.supports_key_type("HSS"));

        let pq_ext = ForkExtensions {
            key_types: vec![
                "K1".into(),
                "R1".into(),
                "WA".into(),
                "BLS".into(),
                "MLDSA".into(),
                "LMS".into(),
            ],
            ..ForkExtensions::default()
        };
        assert!(pq_ext.supports_key_type("MLDSA"));
        assert!(pq_ext.supports_key_type("ML-DSA-87"));
        assert!(pq_ext.supports_key_type("ml-dsa-87"));
        assert!(pq_ext.supports_key_type("LMS"));
        assert!(pq_ext.supports_key_type("HSS"));
        assert!(pq_ext.supports_key_type("hss"));
        assert!(!pq_ext.supports_key_type("EM"));
        assert!(!pq_ext.supports_key_type("ED"));

        // Reverse alias direction: spec lists canonical NIST/IETF names directly.
        let alias_ext = ForkExtensions {
            key_types: vec!["ML-DSA-87".into(), "HSS".into()],
            ..ForkExtensions::default()
        };
        assert!(alias_ext.supports_key_type("MLDSA"));
        assert!(alias_ext.supports_key_type("ML-DSA-87"));
        assert!(alias_ext.supports_key_type("LMS"));
        assert!(alias_ext.supports_key_type("HSS"));
        assert!(!alias_ext.supports_key_type("K1"));
    }
}
