//! Spring's 23 builtin protocol features and ordered [`FeatureSet`] activation state.
//!
//! Mirrors `libraries/chain/include/eosio/chain/protocol_feature_manager.hpp` and
//! `libraries/chain/protocol_feature_manager.cpp` from `AntelopeIO/spring` (`e6a99f68b`, MIT).
//! Notice IDs `14` and `15` are reserved, and `500_000` is reserved for private forks.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fmt;
use std::hash::{BuildHasherDefault, Hasher};
use std::sync::{Arc, OnceLock};

use antelope_primitives::{ChainSpec, Checksum256, FcSha256Writer};
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// First feature ID reserved for private/downstream chain forks in Spring (`protocol_feature_manager.hpp:42`).
pub const RESERVED_PRIVATE_FORK_FEATURE_ID: u32 = 500_000;

/// Alcor Chain (`alcor-chain` Spring C++) private-fork protocol feature ID for `MLDSA_VERIFY`
/// (`builtin_protocol_feature_t::mldsa_verify = 500001`).
pub const ALCOR_MLDSA_VERIFY_FEATURE_ID: u32 = RESERVED_PRIVATE_FORK_FEATURE_ID + 1;

/// Opt-in registration of the private ModernCryptoV2 protocol feature.
/// This alone does not activate the intrinsics.
pub const MODERN_CRYPTO_V2_CUSTOM_FEATURE: &str = "modern_crypto_v2";

/// `ChainSpec::extensions.custom_features` gate enabling Alcor's `MLDSA_VERIFY` protocol feature.
pub const ALCOR_MLDSA_VERIFY_CUSTOM_FEATURE: &str = "alcor_mldsa_verify";

/// SHA-256 of the exact `MLDSA_VERIFY` builtin protocol feature description in `alcor-chain`.
pub const ALCOR_MLDSA_VERIFY_DESCRIPTION_DIGEST_HEX: &str =
    "ec71ac7a128e4b677e8b0c71c770833c1849bed0c7619738eb96afd39fbe82a6";

/// Computes the exact Alcor Chain `MLDSA_VERIFY` protocol feature digest
/// (`322e3f07e8951a5508ced293aa585632bee482a423c26c2ac00cf8d846e896be`), matching Spring C++
/// `builtin_protocol_feature::digest()` (`protocol_feature_manager.cpp:460-468`):
/// `SHA-256(u32_le(0) || description_digest || varuint32(0) || u32_le(500001))`.
#[must_use]
pub fn alcor_mldsa_verify_feature_digest() -> Checksum256 {
    let desc: Checksum256 = ALCOR_MLDSA_VERIFY_DESCRIPTION_DIGEST_HEX
        .parse()
        .expect("valid ALCOR_MLDSA_VERIFY description digest hex");
    let mut h = FcSha256Writer::new();
    h.write_u32(0);
    h.write_raw(desc.as_bytes());
    h.write_varuint32(0);
    h.write_u32(ALCOR_MLDSA_VERIFY_FEATURE_ID);
    h.finalize()
}

/// Spring `protocol_feature_set::recognized_t` (`protocol_feature_manager.cpp:508-522`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum FeatureRecognitionStatus {
    /// Feature digest is recognized, enabled, and its earliest activation time has passed.
    Ready,
    /// Feature digest is not in the recognized protocol feature set.
    Unrecognized,
    /// Feature digest is recognized but subjectively disabled.
    Disabled,
    /// Feature digest is recognized and enabled, but `pending_block_time < earliest_allowed_activation_time`.
    TooEarly,
}

/// Error returned when validating, preactivating, or activating a [`ProtocolFeature`] in a [`FeatureSet`].
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum FeatureError {
    /// Required builtin dependency has not been activated yet.
    #[error("cannot activate {feature:?}: missing required dependency {dependency:?}")]
    MissingDependency {
        /// Feature whose activation was requested.
        feature: ProtocolFeature,
        /// Unsatisfied builtin dependency.
        dependency: ProtocolFeature,
    },
    /// Feature was already activated at an earlier or identical block height.
    #[error("protocol feature {feature:?} is already activated at block {activation_block}")]
    AlreadyActivated {
        /// Duplicate feature.
        feature: ProtocolFeature,
        /// Existing activation block number.
        activation_block: u32,
    },
    /// Protocol feature digest is unrecognized (`controller.cpp:5266-5274`).
    #[error("protocol feature with digest '{0}' is unrecognized")]
    Unrecognized(Checksum256),
    /// Protocol feature digest is subjectively disabled (`controller.cpp:5275-5283`).
    #[error("protocol feature with digest '{0}' is disabled")]
    Disabled(Checksum256),
    /// Current pending block timestamp precedes `earliest_allowed_activation_time` (`controller.cpp:5284-5292`).
    #[error(
        "{now_us} is too early for the earliest allowed activation time ({earliest_time_us}) of the protocol feature with digest '{digest}'"
    )]
    TooEarly {
        /// Feature digest.
        digest: Checksum256,
        /// Pending block timestamp in microseconds.
        now_us: i64,
        /// Earliest allowed activation timestamp in microseconds.
        earliest_time_us: i64,
    },
    /// Protocol feature digest is already activated (`controller.cpp:5325-5329`).
    #[error("protocol feature with digest '{0}' is already activated")]
    DigestAlreadyActivated(Checksum256),
    /// Protocol feature digest is already pre-activated (`controller.cpp:5333-5340`).
    #[error("protocol feature with digest '{0}' is already pre-activated")]
    AlreadyPreactivated(Checksum256),
    /// Required prerequisite digest has neither been activated nor pre-activated (`controller.cpp:5351-5355`).
    #[error(
        "not all dependencies of protocol feature with digest '{digest}' have been activated or pre-activated (missing '{dependency}')"
    )]
    MissingDigestDependency {
        /// Feature being preactivated.
        digest: Checksum256,
        /// Unsatisfied dependency digest.
        dependency: Checksum256,
    },
}

/// Exhaustive enumeration of all 23 builtin protocol features in `AntelopeIO/spring` `main` (`e6a99f68b`).
///
/// Discriminant values match `eosio::chain::builtin_protocol_feature_t` verbatim because
/// they enter the consensus protocol feature digest.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[repr(u32)]
pub enum ProtocolFeature {
    /// `PREACTIVATE_FEATURE` (ID 0).
    PreactivateFeature = 0,
    /// `ONLY_LINK_TO_EXISTING_PERMISSION` (ID 1).
    OnlyLinkToExistingPermission = 1,
    /// `REPLACE_DEFERRED` (ID 2).
    ReplaceDeferred = 2,
    /// `NO_DUPLICATE_DEFERRED_ID` (ID 3; depends on `ReplaceDeferred`).
    NoDuplicateDeferredId = 3,
    /// `FIX_LINKAUTH_RESTRICTION` (ID 4).
    FixLinkauthRestriction = 4,
    /// `DISALLOW_EMPTY_PRODUCER_SCHEDULE` (ID 5).
    DisallowEmptyProducerSchedule = 5,
    /// `RESTRICT_ACTION_TO_SELF` (ID 6).
    RestrictActionToSelf = 6,
    /// `ONLY_BILL_FIRST_AUTHORIZER` (ID 7).
    OnlyBillFirstAuthorizer = 7,
    /// `FORWARD_SETCODE` (ID 8).
    ForwardSetcode = 8,
    /// `GET_SENDER` (ID 9).
    GetSender = 9,
    /// `RAM_RESTRICTIONS` (ID 10).
    RamRestrictions = 10,
    /// `WEBAUTHN_KEY` (ID 11).
    WebauthnKey = 11,
    /// `WTMSIG_BLOCK_SIGNATURES` (ID 12).
    WtmsigBlockSignatures = 12,
    /// `ACTION_RETURN_VALUE` (ID 13).
    ActionReturnValue = 13,
    // IDs 14 and 15 are reserved in Spring.
    /// `BLOCKCHAIN_PARAMETERS` (ID 16).
    BlockchainParameters = 16,
    /// `GET_CODE_HASH` (ID 17).
    GetCodeHash = 17,
    /// `CONFIGURABLE_WASM_LIMITS2` (ID 18).
    ConfigurableWasmLimits = 18,
    /// `CRYPTO_PRIMITIVES` (ID 19).
    CryptoPrimitives = 19,
    /// `GET_BLOCK_NUM` (ID 20).
    GetBlockNum = 20,
    /// `BLS_PRIMITIVES2` (ID 21).
    BlsPrimitives = 21,
    /// `DISABLE_DEFERRED_TRXS_STAGE_1` (ID 22).
    DisableDeferredTrxsStage1 = 22,
    /// `DISABLE_DEFERRED_TRXS_STAGE_2` (ID 23; depends on `DisableDeferredTrxsStage1`).
    DisableDeferredTrxsStage2 = 23,
    /// `SAVANNA` (ID 24; depends on all 21 prior features `1..=13` and `16..=23`).
    Savanna = 24,
    /// `PQ_SIGNATURES` (ID `500_001`; CNSA 2.0 `ML-DSA-87` / `LMS` tx & block signatures +
    /// WASM `mldsa_verify`/`lms_verify` intrinsics; strictly gated by `ChainSpec.extensions.custom_features`).
    PqSignatures = RESERVED_PRIVATE_FORK_FEATURE_ID + 1,
    /// `PQ_SAVANNA_FINALITY` (ID `500_002`; post-quantum Savanna `PqQc` & BLS->PQ dual-policy
    /// hot-swap finality; strictly gated by `ChainSpec.extensions.custom_features`).
    PqSavannaFinality = RESERVED_PRIVATE_FORK_FEATURE_ID + 2,
    /// Private fork curve and batch-verification extension. Never part of Spring ALL.
    ModernCryptoV2 = RESERVED_PRIVATE_FORK_FEATURE_ID + 3,
}

/// The 21 builtin features required as direct dependencies of `SAVANNA` (`protocol_feature_manager.cpp:343-364`).
const SAVANNA_DEPS: [ProtocolFeature; 21] = [
    ProtocolFeature::OnlyLinkToExistingPermission,
    ProtocolFeature::ReplaceDeferred,
    ProtocolFeature::NoDuplicateDeferredId,
    ProtocolFeature::FixLinkauthRestriction,
    ProtocolFeature::DisallowEmptyProducerSchedule,
    ProtocolFeature::RestrictActionToSelf,
    ProtocolFeature::OnlyBillFirstAuthorizer,
    ProtocolFeature::ForwardSetcode,
    ProtocolFeature::GetSender,
    ProtocolFeature::RamRestrictions,
    ProtocolFeature::WebauthnKey,
    ProtocolFeature::WtmsigBlockSignatures,
    ProtocolFeature::ActionReturnValue,
    ProtocolFeature::BlockchainParameters,
    ProtocolFeature::GetCodeHash,
    ProtocolFeature::ConfigurableWasmLimits,
    ProtocolFeature::CryptoPrimitives,
    ProtocolFeature::GetBlockNum,
    ProtocolFeature::BlsPrimitives,
    ProtocolFeature::DisableDeferredTrxsStage1,
    ProtocolFeature::DisableDeferredTrxsStage2,
];

impl ProtocolFeature {
    /// All 23 builtin Spring protocol features in ascending numeric ID order.
    pub const ALL: [Self; 23] = [
        Self::PreactivateFeature,
        Self::OnlyLinkToExistingPermission,
        Self::ReplaceDeferred,
        Self::NoDuplicateDeferredId,
        Self::FixLinkauthRestriction,
        Self::DisallowEmptyProducerSchedule,
        Self::RestrictActionToSelf,
        Self::OnlyBillFirstAuthorizer,
        Self::ForwardSetcode,
        Self::GetSender,
        Self::RamRestrictions,
        Self::WebauthnKey,
        Self::WtmsigBlockSignatures,
        Self::ActionReturnValue,
        Self::BlockchainParameters,
        Self::GetCodeHash,
        Self::ConfigurableWasmLimits,
        Self::CryptoPrimitives,
        Self::GetBlockNum,
        Self::BlsPrimitives,
        Self::DisableDeferredTrxsStage1,
        Self::DisableDeferredTrxsStage2,
        Self::Savanna,
    ];

    /// Post-quantum CNSA 2.0 protocol feature extensions (private-fork ID range `500_001..=500_002`).
    ///
    /// Strictly excluded from [`Self::ALL`] and [`FeatureSet::all_savanna_active`]; recognized
    /// and activatable ONLY when enabled via `ChainSpec::extensions.custom_features`.
    pub const PQ_FEATURES: [Self; 2] = [Self::PqSignatures, Self::PqSavannaFinality];

    /// Returns `true` iff this feature is a post-quantum extension strictly gated by `ChainSpec`.
    #[must_use]
    pub const fn is_pq_extension(self) -> bool {
        matches!(self, Self::PqSignatures | Self::PqSavannaFinality)
    }

    /// Returns the `ChainSpec::extensions.custom_features` gate name required for this feature,
    /// or `None` for standard Spring builtin features.
    #[must_use]
    pub const fn custom_feature_gate(self) -> Option<&'static str> {
        match self {
            Self::PqSignatures => Some("pq_signatures"),
            Self::PqSavannaFinality => Some("pq_savanna_finality"),
            Self::ModernCryptoV2 => Some(MODERN_CRYPTO_V2_CUSTOM_FEATURE),
            _ => None,
        }
    }

    /// Returns the consensus wire numeric discriminant (`builtin_protocol_feature_t`).
    #[must_use]
    pub const fn id(self) -> u32 {
        self as u32
    }

    /// Returns the exact uppercase Spring codename string (`protocol_feature_manager.cpp`).
    #[must_use]
    pub const fn codename(self) -> &'static str {
        match self {
            Self::PreactivateFeature => "PREACTIVATE_FEATURE",
            Self::OnlyLinkToExistingPermission => "ONLY_LINK_TO_EXISTING_PERMISSION",
            Self::ReplaceDeferred => "REPLACE_DEFERRED",
            Self::NoDuplicateDeferredId => "NO_DUPLICATE_DEFERRED_ID",
            Self::FixLinkauthRestriction => "FIX_LINKAUTH_RESTRICTION",
            Self::DisallowEmptyProducerSchedule => "DISALLOW_EMPTY_PRODUCER_SCHEDULE",
            Self::RestrictActionToSelf => "RESTRICT_ACTION_TO_SELF",
            Self::OnlyBillFirstAuthorizer => "ONLY_BILL_FIRST_AUTHORIZER",
            Self::ForwardSetcode => "FORWARD_SETCODE",
            Self::GetSender => "GET_SENDER",
            Self::RamRestrictions => "RAM_RESTRICTIONS",
            Self::WebauthnKey => "WEBAUTHN_KEY",
            Self::WtmsigBlockSignatures => "WTMSIG_BLOCK_SIGNATURES",
            Self::ActionReturnValue => "ACTION_RETURN_VALUE",
            Self::BlockchainParameters => "BLOCKCHAIN_PARAMETERS",
            Self::GetCodeHash => "GET_CODE_HASH",
            Self::ConfigurableWasmLimits => "CONFIGURABLE_WASM_LIMITS2",
            Self::CryptoPrimitives => "CRYPTO_PRIMITIVES",
            Self::GetBlockNum => "GET_BLOCK_NUM",
            Self::BlsPrimitives => "BLS_PRIMITIVES2",
            Self::DisableDeferredTrxsStage1 => "DISABLE_DEFERRED_TRXS_STAGE_1",
            Self::DisableDeferredTrxsStage2 => "DISABLE_DEFERRED_TRXS_STAGE_2",
            Self::Savanna => "SAVANNA",
            Self::PqSignatures => "PQ_SIGNATURES",
            Self::PqSavannaFinality => "PQ_SAVANNA_FINALITY",
            Self::ModernCryptoV2 => "MODERN_CRYPTO_V2",
        }
    }

    fn known_features() -> impl Iterator<Item = Self> {
        Self::ALL
            .into_iter()
            .chain(Self::PQ_FEATURES)
            .chain([Self::ModernCryptoV2])
    }

    /// Parses a Spring or private-extension protocol-feature codename into a [`ProtocolFeature`].
    #[must_use]
    pub fn from_codename(name: &str) -> Option<Self> {
        Self::known_features().find(|f| f.codename() == name)
    }

    /// Looks up a builtin or private-extension feature by its numeric discriminant, returning `None`
    /// for reserved IDs (`14`, `15`) or unknown values.
    #[must_use]
    pub fn from_id(id: u32) -> Option<Self> {
        Self::known_features().find(|f| f.id() == id)
    }

    /// Returns the direct builtin dependencies enforced before activating `self`.
    #[must_use]
    pub const fn dependencies(self) -> &'static [Self] {
        match self {
            Self::NoDuplicateDeferredId => &[Self::ReplaceDeferred],
            Self::DisableDeferredTrxsStage2 => &[Self::DisableDeferredTrxsStage1],
            Self::Savanna => &SAVANNA_DEPS,
            Self::PqSignatures => &[Self::Savanna],
            Self::PqSavannaFinality => &[Self::Savanna, Self::PqSignatures],
            _ => &[],
        }
    }

    /// Spring WASM imports added when this builtin activates (zero if none).
    #[must_use]
    pub const fn wasm_mask_bit(self) -> u32 {
        use antelope_wasm_frontend::{
            FEAT_ACTION_RETURN_VALUE, FEAT_BLOCKCHAIN_PARAMETERS, FEAT_BLS_PRIMITIVES,
            FEAT_CONFIGURABLE_WASM_LIMITS, FEAT_CRYPTO_PRIMITIVES, FEAT_GET_BLOCK_NUM,
            FEAT_GET_CODE_HASH, FEAT_GET_SENDER, FEAT_PREACTIVATE, FEAT_SAVANNA,
            FEAT_WTMSIG_BLOCK_SIGNATURES,
        };
        match self {
            Self::PreactivateFeature => FEAT_PREACTIVATE,
            Self::GetSender => FEAT_GET_SENDER,
            Self::WtmsigBlockSignatures => FEAT_WTMSIG_BLOCK_SIGNATURES,
            Self::ActionReturnValue => FEAT_ACTION_RETURN_VALUE,
            Self::ConfigurableWasmLimits => FEAT_CONFIGURABLE_WASM_LIMITS,
            Self::BlockchainParameters => FEAT_BLOCKCHAIN_PARAMETERS,
            Self::GetCodeHash => FEAT_GET_CODE_HASH,
            Self::GetBlockNum => FEAT_GET_BLOCK_NUM,
            Self::CryptoPrimitives => FEAT_CRYPTO_PRIMITIVES,
            Self::BlsPrimitives => FEAT_BLS_PRIMITIVES,
            Self::Savanna => FEAT_SAVANNA,
            _ => 0,
        }
    }

    /// Returns the exact 32-byte Spring `description_digest` from
    /// `libraries/chain/protocol_feature_manager.cpp:17-366`.
    #[must_use]
    pub fn description_digest(self) -> Checksum256 {
        let hex = match self {
            Self::PreactivateFeature => {
                "64fe7df32e9b86be2b296b3f81dfd527f84e82b98e363bc97e40bc7a83733310"
            }
            Self::OnlyLinkToExistingPermission => {
                "f3c3d91c4603cde2397268bfed4e662465293aab10cd9416db0d442b8cec2949"
            }
            Self::ReplaceDeferred => {
                "9908b3f8413c8474ab2a6be149d3f4f6d0421d37886033f27d4759c47a26d944"
            }
            Self::NoDuplicateDeferredId => {
                "45967387ee92da70171efd9fefd1ca8061b5efe6f124d269cd2468b47f1575a0"
            }
            Self::FixLinkauthRestriction => {
                "a98241c83511dc86c857221b9372b4aa7cea3aaebc567a48604e1d3db3557050"
            }
            Self::DisallowEmptyProducerSchedule => {
                "2853617cec3eabd41881eb48882e6fc5e81a0db917d375057864b3befbe29acd"
            }
            Self::RestrictActionToSelf => {
                "e71b6712188391994c78d8c722c1d42c477cf091e5601b5cf1befd05721a57f3"
            }
            Self::OnlyBillFirstAuthorizer => {
                "2f1f13e291c79da5a2bbad259ed7c1f2d34f697ea460b14b565ac33b063b73e2"
            }
            Self::ForwardSetcode => {
                "898082c59f921d0042e581f00a59d5ceb8be6f1d9c7a45b6f07c0e26eaee0222"
            }
            Self::GetSender => "1eab748b95a2e6f4d7cb42065bdee5566af8efddf01a55a0a8d831b823f8828a",
            Self::RamRestrictions => {
                "1812fdb5096fd854a4958eb9d53b43219d114de0e858ce00255bd46569ad2c68"
            }
            Self::WebauthnKey => "927fdf78c51e77a899f2db938249fb1f8bb38f4e43d9c1f75b190492080cbc34",
            Self::WtmsigBlockSignatures => {
                "ab76031cad7a457f4fd5f5fca97a3f03b8a635278e0416f77dcc91eb99a48e10"
            }
            Self::ActionReturnValue => {
                "69b064c5178e2738e144ed6caa9349a3995370d78db29e494b3126ebd9111966"
            }
            Self::BlockchainParameters => {
                "70787548dcea1a2c52c913a37f74ce99e6caae79110d7ca7b859936a0075b314"
            }
            Self::GetCodeHash => "d2596697fed14a0840013647b99045022ae6a885089f35a7e78da7a43ad76ed4",
            Self::ConfigurableWasmLimits => {
                "8139e99247b87f18ef7eae99f07f00ea3adf39ed53f4d2da3f44e6aa0bfd7c62"
            }
            Self::CryptoPrimitives => {
                "68d6405cb8df3de95bd834ebb408196578500a9f818ff62ccc68f60b932f7d82"
            }
            Self::GetBlockNum => "e5d7992006e628a38c5e6c28dd55ff5e57ea682079bf41fef9b3cced0f46b491",
            Self::BlsPrimitives => {
                "c0cce5bcd8ea19a28d9e12eafda65ebe6d0e0177e280d4f20c7ad66dcd9e011b"
            }
            Self::DisableDeferredTrxsStage1 => {
                "440c3efaaab212c387ce967c574dc813851cf8332d041beb418dfaf55facd5a9"
            }
            Self::DisableDeferredTrxsStage2 => {
                "a857eeb932774c511a40efb30346ec01bfb7796916b54c3c69fe7e5fb70d5cba"
            }
            Self::Savanna => "01a8bebb4922c38293a8909668f7d00ba4a21a455c69719ad7dcc33ea1e631c0",
            // SHA-256("ANTELOPE_MODERN_CRYPTO_V2_PROTOCOL_FEATURE_V1")
            Self::ModernCryptoV2 => {
                "5b2f9e3818b30ba63ab003127763d1735f9629876a11fa71d2f61d9a6ef617aa"
            }
            // SHA-256("ANTELOPE_PQ_SIGNATURES_PROTOCOL_FEATURE_V1")
            Self::PqSignatures => {
                "f23e89463736d2193b4efe4173b90c83c8bd04e71c91cea89a212417dbd8a620"
            }
            // SHA-256("ANTELOPE_PQ_SAVANNA_FINALITY_PROTOCOL_FEATURE_V1")
            Self::PqSavannaFinality => {
                "ea407a9975bcf88a2f09ec55774c79bba744a13ad99095d2f1c872283d6e5c9d"
            }
        };
        hex.parse()
            .expect("hardcoded Spring description_digest is valid hex")
    }

    /// Computes the exact default Spring `builtin_protocol_feature::digest()`
    /// (`protocol_feature_manager.cpp:446-454`):
    /// `SHA-256(u32_le(0) || description_digest || fc::raw::pack(sorted dep_digests) || u32_le(id))`.
    #[must_use]
    pub fn default_digest(self) -> Checksum256 {
        let mut dep_digests = BTreeSet::new();
        for &dep in self.dependencies() {
            dep_digests.insert(dep.default_digest());
        }
        compute_builtin_feature_digest(&self.description_digest(), &dep_digests, self.id())
    }

    /// Looks up a Spring builtin or private-extension protocol feature by its default `feature_digest`.
    #[must_use]
    pub fn from_default_digest(digest: &Checksum256) -> Option<Self> {
        ProtocolFeatureRegistry::spring_shared()
            .get_by_digest(digest)
            .and_then(|entry| entry.core_builtin)
    }

    /// Returns `true` iff Spring requires prior `preactivate_feature` before header activation
    /// (`protocol_feature_manager.cpp:28`, `protocol_feature_manager.hpp:55`).
    ///
    /// Only `PREACTIVATE_FEATURE` (`id == 0`) allows header activation without prior preactivation.
    #[must_use]
    pub const fn preactivation_required(self) -> bool {
        !matches!(self, Self::PreactivateFeature)
    }

    /// Returns the internal [`RuleFlags`] core bit corresponding to this feature's activation.
    #[must_use]
    const fn rule_flag_bit(self) -> u64 {
        match self {
            Self::PreactivateFeature => RuleFlags::BIT_PREACTIVATE_FEATURE,
            Self::OnlyLinkToExistingPermission => RuleFlags::BIT_ONLY_LINK_TO_EXISTING_PERMISSION,
            Self::ReplaceDeferred => RuleFlags::BIT_REPLACE_DEFERRED,
            Self::NoDuplicateDeferredId => RuleFlags::BIT_NO_DUPLICATE_DEFERRED_ID,
            Self::FixLinkauthRestriction => RuleFlags::BIT_FIX_LINKAUTH_RESTRICTION,
            Self::DisallowEmptyProducerSchedule => RuleFlags::BIT_DISALLOW_EMPTY_PRODUCER_SCHEDULE,
            Self::RestrictActionToSelf => RuleFlags::BIT_RESTRICT_ACTION_TO_SELF,
            Self::OnlyBillFirstAuthorizer => RuleFlags::BIT_ONLY_BILL_FIRST_AUTHORIZER,
            Self::ForwardSetcode => RuleFlags::BIT_FORWARD_SETCODE,
            Self::GetSender => RuleFlags::BIT_GET_SENDER,
            Self::RamRestrictions => RuleFlags::BIT_RAM_RESTRICTIONS,
            Self::WebauthnKey => RuleFlags::BIT_WEBAUTHN_KEY,
            Self::WtmsigBlockSignatures => RuleFlags::BIT_WTMSIG_BLOCK_SIGNATURES,
            Self::ActionReturnValue => RuleFlags::BIT_ACTION_RETURN_VALUE,
            Self::BlockchainParameters => RuleFlags::BIT_BLOCKCHAIN_PARAMETERS,
            Self::GetCodeHash => RuleFlags::BIT_GET_CODE_HASH,
            Self::ConfigurableWasmLimits => RuleFlags::BIT_CONFIGURABLE_WASM_LIMITS,
            Self::CryptoPrimitives => RuleFlags::BIT_CRYPTO_PRIMITIVES,
            Self::GetBlockNum => RuleFlags::BIT_GET_BLOCK_NUM,
            Self::BlsPrimitives => RuleFlags::BIT_BLS_PRIMITIVES,
            Self::DisableDeferredTrxsStage1 => RuleFlags::BIT_DISABLE_DEFERRED_TRXS_STAGE_1,
            Self::DisableDeferredTrxsStage2 => RuleFlags::BIT_DISABLE_DEFERRED_TRXS_STAGE_2,
            Self::Savanna => RuleFlags::BIT_SAVANNA,
            Self::PqSignatures => RuleFlags::BIT_PQ_SIGNATURES_ACTIVATED,
            Self::PqSavannaFinality => RuleFlags::BIT_PQ_SAVANNA_FINALITY_ACTIVATED,
            Self::ModernCryptoV2 => RuleFlags::BIT_MODERN_CRYPTO_V2_ACTIVATED,
        }
    }
}

/// Maximum number of non-core profile-registered protocol features carried by stack-allocated
/// [`RuleFlags`].
pub const MAX_PROFILE_PROTOCOL_FEATURES: usize = 128;

/// Errors returned when constructing an immutable startup [`ProtocolFeatureRegistry`].
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum FeatureRegistryError {
    /// A profile module attempted to register or redefine a core-owned protocol feature digest.
    #[error(
        "cannot register core-owned protocol feature digest '{digest}' (owned by core feature '{core_codename}')"
    )]
    CoreOwnedDigest {
        /// Conflicting 32-byte protocol feature digest.
        digest: Checksum256,
        /// Core feature codename that owns this digest.
        core_codename: &'static str,
    },
    /// A digest was registered more than once in the same registry.
    #[error("duplicate protocol feature registration for digest '{digest}'")]
    DuplicateDigest {
        /// Duplicate 32-byte protocol feature digest.
        digest: Checksum256,
    },
    /// A registered feature declared a dependency digest not present in the registry.
    #[error("protocol feature '{digest}' declares unknown dependency digest '{dependency}'")]
    UnknownDependency {
        /// Feature declaring the dependency.
        digest: Checksum256,
        /// Missing prerequisite digest.
        dependency: Checksum256,
    },
    /// A registered feature depends on itself or participates in a dependency cycle.
    #[error("protocol feature dependency cycle detected involving digest '{digest}'")]
    DependencyCycle {
        /// Digest participating in the cycle.
        digest: Checksum256,
    },
    /// A registered feature supplied an invalid codename.
    #[error("invalid codename for protocol feature digest '{digest}': {reason}")]
    InvalidCodename {
        /// Digest of the offending feature.
        digest: Checksum256,
        /// Validation failure detail.
        reason: &'static str,
    },
    /// A registered feature supplied a codename already owned by a core or previously registered
    /// protocol feature under a different digest.
    #[error(
        "duplicate protocol feature codename '{codename}': already registered for digest '{existing_digest}', cannot reuse for digest '{new_digest}'"
    )]
    DuplicateCodename {
        /// Conflicting codename.
        codename: String,
        /// Digest that already owns `codename`.
        existing_digest: Checksum256,
        /// New digest that attempted to reuse `codename`.
        new_digest: Checksum256,
    },
    /// A non-Spring [`ChainSpec`] was passed to a standalone Spring-only feature-registry entry
    /// point instead of supplying the profile's startup [`ProtocolFeatureRegistry`].
    #[error(
        "standalone ProtocolFeatureRegistry::for_spec only supports profile 'spring', refusing non-Spring profile '{profile_id}' (pass the profile's startup ProtocolFeatureRegistry explicitly)"
    )]
    NonSpringStandaloneProfile {
        /// Non-Spring profile identifier from `ChainSpec::extensions.profile`.
        profile_id: String,
    },
    /// Too many non-core profile protocol features were registered.
    #[error("too many profile protocol features registered (maximum {max})")]
    TooManyProfileFeatures {
        /// Maximum supported profile-registered feature count.
        max: usize,
    },
    /// A `ChainSpec::extensions.custom_features` entry is not permitted by the profile's
    /// explicit [`CustomFeaturePolicy`].
    #[error(
        "custom feature '{feature}' in ChainSpec is not permitted by profile '{profile_id}' custom_features policy"
    )]
    DisallowedCustomFeature {
        /// Profile identifier whose policy rejected the custom feature.
        profile_id: String,
        /// Offending custom feature name from `ChainSpec::extensions.custom_features`.
        feature: String,
    },
}

/// Ownership classification for an entry in [`ProtocolFeatureRegistry`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FeatureOwner {
    /// Core Spring builtin or core-owned gated protocol feature (immutable; cannot be
    /// re-registered or given a different meaning by any profile module).
    Core,
    /// Non-Spring profile-module protocol feature registered at startup.
    Profile,
}

/// Object-safe mutable state interface passed to registered per-feature activation effects inside
/// [`crate::state_adapter::apply_protocol_feature_activations_checked`].
///
/// Executes strictly inside the block's RAII undo session so any block rollback or fork switch
/// unwinds activation side effects atomically alongside `protocol_state_object`.
///
/// Intentionally exposes only narrow, bounded core operations — profile modules cannot mutate
/// arbitrary core storage slots or overwrite `activated_protocol_features` /
/// `preactivated_protocol_features`.
pub trait FeatureActivationState {
    /// Height of the block in which the protocol feature is activating.
    fn block_num(&self) -> u32;

    /// Raises `protocol_state_object.num_supported_key_types` to at least `min_types` (monotone;
    /// cannot lower the supported key-type count or touch activation lists).
    fn set_min_supported_key_types(&mut self, min_types: u32);

    /// Adds `intrinsic` to `protocol_state_object.whitelisted_intrinsics`, initializing from
    /// Spring's full `FEAT_ALL` default set if the whitelist is currently empty (v8 snapshot
    /// fallback), preserving sorted uniqueness.
    fn add_whitelisted_intrinsic_preserving_defaults(&mut self, intrinsic: &str);

    /// Applies Spring's `REPLACE_DEFERRED` legacy RAM-correction refund migration.
    fn apply_deferred_ram_corrections(&mut self) -> Result<(), crate::ChainError>;

    /// Applies Spring's `DISABLE_DEFERRED_TRXS_STAGE_2` generated-transaction cleanup.
    fn remove_all_deferred_transactions(&mut self) -> Result<(), crate::ChainError>;
}

/// Per-feature consensus activation side effect registered in [`ProtocolFeatureRegistry`].
pub type FeatureActivationEffect =
    fn(&mut dyn FeatureActivationState) -> Result<(), crate::ChainError>;

fn activate_webauthn_key(ctx: &mut dyn FeatureActivationState) -> Result<(), crate::ChainError> {
    ctx.set_min_supported_key_types(3);
    Ok(())
}

fn activate_replace_deferred(
    ctx: &mut dyn FeatureActivationState,
) -> Result<(), crate::ChainError> {
    ctx.apply_deferred_ram_corrections()
}

fn activate_disable_deferred_trxs_stage2(
    ctx: &mut dyn FeatureActivationState,
) -> Result<(), crate::ChainError> {
    ctx.remove_all_deferred_transactions()
}

fn activate_modern_crypto_v2(
    ctx: &mut dyn FeatureActivationState,
) -> Result<(), crate::ChainError> {
    for sig in &antelope_wasm_frontend::MODERN_CRYPTO_V2_HOST_SIGNATURES {
        ctx.add_whitelisted_intrinsic_preserving_defaults(sig.name);
    }
    Ok(())
}

fn activate_alcor_mldsa_verify(
    ctx: &mut dyn FeatureActivationState,
) -> Result<(), crate::ChainError> {
    ctx.add_whitelisted_intrinsic_preserving_defaults("mldsa_verify");
    Ok(())
}

/// Explicit startup ownership policy governing how `ChainSpec::extensions.custom_features`
/// entries are validated and bound into a [`ProtocolFeatureRegistry`].
///
/// Every profile module declares its policy explicitly — never a silent fallback to Spring.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CustomFeaturePolicy {
    /// Core `"spring"` policy: accepts all declared `spec.extensions.custom_features` entries
    /// (preserving existing Spring chain specifications identically).
    SpringInheritSpec,
    /// Profile-owned explicit allowlist: permits ONLY the listed custom feature names (plus any
    /// `custom_feature_gate` declared by profile-registered features on the same registry). Any
    /// unlisted `spec.extensions.custom_features` entry fails closed at startup/registry build.
    AllowOnly(BTreeSet<String>),
    /// Explicit opt-in by a non-Spring profile to inherit all declared
    /// `spec.extensions.custom_features` entries without an allowlist restriction.
    InheritDeclared,
}

impl CustomFeaturePolicy {
    /// Constructs a [`Self::AllowOnly`] policy from an iterator of allowed feature names.
    #[must_use]
    pub fn allow_only<I, S>(allowed: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        Self::AllowOnly(allowed.into_iter().map(Into::into).collect())
    }
}

/// Registration descriptor for a non-Spring protocol feature keyed strictly by its 32-byte
/// `digest` (`Checksum256`).
///
/// Numeric feature IDs stay strictly internal to [`ProtocolFeatureRegistry`] and are never
/// supplied across the registration boundary.
#[derive(Clone)]
pub struct ProtocolFeatureRegistration {
    /// Consensus 32-byte protocol feature digest (`Checksum256`).
    pub digest: Checksum256,
    /// Human-readable codename (must be non-empty and free of ASCII control characters).
    pub codename: String,
    /// Optional 32-byte description digest (defaults to `Checksum256::ZERO`).
    pub description_digest: Checksum256,
    /// Prerequisite protocol feature digests that must be active (or appear earlier in the same
    /// block header) before this feature can activate.
    pub dependencies: Vec<Checksum256>,
    /// Whether `preactivate_feature` is required before header activation (`true` by default).
    pub preactivation_required: bool,
    /// Optional `ChainSpec::extensions.custom_features` gate required for recognition.
    pub custom_feature_gate: Option<String>,
    /// Subjective enabled flag (`true` by default).
    pub enabled: bool,
    /// Subjective earliest allowed activation timestamp in microseconds since Unix epoch (`0`).
    pub earliest_time_us: i64,
    /// Optional consensus state/whitelist side effect executed when this feature activates in a
    /// block header.
    pub activation_effect: Option<FeatureActivationEffect>,
}

impl fmt::Debug for ProtocolFeatureRegistration {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ProtocolFeatureRegistration")
            .field("digest", &self.digest)
            .field("codename", &self.codename)
            .field("description_digest", &self.description_digest)
            .field("dependencies", &self.dependencies)
            .field("preactivation_required", &self.preactivation_required)
            .field("custom_feature_gate", &self.custom_feature_gate)
            .field("enabled", &self.enabled)
            .field("earliest_time_us", &self.earliest_time_us)
            .field("has_activation_effect", &self.activation_effect.is_some())
            .finish()
    }
}

impl ProtocolFeatureRegistration {
    /// Creates a new non-Spring protocol feature registration with Spring-safe defaults:
    /// `preactivation_required = true`, `enabled = true`, `earliest_time_us = 0`, no
    /// dependencies, no custom feature gate, and no activation side effect.
    #[must_use]
    pub fn new(digest: Checksum256, codename: impl Into<String>) -> Self {
        Self {
            digest,
            codename: codename.into(),
            description_digest: Checksum256::ZERO,
            dependencies: Vec::new(),
            preactivation_required: true,
            custom_feature_gate: None,
            enabled: true,
            earliest_time_us: 0,
            activation_effect: None,
        }
    }
}

/// Private internal slot index inside [`ProtocolFeatureRegistry`].
///
/// Never exposed publicly — all external protocol-feature lookups use `Checksum256` digests or
/// opaque [`RuleFlagToken`] handles.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct FeatureSlot(usize);

/// Private bit location inside [`RuleFlags`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum RuleFlagSlot {
    Core(u64),
    Profile { word: u8, mask: u64 },
}

/// Opaque copyable handle identifying a registered protocol feature's bit inside [`RuleFlags`].
///
/// Numeric slot indices remain strictly private to [`ProtocolFeatureRegistry`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct RuleFlagToken {
    slot: RuleFlagSlot,
}

/// Immutable protocol-feature entry stored in [`ProtocolFeatureRegistry`].
#[derive(Clone)]
pub struct RegisteredFeature {
    digest: Checksum256,
    codename: String,
    description_digest: Checksum256,
    owner: FeatureOwner,
    core_builtin: Option<ProtocolFeature>,
    dependencies: Vec<Checksum256>,
    preactivation_required: bool,
    custom_feature_gate: Option<String>,
    enabled: bool,
    earliest_time_us: i64,
    wasm_mask_bit: u32,
    activation_effect: Option<FeatureActivationEffect>,
    rule_slot: RuleFlagSlot,
}

impl fmt::Debug for RegisteredFeature {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RegisteredFeature")
            .field("digest", &self.digest)
            .field("codename", &self.codename)
            .field("owner", &self.owner)
            .field("dependencies", &self.dependencies)
            .field("preactivation_required", &self.preactivation_required)
            .field("custom_feature_gate", &self.custom_feature_gate)
            .field("enabled", &self.enabled)
            .field("earliest_time_us", &self.earliest_time_us)
            .field("wasm_mask_bit", &self.wasm_mask_bit)
            .field("has_activation_effect", &self.activation_effect.is_some())
            .finish()
    }
}

impl RegisteredFeature {
    /// Returns the consensus 32-byte protocol feature digest.
    #[must_use]
    pub const fn digest(&self) -> Checksum256 {
        self.digest
    }

    /// Returns the feature's codename string.
    #[must_use]
    pub fn codename(&self) -> &str {
        &self.codename
    }

    /// Returns the feature's description digest.
    #[must_use]
    pub const fn description_digest(&self) -> Checksum256 {
        self.description_digest
    }

    /// Returns whether this entry is core-owned or profile-registered.
    #[must_use]
    pub const fn owner(&self) -> FeatureOwner {
        self.owner
    }

    /// Returns the prerequisite protocol feature digests.
    #[must_use]
    pub fn dependencies(&self) -> &[Checksum256] {
        &self.dependencies
    }

    /// Returns `true` iff prior `preactivate_feature` is required before header activation.
    #[must_use]
    pub const fn preactivation_required(&self) -> bool {
        self.preactivation_required
    }

    /// Returns the optional `ChainSpec::extensions.custom_features` gate name.
    #[must_use]
    pub fn custom_feature_gate(&self) -> Option<&str> {
        self.custom_feature_gate.as_deref()
    }

    /// Returns whether this feature is subjectively enabled by default.
    #[must_use]
    pub const fn enabled(&self) -> bool {
        self.enabled
    }

    /// Returns the subjective earliest allowed activation timestamp in microseconds.
    #[must_use]
    pub const fn earliest_time_us(&self) -> i64 {
        self.earliest_time_us
    }

    /// Returns the Spring WASM whitelist mask bit unlocked when this feature activates (`0` if none).
    #[must_use]
    pub const fn wasm_mask_bit(&self) -> u32 {
        self.wasm_mask_bit
    }

    /// Returns the registered per-feature activation side effect, if any.
    #[must_use]
    pub const fn activation_effect(&self) -> Option<FeatureActivationEffect> {
        self.activation_effect
    }

    /// Returns an opaque [`RuleFlagToken`] for O(1) lookup against per-block [`RuleFlags`].
    #[must_use]
    pub const fn rule_flag_token(&self) -> RuleFlagToken {
        RuleFlagToken {
            slot: self.rule_slot,
        }
    }
}

/// Fixed-seed deterministic hasher for immutable [`ProtocolFeatureRegistry`] digest lookups.
///
/// Replaces `std::collections::hash_map::RandomState` on `ProtocolFeatureRegistry::by_digest` so
/// bucket placement and probe chains are 100% deterministic across OS processes, eliminating
/// per-process `RandomState` seed variance on `is_feature_activated` hot-path lookups.
///
/// # Security Scope
/// This hasher is **NOT collision-resistant** (`w0 ^ w1.rotate_left(13)` and
/// `w2 ^ w3.rotate_left(29)` are linear, so crafted inputs flipping matching bit pairs produce
/// identical 64-bit hashes). It is safe **ONLY** because `ProtocolFeatureRegistry::by_digest` is
/// built at startup from trusted input (core features, chain spec, and profile module) with no
/// untrusted inserts, and `HashMap` always verifies full 32-byte key equality on hit. It **MUST
/// NOT** be reused for any map that untrusted input can insert into.
#[derive(Debug, Default)]
struct DeterministicDigestHasher {
    state: u64,
}

impl DeterministicDigestHasher {
    const SEED: u64 = 0x517c_c1b7_2722_0a95;
    const K1: u64 = 0x9e37_79b9_7f4a_7c15;
    const K2: u64 = 0xbf58_476d_1ce4_e5b9;
}

impl Hasher for DeterministicDigestHasher {
    #[inline]
    fn finish(&self) -> u64 {
        self.state
    }

    #[inline]
    fn write(&mut self, bytes: &[u8]) {
        let (chunks, remainder) = bytes.as_chunks::<8>();
        if let [c0, c1, c2, c3] = chunks
            && remainder.is_empty()
        {
            let w0 = u64::from_le_bytes(*c0);
            let w1 = u64::from_le_bytes(*c1);
            let w2 = u64::from_le_bytes(*c2);
            let w3 = u64::from_le_bytes(*c3);
            let a = (self.state ^ Self::SEED ^ w0 ^ w1.rotate_left(13)).wrapping_mul(Self::K1);
            let b = (w2 ^ w3.rotate_left(29)).wrapping_mul(Self::K2);
            let mut h = a ^ b;
            h = (h ^ (h >> 32)).wrapping_mul(Self::K1);
            h ^= h >> 32;
            self.state = h;
            return;
        }

        let mut h = self.state ^ Self::SEED;
        for chunk in chunks {
            let w = u64::from_le_bytes(*chunk);
            h = (h.rotate_left(5) ^ w).wrapping_mul(Self::K1);
        }
        for &byte in remainder {
            h = (h.rotate_left(5) ^ u64::from(byte)).wrapping_mul(Self::K1);
        }
        h = (h ^ (h >> 32)).wrapping_mul(Self::K1);
        h ^= h >> 32;
        self.state = h;
    }
}

type DigestHashMap<V> = HashMap<Checksum256, V, BuildHasherDefault<DeterministicDigestHasher>>;

/// Builder constructing an immutable startup [`ProtocolFeatureRegistry`].
///
/// Pre-populates all core-owned protocol features (Spring's 23 builtins plus core-owned gated
/// protocol features). Any attempt by a profile module to register a core-owned digest or a
/// duplicate digest fails closed immediately.
#[derive(Debug, Clone)]
pub struct ProtocolFeatureRegistryBuilder {
    entries: Vec<RegisteredFeature>,
    by_digest: DigestHashMap<FeatureSlot>,
    by_codename: HashMap<String, Checksum256>,
    profile_feature_count: usize,
    enabled_custom_features: BTreeSet<String>,
}

impl Default for ProtocolFeatureRegistryBuilder {
    fn default() -> Self {
        Self::new()
    }
}

impl ProtocolFeatureRegistryBuilder {
    /// Creates a builder pre-populated with all core-owned protocol features.
    #[must_use]
    pub fn new() -> Self {
        let mut entries = Vec::with_capacity(32);
        let mut by_digest = DigestHashMap::with_capacity_and_hasher(32, BuildHasherDefault::new());
        let mut by_codename = HashMap::with_capacity(32);

        for feature in ProtocolFeature::known_features() {
            let digest = feature.default_digest();
            let deps = feature
                .dependencies()
                .iter()
                .map(|d| d.default_digest())
                .collect();
            let activation_effect: Option<FeatureActivationEffect> = match feature {
                ProtocolFeature::WebauthnKey => Some(activate_webauthn_key),
                ProtocolFeature::ReplaceDeferred => Some(activate_replace_deferred),
                ProtocolFeature::DisableDeferredTrxsStage2 => {
                    Some(activate_disable_deferred_trxs_stage2)
                }
                ProtocolFeature::ModernCryptoV2 => Some(activate_modern_crypto_v2),
                _ => None,
            };
            let slot = FeatureSlot(entries.len());
            entries.push(RegisteredFeature {
                digest,
                codename: feature.codename().to_owned(),
                description_digest: feature.description_digest(),
                owner: FeatureOwner::Core,
                core_builtin: Some(feature),
                dependencies: deps,
                preactivation_required: feature.preactivation_required(),
                custom_feature_gate: feature.custom_feature_gate().map(str::to_owned),
                enabled: true,
                earliest_time_us: 0,
                wasm_mask_bit: feature.wasm_mask_bit(),
                activation_effect,
                rule_slot: RuleFlagSlot::Core(feature.rule_flag_bit()),
            });
            let prev = by_digest.insert(digest, slot);
            debug_assert!(
                prev.is_none(),
                "core protocol feature digests must be unique"
            );
            let prev_name = by_codename.insert(feature.codename().to_owned(), digest);
            debug_assert!(
                prev_name.is_none(),
                "core protocol feature codenames must be unique"
            );
        }

        // Core-owned gated ML-DSA verify extension digest.
        let mldsa_verify_digest = alcor_mldsa_verify_feature_digest();
        let mldsa_verify_desc: Checksum256 = ALCOR_MLDSA_VERIFY_DESCRIPTION_DIGEST_HEX
            .parse()
            .expect("valid ALCOR_MLDSA_VERIFY description digest hex");
        let slot = FeatureSlot(entries.len());
        entries.push(RegisteredFeature {
            digest: mldsa_verify_digest,
            codename: "ALCOR_MLDSA_VERIFY".to_owned(),
            description_digest: mldsa_verify_desc,
            owner: FeatureOwner::Core,
            core_builtin: None,
            dependencies: Vec::new(),
            preactivation_required: true,
            custom_feature_gate: Some(ALCOR_MLDSA_VERIFY_CUSTOM_FEATURE.to_owned()),
            enabled: true,
            earliest_time_us: 0,
            wasm_mask_bit: 0,
            activation_effect: Some(activate_alcor_mldsa_verify),
            rule_slot: RuleFlagSlot::Core(RuleFlags::BIT_ALCOR_MLDSA_VERIFY_ACTIVATED),
        });
        let prev = by_digest.insert(mldsa_verify_digest, slot);
        debug_assert!(
            prev.is_none(),
            "core-owned ALCOR_MLDSA_VERIFY digest must not collide with builtins"
        );
        let prev_name = by_codename.insert("ALCOR_MLDSA_VERIFY".to_owned(), mldsa_verify_digest);
        debug_assert!(
            prev_name.is_none(),
            "core-owned ALCOR_MLDSA_VERIFY codename must not collide with builtins"
        );

        Self {
            entries,
            by_digest,
            by_codename,
            profile_feature_count: 0,
            enabled_custom_features: BTreeSet::new(),
        }
    }

    /// Registers a non-Spring profile protocol feature keyed strictly by its 32-byte `digest`.
    ///
    /// Fails closed if:
    /// - `reg.digest` matches any core-owned protocol feature digest,
    /// - `reg.digest` was already registered,
    /// - `reg.codename` is empty or contains ASCII control characters, or
    /// - registering would exceed [`MAX_PROFILE_PROTOCOL_FEATURES`].
    pub fn register(
        &mut self,
        reg: ProtocolFeatureRegistration,
    ) -> Result<RuleFlagToken, FeatureRegistryError> {
        if reg.codename.trim().is_empty() {
            return Err(FeatureRegistryError::InvalidCodename {
                digest: reg.digest,
                reason: "codename must not be empty",
            });
        }
        if reg.codename.bytes().any(|b| b < 0x20 || b == 0x7f) {
            return Err(FeatureRegistryError::InvalidCodename {
                digest: reg.digest,
                reason: "codename contains ASCII control characters",
            });
        }
        if let Some(&existing_slot) = self.by_digest.get(&reg.digest) {
            let existing = &self.entries[existing_slot.0];
            if existing.owner == FeatureOwner::Core {
                let core_codename = existing
                    .core_builtin
                    .map_or("ALCOR_MLDSA_VERIFY", ProtocolFeature::codename);
                return Err(FeatureRegistryError::CoreOwnedDigest {
                    digest: reg.digest,
                    core_codename,
                });
            }
            return Err(FeatureRegistryError::DuplicateDigest { digest: reg.digest });
        }
        if let Some(&existing_digest) = self.by_codename.get(&reg.codename) {
            return Err(FeatureRegistryError::DuplicateCodename {
                codename: reg.codename,
                existing_digest,
                new_digest: reg.digest,
            });
        }
        if self.profile_feature_count >= MAX_PROFILE_PROTOCOL_FEATURES {
            return Err(FeatureRegistryError::TooManyProfileFeatures {
                max: MAX_PROFILE_PROTOCOL_FEATURES,
            });
        }
        let bit_index = self.profile_feature_count;
        self.profile_feature_count += 1;
        let word = (bit_index / 64) as u8;
        let mask = 1u64 << (bit_index % 64);
        let rule_slot = RuleFlagSlot::Profile { word, mask };
        let slot = FeatureSlot(self.entries.len());
        self.by_codename.insert(reg.codename.clone(), reg.digest);
        self.entries.push(RegisteredFeature {
            digest: reg.digest,
            codename: reg.codename,
            description_digest: reg.description_digest,
            owner: FeatureOwner::Profile,
            core_builtin: None,
            dependencies: reg.dependencies,
            preactivation_required: reg.preactivation_required,
            custom_feature_gate: reg.custom_feature_gate,
            enabled: reg.enabled,
            earliest_time_us: reg.earliest_time_us,
            wasm_mask_bit: 0,
            activation_effect: reg.activation_effect,
            rule_slot,
        });
        self.by_digest.insert(reg.digest, slot);
        Ok(RuleFlagToken { slot: rule_slot })
    }

    /// Validates and binds `spec.extensions.custom_features` under the explicit `policy`.
    pub fn apply_spec_custom_features(
        &mut self,
        spec: &ChainSpec,
        policy: &CustomFeaturePolicy,
    ) -> Result<&mut Self, FeatureRegistryError> {
        for feature in &spec.extensions.custom_features {
            validate_custom_feature_under_policy(
                spec.extensions.profile.as_str(),
                feature,
                policy,
                &self.entries,
            )?;
            self.enabled_custom_features.insert(feature.clone());
        }
        Ok(self)
    }

    /// Finalizes the builder into an immutable [`ProtocolFeatureRegistry`], verifying that all
    /// declared dependency digests exist and form an acyclic DAG.
    pub fn build(self) -> Result<ProtocolFeatureRegistry, FeatureRegistryError> {
        for entry in &self.entries {
            for dep in &entry.dependencies {
                if !self.by_digest.contains_key(dep) {
                    return Err(FeatureRegistryError::UnknownDependency {
                        digest: entry.digest,
                        dependency: *dep,
                    });
                }
            }
        }
        // Detect self-dependencies and dependency cycles via 3-color DFS.
        let mut color = vec![0u8; self.entries.len()]; // 0=unvisited, 1=visiting, 2=visited
        for start in 0..self.entries.len() {
            if color[start] != 0 {
                continue;
            }
            let mut stack: Vec<(usize, usize)> = vec![(start, 0)];
            color[start] = 1;
            while let Some((node, dep_idx)) = stack.last_mut() {
                let node_idx = *node;
                if *dep_idx < self.entries[node_idx].dependencies.len() {
                    let dep_digest = self.entries[node_idx].dependencies[*dep_idx];
                    *dep_idx += 1;
                    let dep_slot = self.by_digest[&dep_digest].0;
                    match color[dep_slot] {
                        1 => {
                            return Err(FeatureRegistryError::DependencyCycle {
                                digest: self.entries[dep_slot].digest,
                            });
                        }
                        0 => {
                            color[dep_slot] = 1;
                            stack.push((dep_slot, 0));
                        }
                        _ => {}
                    }
                } else {
                    color[node_idx] = 2;
                    stack.pop();
                }
            }
        }

        let base_gate_flags = compute_core_gate_bits(&self.enabled_custom_features);
        Ok(ProtocolFeatureRegistry {
            entries: self.entries,
            by_digest: self.by_digest,
            profile_feature_count: self.profile_feature_count,
            enabled_custom_features: self.enabled_custom_features,
            base_gate_flags,
        })
    }
}

fn validate_custom_feature_under_policy(
    profile_id: &str,
    feature: &str,
    policy: &CustomFeaturePolicy,
    entries: &[RegisteredFeature],
) -> Result<(), FeatureRegistryError> {
    match policy {
        CustomFeaturePolicy::SpringInheritSpec | CustomFeaturePolicy::InheritDeclared => Ok(()),
        CustomFeaturePolicy::AllowOnly(allowed) => {
            if allowed.contains(feature)
                || entries.iter().any(|entry| {
                    entry.owner == FeatureOwner::Profile
                        && entry.custom_feature_gate.as_deref() == Some(feature)
                })
            {
                Ok(())
            } else {
                Err(FeatureRegistryError::DisallowedCustomFeature {
                    profile_id: profile_id.to_owned(),
                    feature: feature.to_owned(),
                })
            }
        }
    }
}

fn compute_core_gate_bits(custom_features: &BTreeSet<String>) -> u64 {
    let mut bits = 0u64;
    if custom_features.contains("pq_signatures") {
        bits |= RuleFlags::BIT_PQ_SIGNATURES_GATE;
    }
    if custom_features.contains("pq_savanna_finality") {
        bits |= RuleFlags::BIT_PQ_SAVANNA_FINALITY_GATE;
    }
    if custom_features.contains("em_ed_keys") {
        bits |= RuleFlags::BIT_EM_ED_KEYS_GATE;
    }
    if custom_features.contains(MODERN_CRYPTO_V2_CUSTOM_FEATURE) {
        bits |= RuleFlags::BIT_MODERN_CRYPTO_V2_GATE;
    }
    if custom_features.contains(ALCOR_MLDSA_VERIFY_CUSTOM_FEATURE) {
        bits |= RuleFlags::BIT_ALCOR_MLDSA_VERIFY_GATE;
    }
    bits
}

/// Immutable startup protocol-feature registry keyed strictly by 32-byte digest (`Checksum256`).
///
/// Holds all core-owned Spring protocol features, optional profile-registered protocol features,
/// per-feature activation side effects, and the startup-validated `custom_features` bindings.
/// Numeric feature slots remain strictly internal.
#[derive(Debug, Clone)]
pub struct ProtocolFeatureRegistry {
    entries: Vec<RegisteredFeature>,
    by_digest: DigestHashMap<FeatureSlot>,
    profile_feature_count: usize,
    enabled_custom_features: BTreeSet<String>,
    base_gate_flags: u64,
}

impl ProtocolFeatureRegistry {
    /// Returns a [`ProtocolFeatureRegistryBuilder`] pre-populated with all core-owned features.
    #[must_use]
    pub fn builder() -> ProtocolFeatureRegistryBuilder {
        ProtocolFeatureRegistryBuilder::new()
    }

    /// Returns the shared immutable core-only Spring [`ProtocolFeatureRegistry`] singleton (zero
    /// per-call allocation).
    #[must_use]
    pub fn spring_shared() -> Arc<Self> {
        static SPRING_REGISTRY: OnceLock<Arc<ProtocolFeatureRegistry>> = OnceLock::new();
        Arc::clone(SPRING_REGISTRY.get_or_init(|| {
            Arc::new(
                ProtocolFeatureRegistryBuilder::new()
                    .build()
                    .expect("core Spring protocol feature registry is always valid"),
            )
        }))
    }

    /// Builds an immutable [`ProtocolFeatureRegistry`] configured for a standalone **Spring**
    /// [`ChainSpec`].
    ///
    /// Fails closed with [`FeatureRegistryError::NonSpringStandaloneProfile`] for any non-Spring
    /// profile — non-Spring profiles must build their [`ProtocolFeatureRegistry`] explicitly
    /// through their profile module / startup `ProfileRegistry` (never silently falling back to
    /// Spring).
    pub fn for_spec(spec: &ChainSpec) -> Result<Arc<Self>, FeatureRegistryError> {
        if !spec.extensions.profile.is_spring() {
            return Err(FeatureRegistryError::NonSpringStandaloneProfile {
                profile_id: spec.extensions.profile.as_str().to_owned(),
            });
        }
        if spec.extensions.custom_features.is_empty() {
            return Ok(Self::spring_shared());
        }
        Self::spring_shared()
            .with_spec_custom_features(spec, &CustomFeaturePolicy::SpringInheritSpec)
    }

    /// Returns a new [`Arc<ProtocolFeatureRegistry>`] cloned from `self` with
    /// `spec.extensions.custom_features` validated and bound under `policy`.
    pub fn with_spec_custom_features(
        &self,
        spec: &ChainSpec,
        policy: &CustomFeaturePolicy,
    ) -> Result<Arc<Self>, FeatureRegistryError> {
        for feature in &spec.extensions.custom_features {
            validate_custom_feature_under_policy(
                spec.extensions.profile.as_str(),
                feature,
                policy,
                &self.entries,
            )?;
        }
        if spec.extensions.custom_features.is_empty() {
            return Ok(Arc::new(self.clone()));
        }
        let mut next = self.clone();
        for feature in &spec.extensions.custom_features {
            next.enabled_custom_features.insert(feature.clone());
        }
        next.base_gate_flags = compute_core_gate_bits(&next.enabled_custom_features);
        Ok(Arc::new(next))
    }

    /// Looks up a registered protocol feature strictly by its 32-byte `digest`.
    #[must_use]
    pub fn get_by_digest(&self, digest: &Checksum256) -> Option<&RegisteredFeature> {
        self.by_digest.get(digest).map(|slot| &self.entries[slot.0])
    }

    /// Returns `true` iff `digest` is owned by core and cannot be registered or redefined by a
    /// profile module.
    #[must_use]
    pub fn is_core_owned(&self, digest: &Checksum256) -> bool {
        self.get_by_digest(digest)
            .is_some_and(|entry| entry.owner == FeatureOwner::Core)
    }

    /// Returns an opaque [`RuleFlagToken`] for `digest` if registered in this registry.
    #[must_use]
    pub fn rule_flag_token(&self, digest: &Checksum256) -> Option<RuleFlagToken> {
        self.get_by_digest(digest)
            .map(RegisteredFeature::rule_flag_token)
    }

    /// Returns all registered protocol feature entries in deterministic registration order.
    #[must_use]
    pub fn entries(&self) -> &[RegisteredFeature] {
        &self.entries
    }

    /// Returns the total number of registered protocol features (core + profile).
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Returns `true` iff no features are registered (always `false` since core owns 27 entries).
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Returns the number of non-core profile-registered protocol features.
    #[must_use]
    pub const fn profile_feature_count(&self) -> usize {
        self.profile_feature_count
    }

    /// Returns the startup-validated `ChainSpec::extensions.custom_features` names bound into
    /// this registry.
    #[must_use]
    pub const fn enabled_custom_features(&self) -> &BTreeSet<String> {
        &self.enabled_custom_features
    }

    fn profile_entries_eq(&self, other: &Self) -> bool {
        if self.profile_feature_count != other.profile_feature_count {
            return false;
        }
        self.entries
            .iter()
            .filter(|e| e.owner == FeatureOwner::Profile)
            .zip(
                other
                    .entries
                    .iter()
                    .filter(|e| e.owner == FeatureOwner::Profile),
            )
            .all(|(a, b)| {
                a.digest == b.digest
                    && a.codename == b.codename
                    && a.dependencies == b.dependencies
                    && a.preactivation_required == b.preactivation_required
                    && a.custom_feature_gate == b.custom_feature_gate
                    && a.enabled == b.enabled
                    && a.earliest_time_us == b.earliest_time_us
            })
    }
}

/// Fork-safe per-block protocol rule flags computed **once** per block strictly from:
/// - the immutable startup [`ProtocolFeatureRegistry`],
/// - the fork parent's activated feature state, and
/// - the protocol-feature activations verified in the block header being applied.
///
/// # Safety Invariants
/// - NEVER computed from local node configuration, wall clock, or another fork's head.
/// - NEVER cached by block height alone (competing forks at the same height carry independent
///   `RuleFlags`).
/// - Stack-allocated (`Copy`, 40 bytes, zero heap allocation) for O(1) per-tx/per-action checks.
///
/// # Activation vs. Custom-Gate Separation (Core and Profile Slots)
/// - [`Self::is_digest_active`] (backing `is_feature_activated` and producer scheduled-activation
///   pruning) reads strictly the **activated** bit (`core_bits` or `profile_activated_bits`) and
///   NEVER ANDs with any local `ChainSpec::extensions.custom_features` gate.
/// - Rule accessors ([`Self::is_modern_crypto_v2_activated`],
///   [`Self::is_alcor_mldsa_verify_activated`], and [`Self::is_token_active`]) require BOTH
///   on-chain activation AND (when the feature declares a `custom_feature_gate`) the gate being
///   enabled in the active chain spec (`profile_bits` for profile-slot features).
/// - Startup state loading ([`FeatureSet::load_persisted_activation`]) additionally fails closed
///   if persisted state already contains an activated digest whose required `custom_features` gate
///   is disabled in the active chain spec. Note that `PQ_SIGNATURES` and `PQ_SAVANNA_FINALITY` are
///   enabled by activation **or** gate (unlike `MODERN_CRYPTO_V2` and `ALCOR_MLDSA_VERIFY`, which
///   require both), so startup refusal for the PQ pair enforces consistency with preactivation
///   rather than guarding a rule difference.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct RuleFlags {
    core_bits: u64,
    profile_activated_bits: [u64; 2],
    profile_bits: [u64; 2],
}

impl RuleFlags {
    const BIT_PREACTIVATE_FEATURE: u64 = 1 << 0;
    const BIT_ONLY_LINK_TO_EXISTING_PERMISSION: u64 = 1 << 1;
    const BIT_REPLACE_DEFERRED: u64 = 1 << 2;
    const BIT_NO_DUPLICATE_DEFERRED_ID: u64 = 1 << 3;
    const BIT_FIX_LINKAUTH_RESTRICTION: u64 = 1 << 4;
    const BIT_DISALLOW_EMPTY_PRODUCER_SCHEDULE: u64 = 1 << 5;
    const BIT_RESTRICT_ACTION_TO_SELF: u64 = 1 << 6;
    const BIT_ONLY_BILL_FIRST_AUTHORIZER: u64 = 1 << 7;
    const BIT_FORWARD_SETCODE: u64 = 1 << 8;
    const BIT_GET_SENDER: u64 = 1 << 9;
    const BIT_RAM_RESTRICTIONS: u64 = 1 << 10;
    const BIT_WEBAUTHN_KEY: u64 = 1 << 11;
    const BIT_WTMSIG_BLOCK_SIGNATURES: u64 = 1 << 12;
    const BIT_ACTION_RETURN_VALUE: u64 = 1 << 13;
    const BIT_BLOCKCHAIN_PARAMETERS: u64 = 1 << 14;
    const BIT_GET_CODE_HASH: u64 = 1 << 15;
    const BIT_CONFIGURABLE_WASM_LIMITS: u64 = 1 << 16;
    const BIT_CRYPTO_PRIMITIVES: u64 = 1 << 17;
    const BIT_GET_BLOCK_NUM: u64 = 1 << 18;
    const BIT_BLS_PRIMITIVES: u64 = 1 << 19;
    const BIT_DISABLE_DEFERRED_TRXS_STAGE_1: u64 = 1 << 20;
    const BIT_DISABLE_DEFERRED_TRXS_STAGE_2: u64 = 1 << 21;
    const BIT_SAVANNA: u64 = 1 << 22;
    const BIT_PQ_SIGNATURES_ACTIVATED: u64 = 1 << 23;
    const BIT_PQ_SAVANNA_FINALITY_ACTIVATED: u64 = 1 << 24;
    const BIT_MODERN_CRYPTO_V2_ACTIVATED: u64 = 1 << 25;
    const BIT_ALCOR_MLDSA_VERIFY_ACTIVATED: u64 = 1 << 26;
    const BIT_PQ_SIGNATURES_GATE: u64 = 1 << 27;
    const BIT_PQ_SAVANNA_FINALITY_GATE: u64 = 1 << 28;
    const BIT_EM_ED_KEYS_GATE: u64 = 1 << 29;
    const BIT_MODERN_CRYPTO_V2_GATE: u64 = 1 << 30;
    const BIT_ALCOR_MLDSA_VERIFY_GATE: u64 = 1 << 31;

    /// Computes per-block [`RuleFlags`] **once** strictly from `registry`, the fork parent's
    /// activated feature digests (`parent_activated`), and the digests verified in the block
    /// header being applied (`block_activations`).
    ///
    /// Fails closed with [`FeatureError::Unrecognized`] if any supplied digest is not registered
    /// in `registry`.
    pub fn compute_from_digests<'a>(
        registry: &ProtocolFeatureRegistry,
        parent_activated: impl IntoIterator<Item = &'a Checksum256>,
        block_activations: &[Checksum256],
    ) -> Result<Self, FeatureError> {
        let mut flags = Self {
            core_bits: registry.base_gate_flags,
            profile_activated_bits: [0; 2],
            profile_bits: [0; 2],
        };
        for digest in parent_activated {
            flags.apply_digest(registry, digest, &registry.enabled_custom_features)?;
        }
        for digest in block_activations {
            flags.apply_digest(registry, digest, &registry.enabled_custom_features)?;
        }
        Ok(flags)
    }

    /// Computes per-block [`RuleFlags`] **once** strictly from the fork parent's [`FeatureSet`]
    /// state and the protocol-feature activations verified in the block header being applied.
    ///
    /// Fast path: when `block_activations` is empty, copies the fork parent's already-derived
    /// 40-byte flags in O(1) without touching any height cache or global state.
    ///
    /// Fails closed with [`FeatureError::Unrecognized`] if any digest in `block_activations` is
    /// not registered in `parent.registry()`.
    pub fn compute_for_block(
        parent: &FeatureSet,
        block_activations: &[Checksum256],
    ) -> Result<Self, FeatureError> {
        let mut flags = parent.cached_rule_flags;
        if !block_activations.is_empty() {
            let registry = parent.registry();
            for digest in block_activations {
                flags.apply_digest(registry, digest, &parent.custom_features)?;
            }
        }
        Ok(flags)
    }

    fn compute_from_feature_set(features: &FeatureSet) -> Result<Self, FeatureError> {
        let registry = features.registry();
        let mut flags = Self {
            core_bits: compute_core_gate_bits(&features.custom_features),
            profile_activated_bits: [0; 2],
            profile_bits: [0; 2],
        };
        for &builtin in features.activated.keys() {
            flags.core_bits |= builtin.rule_flag_bit();
        }
        for digest in &features.activated_digests {
            flags.apply_digest(registry, digest, &features.custom_features)?;
        }
        Ok(flags)
    }

    fn apply_digest(
        &mut self,
        registry: &ProtocolFeatureRegistry,
        digest: &Checksum256,
        custom_features: &BTreeSet<String>,
    ) -> Result<(), FeatureError> {
        let Some(entry) = registry.get_by_digest(digest) else {
            return Err(FeatureError::Unrecognized(*digest));
        };
        match entry.rule_slot {
            RuleFlagSlot::Core(bit) => {
                self.core_bits |= bit;
            }
            RuleFlagSlot::Profile { word, mask } => {
                let idx = usize::from(word);
                self.profile_activated_bits[idx] |= mask;
                if entry
                    .custom_feature_gate()
                    .is_none_or(|gate| custom_features.contains(gate))
                {
                    self.profile_bits[idx] |= mask;
                }
            }
        }
        Ok(())
    }

    /// Returns `true` iff the opaque [`RuleFlagToken`] (from [`ProtocolFeatureRegistry`]) is
    /// effectively enabled for rule enforcement (activated on-chain AND, when the feature declares
    /// a `custom_feature_gate`, gated on in the active chain spec).
    #[must_use]
    #[inline]
    pub const fn is_token_active(&self, token: RuleFlagToken) -> bool {
        match token.slot {
            RuleFlagSlot::Core(Self::BIT_MODERN_CRYPTO_V2_ACTIVATED) => {
                self.is_modern_crypto_v2_activated()
            }
            RuleFlagSlot::Core(Self::BIT_ALCOR_MLDSA_VERIFY_ACTIVATED) => {
                self.is_alcor_mldsa_verify_activated()
            }
            RuleFlagSlot::Core(bit) => (self.core_bits & bit) != 0,
            RuleFlagSlot::Profile { word, mask } => (self.profile_bits[word as usize] & mask) != 0,
        }
    }

    /// Returns `true` iff `digest` (core or profile-registered) is **activated** in `self`
    /// according to `registry`.
    ///
    /// Reads strictly the on-chain activation bit (never ANDed with local
    /// `ChainSpec::extensions.custom_features` gates) so consensus-visible host calls
    /// (`is_feature_activated`) and producer scheduled-feature pruning answer strictly from the
    /// block's activated feature set with a single registry lookup and zero scanning/hashing.
    #[must_use]
    pub fn is_digest_active(
        &self,
        digest: &Checksum256,
        registry: &ProtocolFeatureRegistry,
    ) -> bool {
        registry
            .get_by_digest(digest)
            .is_some_and(|entry| match entry.rule_slot {
                RuleFlagSlot::Core(bit) => (self.core_bits & bit) != 0,
                RuleFlagSlot::Profile { word, mask } => {
                    (self.profile_activated_bits[word as usize] & mask) != 0
                }
            })
    }

    /// Returns `true` iff the core `feature` digest is activated in this block's flags.
    #[must_use]
    #[inline]
    pub const fn is_core_activated(&self, feature: ProtocolFeature) -> bool {
        (self.core_bits & feature.rule_flag_bit()) != 0
    }

    /// Returns `true` iff `PREACTIVATE_FEATURE` is active.
    #[must_use]
    #[inline]
    pub const fn preactivate_feature_enabled(&self) -> bool {
        (self.core_bits & Self::BIT_PREACTIVATE_FEATURE) != 0
    }

    /// Returns `true` iff `ONLY_LINK_TO_EXISTING_PERMISSION` is active.
    #[must_use]
    #[inline]
    pub const fn only_link_to_existing_permission_enabled(&self) -> bool {
        (self.core_bits & Self::BIT_ONLY_LINK_TO_EXISTING_PERMISSION) != 0
    }

    /// Returns `true` iff `REPLACE_DEFERRED` is active.
    #[must_use]
    #[inline]
    pub const fn replace_deferred_enabled(&self) -> bool {
        (self.core_bits & Self::BIT_REPLACE_DEFERRED) != 0
    }

    /// Returns `true` iff `NO_DUPLICATE_DEFERRED_ID` is active.
    #[must_use]
    #[inline]
    pub const fn no_duplicate_deferred_id_enabled(&self) -> bool {
        (self.core_bits & Self::BIT_NO_DUPLICATE_DEFERRED_ID) != 0
    }

    /// Returns `true` iff `FIX_LINKAUTH_RESTRICTION` is active.
    #[must_use]
    #[inline]
    pub const fn fix_linkauth_restriction_enabled(&self) -> bool {
        (self.core_bits & Self::BIT_FIX_LINKAUTH_RESTRICTION) != 0
    }

    /// Returns `true` iff `DISALLOW_EMPTY_PRODUCER_SCHEDULE` is active.
    #[must_use]
    #[inline]
    pub const fn disallow_empty_producer_schedule_enabled(&self) -> bool {
        (self.core_bits & Self::BIT_DISALLOW_EMPTY_PRODUCER_SCHEDULE) != 0
    }

    /// Returns `true` iff `RESTRICT_ACTION_TO_SELF` is active.
    #[must_use]
    #[inline]
    pub const fn restrict_action_to_self_enabled(&self) -> bool {
        (self.core_bits & Self::BIT_RESTRICT_ACTION_TO_SELF) != 0
    }

    /// Returns `true` iff `ONLY_BILL_FIRST_AUTHORIZER` is active.
    #[must_use]
    #[inline]
    pub const fn only_bill_first_authorizer_enabled(&self) -> bool {
        (self.core_bits & Self::BIT_ONLY_BILL_FIRST_AUTHORIZER) != 0
    }

    /// Returns `true` iff `FORWARD_SETCODE` is active.
    #[must_use]
    #[inline]
    pub const fn forward_setcode_enabled(&self) -> bool {
        (self.core_bits & Self::BIT_FORWARD_SETCODE) != 0
    }

    /// Returns `true` iff `GET_SENDER` is active.
    #[must_use]
    #[inline]
    pub const fn get_sender_enabled(&self) -> bool {
        (self.core_bits & Self::BIT_GET_SENDER) != 0
    }

    /// Returns `true` iff `RAM_RESTRICTIONS` is active.
    #[must_use]
    #[inline]
    pub const fn ram_restrictions_enabled(&self) -> bool {
        (self.core_bits & Self::BIT_RAM_RESTRICTIONS) != 0
    }

    /// Returns `true` iff `WEBAUTHN_KEY` is active.
    #[must_use]
    #[inline]
    pub const fn webauthn_key_enabled(&self) -> bool {
        (self.core_bits & Self::BIT_WEBAUTHN_KEY) != 0
    }

    /// Returns `true` iff `WTMSIG_BLOCK_SIGNATURES` is active.
    #[must_use]
    #[inline]
    pub const fn wtmsig_block_signatures_enabled(&self) -> bool {
        (self.core_bits & Self::BIT_WTMSIG_BLOCK_SIGNATURES) != 0
    }

    /// Returns `true` iff `ACTION_RETURN_VALUE` is active.
    #[must_use]
    #[inline]
    pub const fn action_return_value_enabled(&self) -> bool {
        (self.core_bits & Self::BIT_ACTION_RETURN_VALUE) != 0
    }

    /// Returns `true` iff `BLOCKCHAIN_PARAMETERS` is active.
    #[must_use]
    #[inline]
    pub const fn blockchain_parameters_enabled(&self) -> bool {
        (self.core_bits & Self::BIT_BLOCKCHAIN_PARAMETERS) != 0
    }

    /// Returns `true` iff `GET_CODE_HASH` is active.
    #[must_use]
    #[inline]
    pub const fn get_code_hash_enabled(&self) -> bool {
        (self.core_bits & Self::BIT_GET_CODE_HASH) != 0
    }

    /// Returns `true` iff `CONFIGURABLE_WASM_LIMITS2` is active.
    #[must_use]
    #[inline]
    pub const fn configurable_wasm_limits_enabled(&self) -> bool {
        (self.core_bits & Self::BIT_CONFIGURABLE_WASM_LIMITS) != 0
    }

    /// Returns `true` iff `CRYPTO_PRIMITIVES` is active.
    #[must_use]
    #[inline]
    pub const fn crypto_primitives_enabled(&self) -> bool {
        (self.core_bits & Self::BIT_CRYPTO_PRIMITIVES) != 0
    }

    /// Returns `true` iff `GET_BLOCK_NUM` is active.
    #[must_use]
    #[inline]
    pub const fn get_block_num_enabled(&self) -> bool {
        (self.core_bits & Self::BIT_GET_BLOCK_NUM) != 0
    }

    /// Returns `true` iff `BLS_PRIMITIVES2` is active.
    #[must_use]
    #[inline]
    pub const fn bls_primitives_enabled(&self) -> bool {
        (self.core_bits & Self::BIT_BLS_PRIMITIVES) != 0
    }

    /// Returns `true` iff `DISABLE_DEFERRED_TRXS_STAGE_1` is active.
    #[must_use]
    #[inline]
    pub const fn disable_deferred_trxs_stage1_enabled(&self) -> bool {
        (self.core_bits & Self::BIT_DISABLE_DEFERRED_TRXS_STAGE_1) != 0
    }

    /// Returns `true` iff `DISABLE_DEFERRED_TRXS_STAGE_2` is active.
    #[must_use]
    #[inline]
    pub const fn disable_deferred_trxs_stage2_enabled(&self) -> bool {
        (self.core_bits & Self::BIT_DISABLE_DEFERRED_TRXS_STAGE_2) != 0
    }

    /// Returns `true` iff `SAVANNA` is active.
    #[must_use]
    #[inline]
    pub const fn savanna_enabled(&self) -> bool {
        (self.core_bits & Self::BIT_SAVANNA) != 0
    }

    /// Returns `true` iff `EM` and `ED` public key types are enabled via `ChainSpec`.
    #[must_use]
    #[inline]
    pub const fn em_ed_keys_enabled(&self) -> bool {
        (self.core_bits & Self::BIT_EM_ED_KEYS_GATE) != 0
    }

    /// Returns `true` iff `MLDSA_VERIFY` is both gated on and activated on-chain.
    #[must_use]
    #[inline]
    pub const fn is_alcor_mldsa_verify_activated(&self) -> bool {
        (self.core_bits
            & (Self::BIT_ALCOR_MLDSA_VERIFY_ACTIVATED | Self::BIT_ALCOR_MLDSA_VERIFY_GATE))
            == (Self::BIT_ALCOR_MLDSA_VERIFY_ACTIVATED | Self::BIT_ALCOR_MLDSA_VERIFY_GATE)
    }

    /// Returns `true` iff `MODERN_CRYPTO_V2` is both gated on and activated on-chain.
    #[must_use]
    #[inline]
    pub const fn is_modern_crypto_v2_activated(&self) -> bool {
        (self.core_bits & (Self::BIT_MODERN_CRYPTO_V2_ACTIVATED | Self::BIT_MODERN_CRYPTO_V2_GATE))
            == (Self::BIT_MODERN_CRYPTO_V2_ACTIVATED | Self::BIT_MODERN_CRYPTO_V2_GATE)
    }

    /// Returns `true` iff `PQ_SIGNATURES` is activated or enabled via `custom_features`.
    #[must_use]
    #[inline]
    pub const fn is_pq_signatures_enabled(&self) -> bool {
        (self.core_bits & (Self::BIT_PQ_SIGNATURES_ACTIVATED | Self::BIT_PQ_SIGNATURES_GATE)) != 0
    }

    /// Returns `true` iff `PQ_SAVANNA_FINALITY` is activated or enabled via `custom_features`.
    #[must_use]
    #[inline]
    pub const fn is_pq_savanna_finality_enabled(&self) -> bool {
        (self.core_bits
            & (Self::BIT_PQ_SAVANNA_FINALITY_ACTIVATED | Self::BIT_PQ_SAVANNA_FINALITY_GATE))
            != 0
    }

    /// Shadow/test parity check verifying that `self` matches a cold recomputation directly from
    /// `features`'s backing registry and activated digests (all 23 Spring builtins, all core gated
    /// features, and all profile-registered protocol features).
    ///
    /// Under `#[cfg(test)]`, additionally cross-checks every test-only legacy `FeatureSet`
    /// predicate method.
    pub fn verify_matches_feature_set(&self, features: &FeatureSet) -> Result<(), String> {
        let cold = Self::compute_from_feature_set(features).map_err(|e| {
            format!("RuleFlags cold recomputation from FeatureSet digests failed: {e}")
        })?;
        if *self != cold {
            return Err(format!(
                "RuleFlags diverged from cold digest recomputation: actual={self:?} != expected={cold:?}"
            ));
        }
        for feature in ProtocolFeature::known_features() {
            let expected = features.is_activated(feature);
            let actual = self.is_core_activated(feature);
            if actual != expected {
                return Err(format!(
                    "RuleFlags mismatch for core feature {:?}: rule_flags={actual} != feature_set={expected}",
                    feature
                ));
            }
        }
        #[cfg(test)]
        {
            let checks: &[(&str, bool, bool)] = &[
                (
                    "fix_linkauth_restriction_enabled",
                    self.fix_linkauth_restriction_enabled(),
                    features.fix_linkauth_restriction_enabled(),
                ),
                (
                    "disable_deferred_trxs_stage1_enabled",
                    self.disable_deferred_trxs_stage1_enabled(),
                    features.disable_deferred_trxs_stage1_enabled(),
                ),
                (
                    "no_duplicate_deferred_id_enabled",
                    self.no_duplicate_deferred_id_enabled(),
                    features.no_duplicate_deferred_id_enabled(),
                ),
                (
                    "only_bill_first_authorizer_enabled",
                    self.only_bill_first_authorizer_enabled(),
                    features.only_bill_first_authorizer_enabled(),
                ),
                (
                    "action_return_value_enabled",
                    self.action_return_value_enabled(),
                    features.action_return_value_enabled(),
                ),
                (
                    "ram_restrictions_enabled",
                    self.ram_restrictions_enabled(),
                    features.ram_restrictions_enabled(),
                ),
                (
                    "savanna_enabled",
                    self.savanna_enabled(),
                    features.savanna_enabled(),
                ),
                (
                    "restrict_action_to_self_enabled",
                    self.restrict_action_to_self_enabled(),
                    features.restrict_action_to_self_enabled(),
                ),
                (
                    "replace_deferred_enabled",
                    self.replace_deferred_enabled(),
                    features.replace_deferred_enabled(),
                ),
                (
                    "forward_setcode_enabled",
                    self.forward_setcode_enabled(),
                    features.forward_setcode_enabled(),
                ),
                (
                    "disallow_empty_producer_schedule_enabled",
                    self.disallow_empty_producer_schedule_enabled(),
                    features.disallow_empty_producer_schedule_enabled(),
                ),
                (
                    "configurable_wasm_limits_enabled",
                    self.configurable_wasm_limits_enabled(),
                    features.configurable_wasm_limits_enabled(),
                ),
                (
                    "em_ed_keys_enabled",
                    self.em_ed_keys_enabled(),
                    features.em_ed_keys_enabled(),
                ),
                (
                    "is_alcor_mldsa_verify_activated",
                    self.is_alcor_mldsa_verify_activated(),
                    features.is_alcor_mldsa_verify_activated(),
                ),
                (
                    "is_modern_crypto_v2_activated",
                    self.is_modern_crypto_v2_activated(),
                    features.is_modern_crypto_v2_activated(),
                ),
                (
                    "is_pq_signatures_enabled",
                    self.is_pq_signatures_enabled(),
                    features.is_pq_signatures_enabled(),
                ),
                (
                    "is_pq_savanna_finality_enabled",
                    self.is_pq_savanna_finality_enabled(),
                    features.is_pq_savanna_finality_enabled(),
                ),
            ];
            for &(name, actual, expected) in checks {
                if actual != expected {
                    return Err(format!(
                        "RuleFlags predicate mismatch for {name}: rule_flags={actual} != feature_set={expected}"
                    ));
                }
            }
        }
        let registry = features.registry();
        for entry in registry.entries() {
            if entry.owner == FeatureOwner::Profile {
                let expected_activated = features.is_digest_activated(&entry.digest);
                let actual_activated = self.is_digest_active(&entry.digest, registry);
                if actual_activated != expected_activated {
                    return Err(format!(
                        "RuleFlags activation mismatch for profile feature '{}' ({}): rule_flags={actual_activated} != feature_set={expected_activated}",
                        entry.codename, entry.digest
                    ));
                }
                let expected = expected_activated
                    && entry
                        .custom_feature_gate()
                        .is_none_or(|gate| features.has_custom_feature(gate));
                let actual = self.is_token_active(entry.rule_flag_token());
                if actual != expected {
                    return Err(format!(
                        "RuleFlags mismatch for profile feature '{}' ({}): rule_flags={actual} != feature_set={expected}",
                        entry.codename, entry.digest
                    ));
                }
            }
        }
        Ok(())
    }
}

/// Computes the canonical builtin protocol feature digest:
/// `SHA-256(u32_le(0) || description_digest || fc::raw::pack(sorted dep_digests) || u32_le(id))`.
#[must_use]
fn compute_builtin_feature_digest(
    description_digest: &Checksum256,
    dep_digests: &BTreeSet<Checksum256>,
    id: u32,
) -> Checksum256 {
    let mut h = FcSha256Writer::new();
    // `protocol_feature_t::builtin = 0u32` (non-reflected enum -> 4-byte LE).
    h.write_u32(0);
    h.write_raw(description_digest.as_bytes());
    h.write_varuint32(dep_digests.len() as u32);
    for dep_digest in dep_digests {
        h.write_raw(dep_digest.as_bytes());
    }
    // `builtin_protocol_feature_t` (non-reflected enum -> 4-byte LE).
    h.write_u32(id);
    h.finalize()
}

/// Custom (non-builtin) protocol feature specification registered on a [`FeatureSet`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct CustomFeatureSpec {
    dependencies: Vec<Checksum256>,
    enabled: bool,
    earliest_time_us: i64,
    #[serde(default = "default_true")]
    preactivation_required: bool,
}

const fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
struct FeatureSetWire {
    activated: BTreeMap<ProtocolFeature, u32>,
    activated_digests: BTreeSet<Checksum256>,
    #[serde(default)]
    activated_digest_blocks: BTreeMap<Checksum256, u32>,
    custom_features: BTreeSet<String>,
    #[serde(default)]
    disabled_digests: BTreeSet<Checksum256>,
    #[serde(default)]
    earliest_activation_times_us: BTreeMap<Checksum256, i64>,
    #[serde(default)]
    custom_feature_specs: BTreeMap<Checksum256, CustomFeatureSpec>,
}

/// Active protocol feature set for a chain state at a given block height, backed by an immutable
/// startup [`ProtocolFeatureRegistry`] keyed strictly by 32-byte digest.
///
/// Code queries `FeatureSet` / per-block [`RuleFlags`] explicitly rather than using compile-time
/// feature flags.
#[derive(Debug, Clone)]
pub struct FeatureSet {
    registry: Arc<ProtocolFeatureRegistry>,
    activated: BTreeMap<ProtocolFeature, u32>,
    activated_digests: BTreeSet<Checksum256>,
    activated_digest_blocks: BTreeMap<Checksum256, u32>,
    custom_features: BTreeSet<String>,
    disabled_digests: BTreeSet<Checksum256>,
    earliest_activation_times_us: BTreeMap<Checksum256, i64>,
    custom_feature_specs: BTreeMap<Checksum256, CustomFeatureSpec>,
    cached_rule_flags: RuleFlags,
}

impl Default for FeatureSet {
    fn default() -> Self {
        Self::from_registry(ProtocolFeatureRegistry::spring_shared())
    }
}

impl PartialEq for FeatureSet {
    fn eq(&self, other: &Self) -> bool {
        self.activated == other.activated
            && self.activated_digests == other.activated_digests
            && self.activated_digest_blocks == other.activated_digest_blocks
            && self.custom_features == other.custom_features
            && self.disabled_digests == other.disabled_digests
            && self.earliest_activation_times_us == other.earliest_activation_times_us
            && self.custom_feature_specs == other.custom_feature_specs
            && self.registry.profile_entries_eq(&other.registry)
    }
}

impl Eq for FeatureSet {}

impl Serialize for FeatureSet {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        FeatureSetWire {
            activated: self.activated.clone(),
            activated_digests: self.activated_digests.clone(),
            activated_digest_blocks: self.activated_digest_blocks.clone(),
            custom_features: self.custom_features.clone(),
            disabled_digests: self.disabled_digests.clone(),
            earliest_activation_times_us: self.earliest_activation_times_us.clone(),
            custom_feature_specs: self.custom_feature_specs.clone(),
        }
        .serialize(serializer)
    }
}

impl FeatureSet {
    /// Deserializes a [`FeatureSet`] explicitly bound to the caller's startup
    /// [`ProtocolFeatureRegistry`], failing closed if any persisted activated digest is
    /// unrecognized by `registry`.
    ///
    /// Intentionally replaces any implicit `Deserialize` impl so deserialization can never
    /// silently bind a non-Spring profile's state to the Spring registry.
    pub fn deserialize_with_registry<'de, D>(
        deserializer: D,
        registry: Arc<ProtocolFeatureRegistry>,
    ) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let wire = FeatureSetWire::deserialize(deserializer)?;
        let mut activated_digests = wire.activated_digests;
        for &builtin in wire.activated.keys() {
            activated_digests.insert(builtin.default_digest());
        }
        let mut set = Self {
            registry,
            activated: wire.activated,
            activated_digests,
            activated_digest_blocks: wire.activated_digest_blocks,
            custom_features: wire.custom_features,
            disabled_digests: wire.disabled_digests,
            earliest_activation_times_us: wire.earliest_activation_times_us,
            custom_feature_specs: wire.custom_feature_specs,
            cached_rule_flags: RuleFlags::default(),
        };
        set.cached_rule_flags =
            RuleFlags::compute_from_feature_set(&set).map_err(serde::de::Error::custom)?;
        Ok(set)
    }

    /// Creates an empty Spring feature set (pre-activation genesis state).
    #[must_use]
    pub fn empty() -> Self {
        Self::default()
    }

    /// Creates an empty feature set backed by the startup [`ProtocolFeatureRegistry`],
    /// inheriting the registry's policy-validated `enabled_custom_features`.
    #[must_use]
    pub fn from_registry(registry: Arc<ProtocolFeatureRegistry>) -> Self {
        let custom_features = registry.enabled_custom_features().clone();
        let cached_rule_flags = RuleFlags {
            core_bits: registry.base_gate_flags,
            profile_activated_bits: [0; 2],
            profile_bits: [0; 2],
        };
        Self {
            registry,
            activated: BTreeMap::new(),
            activated_digests: BTreeSet::new(),
            activated_digest_blocks: BTreeMap::new(),
            custom_features,
            disabled_digests: BTreeSet::new(),
            earliest_activation_times_us: BTreeMap::new(),
            custom_feature_specs: BTreeMap::new(),
            cached_rule_flags,
        }
    }

    /// Creates a feature set configured from a standalone **Spring** `spec` via
    /// [`ProtocolFeatureRegistry::for_spec`], failing closed on non-Spring profiles.
    pub fn try_from_spec(spec: &ChainSpec) -> Result<Self, FeatureRegistryError> {
        Ok(Self::from_registry(ProtocolFeatureRegistry::for_spec(
            spec,
        )?))
    }

    /// Creates a feature set configured from a standalone **Spring** `spec` via
    /// [`ProtocolFeatureRegistry::for_spec`].
    ///
    /// # Panics
    /// Panics if `spec` selects a non-Spring profile (use [`Self::from_registry`] or
    /// [`Self::try_from_spec`] for non-Spring profiles).
    #[must_use]
    pub fn from_spec(spec: &ChainSpec) -> Self {
        Self::try_from_spec(spec).expect(
            "FeatureSet::from_spec only supports Spring specs; use FeatureSet::from_registry for non-Spring profiles",
        )
    }

    /// Creates a post-Savanna Spring feature set backed by `registry` with all 23 builtin Spring
    /// features active as of `activation_block`.
    #[must_use]
    pub fn all_savanna_active_with_registry(
        registry: Arc<ProtocolFeatureRegistry>,
        activation_block: u32,
    ) -> Self {
        let mut set = Self::from_registry(registry);
        for entry in set.registry.entries().to_vec() {
            if let Some(feature) = entry.core_builtin
                && feature.custom_feature_gate().is_none()
            {
                let digest = entry.digest;
                set.activated.insert(feature, activation_block);
                set.activated_digests.insert(digest);
                set.activated_digest_blocks.insert(digest, activation_block);
                set.cached_rule_flags.core_bits |= feature.rule_flag_bit();
            }
        }
        set
    }

    /// Creates a post-Savanna Spring feature set with all 23 builtin Spring features active
    /// as of `activation_block` (the standard baseline for v8 snapshot-forward replay).
    #[must_use]
    pub fn all_savanna_active(activation_block: u32) -> Self {
        Self::all_savanna_active_with_registry(
            ProtocolFeatureRegistry::spring_shared(),
            activation_block,
        )
    }

    /// Returns a shared reference to the backing startup [`ProtocolFeatureRegistry`].
    #[must_use]
    pub fn registry(&self) -> &ProtocolFeatureRegistry {
        &self.registry
    }

    /// Returns a reference to the backing `Arc<ProtocolFeatureRegistry>`.
    #[must_use]
    pub const fn registry_arc(&self) -> &Arc<ProtocolFeatureRegistry> {
        &self.registry
    }

    /// Returns the fork-head [`RuleFlags`] derived from this feature set's backing registry and
    /// activated digests (never height-cached).
    #[must_use]
    #[inline]
    pub const fn rule_flags(&self) -> RuleFlags {
        self.cached_rule_flags
    }

    /// Returns all currently activated protocol feature digests on this fork head.
    #[must_use]
    pub const fn activated_digest_set(&self) -> &BTreeSet<Checksum256> {
        &self.activated_digests
    }

    fn recompute_rule_flags(&mut self) {
        self.cached_rule_flags = RuleFlags::compute_from_feature_set(self).expect(
            "all activated digests in FeatureSet must be registered in its ProtocolFeatureRegistry",
        );
    }

    /// Activates a Spring `feature` at `block_num` after verifying chain-spec gating (for PQ
    /// extensions) and all builtin dependencies.
    pub fn activate(
        &mut self,
        feature: ProtocolFeature,
        block_num: u32,
    ) -> Result<(), FeatureError> {
        let digest = feature.default_digest();
        if let Some(gate) = feature.custom_feature_gate()
            && !self.has_custom_feature(gate)
            && !self.custom_feature_specs.contains_key(&digest)
        {
            return Err(FeatureError::Unrecognized(digest));
        }
        if let Some(&existing) = self.activated.get(&feature) {
            return Err(FeatureError::AlreadyActivated {
                feature,
                activation_block: existing,
            });
        }
        for &dep in feature.dependencies() {
            if !self.is_activated(dep) {
                return Err(FeatureError::MissingDependency {
                    feature,
                    dependency: dep,
                });
            }
        }
        self.activated.insert(feature, block_num);
        self.activated_digests.insert(digest);
        self.activated_digest_blocks.insert(digest, block_num);
        self.cached_rule_flags.core_bits |= feature.rule_flag_bit();
        Ok(())
    }

    /// Enables a named fork feature (`ChainSpec::extensions.custom_features`) on this feature set.
    ///
    /// Core-owned gated digests (such as [`ALCOR_MLDSA_VERIFY_CUSTOM_FEATURE`],
    /// [`MODERN_CRYPTO_V2_CUSTOM_FEATURE`], `"pq_signatures"`, and `"pq_savanna_finality"`) are
    /// pre-registered in [`ProtocolFeatureRegistry`] and unlocked automatically when their gate
    /// name is enabled here.
    pub fn enable_custom_feature(&mut self, name: impl Into<String>) {
        self.custom_features.insert(name.into());
        self.recompute_rule_flags();
    }

    /// Unlocks the core-owned `MLDSA_VERIFY` protocol feature gate on this [`FeatureSet`].
    pub fn register_alcor_mldsa_verify_feature(&mut self) {
        self.custom_features
            .insert(ALCOR_MLDSA_VERIFY_CUSTOM_FEATURE.to_owned());
        self.recompute_rule_flags();
    }

    /// Subjectively disables a protocol feature digest (`protocol_feature_subjective_restrictions::enabled = false`).
    pub fn disable_feature(&mut self, digest: Checksum256) {
        self.disabled_digests.insert(digest);
    }

    /// Sets the subjective `earliest_allowed_activation_time` (microseconds since Unix epoch)
    /// for a recognized protocol feature digest.
    pub fn set_earliest_activation_time(&mut self, digest: Checksum256, earliest_time_us: i64) {
        self.earliest_activation_times_us
            .insert(digest, earliest_time_us);
    }

    /// Registers a custom protocol feature specification (digest + prerequisite digests +
    /// subjective restrictions, with `preactivation_required = true`) for tests or forks.
    ///
    /// Core-owned digests in [`ProtocolFeatureRegistry`] cannot be shadowed or redefined; prefer
    /// startup registration through [`ProtocolFeatureRegistryBuilder::register`].
    pub fn register_custom_feature_spec(
        &mut self,
        digest: Checksum256,
        dependencies: Vec<Checksum256>,
        enabled: bool,
        earliest_time_us: i64,
    ) {
        self.register_custom_feature_spec_with_preactivation(
            digest,
            dependencies,
            enabled,
            earliest_time_us,
            true,
        );
    }

    /// Registers a custom protocol feature specification with explicit `preactivation_required`.
    ///
    /// Core-owned digests in [`ProtocolFeatureRegistry`] are never shadowed by dynamic custom
    /// specs.
    pub fn register_custom_feature_spec_with_preactivation(
        &mut self,
        digest: Checksum256,
        dependencies: Vec<Checksum256>,
        enabled: bool,
        earliest_time_us: i64,
        preactivation_required: bool,
    ) {
        if self.registry.is_core_owned(&digest) {
            return;
        }
        self.custom_feature_specs.insert(
            digest,
            CustomFeatureSpec {
                dependencies,
                enabled,
                earliest_time_us,
                preactivation_required,
            },
        );
    }

    /// Returns `true` iff `digest` is known to this feature registry (ignoring subjective
    /// `disabled` or `earliest_allowed_activation_time` restrictions).
    #[must_use]
    pub fn is_known_digest(&self, digest: &Checksum256) -> bool {
        if let Some(entry) = self.registry.get_by_digest(digest) {
            return entry
                .custom_feature_gate()
                .is_none_or(|gate| self.has_custom_feature(gate));
        }
        self.custom_feature_specs.contains_key(digest)
    }

    fn dependencies_for_digest(&self, digest: &Checksum256) -> Vec<Checksum256> {
        if let Some(entry) = self.registry.get_by_digest(digest) {
            return entry.dependencies().to_vec();
        }
        if let Some(spec) = self.custom_feature_specs.get(digest) {
            return spec.dependencies.clone();
        }
        Vec::new()
    }

    /// Returns `true` iff `digest` requires prior `preactivate_feature` before header activation
    /// (`controller.cpp:3293`).
    #[must_use]
    pub fn requires_preactivation(&self, digest: &Checksum256) -> bool {
        if let Some(entry) = self.registry.get_by_digest(digest) {
            return entry.preactivation_required();
        }
        if let Some(spec) = self.custom_feature_specs.get(digest) {
            return spec.preactivation_required;
        }
        true
    }

    /// Returns `true` iff non-system contracts are allowed to link actions named
    /// `updateauth`/`deleteauth`/`linkauth`/`unlinkauth`/`canceldelay` (Spring's
    /// `FIX_LINKAUTH_RESTRICTION`).
    #[cfg(test)]
    #[must_use]
    pub fn fix_linkauth_restriction_enabled(&self) -> bool {
        self.is_activated(ProtocolFeature::FixLinkauthRestriction)
    }

    /// Returns `true` iff delayed/deferred transactions are disallowed (Spring's
    /// `DISABLE_DEFERRED_TRXS_STAGE_1`).
    #[cfg(test)]
    #[must_use]
    pub fn disable_deferred_trxs_stage1_enabled(&self) -> bool {
        self.is_activated(ProtocolFeature::DisableDeferredTrxsStage1)
    }

    /// Returns `true` iff implicit `onblock` (and deferred generation contexts) use zeroed
    /// header expiration/TAPoS fields instead of legacy `pending_block_time`/`prev_block_id`
    /// (Spring's `NO_DUPLICATE_DEFERRED_ID`).
    #[cfg(test)]
    #[must_use]
    pub fn no_duplicate_deferred_id_enabled(&self) -> bool {
        self.is_activated(ProtocolFeature::NoDuplicateDeferredId)
    }

    /// Returns `true` iff transaction resource billing bills only the first authorizer rather
    /// than every authorizer across all actions (Spring's `ONLY_BILL_FIRST_AUTHORIZER`).
    #[cfg(test)]
    #[must_use]
    pub fn only_bill_first_authorizer_enabled(&self) -> bool {
        self.is_activated(ProtocolFeature::OnlyBillFirstAuthorizer)
    }

    /// Returns `true` iff `act_digest` includes `action_return_value` and the return-size
    /// parameter is enabled (Spring id 17 behind `ACTION_RETURN_VALUE`).
    #[cfg(test)]
    #[must_use]
    pub fn action_return_value_enabled(&self) -> bool {
        self.is_activated(ProtocolFeature::ActionReturnValue)
    }

    /// Returns `true` iff post-action `RAM_RESTRICTIONS` are enforced (unprivileged contracts
    /// cannot increase another account's RAM in notify context or without authorization).
    #[cfg(test)]
    #[must_use]
    pub fn ram_restrictions_enabled(&self) -> bool {
        self.is_activated(ProtocolFeature::RamRestrictions)
    }

    /// Returns `true` iff Savanna finality is active (Spring's `SAVANNA` protocol feature).
    #[cfg(test)]
    #[must_use]
    pub fn savanna_enabled(&self) -> bool {
        self.is_activated(ProtocolFeature::Savanna)
    }

    /// Returns `true` iff all-self deferred/inline action authorization checks are strictly
    /// enforced (Spring's `RESTRICT_ACTION_TO_SELF`).
    #[cfg(test)]
    #[must_use]
    pub fn restrict_action_to_self_enabled(&self) -> bool {
        self.is_activated(ProtocolFeature::RestrictActionToSelf)
    }

    /// Returns `true` iff pre-`REPLACE_DEFERRED` legacy RAM-correction bug workarounds are
    /// disabled (Spring's `REPLACE_DEFERRED`).
    #[cfg(test)]
    #[must_use]
    pub fn replace_deferred_enabled(&self) -> bool {
        self.is_activated(ProtocolFeature::ReplaceDeferred)
    }

    /// Returns `true` iff `<system>::setcode` forwards execution to the system contract's WASM
    /// `apply()` after the native handler (Spring's `FORWARD_SETCODE`).
    #[cfg(test)]
    #[must_use]
    pub fn forward_setcode_enabled(&self) -> bool {
        self.is_activated(ProtocolFeature::ForwardSetcode)
    }

    /// Returns `true` iff `set_proposed_producers*` rejects empty producer schedules (Spring's
    /// `DISALLOW_EMPTY_PRODUCER_SCHEDULE`).
    #[cfg(test)]
    #[must_use]
    pub fn disallow_empty_producer_schedule_enabled(&self) -> bool {
        self.is_activated(ProtocolFeature::DisallowEmptyProducerSchedule)
    }

    /// Returns `true` iff configurable WASM limits (`global_property_object::wasm_configuration`)
    /// are active (Spring's `CONFIGURABLE_WASM_LIMITS2`).
    #[cfg(test)]
    #[must_use]
    pub fn configurable_wasm_limits_enabled(&self) -> bool {
        self.is_activated(ProtocolFeature::ConfigurableWasmLimits)
    }

    /// Returns `true` iff `EM` and `ED` public key types are allowed in authority storage
    /// (opt-in via the `em_ed_keys` custom feature on Spring forks).
    #[cfg(test)]
    #[must_use]
    pub fn em_ed_keys_enabled(&self) -> bool {
        self.has_custom_feature("em_ed_keys")
    }

    /// Removes `feature` (and its default digest) from the active set (useful when configuring
    /// pre-activation chain snapshots).
    pub fn deactivate(&mut self, feature: ProtocolFeature) {
        let digest = feature.default_digest();
        self.activated.remove(&feature);
        self.activated_digests.remove(&digest);
        self.activated_digest_blocks.remove(&digest);
        self.recompute_rule_flags();
    }

    fn effective_earliest_time_us(&self, digest: &Checksum256) -> i64 {
        self.earliest_activation_times_us
            .get(digest)
            .copied()
            .or_else(|| {
                self.registry
                    .get_by_digest(digest)
                    .map(RegisteredFeature::earliest_time_us)
            })
            .or_else(|| {
                self.custom_feature_specs
                    .get(digest)
                    .map(|s| s.earliest_time_us)
            })
            .unwrap_or(0)
    }

    /// Mirrors Spring `controller_impl::check_protocol_features` (`controller.cpp:3692-3742`):
    /// validates every digest in a block header's `protocol_feature_activation` extension at
    /// `now_us`:
    /// - Rejects unrecognized, disabled, and too-early digests.
    /// - Rejects digests already present in `currently_activated` or `self`.
    /// - Rejects duplicate digests within `new_activations`.
    /// - Rejects missing or out-of-order dependencies (each prerequisite must already be active
    ///   OR appear strictly earlier in `new_activations`).
    pub fn validate_header_activations(
        &self,
        now_us: i64,
        currently_activated: &BTreeSet<Checksum256>,
        new_activations: &[Checksum256],
    ) -> Result<(), FeatureError> {
        self.validate_header_activations_inner(now_us, currently_activated, new_activations, true)
    }

    /// Same as [`Self::validate_header_activations`], but checks active-set membership strictly
    /// against `currently_activated` (ignoring `self`'s canonical-head activated set) so off-head
    /// competing forks can be validated strictly against their own branch parent's
    /// `activated_protocol_features` (`block_header_state.cpp:514`).
    pub fn validate_header_activations_strict_set(
        &self,
        now_us: i64,
        currently_activated: &BTreeSet<Checksum256>,
        new_activations: &[Checksum256],
    ) -> Result<(), FeatureError> {
        self.validate_header_activations_inner(now_us, currently_activated, new_activations, false)
    }

    fn validate_header_activations_inner(
        &self,
        now_us: i64,
        currently_activated: &BTreeSet<Checksum256>,
        new_activations: &[Checksum256],
        include_self_activated: bool,
    ) -> Result<(), FeatureError> {
        for (idx, digest) in new_activations.iter().enumerate() {
            match self.is_recognized(digest, now_us) {
                FeatureRecognitionStatus::Ready => {}
                FeatureRecognitionStatus::Unrecognized => {
                    return Err(FeatureError::Unrecognized(*digest));
                }
                FeatureRecognitionStatus::Disabled => {
                    return Err(FeatureError::Disabled(*digest));
                }
                FeatureRecognitionStatus::TooEarly => {
                    let earliest_time_us = self.effective_earliest_time_us(digest);
                    return Err(FeatureError::TooEarly {
                        digest: *digest,
                        now_us,
                        earliest_time_us,
                    });
                }
            }

            let is_already_active = |d: &Checksum256| -> bool {
                currently_activated.contains(d)
                    || (include_self_activated && self.is_digest_activated(d))
            };

            if is_already_active(digest) || new_activations[..idx].contains(digest) {
                return Err(FeatureError::DigestAlreadyActivated(*digest));
            }

            let dep_digests = self.dependencies_for_digest(digest);

            for dep in dep_digests {
                // Spring `controller.cpp:3728-3735`: dependency must already be activated OR
                // appear strictly BEFORE `idx` in the same block header's activation vector.
                if !is_already_active(&dep) && !new_activations[..idx].contains(&dep) {
                    return Err(FeatureError::MissingDigestDependency {
                        digest: *digest,
                        dependency: dep,
                    });
                }
            }
        }
        Ok(())
    }

    /// Mirrors `protocol_feature_set::is_recognized(digest, now)` (`protocol_feature_manager.cpp:508-522`).
    ///
    /// Recognizes core features and profile-registered features in [`ProtocolFeatureRegistry`]
    /// (respecting `custom_feature_gate` and subjective restrictions) plus legacy dynamic specs;
    /// any other digest is [`FeatureRecognitionStatus::Unrecognized`].
    #[must_use]
    pub fn is_recognized(&self, digest: &Checksum256, now_us: i64) -> FeatureRecognitionStatus {
        let (base_enabled, base_earliest_us) =
            if let Some(entry) = self.registry.get_by_digest(digest) {
                if let Some(gate) = entry.custom_feature_gate()
                    && !self.has_custom_feature(gate)
                {
                    return FeatureRecognitionStatus::Unrecognized;
                }
                (entry.enabled(), entry.earliest_time_us())
            } else if let Some(spec) = self.custom_feature_specs.get(digest) {
                (spec.enabled, spec.earliest_time_us)
            } else {
                return FeatureRecognitionStatus::Unrecognized;
            };

        if !base_enabled || self.disabled_digests.contains(digest) {
            return FeatureRecognitionStatus::Disabled;
        }
        let earliest_us = self
            .earliest_activation_times_us
            .get(digest)
            .copied()
            .unwrap_or(base_earliest_us);
        if earliest_us > now_us {
            return FeatureRecognitionStatus::TooEarly;
        }
        FeatureRecognitionStatus::Ready
    }

    /// Mirrors Spring `controller::preactivate_feature` validation (`controller.cpp:5260-5355`):
    /// - Rejects unrecognized, disabled, or too-early digests.
    /// - Rejects digests already activated in `self` or `activated_in_state`.
    /// - Rejects digests already present in `preactivated_in_state`.
    /// - Rejects digests whose prerequisite dependencies are neither activated nor pre-activated.
    pub fn validate_preactivate(
        &self,
        digest: &Checksum256,
        now_us: i64,
        activated_in_state: &[[u8; 32]],
        preactivated_in_state: &[[u8; 32]],
    ) -> Result<(), FeatureError> {
        match self.is_recognized(digest, now_us) {
            FeatureRecognitionStatus::Ready => {}
            FeatureRecognitionStatus::Unrecognized => {
                return Err(FeatureError::Unrecognized(*digest));
            }
            FeatureRecognitionStatus::Disabled => {
                return Err(FeatureError::Disabled(*digest));
            }
            FeatureRecognitionStatus::TooEarly => {
                let earliest_time_us = self.effective_earliest_time_us(digest);
                return Err(FeatureError::TooEarly {
                    digest: *digest,
                    now_us,
                    earliest_time_us,
                });
            }
        }

        let is_active = |d: &Checksum256| -> bool {
            self.is_digest_activated(d) || activated_in_state.contains(d.as_bytes())
        };

        if is_active(digest) {
            return Err(FeatureError::DigestAlreadyActivated(*digest));
        }

        if preactivated_in_state.contains(digest.as_bytes()) {
            return Err(FeatureError::AlreadyPreactivated(*digest));
        }

        let dep_digests = self.dependencies_for_digest(digest);

        for dep in dep_digests {
            if !is_active(&dep) && !preactivated_in_state.contains(dep.as_bytes()) {
                return Err(FeatureError::MissingDigestDependency {
                    digest: *digest,
                    dependency: dep,
                });
            }
        }

        Ok(())
    }

    /// Returns `true` if Spring `feature` is currently activated.
    #[must_use]
    pub fn is_activated(&self, feature: ProtocolFeature) -> bool {
        self.activated.contains_key(&feature)
    }

    /// Returns the block height at which Spring `feature` was activated, if any.
    #[must_use]
    pub fn activation_block(&self, feature: ProtocolFeature) -> Option<u32> {
        self.activated.get(&feature).copied()
    }

    /// Returns the recorded activation block height for `digest`, if known.
    #[must_use]
    pub fn digest_activation_block(&self, digest: &Checksum256) -> Option<u32> {
        if let Some(&bn) = self.activated_digest_blocks.get(digest) {
            return Some(bn);
        }
        self.registry
            .get_by_digest(digest)
            .and_then(|entry| entry.core_builtin)
            .and_then(|builtin| self.activated.get(&builtin).copied())
    }

    /// Returns `true` if a fork-specific custom feature name is enabled.
    #[must_use]
    pub fn has_custom_feature(&self, name: &str) -> bool {
        self.custom_features.contains(name)
    }

    /// Returns `true` iff Alcor's `MLDSA_VERIFY` protocol feature is both gated on via
    /// `ChainSpec::extensions.custom_features` (`"alcor_mldsa_verify"`) AND activated on-chain.
    #[cfg(test)]
    #[must_use]
    pub fn is_alcor_mldsa_verify_activated(&self) -> bool {
        self.has_custom_feature(ALCOR_MLDSA_VERIFY_CUSTOM_FEATURE)
            && self.is_digest_activated(&alcor_mldsa_verify_feature_digest())
    }

    /// Require both chain-spec registration and an activated digest, including on snapshot restore.
    #[cfg(test)]
    #[must_use]
    pub fn is_modern_crypto_v2_activated(&self) -> bool {
        self.has_custom_feature(MODERN_CRYPTO_V2_CUSTOM_FEATURE)
            && self.is_activated(ProtocolFeature::ModernCryptoV2)
    }

    /// Returns `true` iff `PQ_SIGNATURES` is activated or enabled via `custom_features`.
    #[cfg(test)]
    #[must_use]
    pub fn is_pq_signatures_enabled(&self) -> bool {
        self.is_activated(ProtocolFeature::PqSignatures) || self.has_custom_feature("pq_signatures")
    }

    /// Returns `true` iff `PQ_SAVANNA_FINALITY` is activated or enabled via `custom_features`.
    #[cfg(test)]
    #[must_use]
    pub fn is_pq_savanna_finality_enabled(&self) -> bool {
        self.is_activated(ProtocolFeature::PqSavannaFinality)
            || self.has_custom_feature("pq_savanna_finality")
    }

    /// Validates that a persisted activated protocol-feature `digest` loaded from existing chain
    /// state or snapshot is both registered in this feature set's [`ProtocolFeatureRegistry`] AND
    /// permitted by the active chain spec's `custom_features` gates.
    ///
    /// Returns a clear `registry/spec mismatch` error naming the offending digest hex (and the
    /// disabled custom gate name, when applicable).
    ///
    /// Note that `PQ_SIGNATURES` and `PQ_SAVANNA_FINALITY` are enabled by activation **or** gate
    /// (unlike `MODERN_CRYPTO_V2` and `ALCOR_MLDSA_VERIFY`, which require both), so startup
    /// refusal for the PQ pair enforces consistency with preactivation rather than guarding a rule
    /// difference.
    pub fn verify_persisted_activation_allowed(&self, digest: &Checksum256) -> Result<(), String> {
        let Some(entry) = self.registry.get_by_digest(digest) else {
            return Err(format!(
                "registry/spec mismatch: protocol feature digest '{digest}' is activated in state \
                 but unrecognized by the active protocol-feature registry"
            ));
        };
        if let Some(gate) = entry.custom_feature_gate()
            && !self.has_custom_feature(gate)
        {
            return Err(format!(
                "registry/spec mismatch: protocol feature digest '{digest}' ({}) is activated in \
                 state but its required custom_features gate '{gate}' is disabled in the active \
                 chain spec",
                entry.codename()
            ));
        }
        Ok(())
    }

    /// Validates and records a persisted activated protocol-feature `digest` at
    /// `activation_block_num` during state/snapshot startup load.
    ///
    /// Fails closed with a clear `registry/spec mismatch` error naming the offending digest hex
    /// (and the disabled custom gate name, when applicable).
    pub fn load_persisted_activation(
        &mut self,
        digest: Checksum256,
        activation_block_num: u32,
    ) -> Result<(), String> {
        self.verify_persisted_activation_allowed(&digest)?;
        self.activate_digest_at(digest, activation_block_num)
            .map_err(|e| {
                format!(
                    "registry/spec mismatch: failed loading activated protocol feature digest \
                     '{digest}': {e}"
                )
            })
    }

    /// Records an activated raw 32-byte protocol feature digest (from `block_state` /
    /// `protocol_state_object`).
    ///
    /// Fails closed with [`FeatureError::Unrecognized`] if `digest` is not registered in this
    /// feature set's [`ProtocolFeatureRegistry`].
    pub fn activate_digest(&mut self, digest: Checksum256) -> Result<(), FeatureError> {
        self.cached_rule_flags
            .apply_digest(&self.registry, &digest, &self.custom_features)?;
        self.activated_digests.insert(digest);
        Ok(())
    }

    /// Records an activated protocol feature digest at `block_num`, also marking the matching
    /// builtin feature active.
    ///
    /// Fails closed with [`FeatureError::Unrecognized`] if `digest` is not registered in this
    /// feature set's [`ProtocolFeatureRegistry`].
    pub fn activate_digest_at(
        &mut self,
        digest: Checksum256,
        block_num: u32,
    ) -> Result<(), FeatureError> {
        self.cached_rule_flags
            .apply_digest(&self.registry, &digest, &self.custom_features)?;
        self.activated_digests.insert(digest);
        self.activated_digest_blocks
            .entry(digest)
            .or_insert(block_num);
        if let Some(entry) = self.registry.get_by_digest(&digest)
            && let Some(builtin) = entry.core_builtin
        {
            self.activated.entry(builtin).or_insert(block_num);
        }
        Ok(())
    }

    /// Returns `true` if `digest` is present in the activated protocol feature digest set.
    ///
    /// O(log N) single-set lookup with zero linear scan and zero SHA-256 hashing; every activation
    /// path maintains `activated_digests` in sync with `activated`.
    #[must_use]
    pub fn is_digest_activated(&self, digest: &Checksum256) -> bool {
        self.activated_digests.contains(digest)
    }

    /// Returns all currently activated protocol feature digests in deterministic order without
    /// rehashing builtins.
    #[must_use]
    pub fn activated_digests(&self) -> Vec<Checksum256> {
        debug_assert!(
            self.activated
                .keys()
                .all(|builtin| self.activated_digests.contains(&builtin.default_digest())),
            "FeatureSet invariant violated: activated builtin missing from activated_digests"
        );
        self.activated_digests.iter().copied().collect()
    }

    /// Returns the number of activated builtin protocol features.
    #[must_use]
    pub fn activated_count(&self) -> usize {
        self.activated.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn spring_has_exact_23_builtin_features_with_reserved_14_15() {
        assert_eq!(ProtocolFeature::ALL.len(), 23);
        assert_eq!(ProtocolFeature::from_id(14), None);
        assert_eq!(ProtocolFeature::from_id(15), None);
        assert_eq!(
            ProtocolFeature::from_codename("CONFIGURABLE_WASM_LIMITS2"),
            Some(ProtocolFeature::ConfigurableWasmLimits)
        );
        assert_eq!(
            ProtocolFeature::from_codename("BLS_PRIMITIVES2"),
            Some(ProtocolFeature::BlsPrimitives)
        );
        assert_eq!(
            ProtocolFeature::Savanna.dependencies().len(),
            21,
            "SAVANNA must depend on all 21 prior non-preactivate features"
        );
        for f in ProtocolFeature::ALL {
            assert_eq!(ProtocolFeature::from_id(f.id()), Some(f));
            assert_eq!(ProtocolFeature::from_codename(f.codename()), Some(f));
        }
    }

    #[test]
    fn feature_set_enforces_dependency_order() {
        let mut fs = FeatureSet::empty();
        assert_eq!(
            fs.activate(ProtocolFeature::NoDuplicateDeferredId, 10),
            Err(FeatureError::MissingDependency {
                feature: ProtocolFeature::NoDuplicateDeferredId,
                dependency: ProtocolFeature::ReplaceDeferred,
            })
        );
        assert_eq!(
            fs.activate(ProtocolFeature::Savanna, 10),
            Err(FeatureError::MissingDependency {
                feature: ProtocolFeature::Savanna,
                dependency: ProtocolFeature::OnlyLinkToExistingPermission,
            })
        );

        // Activating all 23 features in ascending ID order succeeds cleanly.
        for (idx, feature) in ProtocolFeature::ALL.into_iter().enumerate() {
            fs.activate(feature, (idx as u32) + 1)
                .expect("ordered activation");
        }
        assert_eq!(fs.activated_count(), 23);
        assert!(fs.is_activated(ProtocolFeature::Savanna));
        assert_eq!(fs.activation_block(ProtocolFeature::Savanna), Some(23));
    }

    #[test]
    fn all_savanna_active_baseline_and_custom_extensions() {
        let mut fs = FeatureSet::all_savanna_active(500_000_000);
        assert_eq!(fs.activated_count(), 23);
        assert!(fs.is_activated(ProtocolFeature::Savanna));

        fs.enable_custom_feature("priority_actions");
        assert!(fs.has_custom_feature("priority_actions"));
        assert!(!fs.has_custom_feature("unknown_ext"));
    }

    #[test]
    fn spring_builtin_default_digests_and_preactivate_validation() {
        // Canonical EOSIO/Spring `PREACTIVATE_FEATURE` digest verified on EOS/Vaulta/Telos/WAX.
        assert_eq!(
            ProtocolFeature::PreactivateFeature
                .default_digest()
                .to_string(),
            "0ec7e080177b2c02b278d5088611686b49d739925a92d9bfcacd7fc6b74053bd"
        );
        // All 23 default digests are distinct and round-trip via `from_default_digest`.
        let mut seen = BTreeSet::new();
        for f in ProtocolFeature::ALL {
            let d = f.default_digest();
            assert!(seen.insert(d), "duplicate digest for {f:?}");
            assert_eq!(ProtocolFeature::from_default_digest(&d), Some(f));
        }

        let mut fs = FeatureSet::empty();
        let unknown = Checksum256::from_bytes([0xaa; 32]);
        assert_eq!(
            fs.validate_preactivate(&unknown, 100, &[], &[]),
            Err(FeatureError::Unrecognized(unknown))
        );

        let dep = ProtocolFeature::ReplaceDeferred.default_digest();
        let child = ProtocolFeature::NoDuplicateDeferredId.default_digest();
        // Missing dependency rejected.
        assert_eq!(
            fs.validate_preactivate(&child, 100, &[], &[]),
            Err(FeatureError::MissingDigestDependency {
                digest: child,
                dependency: dep,
            })
        );
        // Dependency preactivated in state satisfies prerequisite.
        fs.validate_preactivate(&child, 100, &[], &[*dep.as_bytes()])
            .expect("preactivated dependency satisfies prerequisite");
        // Duplicate preactivation rejected.
        assert_eq!(
            fs.validate_preactivate(&dep, 100, &[], &[*dep.as_bytes()]),
            Err(FeatureError::AlreadyPreactivated(dep))
        );
        // Already activated rejected.
        fs.activate(ProtocolFeature::ReplaceDeferred, 1).unwrap();
        assert_eq!(
            fs.validate_preactivate(&dep, 100, &[], &[]),
            Err(FeatureError::DigestAlreadyActivated(dep))
        );
        // Too-early and disabled subjective restrictions enforced.
        fs.set_earliest_activation_time(child, 500);
        assert_eq!(
            fs.validate_preactivate(&child, 100, &[], &[]),
            Err(FeatureError::TooEarly {
                digest: child,
                now_us: 100,
                earliest_time_us: 500,
            })
        );
        fs.validate_preactivate(&child, 500, &[], &[])
            .expect("ready at earliest_time_us");
        fs.disable_feature(child);
        assert_eq!(
            fs.validate_preactivate(&child, 500, &[], &[]),
            Err(FeatureError::Disabled(child))
        );
    }

    #[test]
    fn validate_header_activations_enforces_spring_dependency_order() {
        let fs = FeatureSet::empty();
        let dep = ProtocolFeature::ReplaceDeferred.default_digest();
        let child = ProtocolFeature::NoDuplicateDeferredId.default_digest();
        let empty = BTreeSet::new();

        // Out-of-order `[child, dep]` MUST fail (dependency has not appeared earlier in header).
        assert_eq!(
            fs.validate_header_activations(100, &empty, &[child, dep]),
            Err(FeatureError::MissingDigestDependency {
                digest: child,
                dependency: dep,
            })
        );
        // In-order `[dep, child]` MUST succeed.
        fs.validate_header_activations(100, &empty, &[dep, child])
            .expect("in-order header activations succeed");
        // Duplicate digest in same header rejected.
        assert_eq!(
            fs.validate_header_activations(100, &empty, &[dep, dep]),
            Err(FeatureError::DigestAlreadyActivated(dep))
        );
    }

    #[test]
    fn modern_crypto_v2_requires_opt_in_and_protocol_activation() {
        let feature = ProtocolFeature::ModernCryptoV2;
        let digest = feature.default_digest();
        assert_eq!(
            digest.to_string(),
            "612e2fcaefed30d702e8404a052ae2c11c373fecc9ac65384fdfa23f0d67ad8a"
        );
        assert_eq!(ProtocolFeature::from_id(500003), Some(feature));
        assert_eq!(
            ProtocolFeature::from_codename("MODERN_CRYPTO_V2"),
            Some(feature)
        );
        assert!(!ProtocolFeature::ALL.contains(&feature));
        let mut features = FeatureSet::all_savanna_active(1);
        assert_eq!(
            features.validate_preactivate(&digest, 100, &[], &[]),
            Err(FeatureError::Unrecognized(digest))
        );
        let mut restored = features.clone();
        restored.activate_digest_at(digest, 2).unwrap();
        assert!(!restored.is_modern_crypto_v2_activated());
        features.enable_custom_feature(MODERN_CRYPTO_V2_CUSTOM_FEATURE);
        assert!(!features.is_modern_crypto_v2_activated());
        assert!(features.requires_preactivation(&digest));
        features
            .validate_preactivate(&digest, 100, &[], &[])
            .unwrap();
        features.activate_digest_at(digest, 2).unwrap();
        assert!(features.is_modern_crypto_v2_activated());
        features.deactivate(feature);
        assert!(!features.is_modern_crypto_v2_activated());
    }

    #[test]
    fn alcor_mldsa_verify_feature_digest_matches_spring_cpp_and_is_spec_gated() {
        let digest = alcor_mldsa_verify_feature_digest();
        assert_eq!(
            digest.to_string(),
            "322e3f07e8951a5508ced293aa585632bee482a423c26c2ac00cf8d846e896be"
        );

        // Standard Spring chain (no `alcor_mldsa_verify` custom feature) MUST NOT recognize it.
        let standard = FeatureSet::all_savanna_active(1);
        assert!(!standard.is_alcor_mldsa_verify_activated());
        assert_eq!(
            standard.validate_preactivate(&digest, 100, &[], &[]),
            Err(FeatureError::Unrecognized(digest))
        );

        // Alcor chain with `alcor_mldsa_verify` recognizes it, requires preactivation,
        // and only reports activated once the digest is activated.
        let mut alcor = FeatureSet::all_savanna_active(1);
        alcor.enable_custom_feature(ALCOR_MLDSA_VERIFY_CUSTOM_FEATURE);
        assert!(!alcor.is_alcor_mldsa_verify_activated());
        assert!(alcor.requires_preactivation(&digest));
        alcor
            .validate_preactivate(&digest, 100, &[], &[])
            .expect("alcor recognizes MLDSA_VERIFY preactivation");
        alcor.activate_digest_at(digest, 2).unwrap();
        assert!(alcor.is_alcor_mldsa_verify_activated());
    }

    #[test]
    fn rule_flags_survive_feature_set_serde_and_detect_divergence() {
        let mut fs = FeatureSet::all_savanna_active(10);
        fs.enable_custom_feature("em_ed_keys");
        fs.enable_custom_feature(MODERN_CRYPTO_V2_CUSTOM_FEATURE);
        fs.activate_digest_at(ProtocolFeature::ModernCryptoV2.default_digest(), 11)
            .unwrap();
        assert_eq!(fs.rule_flags().verify_matches_feature_set(&fs), Ok(()));
        assert!(fs.rule_flags().is_modern_crypto_v2_activated());
        assert!(fs.rule_flags().em_ed_keys_enabled());

        let json = serde_json::to_string(&fs).expect("serialize FeatureSet");
        let mut de = serde_json::Deserializer::from_str(&json);
        let roundtrip = FeatureSet::deserialize_with_registry(
            &mut de,
            ProtocolFeatureRegistry::spring_shared(),
        )
        .expect("deserialize FeatureSet with explicit Spring registry");
        assert_eq!(roundtrip, fs);
        assert_eq!(roundtrip.rule_flags(), fs.rule_flags());
        assert_eq!(
            roundtrip
                .rule_flags()
                .verify_matches_feature_set(&roundtrip),
            Ok(())
        );

        // Negative check: stale RuleFlags must be detected by `verify_matches_feature_set`.
        let stale = RuleFlags::default();
        assert!(
            stale.verify_matches_feature_set(&roundtrip).is_err(),
            "stale RuleFlags must fail shadow parity check"
        );
    }

    #[test]
    fn apply_digest_and_compute_fail_closed_on_unknown_digest() {
        let unknown = Checksum256::from_bytes([0xde; 32]);
        let registry = ProtocolFeatureRegistry::spring_shared();
        let mut fs = FeatureSet::all_savanna_active(1);
        let before_flags = fs.rule_flags();
        let before_digests = fs.activated_digests();

        assert_eq!(
            RuleFlags::compute_for_block(&fs, &[unknown]),
            Err(FeatureError::Unrecognized(unknown))
        );
        assert_eq!(
            RuleFlags::compute_from_digests(&registry, fs.activated_digest_set(), &[unknown]),
            Err(FeatureError::Unrecognized(unknown))
        );
        assert_eq!(
            RuleFlags::compute_from_digests(&registry, &[unknown], &[]),
            Err(FeatureError::Unrecognized(unknown))
        );
        assert_eq!(
            fs.activate_digest(unknown),
            Err(FeatureError::Unrecognized(unknown))
        );
        assert_eq!(
            fs.activate_digest_at(unknown, 99),
            Err(FeatureError::Unrecognized(unknown))
        );
        // Failed activation must leave state and flags untouched.
        assert_eq!(fs.rule_flags(), before_flags);
        assert_eq!(fs.activated_digests(), before_digests);
        assert!(!fs.rule_flags().is_digest_active(&unknown, &registry));
        assert!(!fs.is_digest_activated(&unknown));
    }

    #[test]
    fn deserialize_with_registry_binds_profile_registry_and_rejects_unrecognized_digests() {
        let custom_digest = Checksum256::from_bytes([0x42; 32]);
        let mut builder = ProtocolFeatureRegistry::builder();
        let token = builder
            .register(ProtocolFeatureRegistration::new(
                custom_digest,
                "PROFILE_SAMPLE_FEATURE",
            ))
            .expect("register profile feature");
        let profile_registry = Arc::new(builder.build().expect("build profile registry"));

        let mut fs = FeatureSet::from_registry(Arc::clone(&profile_registry));
        fs.activate_digest_at(custom_digest, 5).unwrap();
        assert!(fs.rule_flags().is_token_active(token));
        assert!(
            fs.rule_flags()
                .is_digest_active(&custom_digest, &profile_registry)
        );

        let json = serde_json::to_string(&fs).expect("serialize profile FeatureSet");

        // Deserializing against the matching profile registry succeeds and preserves profile flags.
        let mut de_ok = serde_json::Deserializer::from_str(&json);
        let restored =
            FeatureSet::deserialize_with_registry(&mut de_ok, Arc::clone(&profile_registry))
                .expect("deserialize with matching profile registry");
        assert_eq!(restored, fs);
        assert!(restored.rule_flags().is_token_active(token));
        assert_eq!(
            restored.rule_flags().verify_matches_feature_set(&restored),
            Ok(())
        );

        // Deserializing the same payload against the Spring registry fails closed rather than
        // silently dropping the profile digest.
        let mut de_spring = serde_json::Deserializer::from_str(&json);
        let err = FeatureSet::deserialize_with_registry(
            &mut de_spring,
            ProtocolFeatureRegistry::spring_shared(),
        )
        .expect_err("Spring registry must reject unrecognized profile digest");
        assert!(
            err.to_string().contains("unrecognized"),
            "expected unrecognized digest error, got: {err}"
        );
    }

    #[test]
    fn is_digest_active_reads_activation_alone_while_rule_accessors_enforce_custom_gate() {
        let profile_gated_digest = Checksum256::from_bytes([0x77; 32]);
        let mut builder = ProtocolFeatureRegistry::builder();
        let mut reg =
            ProtocolFeatureRegistration::new(profile_gated_digest, "PROFILE_GATED_FEATURE");
        reg.custom_feature_gate = Some("profile_gate_flag".to_owned());
        let profile_token = builder
            .register(reg)
            .expect("register gated profile feature");
        let registry = Arc::new(builder.build().expect("build registry"));

        let v2_digest = ProtocolFeature::ModernCryptoV2.default_digest();
        let mldsa_digest = alcor_mldsa_verify_feature_digest();

        // Gates are OFF in `fs`, yet all three gated digests are marked activated.
        let mut fs = FeatureSet::from_registry(Arc::clone(&registry));
        fs.activate_digest_at(v2_digest, 2).unwrap();
        fs.activate_digest_at(mldsa_digest, 2).unwrap();
        fs.activate_digest_at(profile_gated_digest, 2).unwrap();

        let flags = fs.rule_flags();
        assert_eq!(flags.verify_matches_feature_set(&fs), Ok(()));

        // Digest lookup (`is_feature_activated` / `is_feature_digest_activated`) answers strictly
        // from the ACTIVATED bit — never ANDed with local custom_features gates.
        assert!(flags.is_digest_active(&v2_digest, &registry));
        assert!(flags.is_digest_active(&mldsa_digest, &registry));
        assert!(flags.is_digest_active(&profile_gated_digest, &registry));

        // Rule accessors and `is_token_active` KEEP requiring both activation and custom gate.
        assert!(!flags.is_modern_crypto_v2_activated());
        assert!(!flags.is_alcor_mldsa_verify_activated());
        assert!(!flags.is_token_active(profile_token));

        // Startup loader (`load_persisted_activation`) fails closed on BOTH gate-disabled digests
        // and unrecognized digests, naming the hex digest and missing gate explicitly.
        let mut startup_fs = FeatureSet::from_registry(Arc::clone(&registry));
        let err_v2 = startup_fs
            .load_persisted_activation(v2_digest, 2)
            .expect_err("must refuse ModernCryptoV2 when gate is off");
        assert!(err_v2.contains("registry/spec mismatch"), "{err_v2}");
        assert!(err_v2.contains(&v2_digest.to_string()), "{err_v2}");
        assert!(err_v2.contains(MODERN_CRYPTO_V2_CUSTOM_FEATURE), "{err_v2}");

        let err_mldsa = startup_fs
            .load_persisted_activation(mldsa_digest, 2)
            .expect_err("must refuse ALCOR_MLDSA_VERIFY when gate is off");
        assert!(err_mldsa.contains("registry/spec mismatch"), "{err_mldsa}");
        assert!(err_mldsa.contains(&mldsa_digest.to_string()), "{err_mldsa}");
        assert!(
            err_mldsa.contains(ALCOR_MLDSA_VERIFY_CUSTOM_FEATURE),
            "{err_mldsa}"
        );

        let err_profile = startup_fs
            .load_persisted_activation(profile_gated_digest, 2)
            .expect_err("must refuse profile gated digest when gate is off");
        assert!(
            err_profile.contains("registry/spec mismatch"),
            "{err_profile}"
        );
        assert!(
            err_profile.contains(&profile_gated_digest.to_string()),
            "{err_profile}"
        );
        assert!(err_profile.contains("profile_gate_flag"), "{err_profile}");

        let unknown = Checksum256::from_bytes([0xfa; 32]);
        let err_unknown = startup_fs
            .load_persisted_activation(unknown, 2)
            .expect_err("must refuse unrecognized digest");
        assert!(
            err_unknown.contains("registry/spec mismatch"),
            "{err_unknown}"
        );
        assert!(err_unknown.contains(&unknown.to_string()), "{err_unknown}");
    }

    #[test]
    fn by_digest_lookup_is_exact_and_deterministic_without_random_state() {
        use std::hash::BuildHasher;

        let registry = ProtocolFeatureRegistry::spring_shared();
        let active_fs = FeatureSet::all_savanna_active(1);
        let active_flags = active_fs.rule_flags();

        // Every registered Spring builtin feature resolves to its exact entry and active bit.
        for feature in ProtocolFeature::ALL {
            let digest = feature.default_digest();
            let entry = registry
                .get_by_digest(&digest)
                .expect("registered Spring builtin digest must resolve");
            assert_eq!(entry.digest(), digest);
            assert_eq!(entry.core_builtin, Some(feature));
            assert_eq!(entry.codename(), feature.codename());
            assert!(active_flags.is_digest_active(&digest, &registry));

            // Crafted digest sharing the exact first 8 bytes (and differing only in later bytes)
            // MUST miss cleanly.
            let mut same_prefix = *digest.as_bytes();
            same_prefix[8] ^= 0x01;
            let same_prefix_digest = Checksum256::from_bytes(same_prefix);
            assert!(registry.get_by_digest(&same_prefix_digest).is_none());
            assert!(!active_flags.is_digest_active(&same_prefix_digest, &registry));

            // Crafted digest differing only in the final bit (bit 63 of word 3) MUST also miss.
            let mut flipped_tail = *digest.as_bytes();
            flipped_tail[31] ^= 0x80;
            let flipped_tail_digest = Checksum256::from_bytes(flipped_tail);
            assert!(registry.get_by_digest(&flipped_tail_digest).is_none());
            assert!(!active_flags.is_digest_active(&flipped_tail_digest, &registry));
        }

        // Core-owned gated extensions also resolve to their exact entries.
        for feature in ProtocolFeature::PQ_FEATURES
            .into_iter()
            .chain([ProtocolFeature::ModernCryptoV2])
        {
            let digest = feature.default_digest();
            let entry = registry
                .get_by_digest(&digest)
                .expect("core gated extension digest must resolve");
            assert_eq!(entry.core_builtin, Some(feature));
            assert_eq!(entry.codename(), feature.codename());
        }
        let mldsa_digest = alcor_mldsa_verify_feature_digest();
        let mldsa_entry = registry
            .get_by_digest(&mldsa_digest)
            .expect("ALCOR_MLDSA_VERIFY digest must resolve");
        assert_eq!(mldsa_entry.codename(), "ALCOR_MLDSA_VERIFY");

        // Unknown digests (zero, all-ones, benchmark unknown sentinel) return None / false.
        for unknown_bytes in [[0x00; 32], [0xff; 32], [0xa5; 32]] {
            let unknown = Checksum256::from_bytes(unknown_bytes);
            assert!(registry.get_by_digest(&unknown).is_none());
            assert!(!active_flags.is_digest_active(&unknown, &registry));
        }

        // Determinism: two independently built registries produce identical hash values and
        // identical bucket iteration order (impossible under RandomState across distinct maps).
        let reg_a = ProtocolFeatureRegistry::builder()
            .build()
            .expect("build registry A");
        let reg_b = ProtocolFeatureRegistry::builder()
            .build()
            .expect("build registry B");
        let keys_a: Vec<Checksum256> = reg_a.by_digest.keys().copied().collect();
        let keys_b: Vec<Checksum256> = reg_b.by_digest.keys().copied().collect();
        assert_eq!(keys_a, keys_b);

        let build_hasher = BuildHasherDefault::<DeterministicDigestHasher>::new();
        let sav_digest = ProtocolFeature::Savanna.default_digest();
        let h1 = build_hasher.hash_one(sav_digest);
        let h2 = BuildHasherDefault::<DeterministicDigestHasher>::new().hash_one(sav_digest);
        assert_eq!(h1, h2);
        assert_ne!(h1, 0);

        // Changing any of the four 8-byte words changes the hash output.
        for word_idx in 0..4 {
            let mut mutated = *sav_digest.as_bytes();
            mutated[word_idx * 8 + 7] ^= 0x80;
            let h_mut = build_hasher.hash_one(Checksum256::from_bytes(mutated));
            assert_ne!(
                h1, h_mut,
                "flipping top bit of word {word_idx} must change digest hash"
            );
        }

        // Intentional non-cryptographic linearity check: flipping bit 13 of word 0 with bit 0 of
        // word 1 (canceling `w0 ^ w1.rotate_left(13)`) or bit 29 of word 2 with bit 0 of word 3
        // (canceling `w2 ^ w3.rotate_left(29)`) produces the exact same 64-bit hash, yet both
        // crafted digests MUST miss cleanly while the registered digest still resolves accurately.
        let mut collide_w0_w1 = *sav_digest.as_bytes();
        collide_w0_w1[1] ^= 1 << 5; // bit 13 of word 0
        collide_w0_w1[8] ^= 1 << 0; // bit 0 of word 1 (rotates left by 13 -> bit 13)
        let collide_w0_w1 = Checksum256::from_bytes(collide_w0_w1);
        assert_eq!(build_hasher.hash_one(collide_w0_w1), h1);
        assert!(registry.get_by_digest(&collide_w0_w1).is_none());
        assert!(!active_flags.is_digest_active(&collide_w0_w1, &registry));

        let mut collide_w2_w3 = *sav_digest.as_bytes();
        collide_w2_w3[19] ^= 1 << 5; // bit 29 of word 2
        collide_w2_w3[24] ^= 1 << 0; // bit 0 of word 3 (rotates left by 29 -> bit 29)
        let collide_w2_w3 = Checksum256::from_bytes(collide_w2_w3);
        assert_eq!(build_hasher.hash_one(collide_w2_w3), h1);
        assert!(registry.get_by_digest(&collide_w2_w3).is_none());
        assert!(!active_flags.is_digest_active(&collide_w2_w3, &registry));

        assert_eq!(
            registry.get_by_digest(&sav_digest).map(|e| e.core_builtin),
            Some(Some(ProtocolFeature::Savanna))
        );
        assert!(active_flags.is_digest_active(&sav_digest, &registry));
    }
}
