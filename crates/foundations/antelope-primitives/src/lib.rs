//! Core Antelope consensus primitive types, parameterized chain specifications,
//! Savanna block/policy wire types, and `fc::raw` binary serialization traits.
//!
//! All timing and chain-identity parameters are data-driven via [`ChainSpec`]
//! and [`TimingSpec`] rather than compiled-in constants, allowing the same
//! binaries to serve 500ms Savanna chains (Vaulta, Telos, Jungle4) and
//! custom-interval forks (such as Alcor's 200ms / 30-block-round spec).

pub mod bitset;
pub mod block;
pub mod bls_wire;
pub mod checksum;
pub mod codec;
pub mod identity;
pub mod name;
pub mod spec;
pub mod time;
pub mod transaction;

pub use bitset::DynamicBitset;
pub use block::{
    AdditionalBlockSignaturesExtension, BlockExtension, BlockHeader, BlockSigningAuthority,
    BlockSigningAuthorityV0, Extension, FinalityExtension, FinalizerAuthority, FinalizerPolicy,
    FinalizerPolicyDiff, HeaderExtension, KeyWeight, LegacyProducerKey, LegacyProducerSchedule,
    MAX_PQ_QC_BYTES, MAX_PQ_QC_SIGNATURES, MAX_WIRE_LMS_HSS_PUBLIC_KEY_LEN,
    MAX_WIRE_LMS_SIGNATURE_LEN, OrderedDiff, PqQc, PqQcPolicySig, PqQcSignatureEntry,
    PqQcVoteSignature, PqQuorumCertificateExtension, ProducerAuthority, ProducerAuthoritySchedule,
    ProducerScheduleChangeExtension, ProposerPolicy, ProposerPolicyDiff, ProtocolFeatureActivation,
    Qc, QcClaim, QcSig, QuorumCertificateExtension, SignedBlockHeader,
    WIRE_FNDSA512_PUBLIC_KEY_LEN, WIRE_FNDSA512_SIGNATURE_LEN, WIRE_FNDSA1024_PUBLIC_KEY_LEN,
    WIRE_FNDSA1024_SIGNATURE_LEN, WIRE_LMS_PUBLIC_KEY_LEN, WIRE_MLDSA65_PUBLIC_KEY_LEN,
    WIRE_MLDSA65_SIGNATURE_LEN, WIRE_MLDSA87_PUBLIC_KEY_LEN, WIRE_MLDSA87_SIGNATURE_LEN,
    WIRE_PQ_KEY_HINT_LEN, WireBlsPublicKey, WireBlsSignature, WireFinalizerPublicKey,
    WirePublicKey, WireSignature, WireWebAuthnPublicKey, WireWebAuthnSignature,
};
pub use checksum::{Checksum256, ChecksumError};
pub use codec::{
    CodecError, FcBytes, FcDecode, FcEncode, FcRawString, FcReader, FcSha256Writer, FcWriter,
    MAX_BLOCK_EXTENSIONS, MAX_HEADER_EXTENSIONS, MAX_NUM_ARRAY_ELEMENTS, MAX_SIZE_OF_BYTE_ARRAYS,
    MAX_TRANSACTION_EXTENSIONS, VarInt32, VarUint32, varuint32_encoded_len,
};
pub use identity::{
    MAX_PERSISTED_IDENTITY_ENCODED_BYTES, MAX_PERSISTED_IDENTITY_STRING_LEN,
    PERSISTED_IDENTITY_FORMAT_VERSION, PERSISTED_IDENTITY_MAGIC, PROFILE_INTERFACE_VERSION,
    PersistedIdentity, PersistedIdentityError, SPRING_MODULE_NAME, SPRING_MODULE_VERSION,
    SPRING_PROFILE_ID, SPRING_STORAGE_SCHEMA_VERSION,
};
pub use name::{Name, NameError};
pub use spec::{
    BlsCountSizeCheck, ChainSpec, ForkExtensions, IdentitySpec, MAX_PROFILE_ID_LEN, NetworkSpec,
    ProfileIdError, ProtocolProfile, SpecError, validate_profile_id,
};
pub use time::{BlockSlot, TimeError, TimingSpec};
pub use transaction::{
    Action, ActionReceipt, ActionReceiptExtension, CompressionType, FINALITY_LEAF_VERSION_MAJOR,
    FINALITY_LEAF_VERSION_MINOR, FIXED_NET_OVERHEAD_OF_PACKED_TRX, FinalityLeafNode,
    IncrementalMerkleTree, MAX_DECOMPRESSED_TRX_BYTES, MAX_RECEIPT_EXTENSION_BYTES,
    PackedTransaction, PermissionLevel, RECEIPT_EXTENSION_FIELD_DOMAIN,
    RECEIPT_EXTENSION_LEGACY_DOMAIN, RECEIPT_EXTENSION_SAVANNA_DOMAIN, SavannaValidState,
    SignedBlock, SignedTransaction, Transaction, TransactionHeader, TransactionReceipt,
    TransactionReceiptHeader, TransactionReceiptTrx, TransactionStatus, savanna_merkle_root,
};
