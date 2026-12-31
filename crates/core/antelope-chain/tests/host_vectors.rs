//! Runner for the shared host-function test vectors in `tests/fixtures/host-vectors/`.
//!
//! Each file there describes one host function: its import, its activation rule, and a list of
//! calls (arguments plus linear memory) with the single outcome every implementation must
//! produce. The format is specified by `host-vectors.schema.json` and the `README.md` beside it.
//!
//! This runner follows the README's rules for runners:
//!
//! 1. A file with an unknown `schema_version` is rejected.
//! 2. Every case runs on every execution tier (`Wasmi`, `Winch`, `Cranelift`). The
//!    Cranelift tier compiles out of process and falls back to Winch, silently, when its
//!    compiler binary is missing or fails. A run that fell back is reported as a failure:
//!    build the compiler first with
//!    `cargo build -p antelope-wasm-wasmtime --bin antelope-cranelift-compiler`.
//! 3. Every case runs as a real contract call. A WebAssembly module is generated per case; it
//!    holds nothing but that case's memory and its one call to the host function.
//! 4. An unknown field, or an unresolved `blob` or `source` name, fails the load.
//! 5. The files are vendored, and their SHA-256 is pinned below.
//! 6. A case tagged with `chain_settings` (schema v3) runs only on a chain whose spec has that
//!    setting. A file with such a case is run once per value of the setting, and its untagged
//!    cases run under every value.
//!
//! Draft 2 also supports single-pointer fixed spans and void imports. The generated
//! contract checks output bytes and neighboring guards before leaving linear memory.
//!
//! Trap kinds: this implementation reports an out-of-bounds span and a module without memory
//! through the same pointer check, and an overlap through a separate one, so the kinds
//! `access_violation` and `aliasing` are told apart. Any other abort maps to `other`.

use std::collections::{BTreeMap, BTreeSet};
use std::str::FromStr;

use antelope_chain::trx::{
    NetBillingConfig, bytes_to_net_usage_words, calculate_initial_net_usage,
};
use antelope_chain::{
    ACCOUNT_FLAG_PRIVILEGED, Authority, ChainPermissionRow, EOSIO_ACCOUNT, ExecutionTier,
    MODERN_CRYPTO_V2_CUSTOM_FEATURE, ProduceBlockRequest, ProtocolFeature, SavannaChainController,
    alcor_mldsa_verify_feature_digest, put_chain_permission, well_known_name,
};
use antelope_crypto::{
    CanonicalCheckMode, LocalKeyStore, PrivateKey, bls_public_key_from_secret,
    bls_secret_key_from_seed, recover_k1, sha256, sign_k1_compact,
};
use antelope_finality::{
    FinalityCore, FinalizerAuthority, FinalizerPolicy, NextHeaderBuildInput, SavannaBootstrapState,
};
use antelope_primitives::codec::{FcEncode, FcWriter};
use antelope_primitives::{
    Action, BlockHeader, BlockSigningAuthority, BlockSigningAuthorityV0, BlockSlot,
    BlsCountSizeCheck, ChainSpec, Checksum256, CompressionType, FinalityExtension,
    FinalityLeafNode, HeaderExtension, IncrementalMerkleTree, KeyWeight, Name, PackedTransaction,
    PermissionLevel, ProducerAuthority, ProducerAuthoritySchedule, ProposerPolicy, QcClaim,
    SignedBlock, SignedBlockHeader, Transaction, TransactionHeader, TransactionReceipt,
    TransactionReceiptHeader, TransactionReceiptTrx, TransactionStatus, VarUint32,
    WireBlsPublicKey, WirePublicKey, WireSignature,
};
use antelope_state::types::{
    AccountMetadataRow, AccountRow, ActivatedProtocolFeature, BlockSummaryRow, ChainConfig,
    DynamicGlobalPropertyRow, ElasticLimitParameters, GlobalPropertyRow, ProtocolStateRow, Ratio,
    ResourceLimitsConfigRow, ResourceLimitsRow, ResourceLimitsStateRow, ResourceUsageRow,
    UsageAccumulator, WasmConfig as StateWasmConfig,
};
use antelope_state::{ChainState, MemBackend, ReversibleLimits, SINGLETON_KEY, StorageSlot};
use antelope_wasm_frontend::{
    FEAT_ALL, FEAT_BLS_PRIMITIVES, FEAT_CRYPTO_PRIMITIVES, FEAT_GENESIS,
    MODERN_CRYPTO_V2_HOST_SIGNATURES, lookup_host_signature, whitelisted_intrinsics_for_mask,
};
use serde::Deserialize;

const PROPER_SVNN_SCHEDULE_VERSION: u32 = 1u32 << 31;
const ALCOR_TOML: &str = include_str!("../../../../specs/alcor-testnet.toml");
const PQ_DEVNET_TOML: &str = include_str!("../../../../specs/pq-devnet.toml");

// ---------------------------------------------------------------------------------------------
// Vendored vector files
// ---------------------------------------------------------------------------------------------

/// A vendored vector file and the SHA-256 of its text with LF line endings.
///
/// The hash is taken over LF text so that a checkout with CRLF conversion pins the same value.
/// Changing a file means changing its hash here in the same commit.
struct Vendored {
    name: &'static str,
    text: &'static str,
    sha256_lf: &'static str,
}

const MLDSA_VERIFY: Vendored = Vendored {
    name: "mldsa_verify.json",
    text: include_str!("fixtures/host-vectors/mldsa_verify.json"),
    sha256_lf: "a0923aebcd584a1d7a712967250ed61c61f884162dd9ed74914ee9acd7988beb",
};

/// Written by `tools/host-vectors/gen_ed25519.mjs`; regenerating it must give the same bytes.
const ED25519_VERIFY: Vendored = Vendored {
    name: "ed25519_verify.json",
    text: include_str!("fixtures/host-vectors/ed25519_verify.json"),
    sha256_lf: "4cdd6d9b4f7e285ba705389eacda0f223a2258be9009cd53ff20d773f40e9400",
};

/// Draft FIPS 206 FN-DSA-512 & FN-DSA-1024 vectors (`fn-dsa 0.4.0`, zero secrets stored).
const FNDSA_VERIFY: Vendored = Vendored {
    name: "fndsa_verify.json",
    text: include_str!("fixtures/host-vectors/fndsa_verify.json"),
    sha256_lf: "4f3f9167c18c28bdf26be46dc453fc028488cd4701298dcaaabf66212bac381b",
};

/// Written by `tools/host-vectors/gen_lms.mjs`; regenerating it must give the same bytes.
const LMS_VERIFY: Vendored = Vendored {
    name: "lms_verify.json",
    text: include_str!("fixtures/host-vectors/lms_verify.json"),
    sha256_lf: "0964060a59c3b76609311e1bbfee55bd571c4918ff073c027f022c3c733a3fbe",
};

/// Written by `tools/host-vectors/gen_bip340.mjs`; regenerating it must give the same bytes.
const BIP340_VERIFY: Vendored = Vendored {
    name: "bip340_verify.json",
    text: include_str!("fixtures/host-vectors/bip340_verify.json"),
    sha256_lf: "fc85156e7f4d5d5460bac852d2886ab1001d758d35335217cc0ce693a6da2385",
};

/// Written by `tools/host-vectors/gen_ed25519_batch.mjs`; regenerating it must give the same bytes.
const ED25519_VERIFY_BATCH: Vendored = Vendored {
    name: "ed25519_verify_batch.json",
    text: include_str!("fixtures/host-vectors/ed25519_verify_batch.json"),
    sha256_lf: "b8138fa72f3cbef86a2eb8e1d1c1624fe8dcc6c5c8ad601705f9d5c3f0b63f8e",
};

/// The ModernCryptoV2 point functions, each with its case count. Written by
/// `tools/host-vectors/gen_curve_ops.mjs`; regenerating them must give the same bytes.
const CURVE_OPS: [(Vendored, usize); 4] = [
    (
        Vendored {
            name: "ed25519_point_add.json",
            text: include_str!("fixtures/host-vectors/ed25519_point_add.json"),
            sha256_lf: "5d4980f8759e86fc11f9c1e64a9cbe4dd8dc4abd795e90669a9abc9872152c23",
        },
        36,
    ),
    (
        Vendored {
            name: "ed25519_weighted_sum.json",
            text: include_str!("fixtures/host-vectors/ed25519_weighted_sum.json"),
            sha256_lf: "f4242224483cfc93f578fb04debcc6e4a1a1d5c5ad9b8e0fa744b73fe0d64267",
        },
        42,
    ),
    (
        Vendored {
            name: "secp256k1_point_add.json",
            text: include_str!("fixtures/host-vectors/secp256k1_point_add.json"),
            sha256_lf: "7aae1a1dc9adef84d4da1aaeea3987d5f53ed8837cac2cb991a7e51649088bc3",
        },
        35,
    ),
    (
        Vendored {
            name: "secp256k1_weighted_sum.json",
            text: include_str!("fixtures/host-vectors/secp256k1_weighted_sum.json"),
            sha256_lf: "6e739e29b4b30a06b98c967db4a916206efd65d28a95ef926177a6c2bf7722e1",
        },
        37,
    ),
];

// Same genesis imports as the legacy files, but the key variant requires WEBAUTHN_KEY.
const RECOVER_KEY_WEBAUTHN: (Vendored, usize) = (
    Vendored {
        name: "recover_key_webauthn.json",
        text: include_str!("fixtures/host-vectors/recover_key_webauthn.json"),
        sha256_lf: "efa0102c15faa443e7c3ed9882ce16a4757b340deb83f18676138a1ec544bf35",
    },
    25,
);
const ASSERT_RECOVER_KEY_WEBAUTHN: (Vendored, usize) = (
    Vendored {
        name: "assert_recover_key_webauthn.json",
        text: include_str!("fixtures/host-vectors/assert_recover_key_webauthn.json"),
        sha256_lf: "8d5ce59f88005c4e361828891e604b3a738ed539ff14fb6fd45b71587411065c",
    },
    25,
);

// Keep the fixture path, pinned digest, and case count together. Compile one test
// per import so failures in one intrinsic don't mask the remaining functions.
macro_rules! core_vectors {
    ($($name:ident, $count:literal, $sha:literal;)+) => {
        $(
            mod $name {
                use super::*;
                pub(super) const FILE: Vendored = Vendored {
                    name: concat!(stringify!($name), ".json"),
                    text: include_str!(concat!("fixtures/host-vectors/", stringify!($name), ".json")),
                    sha256_lf: $sha,
                };
                #[test]
                fn vectors_hold_on_every_tier() {
                    let file = assert_vectors_hold_on_every_tier(&FILE, $count);
                    assert_eq!(file.function, stringify!($name));
                    if let Activation::ProtocolFeature { .. } = file.activation {
                        let wasm = build_case_wasm(&file, &file.cases[0]);
                        for tier in TIERS {
                            let mut inactive = TierChain::new(tier, VectorChainSpec::Alcor, ActiveFeatures::None);
                            let refusal = inactive.deploy(&wasm).expect_err("feature is inactive");
                            assert!(refusal.contains(&file.function), "{tier:?}: {refusal}");
                        }
                    }
                }
            }
        )+
        const CORE_IMPORTS: &[&str] = &[$(stringify!($name)),+];
        const CORE_CRYPTO: &[&Vendored] = &[$(&$name::FILE),+];
    };
}

core_vectors! {
    sha1, 17, "1d60ee7ebdbdeac9c9adc601d83cc79ab5f020050f6903847e60b7f48c3ec28b";
    sha256, 17, "4598251733b3bda501227deab42e82431a514b0c71dcc6bcbb613db6f77de546";
    sha512, 17, "7a7cb5509fcba7b172b76c6342cb37f363fcb4ce478c7c95a0c10108b4dd68c0";
    ripemd160, 17, "ee471b9240d62f6ce81e4fd0b093e5644fdc91e5ac5013e5df3f7e1acc60d3e1";
    assert_sha1, 19, "0f5a4ef1143a18287c9ce0655207dfaff5e124c316e47c64c3624f0559383596";
    assert_sha256, 19, "38dc6a16568c9f10cc2542c303f9b408cc2788af7fbdc6922aea44a7460bf494";
    assert_sha512, 19, "bbc9dfcc02bf543abc32361b3e419c76b806649dfad8fb1eb3e12ce18cce5856";
    assert_ripemd160, 19, "c44f3d9c3807454219e333c1cebaa4e31257c9d6bf4f210f73f00b022463476c";
    sha3, 20, "626b037b9a62d40b67b050b19ed8a7ea8e5ed5882ed2af8cccbbd1d08ce75898";
    blake2_f, 18, "bdd4f4a88a0c8c4962699ec977f3a679b05a41aa486d7a2d235cc29704cf6b52";
    mod_exp, 21, "52cad4f0bade3217c89e79d3c0634ab0969b59e40875d8067afce28f1946322a";
    recover_key, 36, "88a0b605d7812363ad7ad59ddba4789417dd52fe2c03bd8a8b9042e4f6943a7b";
    assert_recover_key, 42, "b65bf3cdd14d044114bc98bd120b3a41c36065016d7c046fb914151f146eebed";
    k1_recover, 25, "b6ba14596f050de75771202fac2f5e07efe0763e9fa778abc2722690924f9925";
    alt_bn128_add, 30, "86da91506c203b7442dfd328283e74c12aded9111cb52a1432ef085abdf58882";
    alt_bn128_mul, 33, "5b4f6368062995c8728d97086ce87e9df8cefe23a450dcc8fd931c38a13a5a19";
    alt_bn128_pair, 31, "866e683ee1f3e57abd0904fc2d859739a9416db046316e0350d723f9ce2a4206";
    bls_g1_add, 24, "ea2d72e9d6065dcbbd6d37aa1b4a480839bfd48eff14ab55bbc8ae383985d8ff";
    bls_g2_add, 23, "63de2d563c90c96139885fb8294bdfd32d5e12a09202135708b233e3fc6bdabf";
    bls_g1_weighted_sum, 39, "f71b1ebda05680ca62f2d7ad7975157c45bf7518a309e7d0105071cc6d8106d3";
    bls_g2_weighted_sum, 38, "7709e7549142675e291bd548bfbb8de75953689bd38ad2f6aff0139a4d039e33";
    bls_pairing, 35, "cc8bd819c8bacd800dc91c3cd57607a77e1f2ba1108f259f185cd57c02f27284";
    bls_g1_map, 17, "226d84742484e6210ce29e8b790b330ea94c5d68309af27b9585ec5adb940a79";
    bls_g2_map, 18, "9238987934c78e5cfa5480b25714887c86771889e7117ee1ff02e373a1c46698";
    bls_fp_mod, 19, "3717213e3afdfc9b97857a25bf43fa44fb6a2fcf015c5cd2958c51c1eba3d24f";
    bls_fp_mul, 23, "82278e0bf646ef6c0ca8e8486c6c81462f8bcc7ecf92ace3a32d7b36f97bb4a1";
    bls_fp_exp, 24, "a51e1714c8ea963a91c5dcfe0adf72d8eb80ab375b3bb502868318f86c69f123";
}

/// The account every generated case contract is deployed to.
const CASE_ACCOUNT: &str = "hostvec";

/// Bytes in one WebAssembly page.
const PAGE_BYTES: u64 = 65_536;

// ---------------------------------------------------------------------------------------------
// Chain and WebAssembly helpers (the same test chain the other suites in this crate build)
// ---------------------------------------------------------------------------------------------

const WASM_HEADER: [u8; 8] = [0x00, 0x61, 0x73, 0x6D, 0x01, 0x00, 0x00, 0x00];
const TY_I32: u8 = 0x7F;
const TY_I64: u8 = 0x7E;

fn n(s: &str) -> Name {
    Name::from_str(s).expect("valid antelope name")
}

fn push_leb_u32(out: &mut Vec<u8>, mut val: u32) {
    loop {
        let mut b = (val & 0x7F) as u8;
        val >>= 7;
        if val != 0 {
            b |= 0x80;
        }
        out.push(b);
        if val == 0 {
            break;
        }
    }
}

fn push_leb_i32(out: &mut Vec<u8>, mut val: i32) {
    loop {
        let b = (val & 0x7F) as u8;
        val >>= 7;
        let done = (val == 0 && (b & 0x40) == 0) || (val == -1 && (b & 0x40) != 0);
        out.push(if done { b } else { b | 0x80 });
        if done {
            break;
        }
    }
}

fn push_leb_i64(out: &mut Vec<u8>, mut val: i64) {
    loop {
        let b = (val & 0x7F) as u8;
        val >>= 7;
        let done = (val == 0 && (b & 0x40) == 0) || (val == -1 && (b & 0x40) != 0);
        out.push(if done { b } else { b | 0x80 });
        if done {
            break;
        }
    }
}

fn push_str(out: &mut Vec<u8>, s: &str) {
    push_leb_u32(out, s.len() as u32);
    out.extend_from_slice(s.as_bytes());
}

fn push_section(wasm: &mut Vec<u8>, id: u8, body: &[u8]) {
    wasm.push(id);
    push_leb_u32(wasm, body.len() as u32);
    wasm.extend_from_slice(body);
}

fn push_func_type(out: &mut Vec<u8>, params: &[u8], results: &[u8]) {
    out.push(0x60);
    push_leb_u32(out, params.len() as u32);
    out.extend_from_slice(params);
    push_leb_u32(out, results.len() as u32);
    out.extend_from_slice(results);
}

fn push_import_func(out: &mut Vec<u8>, module: &str, name: &str, ty_idx: u32) {
    push_str(out, module);
    push_str(out, name);
    out.push(0x00);
    push_leb_u32(out, ty_idx);
}

fn deterministic_k1(tag: u8) -> ([u8; 32], WirePublicKey) {
    let mut sk = sha256(&[b"ALCOR_PARITY_K1".as_slice(), &[tag]].concat()).0;
    sk[0] &= 0x3F;
    sk[31] |= 1;
    let probe = Checksum256([0x33u8; 32]);
    let sig = sign_k1_compact(&sk, &probe).expect("sign probe");
    let pk = recover_k1(&probe, &sig, CanonicalCheckMode::EnforceCanonical).expect("recover");
    (sk, WirePublicKey::K1(pk))
}

fn sorted_authority(threshold: u32, mut keys: Vec<KeyWeight>) -> Authority {
    keys.sort_by(|a, b| a.key.cmp(&b.key));
    Authority {
        threshold,
        keys,
        accounts: Vec::new(),
        waits: Vec::new(),
    }
}

// Use the test chain's full transaction budget for conformance, not a shorter
// admission cutoff. Debug builds can take over 200 ms for a four-pair BLS call.
const VECTOR_TX_BUDGET_US: u32 = 2_000_000;

fn default_chain_config() -> ChainConfig {
    ChainConfig {
        max_block_net_usage: 1_048_576,
        target_block_net_usage_pct: 1000,
        max_transaction_net_usage: 524_288,
        base_per_transaction_net_usage: 12,
        net_usage_leeway: 500,
        context_free_discount_net_usage_num: 20,
        context_free_discount_net_usage_den: 100,
        max_block_cpu_usage: 5_000_000,
        target_block_cpu_usage_pct: 1000,
        max_transaction_cpu_usage: VECTOR_TX_BUDGET_US,
        min_transaction_cpu_usage: 100,
        max_transaction_lifetime: 3600,
        deferred_trx_expiration_window: 600,
        max_transaction_delay: 45 * 86_400,
        max_inline_action_size: 524_288,
        max_inline_action_depth: 6,
        max_authority_depth: 6,
        max_action_return_value_size: 256,
    }
}

fn seed_account(state: &mut ChainState<MemBackend>, name: Name, auth: Authority, privileged: bool) {
    state
        .put_account(&AccountRow {
            name: name.as_u64(),
            creation_date: 1000,
            abi: vec![],
        })
        .unwrap();
    state
        .put_account_metadata(&AccountMetadataRow {
            name: name.as_u64(),
            recv_sequence: 0,
            auth_sequence: 0,
            code_sequence: 0,
            abi_sequence: 0,
            code_hash: [0u8; 32],
            last_code_update: 0,
            flags: if privileged {
                ACCOUNT_FLAG_PRIVILEGED
            } else {
                0
            },
            vm_type: 0,
            vm_version: 0,
        })
        .unwrap();
    for (perm, parent) in [
        ("owner", 0u64),
        ("active", well_known_name("owner").as_u64()),
    ] {
        put_chain_permission(
            state,
            &ChainPermissionRow {
                owner: name.as_u64(),
                name: well_known_name(perm).as_u64(),
                parent,
                last_updated: 0,
                last_used: 0,
                auth: auth.clone(),
            },
        )
        .unwrap();
        state
            .put_permission_usage(name.as_u64(), well_known_name(perm).as_u64(), 0)
            .unwrap();
    }
    state
        .put_resource_limits(&ResourceLimitsRow {
            owner: name.as_u64(),
            net_weight: -1,
            cpu_weight: -1,
            ram_bytes: -1,
        })
        .unwrap();
    state
        .put_resource_usage(&ResourceUsageRow {
            owner: name.as_u64(),
            net_usage: UsageAccumulator {
                last_ordinal: 0,
                value_ex: 0,
                consumed: 0,
            },
            cpu_usage: UsageAccumulator {
                last_ordinal: 0,
                value_ex: 0,
                consumed: 0,
            },
            ram_usage: 0,
        })
        .unwrap();
}

fn encode_v8_savanna_state_bytes(
    bootstrap: &SavannaBootstrapState,
    genesis_block_num: u32,
) -> Vec<u8> {
    let mut bs = FcWriter::new();
    bs.write_u8(0);
    bs.write_u8(1);
    bootstrap.block_id.fc_encode(&mut bs).unwrap();
    bootstrap.header.fc_encode(&mut bs).unwrap();
    bs.write_u8(1);
    bs.write_varuint32(u32::try_from(bootstrap.activated_protocol_features.len()).unwrap());
    for d in &bootstrap.activated_protocol_features {
        d.fc_encode(&mut bs).unwrap();
    }
    let links = bootstrap.core.links().to_vec();
    bs.write_varuint32(u32::try_from(links.len()).unwrap());
    for l in &links {
        bs.write_raw(&l.source_block_num.to_le_bytes());
        bs.write_raw(&l.target_block_num.to_le_bytes());
        bs.write_u8(u8::from(l.is_strong));
    }
    let refs = bootstrap.core.refs().to_vec();
    bs.write_varuint32(u32::try_from(refs.len()).unwrap());
    for r in &refs {
        r.block_id.fc_encode(&mut bs).unwrap();
        r.timestamp.fc_encode(&mut bs).unwrap();
        r.finality_digest.fc_encode(&mut bs).unwrap();
        bs.write_raw(&r.active_policy_generation.to_le_bytes());
        bs.write_raw(&r.pending_policy_generation.to_le_bytes());
    }
    bootstrap
        .core
        .genesis_timestamp()
        .fc_encode(&mut bs)
        .unwrap();

    bs.write_u8(1);
    bs.write_raw(&bootstrap.active_finalizer_policy.generation.to_le_bytes());
    bs.write_raw(&bootstrap.active_finalizer_policy.threshold.to_le_bytes());
    bs.write_varuint32(u32::try_from(bootstrap.active_finalizer_policy.finalizers.len()).unwrap());
    for f in &bootstrap.active_finalizer_policy.finalizers {
        bs.write_str(&f.description).unwrap();
        bs.write_raw(&f.weight.to_le_bytes());
        WireBlsPublicKey(*f.public_key.as_bytes())
            .fc_encode(&mut bs)
            .unwrap();
    }
    bs.write_u8(1);
    bootstrap.active_proposer_policy.fc_encode(&mut bs).unwrap();
    bs.write_u8(0);
    bs.write_u8(0);
    bs.write_varuint32(0);
    bs.write_u8(0);
    bs.write_u8(0);
    bs.write_raw(&bootstrap.finalizer_policy_generation.to_le_bytes());
    bootstrap
        .last_pending_finalizer_policy_digest
        .fc_encode(&mut bs)
        .unwrap();
    bootstrap
        .last_pending_finalizer_policy_start_timestamp
        .fc_encode(&mut bs)
        .unwrap();

    let mut tree = IncrementalMerkleTree::default();
    let genesis_leaf = FinalityLeafNode::new(
        genesis_block_num,
        bootstrap.header.timestamp,
        BlockSlot::new(0),
        Checksum256::ZERO,
        Checksum256::ZERO,
    );
    tree.append(genesis_leaf.digest().unwrap());
    let root = tree.root();
    bs.write_u8(1);
    tree.fc_encode(&mut bs).unwrap();
    bs.write_varuint32(1);
    root.fc_encode(&mut bs).unwrap();
    bs.into_bytes()
}

/// The protocol features a test chain has active from its first block.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ActiveFeatures {
    /// None, and only the genesis functions whitelisted. A function that works here needs no
    /// protocol feature.
    None,
    /// Keep the genesis import whitelist; enable only the WebAuthn key variant.
    WebauthnOnly,
    /// Every standard feature, without private-fork protocol features.
    Standard,
    /// Every standard feature and the one that activates `mldsa_verify`.
    StandardAndMldsa,
    /// Every standard feature and `MODERN_CRYPTO_V2`.
    StandardAndModernCryptoV2,
}

/// Which chain specification a test chain loads.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum VectorChainSpec {
    /// `specs/alcor-testnet.toml` verbatim.
    Alcor,
    /// `specs/alcor-testnet.toml` with `modern_crypto_v2` registered in `custom_features`.
    AlcorWithModernCryptoV2,
    /// `specs/pq-devnet.toml` verbatim (`fndsa_verify` and `lms_verify` at genesis).
    PqDevnet,
}

impl VectorChainSpec {
    fn load(self) -> ChainSpec {
        match self {
            Self::Alcor => ChainSpec::from_toml_str(ALCOR_TOML).expect("parse alcor-testnet.toml"),
            Self::AlcorWithModernCryptoV2 => {
                let mut spec =
                    ChainSpec::from_toml_str(ALCOR_TOML).expect("parse alcor-testnet.toml");
                spec.extensions
                    .custom_features
                    .push(MODERN_CRYPTO_V2_CUSTOM_FEATURE.to_owned());
                spec
            }
            Self::PqDevnet => {
                ChainSpec::from_toml_str(PQ_DEVNET_TOML).expect("parse pq-devnet.toml")
            }
        }
    }
}

fn build_controller_with_tier(
    spec: ChainSpec,
    tier: ExecutionTier,
    features: ActiveFeatures,
    k1_pk: WirePublicKey,
    accounts: &[(Name, bool)],
) -> SavannaChainController<MemBackend> {
    let genesis_block_num = 100u32;
    let genesis_slot = BlockSlot::new(10_000);
    let chain_id = spec.network.chain_id;

    let prod = ProducerAuthority {
        producer_name: EOSIO_ACCOUNT,
        authority: BlockSigningAuthority::V0(BlockSigningAuthorityV0 {
            threshold: 1,
            keys: vec![KeyWeight {
                key: k1_pk.clone(),
                weight: 1,
            }],
        }),
    };
    let auth = sorted_authority(
        1,
        vec![KeyWeight {
            key: k1_pk,
            weight: 1,
        }],
    );

    let bls_sk = bls_secret_key_from_seed(&sha256(b"ALCOR_PARITY_BLS").0).unwrap();
    let bls_pk = bls_public_key_from_secret(&bls_sk).unwrap();
    let active_finalizer_policy = FinalizerPolicy {
        generation: 1,
        threshold: 1,
        finalizers: vec![FinalizerAuthority {
            description: "fin0".into(),
            weight: 1,
            public_key: bls_pk,
        }],
    };
    let fin_policy_digest = active_finalizer_policy.digest().unwrap();
    let active_proposer_policy = ProposerPolicy {
        proposal_time: genesis_slot,
        proposer_schedule: ProducerAuthoritySchedule {
            version: 1,
            producers: vec![prod],
        },
    };
    let mut prev_99 = [0u8; 32];
    prev_99[0..4].copy_from_slice(&99u32.to_be_bytes());
    let genesis_header = BlockHeader {
        timestamp: genesis_slot,
        producer: EOSIO_ACCOUNT,
        confirmed: 0,
        previous: Checksum256::from_bytes(prev_99),
        transaction_mroot: Checksum256::ZERO,
        action_mroot: Checksum256::ZERO,
        schedule_version: PROPER_SVNN_SCHEDULE_VERSION,
        new_producers: None,
        header_extensions: vec![
            HeaderExtension::Finality(FinalityExtension {
                qc_claim: QcClaim {
                    block_num: genesis_block_num,
                    is_strong_qc: false,
                },
                new_finalizer_policy_diff: None,
                new_proposer_policy_diff: None,
            })
            .to_extension()
            .unwrap(),
        ],
    };
    let genesis_id = genesis_header.block_id().unwrap();
    let core = FinalityCore::create_for_genesis_block(genesis_id, genesis_slot);

    let (mut activated_digests, feature_mask): (Vec<Checksum256>, u32) = match features {
        ActiveFeatures::None => (Vec::new(), FEAT_GENESIS),
        ActiveFeatures::WebauthnOnly => (
            vec![ProtocolFeature::WebauthnKey.default_digest()],
            FEAT_GENESIS,
        ),
        ActiveFeatures::Standard
        | ActiveFeatures::StandardAndMldsa
        | ActiveFeatures::StandardAndModernCryptoV2 => (
            ProtocolFeature::ALL
                .iter()
                .map(|f| f.default_digest())
                .collect(),
            FEAT_ALL,
        ),
    };
    let mut whitelisted: Vec<String> = whitelisted_intrinsics_for_mask(feature_mask)
        .into_iter()
        .map(str::to_owned)
        .collect();
    match features {
        ActiveFeatures::StandardAndMldsa => {
            activated_digests.push(alcor_mldsa_verify_feature_digest());
            whitelisted.push("mldsa_verify".to_owned());
        }
        ActiveFeatures::StandardAndModernCryptoV2 => {
            activated_digests.push(ProtocolFeature::ModernCryptoV2.default_digest());
            whitelisted.extend(
                MODERN_CRYPTO_V2_HOST_SIGNATURES
                    .iter()
                    .map(|sig| sig.name.to_owned()),
            );
        }
        ActiveFeatures::None | ActiveFeatures::WebauthnOnly | ActiveFeatures::Standard => {}
    }
    let activated_set: BTreeSet<Checksum256> = activated_digests.iter().copied().collect();
    // Genesis supports K1/R1. The WebAuthn variant is decoded but not usable until activation.
    let num_supported_key_types =
        2 + u32::from(activated_set.contains(&ProtocolFeature::WebauthnKey.default_digest()));

    let bootstrap = SavannaBootstrapState {
        block_id: genesis_id,
        header: genesis_header,
        activated_protocol_features: activated_set,
        core,
        active_finalizer_policy,
        active_proposer_policy,
        latest_proposed_proposer_policy: None,
        latest_pending_proposer_policy: None,
        proposed_finalizer_policies: vec![],
        pending_finalizer_policy: None,
        latest_qc_claim_block_active_finalizer_policy: None,
        finalizer_policy_generation: 1,
        last_pending_finalizer_policy_digest: fin_policy_digest,
        last_pending_finalizer_policy_start_timestamp: genesis_slot,
    };

    let mut state = ChainState::new_in_memory(ReversibleLimits::default());
    let raw_bs = encode_v8_savanna_state_bytes(&bootstrap, genesis_block_num);
    state
        .put_slot(StorageSlot::BlockState, SINGLETON_KEY.to_vec(), raw_bs)
        .unwrap();
    state
        .put_global_property(&GlobalPropertyRow {
            proposed_schedule_block_num: None,
            proposed_schedule: antelope_state::types::ProducerAuthoritySchedule {
                version: 1,
                producers: vec![],
            },
            configuration: default_chain_config(),
            chain_id: *chain_id.as_bytes(),
            wasm_configuration: StateWasmConfig {
                max_mutable_global_bytes: 1024,
                max_table_elements: 1024,
                max_section_elements: 8192,
                max_linear_memory_init: 262_144,
                max_func_local_bytes: 8192,
                max_nested_structures: 1024,
                max_symbol_bytes: 8192,
                max_module_bytes: 20 * 1024 * 1024,
                max_code_bytes: 20 * 1024 * 1024,
                max_pages: 528,
                max_call_depth: 251,
            },
        })
        .unwrap();
    state
        .put_protocol_state(&ProtocolStateRow {
            activated_protocol_features: activated_digests
                .iter()
                .map(|d| ActivatedProtocolFeature {
                    feature_digest: *d.as_bytes(),
                    activation_block_num: genesis_block_num,
                })
                .collect(),
            preactivated_protocol_features: vec![],
            whitelisted_intrinsics: whitelisted,
            num_supported_key_types,
        })
        .unwrap();
    state
        .put_dynamic_global_property(&DynamicGlobalPropertyRow {
            global_action_sequence: 0,
        })
        .unwrap();
    state
        .put_resource_limits_config(&ResourceLimitsConfigRow {
            cpu_limit_parameters: ElasticLimitParameters {
                target: 200_000,
                max: 5_000_000,
                periods: 60,
                max_multiplier: 1000,
                contract_rate: Ratio {
                    numerator: 99,
                    denominator: 100,
                },
                expand_rate: Ratio {
                    numerator: 1000,
                    denominator: 999,
                },
            },
            net_limit_parameters: ElasticLimitParameters {
                target: 104_857,
                max: 1_048_576,
                periods: 60,
                max_multiplier: 1000,
                contract_rate: Ratio {
                    numerator: 99,
                    denominator: 100,
                },
                expand_rate: Ratio {
                    numerator: 1000,
                    denominator: 999,
                },
            },
            account_cpu_usage_average_window: 86_400_000,
            account_net_usage_average_window: 86_400_000,
        })
        .unwrap();
    state
        .put_resource_limits_state(&ResourceLimitsStateRow {
            average_block_net_usage: UsageAccumulator {
                last_ordinal: 0,
                value_ex: 0,
                consumed: 0,
            },
            average_block_cpu_usage: UsageAccumulator {
                last_ordinal: 0,
                value_ex: 0,
                consumed: 0,
            },
            pending_net_usage: 0,
            pending_cpu_usage: 0,
            total_net_weight: 0,
            total_cpu_weight: 0,
            total_ram_bytes: 0,
            virtual_net_limit: 1_048_576,
            virtual_cpu_limit: 5_000_000,
        })
        .unwrap();
    state
        .put_block_summary(
            (genesis_block_num & 0xFFFF) as u16,
            &BlockSummaryRow {
                block_id: *genesis_id.as_bytes(),
            },
        )
        .unwrap();
    for &(acct, priv_flag) in accounts {
        seed_account(&mut state, acct, auth.clone(), priv_flag);
    }

    let mut ctrl = SavannaChainController::from_chain_state_with_tier(spec, state, tier)
        .expect("open controller");
    ctrl.set_max_transaction_time_us(u64::from(VECTOR_TX_BUDGET_US));
    ctrl
}

fn encode_setcode_action(account: Name, vmtype: u8, vmversion: u8, code: &[u8]) -> Action {
    let mut w = FcWriter::new();
    account.fc_encode(&mut w).unwrap();
    vmtype.fc_encode(&mut w).unwrap();
    vmversion.fc_encode(&mut w).unwrap();
    code.to_vec().fc_encode(&mut w).unwrap();
    Action {
        account: EOSIO_ACCOUNT,
        name: well_known_name("setcode"),
        authorization: vec![PermissionLevel {
            actor: account,
            permission: well_known_name("active"),
        }],
        data: w.into_bytes(),
    }
}

fn make_signed_tx(
    spec: &ChainSpec,
    slot: BlockSlot,
    ref_block_num: u32,
    ref_block_id: Checksum256,
    actions: Vec<Action>,
    k1_sk: &[u8; 32],
) -> (Transaction, PackedTransaction) {
    let exp_sec = ((spec.timing.slot_to_timestamp_ms(slot).unwrap() / 1000) + 600) as u32;
    let ref_prefix = u32::from_le_bytes(ref_block_id.as_bytes()[8..12].try_into().unwrap());
    let trx = Transaction {
        header: TransactionHeader {
            expiration: exp_sec,
            ref_block_num: (ref_block_num & 0xFFFF) as u16,
            ref_block_prefix: ref_prefix,
            max_net_usage_words: VarUint32(0),
            max_cpu_usage_ms: 0,
            delay_sec: VarUint32(0),
        },
        context_free_actions: vec![],
        actions,
        transaction_extensions: vec![],
    };
    let digest = trx.sig_digest(&spec.network.chain_id, &[]).unwrap();
    let sig = WireSignature::K1(sign_k1_compact(k1_sk, &digest).unwrap());
    let mut w = FcWriter::new();
    trx.fc_encode(&mut w).unwrap();
    let packed = PackedTransaction {
        signatures: vec![sig],
        compression: CompressionType::None,
        packed_context_free_data: vec![],
        packed_trx: w.into_bytes(),
    };
    (trx, packed)
}

// ---------------------------------------------------------------------------------------------
// File format, read strictly: an unknown field anywhere is an error
// ---------------------------------------------------------------------------------------------

/// Upper bound on any single byte string a file may describe.
const MAX_BYTE_STRING: usize = 1 << 24;

/// Upper bound on the memory image a case may need (it travels as action data).
/// Sized to carry the 256 KiB `ed25519_verify_batch` cap plus framing and spans.
const MAX_IMAGE_BYTES: usize = 384 * 1024;

/// Where the runner starts placing spans whose address the case leaves open.
const PLACE_BASE: u64 = 1024;

// Fields marked as unused are part of the format for readers; the runner checks that they
// parse and otherwise ignores them.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
#[allow(dead_code)]
struct RawFile {
    #[serde(rename = "$schema")]
    schema: Option<String>,
    schema_version: u64,
    function: String,
    module: Option<String>,
    signature: RawSignature,
    activation: RawActivation,
    #[serde(default)]
    requires_feature: RawPrerequisite,
    args: Vec<RawArg>,
    memory: RawMemory,
    limits: Option<BTreeMap<String, serde_json::Value>>,
    #[serde(default)]
    blobs: BTreeMap<String, String>,
    sources: BTreeMap<String, RawSource>,
    cases: Vec<RawCase>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawSignature {
    params: Vec<String>,
    result: serde_json::Value,
}

#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
#[allow(dead_code)]
enum RawActivation {
    ProtocolFeature {
        feature_name: Option<String>,
        feature_digest: String,
        before: String,
    },
    Genesis {
        note: Option<String>,
    },
}

// Missing means the file uses only the import's usual activation environment.
// An explicit null, unknown name or unknown field must not silently select genesis.
#[derive(Default, Deserialize)]
#[serde(tag = "feature_name", deny_unknown_fields)]
enum RawPrerequisite {
    #[default]
    #[serde(skip)]
    None,
    #[serde(rename = "WEBAUTHN_KEY")]
    WebauthnKey { feature_digest: String },
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
#[allow(dead_code)]
struct RawArg {
    name: String,
    kind: String,
    fixed_bytes: Option<u32>,
    note: Option<String>,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum RawMemory {
    Pages(RawPages),
    Keyword(String),
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawPages {
    pages: u32,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
#[allow(dead_code)]
struct RawSource {
    kind: String,
    #[serde(rename = "ref")]
    reference: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawBytes {
    hex: Option<String>,
    blob: Option<String>,
    repeat: Option<RawRepeat>,
    concat: Option<Vec<RawBytes>>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawRepeat {
    byte: String,
    count: u32,
}

/// An integer, written as a JSON number or, for values a JSON reader may round, as a
/// decimal string.
#[derive(Deserialize)]
#[serde(untagged)]
enum RawInt {
    Signed(i64),
    Unsigned(u64),
    Text(String),
}

impl RawInt {
    fn value(&self) -> Result<i128, String> {
        match self {
            RawInt::Signed(value) => Ok(i128::from(*value)),
            RawInt::Unsigned(value) => Ok(i128::from(*value)),
            RawInt::Text(text) => {
                let digits = text.strip_prefix('-').unwrap_or(text);
                if digits.is_empty()
                    || digits.len() > 20
                    || !digits.bytes().all(|b| b.is_ascii_digit())
                {
                    return Err(format!("`{text}` is not a decimal integer"));
                }
                text.parse::<i128>()
                    .map_err(|_| format!("`{text}` is not a decimal integer"))
            }
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawInput {
    data: Option<RawBytes>,
    ptr: Option<u32>,
    len: Option<u32>,
    value: Option<RawInt>,
}

// An explicit null is a successful void call. An absent return must be a trap.
#[derive(Default, Deserialize)]
#[serde(untagged)]
enum RawReturn {
    Integer(RawInt),
    Void,
    #[default]
    #[serde(skip)]
    Absent,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
#[allow(dead_code)]
struct RawExpect {
    #[serde(default, rename = "return")]
    ret: RawReturn,
    outputs: Option<BTreeMap<String, String>>,
    trap: Option<String>,
    note: Option<String>,
}

#[derive(Clone, Copy, Debug, Default, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum ExecutionMode {
    #[default]
    #[serde(skip)]
    All,
    Speculative,
    BlockValidation,
    #[serde(other)]
    Unsupported,
}

/// Chain spec settings (`[extensions]` keys) a case holds under. Schema v3.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawChainSettings {
    bls_count_size_check: Option<String>,
}

/// The functions `[extensions].bls_count_size_check` applies to.
const BLS_COUNT_FUNCTIONS: [&str; 3] =
    ["bls_g1_weighted_sum", "bls_g2_weighted_sum", "bls_pairing"];

/// Every value of `[extensions].bls_count_size_check`.
const BLS_COUNT_SIZE_CHECKS: [BlsCountSizeCheck; 2] = [
    BlsCountSizeCheck::CheckedU64,
    BlsCountSizeCheck::WrappingU32,
];

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
#[allow(dead_code)]
struct RawCase {
    id: String,
    #[serde(default)]
    applies_to: ExecutionMode,
    chain_settings: Option<RawChainSettings>,
    description: Option<String>,
    tags: Option<Vec<String>>,
    memory: Option<RawMemory>,
    inputs: BTreeMap<String, RawInput>,
    expect: RawExpect,
    source: String,
}

// ---------------------------------------------------------------------------------------------
// Loaded form
// ---------------------------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ArgKind {
    Span {
        fixed_bytes: Option<u32>,
        output: bool,
    },
    I32,
    I64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Memory {
    Pages(u32),
    None,
}

impl Memory {
    fn byte_len(self) -> u64 {
        match self {
            Memory::Pages(pages) => u64::from(pages) * PAGE_BYTES,
            Memory::None => 0,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum TrapKind {
    AccessViolation,
    Aliasing,
    Other,
}

/// What a case expects, and what a run observes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Outcome {
    Return(i32),
    Void,
    Trap(TrapKind),
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Activation {
    ProtocolFeature { digest: Checksum256 },
    Genesis,
}

/// One WebAssembly argument of the call. An `i32` is kept as its bit pattern.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum WasmArg {
    I32(u32),
    I64(i64),
}

#[derive(Clone, Debug)]
struct Case {
    id: String,
    applies_to: ExecutionMode,
    /// The value of `[extensions].bls_count_size_check` the case holds under; `None` when it
    /// holds under both.
    bls_count_size_check: Option<BlsCountSizeCheck>,
    memory: Memory,
    /// The call's arguments, in WebAssembly parameter order.
    args: Vec<WasmArg>,
    /// Address of the first byte the case writes; meaningless when `image` is empty.
    image_base: u32,
    /// The bytes from the first to the last address the case writes, gaps zero.
    image: Vec<u8>,
    /// Full post-call output spans plus in-bounds guard bytes, by wasm address.
    outputs: Vec<(u32, Vec<u8>)>,
    expect: Outcome,
}

#[derive(Clone, Debug)]
struct VectorFile {
    function: String,
    module: String,
    /// WebAssembly parameter types of the import.
    params: Vec<u8>,
    result: Option<u8>,
    activation: Activation,
    requires_feature: Option<ProtocolFeature>,
    cases: Vec<Case>,
}

fn decode_hex(text: &str, what: &str) -> Result<Vec<u8>, String> {
    if !text
        .bytes()
        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(format!("{what}: hex must be lowercase 0-9a-f"));
    }
    hex::decode(text).map_err(|e| format!("{what}: {e}"))
}

fn resolve_bytes(raw: &RawBytes, blobs: &BTreeMap<String, Vec<u8>>) -> Result<Vec<u8>, String> {
    let forms = [
        raw.hex.is_some(),
        raw.blob.is_some(),
        raw.repeat.is_some(),
        raw.concat.is_some(),
    ];
    if forms.iter().filter(|given| **given).count() != 1 {
        return Err("a byte string needs exactly one of hex, blob, repeat, concat".to_owned());
    }
    let bytes = if let Some(text) = &raw.hex {
        decode_hex(text, "hex")?
    } else if let Some(name) = &raw.blob {
        blobs
            .get(name)
            .cloned()
            .ok_or_else(|| format!("unresolved blob `{name}`"))?
    } else if let Some(repeat) = &raw.repeat {
        let byte = decode_hex(&repeat.byte, "repeat.byte")?;
        if byte.len() != 1 {
            return Err("repeat.byte must be one byte".to_owned());
        }
        if repeat.count as usize > MAX_BYTE_STRING {
            return Err("repeat.count is larger than this runner allows".to_owned());
        }
        vec![byte[0]; repeat.count as usize]
    } else {
        let mut joined = Vec::new();
        for part in raw.concat.as_deref().unwrap_or_default() {
            joined.extend_from_slice(&resolve_bytes(part, blobs)?);
            if joined.len() > MAX_BYTE_STRING {
                break;
            }
        }
        joined
    };
    if bytes.len() > MAX_BYTE_STRING {
        return Err("byte string is larger than this runner allows".to_owned());
    }
    Ok(bytes)
}

fn resolve_memory(raw: &RawMemory) -> Result<Memory, String> {
    match raw {
        RawMemory::Pages(RawPages { pages }) if (1..=528).contains(pages) => {
            Ok(Memory::Pages(*pages))
        }
        RawMemory::Pages(RawPages { pages }) => {
            Err(format!("memory.pages must be 1..=528, got {pages}"))
        }
        RawMemory::Keyword(word) if word == "none" => Ok(Memory::None),
        RawMemory::Keyword(word) => Err(format!("unknown memory keyword `{word}`")),
    }
}

/// One span of a call after placement.
struct PlacedSpan {
    ptr: u32,
    len: u32,
    /// Bytes to write at `ptr`, if any.
    write: Option<Vec<u8>>,
}

/// Turns a case's inputs into WebAssembly arguments and a memory image.
///
/// Explicit spans keep the pointer and length the case gives. A placed span gets the lowest
/// address at or after [`PLACE_BASE`] where it fits without touching any other span.
fn plan_call(
    args: &[(String, ArgKind)],
    case: &RawCase,
    expect: Outcome,
    memory: Memory,
    blobs: &BTreeMap<String, Vec<u8>>,
) -> Result<Case, String> {
    let inputs = &case.inputs;
    for name in inputs.keys() {
        if !args.iter().any(|(declared, _)| declared == name) {
            return Err(format!("input `{name}` is not a declared argument"));
        }
    }
    let mem_len = memory.byte_len();

    // Pass 1: read every input; explicit spans claim their ranges first.
    enum Read {
        Explicit(PlacedSpan),
        Placed(Vec<u8>),
        Scalar(WasmArg),
    }
    let mut reads = Vec::with_capacity(args.len());
    let mut taken: Vec<(u64, u64)> = Vec::new();
    for (name, kind) in args {
        let input = inputs
            .get(name)
            .ok_or_else(|| format!("argument `{name}` has no input"))?;
        let read = match kind {
            ArgKind::Span { fixed_bytes, .. } => {
                if input.value.is_some() {
                    return Err(format!("span `{name}` cannot take `value`"));
                }
                let data = input
                    .data
                    .as_ref()
                    .map(|raw| resolve_bytes(raw, blobs))
                    .transpose()
                    .map_err(|e| format!("`{name}`: {e}"))?;
                if let Some(size) = fixed_bytes
                    && (input.len.is_some()
                        || data.as_ref().is_some_and(|d| d.len() != *size as usize))
                {
                    return Err(format!(
                        "`{name}`: fixed pointer takes {size} bytes and no len"
                    ));
                }
                let len = if input.ptr.is_some() {
                    fixed_bytes.or(input.len)
                } else {
                    input.len
                };
                match (input.ptr, len, data) {
                    (Some(ptr), len, data) => {
                        let len = match (len, &data) {
                            (Some(len), _) => len,
                            (None, Some(data)) => u32::try_from(data.len())
                                .map_err(|_| format!("`{name}`: data too long"))?,
                            (None, None) => {
                                return Err(format!("`{name}`: `ptr` needs `len` or `data`"));
                            }
                        };
                        let reach = u64::from(len).max(data.as_ref().map_or(0, |d| d.len() as u64));
                        if reach > 0 {
                            taken.push((u64::from(ptr), u64::from(ptr) + reach));
                        }
                        Read::Explicit(PlacedSpan {
                            ptr,
                            len,
                            write: data,
                        })
                    }
                    (None, Some(_), _) => return Err(format!("`{name}`: `len` needs `ptr`")),
                    (None, None, Some(data)) => Read::Placed(data),
                    (None, None, None) => {
                        return Err(format!("`{name}`: a span needs `data`, or `ptr` and `len`"));
                    }
                }
            }
            ArgKind::I32 | ArgKind::I64 => {
                if input.data.is_some() || input.ptr.is_some() || input.len.is_some() {
                    return Err(format!("scalar `{name}` takes only `value`"));
                }
                let value = input
                    .value
                    .as_ref()
                    .ok_or_else(|| format!("scalar `{name}` needs `value`"))?
                    .value()
                    .map_err(|e| format!("`{name}`: {e}"))?;
                // Either signedness is accepted; the argument is the same 32 or 64 bits.
                if *kind == ArgKind::I64 {
                    if let Ok(signed) = i64::try_from(value) {
                        Read::Scalar(WasmArg::I64(signed))
                    } else if let Ok(unsigned) = u64::try_from(value) {
                        Read::Scalar(WasmArg::I64(unsigned as i64))
                    } else {
                        return Err(format!("`{name}`: {value} does not fit in an i64"));
                    }
                } else if let Ok(signed) = i32::try_from(value) {
                    Read::Scalar(WasmArg::I32(signed as u32))
                } else if let Ok(unsigned) = u32::try_from(value) {
                    Read::Scalar(WasmArg::I32(unsigned))
                } else {
                    return Err(format!("`{name}`: {value} does not fit in an i32"));
                }
            }
        };
        reads.push(read);
    }

    // Pass 2: place the remaining spans and collect the writes in argument order.
    let mut call = Case {
        id: case.id.clone(),
        applies_to: case.applies_to,
        bls_count_size_check: None,
        memory,
        args: Vec::with_capacity(args.len()),
        image_base: 0,
        image: Vec::new(),
        outputs: Vec::new(),
        expect,
    };
    let mut writes: Vec<(u64, Vec<u8>)> = Vec::new();
    let mut cursor = PLACE_BASE;
    for ((name, kind), read) in args.iter().zip(reads) {
        let (ptr, len) = match read {
            Read::Scalar(arg) => {
                call.args.push(arg);
                continue;
            }
            Read::Explicit(span) => {
                if let Some(data) = span.write {
                    // Written only if it fits; a span that reaches outside memory is the
                    // point of such a case, and there is nowhere to put its bytes.
                    if !data.is_empty() && u64::from(span.ptr) + data.len() as u64 <= mem_len {
                        writes.push((u64::from(span.ptr), data));
                    }
                }
                (span.ptr, span.len)
            }
            Read::Placed(data) if memory == Memory::None => {
                if !data.is_empty() {
                    return Err(format!("`{name}`: cannot place bytes without memory"));
                }
                (0, 0)
            }
            Read::Placed(data) => {
                let len = data.len() as u64;
                let mut addr = cursor.next_multiple_of(8);
                if len > 0 {
                    while let Some(&(_, end)) = taken
                        .iter()
                        .find(|&&(start, end)| addr < end && start < addr + len)
                    {
                        addr = end.next_multiple_of(8);
                    }
                }
                if addr + len > mem_len {
                    return Err(format!("`{name}`: {len} bytes do not fit in memory"));
                }
                if len > 0 {
                    taken.push((addr, addr + len));
                    writes.push((addr, data));
                }
                cursor = addr + len + 8;
                (addr as u32, len as u32)
            }
        };
        let ArgKind::Span {
            fixed_bytes,
            output,
        } = kind
        else {
            unreachable!()
        };
        call.args.push(WasmArg::I32(ptr));
        if fixed_bytes.is_none() {
            call.args.push(WasmArg::I32(len));
        }
        if *output && !matches!(expect, Outcome::Trap(_)) {
            let text = case
                .expect
                .outputs
                .as_ref()
                .and_then(|m| m.get(name))
                .ok_or_else(|| format!("missing output `{name}`"))?;
            let bytes = decode_hex(text, name)?;
            if bytes.len() != len as usize || u64::from(ptr) + u64::from(len) > mem_len {
                return Err(format!(
                    "`{name}`: output must cover the complete in-bounds span"
                ));
            }
            call.outputs.push((ptr, bytes));
        }
    }
    if let Some(outputs) = &case.expect.outputs
        && (matches!(expect, Outcome::Trap(_)) || outputs.len() != call.outputs.len())
    {
        return Err("unexpected output or outputs on trap".to_owned());
    }

    // Never change adjacent inputs, overlapping spans or the byte past the page.
    let spans = call.outputs.len();
    for i in 0..spans {
        let (ptr, bytes) = &call.outputs[i];
        let start = u64::from(*ptr);
        for at in [start.checked_sub(1), Some(start + bytes.len() as u64)]
            .into_iter()
            .flatten()
        {
            if at >= mem_len
                || call.outputs[..spans].iter().any(|(p, data)| {
                    (u64::from(*p)..u64::from(*p) + data.len() as u64).contains(&at)
                })
            {
                continue;
            }
            let guard = if taken.iter().any(|&(lo, hi)| lo <= at && at < hi) {
                // An adjacent input is itself the guard, with last-write-wins placement.
                writes
                    .iter()
                    .rev()
                    .find_map(|(base, data)| data.get(at.checked_sub(*base)? as usize).copied())
                    .unwrap_or(0)
            } else {
                writes.push((at, vec![0xa5]));
                0xa5
            };
            call.outputs.push((at as u32, vec![guard]));
        }
    }

    let Some(base) = writes.iter().map(|(addr, _)| *addr).min() else {
        return Ok(call);
    };
    let end = writes
        .iter()
        .map(|(addr, data)| addr + data.len() as u64)
        .max()
        .unwrap_or(base);
    let image_len = (end - base) as usize;
    if image_len > MAX_IMAGE_BYTES {
        return Err(format!(
            "the case's bytes span {image_len} bytes of memory, more than this runner carries"
        ));
    }
    let mut image = vec![0u8; image_len];
    for (addr, data) in writes {
        let at = (addr - base) as usize;
        image[at..at + data.len()].copy_from_slice(&data);
    }
    call.image_base = base as u32;
    call.image = image;
    Ok(call)
}

fn wasm_type(name: &str) -> Result<u8, String> {
    match name {
        "i32" => Ok(TY_I32),
        "i64" => Ok(TY_I64),
        other => Err(format!("unknown WebAssembly type `{other}`")),
    }
}

/// Reads and checks one vector file. Every error names what is wrong; none is skipped.
fn load_vector_file(text: &str) -> Result<VectorFile, String> {
    let value: serde_json::Value =
        serde_json::from_str(text).map_err(|e| format!("not JSON: {e}"))?;
    match value
        .get("schema_version")
        .and_then(serde_json::Value::as_u64)
    {
        Some(1..=3) => {}
        other => {
            return Err(format!(
                "schema_version {other:?} is not supported; this runner reads 1 through 3"
            ));
        }
    }
    let raw: RawFile = serde_json::from_value(value).map_err(|e| format!("bad file: {e}"))?;

    let mut args = Vec::with_capacity(raw.args.len());
    let mut expected_params = Vec::new();
    for arg in &raw.args {
        if args.iter().any(|(name, _)| name == &arg.name) {
            return Err(format!("argument `{}` is declared twice", arg.name));
        }
        if arg.fixed_bytes.is_some()
            && (raw.schema_version < 2
                || arg.fixed_bytes == Some(0)
                || !matches!(arg.kind.as_str(), "span" | "out_span"))
        {
            return Err(format!(
                "`{}`: fixed_bytes requires a v2 span and a positive width",
                arg.name
            ));
        }
        let kind = match arg.kind.as_str() {
            "span" | "out_span" => {
                expected_params.push(TY_I32);
                if arg.fixed_bytes.is_none() {
                    expected_params.push(TY_I32);
                }
                ArgKind::Span {
                    fixed_bytes: arg.fixed_bytes,
                    output: arg.kind == "out_span",
                }
            }
            "i32" => {
                expected_params.push(TY_I32);
                ArgKind::I32
            }
            "i64" => {
                expected_params.push(TY_I64);
                ArgKind::I64
            }
            other => return Err(format!("argument `{}`: unknown kind `{other}`", arg.name)),
        };
        args.push((arg.name.clone(), kind));
    }
    let params = raw
        .signature
        .params
        .iter()
        .map(|ty| wasm_type(ty))
        .collect::<Result<Vec<u8>, String>>()?;
    if params != expected_params {
        return Err("signature.params does not match the declared args".to_owned());
    }
    let result = match &raw.signature.result {
        serde_json::Value::Null if raw.schema_version >= 2 => None,
        serde_json::Value::String(s) if s == "i32" => Some(TY_I32),
        value => {
            return Err(format!(
                "result type `{}` is not supported",
                value.as_str().unwrap_or("null")
            ));
        }
    };

    let activation = match &raw.activation {
        RawActivation::ProtocolFeature {
            feature_digest,
            before,
            ..
        } => {
            if before != "setcode_rejected" {
                return Err(format!("unknown activation.before `{before}`"));
            }
            let digest: [u8; 32] = decode_hex(feature_digest, "activation.feature_digest")?
                .try_into()
                .map_err(|_| "activation.feature_digest must be 32 bytes".to_owned())?;
            Activation::ProtocolFeature {
                digest: Checksum256(digest),
            }
        }
        RawActivation::Genesis { .. } => Activation::Genesis,
    };
    let requires_feature = match &raw.requires_feature {
        RawPrerequisite::None => None,
        RawPrerequisite::WebauthnKey { feature_digest } => {
            if raw.schema_version < 3 {
                return Err("requires_feature requires schema v3".to_owned());
            }
            if activation != Activation::Genesis
                || raw.module.as_deref().unwrap_or("env") != "env"
                || !matches!(raw.function.as_str(), "recover_key" | "assert_recover_key")
            {
                return Err("WEBAUTHN_KEY requires a genesis recovery import".to_owned());
            }
            let feature = ProtocolFeature::WebauthnKey;
            if *feature_digest != feature.default_digest().to_string() {
                return Err("wrong feature_digest for WEBAUTHN_KEY".to_owned());
            }
            Some(feature)
        }
    };

    for (name, source) in &raw.sources {
        if !["standard", "oracle", "rule", "observed"].contains(&source.kind.as_str()) {
            return Err(format!("source `{name}`: unknown kind `{}`", source.kind));
        }
    }
    let mut blobs = BTreeMap::new();
    for (name, text) in &raw.blobs {
        blobs.insert(name.clone(), decode_hex(text, &format!("blob `{name}`"))?);
    }
    let default_memory = resolve_memory(&raw.memory)?;

    let mut seen = BTreeSet::new();
    let mut cases = Vec::with_capacity(raw.cases.len());
    for case in &raw.cases {
        let id = &case.id;
        match case.applies_to {
            ExecutionMode::All => {}
            _ if raw.schema_version == 1 => {
                return Err(format!("case `{id}`: applies_to requires schema v2"));
            }
            ExecutionMode::Speculative | ExecutionMode::BlockValidation => {}
            ExecutionMode::Unsupported => {
                return Err(format!(
                    "case `{id}`: applies_to mode not supported by this runner"
                ));
            }
        }
        let bls_count_size_check = match &case.chain_settings {
            None => None,
            Some(_) if raw.schema_version < 3 => {
                return Err(format!("case `{id}`: chain_settings requires schema v3"));
            }
            Some(settings) => {
                let Some(value) = &settings.bls_count_size_check else {
                    return Err(format!("case `{id}`: chain_settings names no setting"));
                };
                if !BLS_COUNT_FUNCTIONS.contains(&raw.function.as_str()) {
                    return Err(format!(
                        "case `{id}`: bls_count_size_check does not apply to `{}`",
                        raw.function
                    ));
                }
                Some(match value.as_str() {
                    "checked_u64" => BlsCountSizeCheck::CheckedU64,
                    "wrapping_u32" => BlsCountSizeCheck::WrappingU32,
                    other => {
                        return Err(format!(
                            "case `{id}`: unknown bls_count_size_check `{other}`"
                        ));
                    }
                })
            }
        };
        let well_formed = id.bytes().enumerate().all(|(at, b)| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || (at > 0 && b"_./-".contains(&b))
        });
        if id.is_empty() || !well_formed {
            return Err(format!("case id `{id}` is not well formed"));
        }
        if !seen.insert(id.clone()) {
            return Err(format!("case id `{id}` is used twice"));
        }
        if !raw.sources.contains_key(&case.source) {
            return Err(format!("case `{id}`: unresolved source `{}`", case.source));
        }
        let memory = match &case.memory {
            Some(memory) => resolve_memory(memory).map_err(|e| format!("case `{id}`: {e}"))?,
            None => default_memory,
        };
        let expect = match (&case.expect.ret, case.expect.trap.as_deref()) {
            (RawReturn::Void, None) if result.is_none() => Outcome::Void,
            (RawReturn::Integer(value), None) if result.is_some() => {
                let value = value
                    .value()
                    .map_err(|e| format!("case `{id}`: return {e}"))?;
                Outcome::Return(
                    i32::try_from(value)
                        .map_err(|_| format!("case `{id}`: return {value} is not an i32"))?,
                )
            }
            (RawReturn::Absent, Some("access_violation")) => {
                Outcome::Trap(TrapKind::AccessViolation)
            }
            (RawReturn::Absent, Some("aliasing")) => Outcome::Trap(TrapKind::Aliasing),
            (RawReturn::Absent, Some("other")) => {
                if case.expect.note.as_deref().is_none_or(str::is_empty) {
                    return Err(format!("case `{id}`: trap `other` needs a note"));
                }
                Outcome::Trap(TrapKind::Other)
            }
            (RawReturn::Absent, Some(kind)) => {
                return Err(format!("case `{id}`: unknown trap `{kind}`"));
            }
            (RawReturn::Void | RawReturn::Integer(_), None) => {
                return Err(format!(
                    "case `{id}`: return does not match signature.result"
                ));
            }
            _ => {
                return Err(format!(
                    "case `{id}`: expect needs exactly one of return, trap"
                ));
            }
        };
        let mut planned = plan_call(&args, case, expect, memory, &blobs)
            .map_err(|e| format!("case `{id}`: {e}"))?;
        planned.bls_count_size_check = bls_count_size_check;
        cases.push(planned);
    }
    if cases.is_empty() {
        return Err("the file has no cases".to_owned());
    }

    Ok(VectorFile {
        function: raw.function,
        module: raw.module.unwrap_or_else(|| "env".to_owned()),
        params,
        result,
        activation,
        requires_feature,
        cases,
    })
}

// ---------------------------------------------------------------------------------------------
// The contract generated for one case
// ---------------------------------------------------------------------------------------------

/// Marks an `eosio_assert_code` value raised by a case contract. The low 32 bits carry the
/// value the host function returned, so a wrong result is reported, not just detected.
const REPORT_CODE_BASE: u64 = 0x4856 << 32;
const OUTPUT_CODE_BASE: u64 = 0x4857 << 32;

/// Compare unaligned chunks in the calling module. Report the address separately
/// from the return code so an output failure cannot satisfy an expected trap.
fn check_output(ops: &mut Vec<u8>, mut ptr: u32, mut bytes: &[u8]) {
    while !bytes.is_empty() {
        ops.push(0x41);
        push_leb_i32(ops, ptr as i32);
        let width = if let Some(chunk) = bytes.first_chunk::<8>() {
            ops.extend([0x29, 0, 0, 0x42]); // i64.load, align=1; i64.const
            push_leb_i64(ops, i64::from_le_bytes(*chunk));
            ops.push(0x51); // i64.eq
            8
        } else {
            ops.extend([0x2d, 0, 0, 0x41]); // i32.load8_u; i32.const
            push_leb_i32(ops, i32::from(bytes[0]));
            ops.push(0x46); // i32.eq
            1
        };
        ops.push(0x42);
        push_leb_i64(ops, (OUTPUT_CODE_BASE | u64::from(ptr)) as i64);
        ops.extend([0x10, 0x01]); // eosio_assert_code
        ptr = ptr.wrapping_add(width);
        bytes = &bytes[width as usize..];
    }
}

/// Builds the module for one case:
///
/// ```text
/// apply:
///     read_action_data(image_base, image_len)     ;; only if the case writes memory
///     [rc] = <function>(args...)
///     eosio_assert_code(rc == expected, REPORT_CODE_BASE | rc)    ;; i32 only
///     eosio_assert_code(load(ptr) == expected, OUTPUT_CODE_BASE | ptr)
/// ```
///
/// For a case that expects a trap the condition is constant false, so a call that returns is
/// reported with its value instead of passing.
fn build_case_wasm(file: &VectorFile, case: &Case) -> Vec<u8> {
    let has_image = !case.image.is_empty();
    let mut wasm = WASM_HEADER.to_vec();

    // Types: 0 = the function, 1 = eosio_assert_code, 2 = read_action_data, 3 = apply.
    let mut type_sec = Vec::new();
    push_leb_u32(&mut type_sec, 4);
    push_func_type(&mut type_sec, &file.params, file.result.as_slice());
    push_func_type(&mut type_sec, &[TY_I32, TY_I64], &[]);
    push_func_type(&mut type_sec, &[TY_I32, TY_I32], &[TY_I32]);
    push_func_type(&mut type_sec, &[TY_I64, TY_I64, TY_I64], &[]);
    push_section(&mut wasm, 1, &type_sec);

    // Imports: func 0 = the function, func 1 = eosio_assert_code, func 2 = read_action_data.
    let import_count = if has_image { 3 } else { 2 };
    let mut import_sec = Vec::new();
    push_leb_u32(&mut import_sec, import_count);
    push_import_func(&mut import_sec, &file.module, &file.function, 0);
    push_import_func(&mut import_sec, "env", "eosio_assert_code", 1);
    if has_image {
        push_import_func(&mut import_sec, "env", "read_action_data", 2);
    }
    push_section(&mut wasm, 2, &import_sec);

    let mut func_sec = Vec::new();
    push_leb_u32(&mut func_sec, 1);
    push_leb_u32(&mut func_sec, 3);
    push_section(&mut wasm, 3, &func_sec);

    if let Memory::Pages(pages) = case.memory {
        let mut mem_sec = Vec::new();
        push_leb_u32(&mut mem_sec, 1);
        mem_sec.push(0x01);
        push_leb_u32(&mut mem_sec, pages);
        push_leb_u32(&mut mem_sec, pages);
        push_section(&mut wasm, 5, &mem_sec);
    }

    let mut export_sec = Vec::new();
    push_leb_u32(&mut export_sec, 1);
    push_str(&mut export_sec, "apply");
    export_sec.push(0x00);
    push_leb_u32(&mut export_sec, import_count);
    push_section(&mut wasm, 7, &export_sec);

    // Local 3 holds the function's result.
    let mut ops = Vec::new();
    if has_image {
        ops.push(0x41);
        push_leb_i32(&mut ops, case.image_base as i32);
        ops.push(0x41);
        push_leb_i32(&mut ops, case.image.len() as i32);
        ops.extend([0x10, 0x02, 0x1A]); // call read_action_data; drop
    }
    for arg in &case.args {
        match *arg {
            WasmArg::I32(bits) => {
                ops.push(0x41);
                push_leb_i32(&mut ops, bits as i32);
            }
            WasmArg::I64(value) => {
                ops.push(0x42);
                push_leb_i64(&mut ops, value);
            }
        }
    }
    ops.extend([0x10, 0x00]); // call the function
    if file.result.is_some() {
        ops.extend([0x21, 0x03]); // local.set 3
    }
    if case.expect != Outcome::Void {
        match case.expect {
            Outcome::Return(expected) => {
                ops.extend([0x20, 0x03]); // local.get 3
                ops.push(0x41);
                push_leb_i32(&mut ops, expected);
                ops.push(0x46); // i32.eq
            }
            Outcome::Void => unreachable!(),
            Outcome::Trap(_) => ops.extend([0x41, 0x00]), // i32.const 0
        }
        ops.push(0x42);
        push_leb_i64(&mut ops, REPORT_CODE_BASE as i64);
        ops.extend([0x20, 0x03]); // local.get 3
        ops.push(0xAD); // i64.extend_i32_u
        ops.push(0x84); // i64.or
        ops.extend([0x10, 0x01]); // call eosio_assert_code
    }
    for (ptr, bytes) in &case.outputs {
        check_output(&mut ops, *ptr, bytes);
    }

    let mut body = Vec::new();
    push_leb_u32(&mut body, 1);
    push_leb_u32(&mut body, 1);
    body.push(TY_I32);
    body.extend_from_slice(&ops);
    body.push(0x0B);

    let mut code_sec = Vec::new();
    push_leb_u32(&mut code_sec, 1);
    push_leb_u32(&mut code_sec, body.len() as u32);
    code_sec.extend_from_slice(&body);
    push_section(&mut wasm, 10, &code_sec);

    wasm
}

// ---------------------------------------------------------------------------------------------
// Running cases on a chain
// ---------------------------------------------------------------------------------------------

const TIERS: [ExecutionTier; 3] = [
    ExecutionTier::Wasmi,
    ExecutionTier::Winch,
    ExecutionTier::Cranelift,
];

/// What this node knows about a function a vector file may describe.
struct KnownFunction {
    params: Vec<u8>,
    result: Option<u8>,
    activation: Activation,
    spec: VectorChainSpec,
    features: ActiveFeatures,
}

fn known_function(module: &str, function: &str) -> Option<KnownFunction> {
    match (module, function) {
        ("env", name) if CORE_IMPORTS.contains(&name) => {
            // Compare each pinned ABI to the frontend table, not a second list of arities.
            let sig = lookup_host_signature(module, name)?;
            let (activation, features) = match sig.feature_bit {
                FEAT_GENESIS => (Activation::Genesis, ActiveFeatures::None),
                FEAT_CRYPTO_PRIMITIVES => (
                    Activation::ProtocolFeature {
                        digest: ProtocolFeature::CryptoPrimitives.default_digest(),
                    },
                    ActiveFeatures::Standard,
                ),
                FEAT_BLS_PRIMITIVES => (
                    Activation::ProtocolFeature {
                        digest: ProtocolFeature::BlsPrimitives.default_digest(),
                    },
                    ActiveFeatures::Standard,
                ),
                _ => return None,
            };
            let result = match sig.results {
                [] => None,
                [ty] => Some(*ty as u8),
                _ => return None,
            };
            Some(KnownFunction {
                params: sig.params.iter().map(|ty| *ty as u8).collect(),
                result,
                activation,
                spec: VectorChainSpec::Alcor,
                features,
            })
        }
        ("env", "mldsa_verify") => Some(KnownFunction {
            params: vec![TY_I32; 8],
            result: Some(TY_I32),
            activation: Activation::ProtocolFeature {
                digest: alcor_mldsa_verify_feature_digest(),
            },
            spec: VectorChainSpec::Alcor,
            features: ActiveFeatures::StandardAndMldsa,
        }),
        // A genesis function is one the chain specification lists; no feature gates it.
        ("env", "ed25519_verify") => ChainSpec::from_toml_str(ALCOR_TOML)
            .expect("parse alcor-testnet.toml")
            .extensions
            .custom_intrinsics
            .iter()
            .any(|name| name == "ed25519_verify")
            .then(|| KnownFunction {
                params: vec![TY_I32; 6],
                result: Some(TY_I32),
                activation: Activation::Genesis,
                spec: VectorChainSpec::Alcor,
                features: ActiveFeatures::None,
            }),
        ("env", "fndsa_verify") => ChainSpec::from_toml_str(PQ_DEVNET_TOML)
            .expect("parse pq-devnet.toml")
            .extensions
            .custom_intrinsics
            .iter()
            .any(|name| name == "fndsa_verify")
            .then(|| KnownFunction {
                params: vec![TY_I32; 6],
                result: Some(TY_I32),
                activation: Activation::Genesis,
                spec: VectorChainSpec::PqDevnet,
                features: ActiveFeatures::None,
            }),
        ("env", "lms_verify") => ChainSpec::from_toml_str(PQ_DEVNET_TOML)
            .expect("parse pq-devnet.toml")
            .extensions
            .custom_intrinsics
            .iter()
            .any(|name| name == "lms_verify")
            .then(|| KnownFunction {
                params: vec![TY_I32; 6],
                result: Some(TY_I32),
                activation: Activation::Genesis,
                spec: VectorChainSpec::PqDevnet,
                features: ActiveFeatures::None,
            }),
        (
            "env",
            "bip340_verify"
            | "ed25519_point_add"
            | "ed25519_weighted_sum"
            | "secp256k1_point_add"
            | "secp256k1_weighted_sum",
        ) => Some(KnownFunction {
            params: vec![TY_I32; 6],
            result: Some(TY_I32),
            activation: Activation::ProtocolFeature {
                digest: ProtocolFeature::ModernCryptoV2.default_digest(),
            },
            spec: VectorChainSpec::AlcorWithModernCryptoV2,
            features: ActiveFeatures::StandardAndModernCryptoV2,
        }),
        ("env", "ed25519_verify_batch") => Some(KnownFunction {
            params: vec![TY_I32; 8],
            result: Some(TY_I32),
            activation: Activation::ProtocolFeature {
                digest: ProtocolFeature::ModernCryptoV2.default_digest(),
            },
            spec: VectorChainSpec::AlcorWithModernCryptoV2,
            features: ActiveFeatures::StandardAndModernCryptoV2,
        }),
        _ => None,
    }
}

/// One chain on one execution tier, with the case contract's account ready.
struct TierChain {
    tier: ExecutionTier,
    spec: ChainSpec,
    ctrl: SavannaChainController<MemBackend>,
    keys: LocalKeyStore,
    k1_sk: [u8; 32],
    deployed: Option<Vec<u8>>,
}

impl TierChain {
    fn new(tier: ExecutionTier, chain_spec: VectorChainSpec, features: ActiveFeatures) -> Self {
        Self::with_spec(tier, chain_spec.load(), features)
    }

    fn with_spec(tier: ExecutionTier, spec: ChainSpec, features: ActiveFeatures) -> Self {
        let (k1_sk, k1_pk) = deterministic_k1(11);
        let mut keys = LocalKeyStore::new();
        keys.insert_block_key(PrivateKey::K1(k1_sk));
        let ctrl = build_controller_with_tier(
            spec.clone(),
            tier,
            features,
            k1_pk,
            &[(EOSIO_ACCOUNT, true), (n(CASE_ACCOUNT), false)],
        );
        Self {
            tier,
            spec,
            ctrl,
            keys,
            k1_sk,
            deployed: None,
        }
    }

    /// Deploys `wasm` to the case account in a new block, unless it is already there.
    fn deploy(&mut self, wasm: &[u8]) -> Result<(), String> {
        if self.deployed.as_deref() == Some(wasm) {
            return Ok(());
        }
        let head = self.ctrl.header_state();
        let slot = BlockSlot::new(head.timestamp().as_u32() + 1);
        let (_, tx) = make_signed_tx(
            &self.spec,
            slot,
            head.block_num(),
            head.block_id(),
            vec![encode_setcode_action(n(CASE_ACCOUNT), 0, 0, wasm)],
            &self.k1_sk,
        );
        let block = self
            .ctrl
            .produce_block(
                ProduceBlockRequest {
                    slot,
                    expected_producer: Some(EOSIO_ACCOUNT),
                    qc: None,
                    qc_proof: None,
                    candidate_transactions: vec![tx],
                    additional_protocol_feature_activations: vec![],
                    max_block_cpu_budget_us: None,
                    max_transaction_time_us: None,
                    production_deadline: None,
                },
                &self.keys,
                None,
            )
            .map_err(|e| format!("block production failed: {e}"))?;
        if !block.rejected_transactions.is_empty() {
            return Err(format!(
                "setcode rejected: {:?}",
                block.rejected_transactions
            ));
        }
        self.deployed = Some(wasm.to_vec());
        Ok(())
    }

    /// Production filters candidates speculatively. Construct a signed child with an
    /// executed receipt instead, so only the validator decides whether the call is valid.
    fn apply_signed_call(
        &mut self,
        slot: BlockSlot,
        trx: &Transaction,
        packed: PackedTransaction,
    ) -> Result<(), antelope_chain::ChainError> {
        let head = self.ctrl.header_state();
        let net = calculate_initial_net_usage(
            &packed,
            trx,
            &NetBillingConfig::default(),
            head.block_num() + 1,
        )?;
        let receipt = TransactionReceipt {
            header: TransactionReceiptHeader {
                status: TransactionStatus::Executed,
                cpu_usage_us: default_chain_config().min_transaction_cpu_usage,
                net_usage_words: bytes_to_net_usage_words(net),
            },
            trx: TransactionReceiptTrx::Packed(Box::new(packed)),
        };
        let qc_claim = head.latest_qc_claim();
        let child = head.build_next_header_state(
            NextHeaderBuildInput {
                timestamp: slot,
                producer: EOSIO_ACCOUNT,
                // A single receipt is its own Merkle root.
                transaction_mroot: receipt.digest().unwrap(),
                qc_claim,
                finality_mroot_claim: head
                    .finality_mroot_claim_for(self.ctrl.valid_state(), qc_claim)?,
                new_protocol_feature_activations: vec![],
                new_proposer_policy: None,
                new_finalizer_policy: None,
            },
            &self.spec.timing,
        )?;
        let signature = sign_k1_compact(&self.k1_sk, &child.block_id).unwrap();
        let block = SignedBlock {
            signed_header: SignedBlockHeader {
                header: child.state.header().clone(),
                producer_signature: WireSignature::K1(signature),
            },
            transactions: vec![receipt],
            block_extensions: vec![],
        };
        let applied = self
            .ctrl
            .apply_block_detailed(&block.to_fc_bytes().unwrap())?;
        let [trace] = applied.transaction_traces.as_slice() else {
            panic!("expected the signed case transaction to be executed");
        };
        assert_eq!(trace.id, trx.id().unwrap());
        assert!(
            trace
                .action_traces
                .iter()
                .any(|action| action.receiver == n(CASE_ACCOUNT) && action.receipt.is_some())
        );
        Ok(())
    }

    /// Deploys the case's contract, calls it once, and reports what the call did.
    fn run(&mut self, file: &VectorFile, case: &Case) -> Result<Outcome, String> {
        self.deploy(&build_case_wasm(file, case))
            .map_err(|e| format!("deploy: {e}"))?;
        let head = self.ctrl.header_state();
        let slot = BlockSlot::new(head.timestamp().as_u32() + 1);
        let (trx, tx) = make_signed_tx(
            &self.spec,
            slot,
            head.block_num(),
            head.block_id(),
            vec![Action {
                account: n(CASE_ACCOUNT),
                name: n("run"),
                authorization: vec![PermissionLevel {
                    actor: n(CASE_ACCOUNT),
                    permission: n("active"),
                }],
                data: case.image.clone(),
            }],
            &self.k1_sk,
        );
        let result = if case.applies_to == ExecutionMode::BlockValidation {
            self.apply_signed_call(slot, &trx, tx)
        } else {
            self.ctrl
                .push_transaction_speculative(&tx, false)
                .map(|_| ())
        };
        match result {
            // Success requires the return and every declared output and guard to match.
            Ok(()) => match case.expect {
                Outcome::Return(_) | Outcome::Void => Ok(case.expect),
                Outcome::Trap(_) => Err("the transaction succeeded, which the contract for a \
                                         trap case never allows"
                    .to_owned()),
            },
            Err(err) => classify_failure(&err.to_string()),
        }
    }
}

/// Maps this node's failure text onto the format's outcomes.
///
/// A span outside linear memory and a module without memory both fail the pointer check, and
/// an overlap fails the aliasing check; anything else that aborted execution is `other`. A
/// failure that is not an abort of the contract (a rejected signature, an expired
/// transaction) is returned as an error, never as an outcome.
fn classify_failure(message: &str) -> Result<Outcome, String> {
    const ASSERT_CODE: &str = "assertion failure with error code: ";
    if let Some(at) = message.find(ASSERT_CODE) {
        let digits: String = message[at + ASSERT_CODE.len()..]
            .chars()
            .take_while(char::is_ascii_digit)
            .collect();
        let code: u64 = digits
            .parse()
            .map_err(|_| format!("unreadable assert code in: {message}"))?;
        if code >> 32 == OUTPUT_CODE_BASE >> 32 {
            return Err(format!("output mismatch at address {}", code as u32));
        }
        if code >> 32 != REPORT_CODE_BASE >> 32 {
            return Err(format!(
                "assert code {code} did not come from a case contract"
            ));
        }
        return Ok(Outcome::Return(code as u32 as i32));
    }
    // Every abort raised while the contract runs is reported with this prefix.
    if !message.contains("WASM trap on ") {
        return Err(format!("the call did not reach the contract: {message}"));
    }
    if message.contains("DeadlineExceeded") {
        return Err(format!(
            "the test chain's time limit ended the call: {message}"
        ));
    }
    if message.contains("pointers not allowed to alias") {
        return Ok(Outcome::Trap(TrapKind::Aliasing));
    }
    if message.contains("MemoryOutOfBounds") {
        return Ok(Outcome::Trap(TrapKind::AccessViolation));
    }
    Ok(Outcome::Trap(TrapKind::Other))
}

/// Runs `cases` on one tier and returns one line per case whose outcome differs.
fn mismatches_on_this_thread(
    tier: ExecutionTier,
    file: &VectorFile,
    cases: &[Case],
) -> Vec<String> {
    let known = known_function(&file.module, &file.function).expect("known vector function");
    // Prove genesis imports need no feature unless the call uses a gated key variant.
    if file.activation == Activation::Genesis {
        assert_eq!(known.features, ActiveFeatures::None);
    }
    let features = match file.requires_feature {
        None => known.features,
        Some(ProtocolFeature::WebauthnKey) => ActiveFeatures::WebauthnOnly,
        Some(other) => panic!("unsupported runtime prerequisite: {other:?}"),
    };
    // A file with a case tagged for one value of a chain setting is run once per value: the
    // tagged cases under their own value, the untagged ones under every value.
    let tagged = file
        .cases
        .iter()
        .chain(cases)
        .any(|case| case.bls_count_size_check.is_some());
    let settings: Vec<Option<BlsCountSizeCheck>> = if tagged {
        BLS_COUNT_SIZE_CHECKS.into_iter().map(Some).collect()
    } else {
        vec![None]
    };
    let mut wrong = Vec::new();
    for setting in settings {
        let selected: Vec<&Case> = cases
            .iter()
            .filter(|case| {
                case.bls_count_size_check.is_none() || case.bls_count_size_check == setting
            })
            .collect();
        if selected.is_empty() {
            continue;
        }
        let mut spec = known.spec.load();
        // Untagged files run on the spec as shipped.
        if let Some(value) = setting {
            spec.extensions.bls_count_size_check = value;
        }
        let under = setting.map_or_else(String::new, |value| format!(" under {value:?}"));
        wrong.extend(
            mismatches_on_chain(TierChain::with_spec(tier, spec, features), file, &selected)
                .into_iter()
                .map(|line| format!("{line}{under}")),
        );
    }
    wrong
}

/// Runs `cases` on `chain` and returns one line per case whose outcome differs.
fn mismatches_on_chain(mut chain: TierChain, file: &VectorFile, cases: &[&Case]) -> Vec<String> {
    let mut wrong = Vec::new();
    for &case in cases {
        match chain.run(file, case) {
            Ok(observed) if observed == case.expect => {}
            Ok(observed) => wrong.push(format!(
                "{:?} {}: expected {:?}, observed {observed:?}",
                chain.tier, case.id, case.expect
            )),
            Err(problem) => wrong.push(format!("{:?} {}: {problem}", chain.tier, case.id)),
        }
    }
    // The configured tier is not proof of the tier that ran: Cranelift falls back to Winch
    // without an error. Passing on the fallback would count Winch twice and Cranelift never.
    if let (fallbacks @ 1.., reason) = chain.ctrl.winch_fallbacks() {
        wrong.push(format!(
            "{:?}: {fallbacks} contracts ran on Winch instead ({}); build the compiler with \
             `cargo build -p antelope-wasm-wasmtime --bin antelope-cranelift-compiler`",
            chain.tier,
            reason.unwrap_or("no reason recorded")
        ));
    }
    // Same for the stack check: on a thread with too little stack the compiled tiers hand
    // every execution to the interpreter, again without an error.
    let stats = chain.ctrl.wasm_cache_stats();
    let on_interpreter = stats.stack_fallbacks;
    if on_interpreter > 0 {
        wrong.push(format!(
            "{:?}: {on_interpreter} executions ran on the interpreter because the thread's \
             stack was too small for a compiled tier",
            chain.tier
        ));
    }
    // And for the instance pool: a nested execution that finds it exhausted also runs on the
    // interpreter. The case contracts make no nested calls, so none is expected.
    if stats.pool_fallbacks > 0 {
        wrong.push(format!(
            "{:?}: {} executions ran on the interpreter because the instance pool was exhausted",
            chain.tier, stats.pool_fallbacks
        ));
    }
    wrong
}

/// Stack for the thread a tier runs on. The compiled tiers refuse to execute natively unless
/// the thread has the configured WebAssembly stack plus headroom left, and a test thread's
/// default stack is smaller than that.
const TIER_THREAD_STACK_BYTES: usize = 32 * 1024 * 1024;

/// Runs `cases` on one tier, on a thread with enough stack for it to execute natively.
fn mismatches_on_tier(tier: ExecutionTier, file: &VectorFile, cases: &[Case]) -> Vec<String> {
    std::thread::scope(|scope| {
        std::thread::Builder::new()
            .stack_size(TIER_THREAD_STACK_BYTES)
            .spawn_scoped(scope, || mismatches_on_this_thread(tier, file, cases))
            .expect("spawn the tier thread")
            .join()
            .expect("the tier thread panicked")
    })
}

/// Loads a vendored file and checks it against what this node knows about the function.
fn load_vendored(vendored: &Vendored) -> VectorFile {
    let file = load_vector_file(vendored.text).unwrap_or_else(|e| panic!("{}: {e}", vendored.name));
    let known = known_function(&file.module, &file.function).unwrap_or_else(|| {
        panic!(
            "{}: this runner has no entry for `{}.{}`",
            vendored.name, file.module, file.function
        )
    });
    assert_eq!(
        file.result, known.result,
        "{}: wrong import result type",
        vendored.name
    );
    assert_eq!(
        file.params, known.params,
        "{}: signature differs from this node's import",
        vendored.name
    );
    assert_eq!(
        file.activation, known.activation,
        "{}: activation differs from this node's chain configuration",
        vendored.name
    );
    file
}

// ---------------------------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------------------------

#[test]
fn vendored_vector_files_match_their_pinned_hashes() {
    // One entry per vendored file.
    let files = [
        &MLDSA_VERIFY,
        &ED25519_VERIFY,
        &FNDSA_VERIFY,
        &LMS_VERIFY,
        &BIP340_VERIFY,
        &ED25519_VERIFY_BATCH,
        &RECOVER_KEY_WEBAUTHN.0,
        &ASSERT_RECOVER_KEY_WEBAUTHN.0,
    ];
    let curve_ops: Vec<&Vendored> = CURVE_OPS.iter().map(|(vendored, _)| vendored).collect();
    for vendored in files.iter().chain(CORE_CRYPTO).chain(&curve_ops) {
        let lf_text = vendored.text.replace("\r\n", "\n");
        assert_eq!(
            hex::encode(sha256(lf_text.as_bytes()).0),
            vendored.sha256_lf,
            "{} changed; a changed expected outcome is a consensus change, so update the \
             pinned hash only together with the reason",
            vendored.name
        );
    }
}

fn assert_vectors_hold_on_every_tier(vendored: &Vendored, expected_cases: usize) -> VectorFile {
    let file = load_vendored(vendored);
    assert_eq!(
        file.cases.len(),
        expected_cases,
        "{}: unexpected case count",
        vendored.name
    );
    let mut wrong = Vec::new();
    for tier in TIERS {
        wrong.extend(mismatches_on_tier(tier, &file, &file.cases));
    }
    assert!(
        wrong.is_empty(),
        "{} of {} runs differ from {}:\n{}",
        wrong.len(),
        file.cases.len() * TIERS.len(),
        vendored.name,
        wrong.join("\n")
    );
    file
}

#[test]
fn webauthn_recovery_needs_activation_at_call_time_not_deployment() {
    for ((vendored, count), name) in [
        (&RECOVER_KEY_WEBAUTHN, "recover_key"),
        (&ASSERT_RECOVER_KEY_WEBAUTHN, "assert_recover_key"),
    ] {
        let mut file = assert_vectors_hold_on_every_tier(vendored, *count);
        assert_eq!(file.function, name);
        assert_eq!(file.activation, Activation::Genesis);
        assert_eq!(
            file.requires_feature.take(),
            Some(ProtocolFeature::WebauthnKey)
        );
        // Deploy and run the same successful assertion with only the prerequisite removed.
        let present = file
            .cases
            .iter()
            .find(|case| case.id == "presence/present")
            .unwrap();
        for tier in TIERS {
            let wrong = mismatches_on_tier(tier, &file, std::slice::from_ref(present));
            assert!(
                matches!(wrong.as_slice(), [e] if e.contains("observed Trap(Other)")),
                "{tier:?} {name}: {wrong:?}"
            );
        }
    }
}

#[test]
fn mldsa_verify_vectors_hold_on_every_execution_tier() {
    assert_vectors_hold_on_every_tier(&MLDSA_VERIFY, 71);
}

#[test]
fn ed25519_verify_vectors_hold_on_every_execution_tier() {
    let file = assert_vectors_hold_on_every_tier(&ED25519_VERIFY, 58);
    assert_eq!(file.activation, Activation::Genesis);
}

#[test]
fn fndsa_verify_vectors_hold_on_every_execution_tier() {
    let file = assert_vectors_hold_on_every_tier(&FNDSA_VERIFY, 51);
    assert_eq!(file.activation, Activation::Genesis);
}

#[test]
fn lms_verify_vectors_hold_on_every_execution_tier() {
    let file = assert_vectors_hold_on_every_tier(&LMS_VERIFY, 60);
    assert_eq!(file.activation, Activation::Genesis);
}

#[test]
fn bip340_verify_vectors_hold_on_every_execution_tier() {
    let file = assert_vectors_hold_on_every_tier(&BIP340_VERIFY, 58);
    assert_eq!(
        file.activation,
        Activation::ProtocolFeature {
            digest: ProtocolFeature::ModernCryptoV2.default_digest(),
        }
    );
}

#[test]
fn ed25519_verify_batch_vectors_hold_on_every_execution_tier() {
    let file = assert_vectors_hold_on_every_tier(&ED25519_VERIFY_BATCH, 54);
    assert_eq!(
        file.activation,
        Activation::ProtocolFeature {
            digest: ProtocolFeature::ModernCryptoV2.default_digest(),
        }
    );
}

/// The four point functions: every case on every tier, behind `MODERN_CRYPTO_V2`.
#[test]
fn curve_ops_vectors_hold_on_every_execution_tier() {
    for (vendored, cases) in &CURVE_OPS {
        let file = assert_vectors_hold_on_every_tier(vendored, *cases);
        assert_eq!(
            file.activation,
            Activation::ProtocolFeature {
                digest: ProtocolFeature::ModernCryptoV2.default_digest(),
            },
            "{}",
            vendored.name
        );
    }
}

/// Consensus invariant: for every well-framed, within-limits non-trap batch case,
/// `env.ed25519_verify_batch` returns `0` iff `env.ed25519_verify` returns `0` for every item
/// in the batch (logical AND of single-item verification).
#[test]
fn ed25519_verify_batch_matches_and_of_single_ed25519_verify() {
    const MAX_BATCH_ITEMS: usize = 128;
    const MAX_BATCH_BYTES: usize = 256 * 1024;
    const MAX_MESSAGE_BYTES: usize = 64 * 1024;

    let batch_file = load_vendored(&ED25519_VERIFY_BATCH);
    let single_file = load_vendored(&ED25519_VERIFY);

    let read_span = |mem: &[u8], ptr_arg: WasmArg, len_arg: WasmArg| -> Vec<u8> {
        let WasmArg::I32(ptr) = ptr_arg else {
            panic!("expected i32 ptr");
        };
        let WasmArg::I32(len) = len_arg else {
            panic!("expected i32 len");
        };
        let start = ptr as usize;
        let end = start + len as usize;
        mem[start..end].to_vec()
    };

    std::thread::scope(|scope| {
        std::thread::Builder::new()
            .stack_size(TIER_THREAD_STACK_BYTES)
            .spawn_scoped(scope, || {
                type SingleVerifyKey = (Vec<u8>, Vec<u8>, Vec<u8>);
                let mut chain = TierChain::new(
                    ExecutionTier::Wasmi,
                    VectorChainSpec::Alcor,
                    ActiveFeatures::None,
                );
                let mut memo: BTreeMap<SingleVerifyKey, bool> = BTreeMap::new();
                let mut checked_batches = 0usize;

                for case in &batch_file.cases {
                    let Outcome::Return(expected_rc) = case.expect else {
                        continue;
                    };
                    let Memory::Pages(pages) = case.memory else {
                        continue;
                    };
                    let mut mem = vec![0u8; pages as usize * PAGE_BYTES as usize];
                    if !case.image.is_empty() {
                        let base = case.image_base as usize;
                        mem[base..base + case.image.len()].copy_from_slice(&case.image);
                    }
                    let msgs = read_span(&mem, case.args[0], case.args[1]);
                    let lens = read_span(&mem, case.args[2], case.args[3]);
                    let sigs = read_span(&mem, case.args[4], case.args[5]);
                    let pubs = read_span(&mem, case.args[6], case.args[7]);

                    // Skip framing/limit rejection cases (where the batch cannot be decomposed
                    // into valid in-cap single items).
                    if lens.len() % 4 != 0 {
                        continue;
                    }
                    let n = lens.len() / 4;
                    if !(1..=MAX_BATCH_ITEMS).contains(&n)
                        || msgs.len() > MAX_BATCH_BYTES
                        || sigs.len() != 64 * n
                        || pubs.len() != 32 * n
                    {
                        continue;
                    }
                    let mut sizes = Vec::with_capacity(n);
                    let mut total = 0usize;
                    let mut within_item_cap = true;
                    for chunk in lens.as_chunks::<4>().0 {
                        let sz = u32::from_le_bytes(*chunk) as usize;
                        if sz > MAX_MESSAGE_BYTES {
                            within_item_cap = false;
                            break;
                        }
                        sizes.push(sz);
                        total += sz;
                    }
                    if !within_item_cap || total != msgs.len() {
                        continue;
                    }

                    let mut offset = 0usize;
                    let mut all_valid = true;
                    for (i, sz) in sizes.into_iter().enumerate() {
                        let msg = msgs[offset..offset + sz].to_vec();
                        offset += sz;
                        let sig = sigs[i * 64..(i + 1) * 64].to_vec();
                        let pk = pubs[i * 32..(i + 1) * 32].to_vec();
                        let key = (msg.clone(), sig.clone(), pk.clone());
                        let item_ok = if let Some(&cached) = memo.get(&key) {
                            cached
                        } else {
                            let msg_base = PLACE_BASE as usize;
                            let sig_base = (msg_base + msg.len()).next_multiple_of(8) + 8;
                            let pk_base = (sig_base + sig.len()).next_multiple_of(8) + 8;
                            let end = pk_base + pk.len();
                            let mut image = vec![0u8; end - msg_base];
                            image[..msg.len()].copy_from_slice(&msg);
                            image[sig_base - msg_base..sig_base - msg_base + sig.len()]
                                .copy_from_slice(&sig);
                            image[pk_base - msg_base..pk_base - msg_base + pk.len()]
                                .copy_from_slice(&pk);
                            let single_case = Case {
                                id: format!("single/{}#{i}", case.id),
                                applies_to: ExecutionMode::All,
                                bls_count_size_check: None,
                                memory: Memory::Pages(3),
                                args: vec![
                                    WasmArg::I32(msg_base as u32),
                                    WasmArg::I32(msg.len() as u32),
                                    WasmArg::I32(sig_base as u32),
                                    WasmArg::I32(sig.len() as u32),
                                    WasmArg::I32(pk_base as u32),
                                    WasmArg::I32(pk.len() as u32),
                                ],
                                image_base: msg_base as u32,
                                image,
                                outputs: Vec::new(),
                                expect: Outcome::Return(0),
                            };
                            let ok = match chain.run(&single_file, &single_case) {
                                Ok(Outcome::Return(0)) => true,
                                Ok(Outcome::Return(-1)) => false,
                                other => panic!(
                                    "unexpected single ed25519_verify outcome for {}#{i}: {other:?}",
                                    case.id
                                ),
                            };
                            memo.insert(key, ok);
                            ok
                        };
                        all_valid &= item_ok;
                    }

                    assert_eq!(
                        all_valid,
                        expected_rc == 0,
                        "batch case `{}` violated AND invariant: batch expect={expected_rc}, AND(single ed25519_verify)={all_valid}",
                        case.id
                    );
                    checked_batches += 1;
                }

                assert!(
                    checked_batches >= 28,
                    "expected >= 28 well-framed batch cases checked against single ed25519_verify, got {checked_batches}"
                );
            })
            .expect("spawn AND-invariant thread")
            .join()
            .expect("AND-invariant thread panicked");
    });
}

/// `activation.before` says a contract importing the function cannot be deployed until the
/// feature is active.
#[test]
fn mldsa_verify_contract_cannot_be_deployed_before_activation() {
    let file = load_vendored(&MLDSA_VERIFY);
    assert!(matches!(
        file.activation,
        Activation::ProtocolFeature { .. }
    ));
    let wasm = build_case_wasm(&file, &file.cases[0]);

    for tier in TIERS {
        let mut inactive = TierChain::new(tier, VectorChainSpec::Alcor, ActiveFeatures::Standard);
        let refusal = inactive
            .deploy(&wasm)
            .expect_err("setcode must be rejected before activation");
        assert!(
            refusal.contains("mldsa_verify"),
            "{tier:?}: rejected for another reason: {refusal}"
        );

        // The same module deploys once the feature is active, so the import is the reason.
        let mut active = TierChain::new(
            tier,
            VectorChainSpec::Alcor,
            ActiveFeatures::StandardAndMldsa,
        );
        active
            .deploy(&wasm)
            .unwrap_or_else(|e| panic!("{tier:?}: deploy after activation failed: {e}"));
    }
}

/// `MODERN_CRYPTO_V2` intrinsics (the two verifiers and the four point functions) must reject `setcode`
/// before activation (even when the chain spec registers `"modern_crypto_v2"`) and deploy cleanly
/// once the protocol feature is active.
#[test]
fn modern_crypto_v2_contracts_cannot_be_deployed_before_activation() {
    let curve_ops = CURVE_OPS.iter().map(|(vendored, _)| vendored);
    for vendored in [&BIP340_VERIFY, &ED25519_VERIFY_BATCH]
        .into_iter()
        .chain(curve_ops)
    {
        let file = load_vendored(vendored);
        assert_eq!(
            file.activation,
            Activation::ProtocolFeature {
                digest: ProtocolFeature::ModernCryptoV2.default_digest(),
            }
        );
        let wasm = build_case_wasm(&file, &file.cases[0]);

        for tier in TIERS {
            let mut inactive = TierChain::new(
                tier,
                VectorChainSpec::AlcorWithModernCryptoV2,
                ActiveFeatures::Standard,
            );
            let refusal = inactive
                .deploy(&wasm)
                .expect_err("setcode must be rejected before MODERN_CRYPTO_V2 activation");
            assert!(
                refusal.contains(&file.function),
                "{tier:?} {}: rejected for another reason: {refusal}",
                file.function
            );

            let mut active = TierChain::new(
                tier,
                VectorChainSpec::AlcorWithModernCryptoV2,
                ActiveFeatures::StandardAndModernCryptoV2,
            );
            active.deploy(&wasm).unwrap_or_else(|e| {
                panic!(
                    "{tier:?} {}: deploy after activation failed: {e}",
                    file.function
                )
            });
        }
    }
}

/// `fndsa_verify` and `lms_verify` are genesis intrinsics on `specs/pq-devnet.toml` and must be
/// rejected on chains whose specification does not list them (e.g., `specs/alcor-testnet.toml`).
#[test]
fn pq_genesis_intrinsics_cannot_be_deployed_on_non_pq_chain() {
    for vendored in [&FNDSA_VERIFY, &LMS_VERIFY] {
        let file = load_vendored(vendored);
        assert_eq!(file.activation, Activation::Genesis);
        let wasm = build_case_wasm(&file, &file.cases[0]);

        for tier in TIERS {
            let mut non_pq = TierChain::new(tier, VectorChainSpec::Alcor, ActiveFeatures::Standard);
            let refusal = non_pq
                .deploy(&wasm)
                .expect_err("setcode must be rejected on non-PQ chain");
            assert!(
                refusal.contains(&file.function),
                "{tier:?} {}: rejected for another reason: {refusal}",
                file.function
            );

            let mut pq_genesis =
                TierChain::new(tier, VectorChainSpec::PqDevnet, ActiveFeatures::None);
            pq_genesis.deploy(&wasm).unwrap_or_else(|e| {
                panic!(
                    "{tier:?} {}: deploy at PQ genesis failed: {e}",
                    file.function
                )
            });
        }
    }
}

/// The three files whose function takes a count.
fn bls_count_files() -> [VectorFile; 3] {
    [
        load_vendored(&bls_g1_weighted_sum::FILE),
        load_vendored(&bls_g2_weighted_sum::FILE),
        load_vendored(&bls_pairing::FILE),
    ]
}

/// A count case that differs between the two forms is written twice with the same call, one
/// expectation per form, so that a reader of either kind of chain finds its own.
#[test]
fn bls_count_cases_come_in_pairs_with_identical_calls() {
    // The declared inputs of a pair are the same JSON. (The planned memory images are not
    // compared: a case that returns also carries the guard bytes around its output.)
    for vendored in [
        &bls_g1_weighted_sum::FILE,
        &bls_g2_weighted_sum::FILE,
        &bls_pairing::FILE,
    ] {
        let json: serde_json::Value = serde_json::from_str(vendored.text).expect("vendored JSON");
        let cases = json["cases"].as_array().expect("cases");
        let inputs_of = |id: &str| {
            &cases
                .iter()
                .find(|case| case["id"] == id)
                .unwrap_or_else(|| panic!("{}: no case {id}", vendored.name))["inputs"]
        };
        let mut pairs = 0;
        for case in cases {
            let id = case["id"].as_str().expect("id");
            if let Some(name) = id.strip_prefix("count/wrapping_u32/") {
                assert_eq!(
                    &case["inputs"],
                    inputs_of(&format!("count/checked_u64/{name}")),
                    "{}: {id}",
                    vendored.name
                );
                pairs += 1;
            }
        }
        assert_eq!(pairs, 4, "{}", vendored.name);
    }
    for file in bls_count_files() {
        let tagged = |value| -> Vec<&Case> {
            file.cases
                .iter()
                .filter(|case| case.bls_count_size_check == Some(value))
                .collect()
        };
        let wrapping = tagged(BlsCountSizeCheck::WrappingU32);
        let checked = tagged(BlsCountSizeCheck::CheckedU64);
        assert_eq!(wrapping.len(), 4, "{}", file.function);
        assert_eq!(checked.len(), wrapping.len(), "{}", file.function);
        for case in &wrapping {
            let name = case
                .id
                .strip_prefix("count/wrapping_u32/")
                .unwrap_or_else(|| panic!("unexpected id {}", case.id));
            let twin = checked
                .iter()
                .find(|other| other.id == format!("count/checked_u64/{name}"))
                .unwrap_or_else(|| panic!("{}: no checked twin of {}", file.function, case.id));
            assert_eq!(case.args, twin.args, "{}", case.id);
            assert_eq!(case.memory, twin.memory, "{}", case.id);
            // The 32-bit form walks linear memory until a read leaves it; the 64-bit form
            // refuses the count and writes nothing.
            assert_eq!(
                case.expect,
                Outcome::Trap(TrapKind::AccessViolation),
                "{}",
                case.id
            );
            assert_eq!(twin.expect, Outcome::Return(-1), "{}", twin.id);
        }
    }
}

/// Each tagged case, moved to the other form, must be reported on every tier: the setting in
/// the chain spec is what decides the outcome, on every engine.
#[test]
fn bls_count_cases_fail_under_the_other_chain_setting_on_every_tier() {
    for file in bls_count_files() {
        let mut moved = Vec::new();
        for case in &file.cases {
            let other = match case.bls_count_size_check {
                Some(BlsCountSizeCheck::WrappingU32) => BlsCountSizeCheck::CheckedU64,
                Some(BlsCountSizeCheck::CheckedU64) => BlsCountSizeCheck::WrappingU32,
                None => continue,
            };
            let mut case = case.clone();
            case.bls_count_size_check = Some(other);
            moved.push(case);
        }
        assert_eq!(moved.len(), 8, "{}", file.function);
        for tier in TIERS {
            let errors = mismatches_on_tier(tier, &file, &moved);
            assert_eq!(errors.len(), moved.len(), "{tier:?}: {errors:?}");
            for case in &moved {
                let (expected, observed) = match case.expect {
                    Outcome::Trap(_) => ("Trap(AccessViolation)", "observed Return(-1)"),
                    _ => ("Return(-1)", "observed Trap(AccessViolation)"),
                };
                assert!(
                    errors
                        .iter()
                        .any(|line| line.contains(&format!(" {}:", case.id))
                            && line.contains(expected)
                            && line.contains(observed)),
                    "{tier:?} {}: {errors:?}",
                    case.id
                );
            }
        }
    }
}

/// No chain spec shipped in `specs/` selects the 32-bit form: changing one is a consensus
/// decision for that chain, and has to change this test with it.
#[test]
fn shipped_chain_specs_use_the_checked_bls_count_size_check() {
    let specs = [
        ("alcor-testnet", ALCOR_TOML),
        ("pq-devnet", PQ_DEVNET_TOML),
        ("jungle4", include_str!("../../../../specs/jungle4.toml")),
        ("telos", include_str!("../../../../specs/telos.toml")),
        (
            "telos-testnet",
            include_str!("../../../../specs/telos-testnet.toml"),
        ),
        ("vaulta", include_str!("../../../../specs/vaulta.toml")),
        ("wax", include_str!("../../../../specs/wax.toml")),
        (
            "wax-testnet",
            include_str!("../../../../specs/wax-testnet.toml"),
        ),
    ];
    for (name, text) in specs {
        let spec = ChainSpec::from_toml_str(text).unwrap_or_else(|e| panic!("{name}: {e}"));
        assert_eq!(
            spec.extensions.bls_count_size_check,
            BlsCountSizeCheck::CheckedU64,
            "{name}"
        );
    }
}

#[test]
fn signed_block_checks_mod_exp_output_on_every_tier() {
    let file = load_vendored(&mod_exp::FILE);
    let mut wrong = file
        .cases
        .iter()
        .find(|c| c.applies_to == ExecutionMode::BlockValidation)
        .expect("validation twin")
        .clone();
    wrong.outputs[0].1[0] ^= 1;
    for tier in TIERS {
        let errors = mismatches_on_tier(tier, &file, std::slice::from_ref(&wrong));
        assert!(
            matches!(errors.as_slice(), [error] if error.contains("output mismatch")),
            "{tier:?}: {errors:?}"
        );
    }
}

#[test]
fn runner_detects_wrong_output_guard_and_void_expectation_on_every_tier() {
    let file = load_vendored(&sha256::FILE);
    let case = file
        .cases
        .iter()
        .find(|c| c.expect == Outcome::Void && c.outputs.len() == 3)
        .expect("successful fixed digest with two guards");
    let mut wrong_digest = case.clone();
    wrong_digest.outputs[0].1[0] ^= 1;
    let mut wrong_guard = case.clone();
    wrong_guard.outputs[2].1[0] ^= 1;
    let mut wrong_void = case.clone();
    wrong_void.expect = Outcome::Trap(TrapKind::Other);
    let cases = [wrong_digest, wrong_guard, wrong_void];
    for tier in TIERS {
        let wrong = mismatches_on_tier(tier, &file, &cases);
        assert_eq!(wrong.len(), 3, "{tier:?}: {wrong:?}");
        assert!(wrong[0].contains("output mismatch"), "{wrong:?}");
        assert!(wrong[1].contains("output mismatch"), "{wrong:?}");
        assert!(
            wrong[2].contains("expected Trap(Other), observed Return"),
            "{wrong:?}"
        );
    }
}

/// The runner must fail when a file is wrong about this node. Each altered case below has an
/// expectation the node does not meet, and the runner has to report exactly those.
#[test]
fn runner_reports_cases_whose_expected_outcome_is_wrong() {
    let file = load_vendored(&MLDSA_VERIFY);
    let pick = |id: &str| -> Case {
        file.cases
            .iter()
            .find(|case| case.id == id)
            .unwrap_or_else(|| panic!("no case `{id}`"))
            .clone()
    };

    let mut accept_as_reject = pick("44/empty-message-no-context");
    assert_eq!(accept_as_reject.expect, Outcome::Return(0));
    accept_as_reject.expect = Outcome::Return(-1);

    let mut reject_as_accept = pick("size/all-empty");
    assert_eq!(reject_as_accept.expect, Outcome::Return(-1));
    reject_as_accept.expect = Outcome::Return(0);

    let mut return_as_trap = pick("edge/ctx-empty-ptr-at-end");
    assert_eq!(return_as_trap.expect, Outcome::Return(0));
    return_as_trap.expect = Outcome::Trap(TrapKind::AccessViolation);

    let mut trap_as_return = pick("edge/ctx-empty-ptr-past-end");
    assert_eq!(
        trap_as_return.expect,
        Outcome::Trap(TrapKind::AccessViolation)
    );
    trap_as_return.expect = Outcome::Return(-1);

    let mut wrong_trap_kind = pick("edge/msg-overlaps-ctx");
    assert_eq!(wrong_trap_kind.expect, Outcome::Trap(TrapKind::Aliasing));
    wrong_trap_kind.expect = Outcome::Trap(TrapKind::AccessViolation);

    let unchanged = pick("edge/no-memory");

    let altered = [
        accept_as_reject,
        reject_as_accept,
        return_as_trap,
        trap_as_return,
        wrong_trap_kind,
        unchanged,
    ];
    for tier in TIERS {
        let wrong = mismatches_on_tier(tier, &file, &altered);
        let expected = [
            format!(
                "{tier:?} 44/empty-message-no-context: expected Return(-1), observed Return(0)"
            ),
            format!("{tier:?} size/all-empty: expected Return(0), observed Return(-1)"),
            format!(
                "{tier:?} edge/ctx-empty-ptr-at-end: expected Trap(AccessViolation), observed \
                 Return(0)"
            ),
            format!(
                "{tier:?} edge/ctx-empty-ptr-past-end: expected Return(-1), observed \
                 Trap(AccessViolation)"
            ),
            format!(
                "{tier:?} edge/msg-overlaps-ctx: expected Trap(AccessViolation), observed \
                 Trap(Aliasing)"
            ),
        ];
        assert_eq!(wrong, expected, "{tier:?}");
    }
}

#[test]
fn only_an_abort_of_the_contract_counts_as_a_trap() {
    let trap = |what: &str| {
        format!("block validation failed at height 7: WASM trap on a <= a::run: {what}")
    };

    assert_eq!(
        classify_failure(&trap("MemoryOutOfBounds { offset: 9, len: 1 }")),
        Ok(Outcome::Trap(TrapKind::AccessViolation))
    );
    assert_eq!(
        classify_failure(&trap("HostAbort { message: \"abort() called\" }")),
        Ok(Outcome::Trap(TrapKind::Other))
    );
    let reported = REPORT_CODE_BASE | u64::from(-1i32 as u32);
    assert_eq!(
        classify_failure(&trap(&format!(
            "HostAbort {{ message: \"assertion failure with error code: {reported}\" }}"
        ))),
        Ok(Outcome::Return(-1))
    );

    // Not outcomes: the time limit, an assert the case contract did not raise, and anything
    // that failed before the contract ran.
    assert!(classify_failure(&trap("DeadlineExceeded")).is_err());
    assert!(
        classify_failure(&trap(
            "HostAbort { message: \"assertion failure with error code: 7\" }"
        ))
        .is_err()
    );
    assert!(classify_failure("block validation failed at height 7: expired transaction").is_err());
}

// --- Loader ----------------------------------------------------------------------------------

/// A small valid file; each loader test changes one thing in it.
fn minimal_file() -> serde_json::Value {
    serde_json::json!({
        "schema_version": 1,
        "function": "mldsa_verify",
        "signature": { "params": ["i32", "i32", "i32", "i32"], "result": "i32" },
        "activation": { "kind": "genesis" },
        "args": [
            { "name": "a", "kind": "span" },
            { "name": "b", "kind": "span" }
        ],
        "memory": { "pages": 1 },
        "blobs": { "key": "0102" },
        "sources": { "rule": { "kind": "rule", "ref": "test" } },
        "cases": [{
            "id": "one",
            "inputs": {
                "a": { "data": { "blob": "key" } },
                "b": { "ptr": 16, "len": 2 }
            },
            "expect": { "return": 0 },
            "source": "rule"
        }]
    })
}

fn load_value(value: &serde_json::Value) -> Result<VectorFile, String> {
    load_vector_file(&value.to_string())
}

fn load_error(change: impl FnOnce(&mut serde_json::Value)) -> String {
    let mut value = minimal_file();
    change(&mut value);
    match load_value(&value) {
        Ok(_) => panic!("the changed file loaded: {value}"),
        Err(e) => e,
    }
}

#[test]
fn loader_reads_a_minimal_file_and_places_spans() {
    let file = load_value(&minimal_file()).expect("minimal file loads");
    assert_eq!(file.module, "env");
    assert_eq!(file.activation, Activation::Genesis);
    let case = &file.cases[0];
    // `a` is placed at the first free address; `b` keeps the pointer and length it gave.
    assert_eq!(
        case.args,
        [
            WasmArg::I32(PLACE_BASE as u32),
            WasmArg::I32(2),
            WasmArg::I32(16),
            WasmArg::I32(2)
        ]
    );
    assert_eq!(case.image_base, PLACE_BASE as u32);
    assert_eq!(case.image, [1, 2]);
}

#[test]
fn loader_keeps_placed_spans_clear_of_explicit_ones() {
    let mut value = minimal_file();
    // `b` now covers the address where `a` would otherwise be placed.
    value["cases"][0]["inputs"]["b"] = serde_json::json!({ "ptr": 1020, "len": 16 });
    let file = load_value(&value).expect("loads");
    assert_eq!(
        file.cases[0].args,
        [
            WasmArg::I32(1040),
            WasmArg::I32(2),
            WasmArg::I32(1020),
            WasmArg::I32(16)
        ]
    );
}

#[test]
fn loader_writes_explicit_spans_in_argument_order_and_skips_what_does_not_fit() {
    let mut value = minimal_file();
    value["cases"][0]["inputs"] = serde_json::json!({
        "a": { "ptr": 100, "data": { "hex": "aaaaaaaa" } },
        "b": { "ptr": 102, "data": { "hex": "bbbb" } }
    });
    let file = load_value(&value).expect("loads");
    assert_eq!(file.cases[0].image_base, 100);
    assert_eq!(file.cases[0].image, [0xaa, 0xaa, 0xbb, 0xbb]);

    // Data that would reach past the end of memory is not written; the pointer still passes.
    value["cases"][0]["inputs"]["b"] =
        serde_json::json!({ "ptr": 65535, "data": { "hex": "bbbb" } });
    let file = load_value(&value).expect("loads");
    assert_eq!(file.cases[0].image, [0xaa; 4]);
    assert_eq!(
        file.cases[0].args[2..],
        [WasmArg::I32(65535), WasmArg::I32(2)]
    );
}

#[test]
fn loader_rejects_an_unknown_schema_version() {
    let e = load_error(|v| v["schema_version"] = 4.into());
    assert!(e.contains("schema_version"), "{e}");
    let e = load_error(|v| {
        v.as_object_mut().unwrap().remove("schema_version");
    });
    assert!(e.contains("schema_version"), "{e}");
}

#[test]
fn loader_reads_chain_settings_only_where_they_apply() {
    // The minimal file is not one of the functions that take a count.
    let e = load_error(|v| {
        v["cases"][0]["chain_settings"] =
            serde_json::json!({ "bls_count_size_check": "wrapping_u32" });
    });
    assert!(e.contains("chain_settings requires schema v3"), "{e}");
    let e = load_error(|v| {
        v["schema_version"] = 2.into();
        v["cases"][0]["chain_settings"] =
            serde_json::json!({ "bls_count_size_check": "wrapping_u32" });
    });
    assert!(e.contains("chain_settings requires schema v3"), "{e}");
    let e = load_error(|v| {
        v["schema_version"] = 3.into();
        v["cases"][0]["chain_settings"] =
            serde_json::json!({ "bls_count_size_check": "wrapping_u32" });
    });
    assert!(e.contains("bls_count_size_check does not apply to"), "{e}");
    let e = load_error(|v| {
        v["schema_version"] = 3.into();
        v["cases"][0]["chain_settings"] = serde_json::json!({});
    });
    assert!(e.contains("chain_settings names no setting"), "{e}");
    let e = load_error(|v| {
        v["schema_version"] = 3.into();
        v["cases"][0]["chain_settings"] = serde_json::json!({ "other_setting": "x" });
    });
    assert!(e.contains("bad file"), "{e}");

    // On a function that takes a count, only the two known values load.
    let vendored: serde_json::Value =
        serde_json::from_str(bls_pairing::FILE.text).expect("vendored JSON");
    let tagged = vendored["cases"]
        .as_array()
        .unwrap()
        .iter()
        .position(|case| case.get("chain_settings").is_some())
        .expect("a tagged case");
    load_value(&vendored).expect("the vendored file loads");
    for bad in ["wrapping", "WRAPPING_U32", "", "u32"] {
        let mut value = vendored.clone();
        value["cases"][tagged]["chain_settings"]["bls_count_size_check"] = bad.into();
        let Err(e) = load_value(&value) else {
            panic!("an unknown value loaded: {bad:?}");
        };
        assert!(e.contains("unknown bls_count_size_check"), "{e}");
    }
    let mut value = vendored.clone();
    value["schema_version"] = 2.into();
    let Err(e) = load_value(&value) else {
        panic!("a v2 file with chain_settings loaded");
    };
    assert!(e.contains("chain_settings requires schema v3"), "{e}");
}

#[test]
fn loader_never_runs_an_expectation_in_the_wrong_mode() {
    for mode in ["speculative", "block_validation"] {
        let e = load_error(|v| v["cases"][0]["applies_to"] = mode.into());
        assert!(e.contains("requires schema v2"), "{e}");
    }
    let e = load_error(|v| {
        v["schema_version"] = 2.into();
        v["cases"][0]["applies_to"] = "other".into();
    });
    assert!(e.contains("applies_to mode not supported"), "{e}");
}

#[test]
fn loader_rejects_invalid_runtime_prerequisites() {
    let valid = serde_json::json!({
        "feature_name": "WEBAUTHN_KEY",
        "feature_digest": ProtocolFeature::WebauthnKey.default_digest().to_string(),
    });
    for version in [1, 2] {
        let err = load_error(|v| {
            v["schema_version"] = version.into();
            v["requires_feature"] = valid.clone();
        });
        assert!(err.contains("requires schema v3"), "{err}");
    }
    let err = load_error(|v| {
        v["schema_version"] = 3.into();
        v["requires_feature"] = valid;
    });
    assert!(err.contains("genesis recovery import"), "{err}");
    for bad in [
        serde_json::Value::Null,
        serde_json::json!({"feature_name":"UNKNOWN", "feature_digest":"00".repeat(32)}),
        serde_json::json!({"feature_name":"WEBAUTHN_KEY", "feature_digest":"00".repeat(32)}),
    ] {
        let mut value: serde_json::Value =
            serde_json::from_str(RECOVER_KEY_WEBAUTHN.0.text).unwrap();
        value["requires_feature"] = bad;
        assert!(
            load_value(&value).is_err(),
            "accepted {}",
            value["requires_feature"]
        );
    }
}

#[test]
fn loader_rejects_unknown_fields_at_every_level() {
    for path in ["", "/signature", "/activation", "/args/0", "/sources/rule"] {
        let e = load_error(|v| v.pointer_mut(path).unwrap()["surprise"] = 1.into());
        assert!(e.contains("surprise"), "{path}: {e}");
    }
    for path in [
        "/cases/0",
        "/cases/0/inputs/a",
        "/cases/0/inputs/a/data",
        "/cases/0/expect",
    ] {
        let e = load_error(|v| v.pointer_mut(path).unwrap()["surprise"] = 1.into());
        assert!(e.contains("surprise"), "{path}: {e}");
    }
}

#[test]
fn loader_rejects_unresolved_names() {
    let e = load_error(|v| v["cases"][0]["inputs"]["a"]["data"]["blob"] = "missing".into());
    assert!(e.contains("unresolved blob `missing`"), "{e}");
    let e = load_error(|v| v["cases"][0]["source"] = "missing".into());
    assert!(e.contains("unresolved source `missing`"), "{e}");
}

#[test]
fn loader_rejects_inputs_that_do_not_match_the_declared_arguments() {
    let e = load_error(|v| {
        v["cases"][0]["inputs"].as_object_mut().unwrap().remove("b");
    });
    assert!(e.contains("argument `b` has no input"), "{e}");
    let e =
        load_error(|v| v["cases"][0]["inputs"]["c"] = serde_json::json!({ "ptr": 0, "len": 0 }));
    assert!(e.contains("`c` is not a declared argument"), "{e}");
    let e = load_error(|v| v["signature"]["params"] = serde_json::json!(["i32", "i32"]));
    assert!(e.contains("signature.params"), "{e}");
    let e = load_error(|v| v["cases"][0]["inputs"]["b"] = serde_json::json!({ "len": 2 }));
    assert!(e.contains("`len` needs `ptr`"), "{e}");
}

#[test]
fn loader_rejects_malformed_cases() {
    let e = load_error(|v| {
        let again = v["cases"][0].clone();
        v["cases"].as_array_mut().unwrap().push(again);
    });
    assert!(e.contains("used twice"), "{e}");
    let e = load_error(|v| v["cases"][0]["expect"]["trap"] = "aliasing".into());
    assert!(e.contains("exactly one of return, trap"), "{e}");
    let e = load_error(|v| v["cases"][0]["expect"] = serde_json::json!({ "trap": "other" }));
    assert!(e.contains("needs a note"), "{e}");
    let e = load_error(|v| v["cases"][0]["expect"] = serde_json::json!({ "trap": "segfault" }));
    assert!(e.contains("unknown trap"), "{e}");
    let e =
        load_error(|v| v["cases"][0]["inputs"]["a"]["data"] = serde_json::json!({ "hex": "AB" }));
    assert!(e.contains("lowercase"), "{e}");
    let e = load_error(|v| {
        v["cases"][0]["inputs"]["a"]["data"] = serde_json::json!({ "hex": "ab", "blob": "key" });
    });
    assert!(
        e.contains("exactly one of hex, blob, repeat, concat"),
        "{e}"
    );
}

#[test]
fn loader_rejects_bytes_that_cannot_be_placed() {
    let e = load_error(|v| v["cases"][0]["memory"] = "none".into());
    assert!(e.contains("cannot place bytes without memory"), "{e}");
    let e = load_error(|v| {
        v["cases"][0]["inputs"]["a"]["data"] =
            serde_json::json!({ "repeat": { "byte": "00", "count": 65536 } });
    });
    assert!(e.contains("do not fit in memory"), "{e}");
}

#[test]
fn loader_reads_integers_written_as_numbers_or_decimal_strings() {
    let with_scalar = |value: serde_json::Value, ret: serde_json::Value| {
        let mut file = minimal_file();
        file["signature"]["params"] = serde_json::json!(["i32", "i32", "i64"]);
        file["args"] = serde_json::json!([
            { "name": "a", "kind": "span" },
            { "name": "n", "kind": "i64" }
        ]);
        file["cases"][0]["inputs"] = serde_json::json!({
            "a": { "ptr": 0, "len": 0 },
            "n": { "value": value }
        });
        file["cases"][0]["expect"]["return"] = ret;
        load_value(&file).map(|loaded| (loaded.cases[0].args[2], loaded.cases[0].expect))
    };

    for (value, bits) in [
        (serde_json::json!(-1), -1i64),
        (serde_json::json!("-1"), -1),
        (serde_json::json!(18_446_744_073_709_551_615u64), -1),
        (serde_json::json!("18446744073709551615"), -1),
        (serde_json::json!("-9223372036854775808"), i64::MIN),
        (serde_json::json!("9007199254740993"), 9_007_199_254_740_993),
    ] {
        assert_eq!(
            with_scalar(value.clone(), serde_json::json!("-1")),
            Ok((WasmArg::I64(bits), Outcome::Return(-1))),
            "{value}"
        );
    }
    for bad in [
        "",
        "-",
        "0x10",
        "1.5",
        " 1",
        "+1",
        "18446744073709551616",
        "-9223372036854775809",
    ] {
        assert!(
            with_scalar(serde_json::json!(bad), serde_json::json!(0)).is_err(),
            "value {bad:?} was accepted"
        );
        assert!(
            with_scalar(serde_json::json!(0), serde_json::json!(bad)).is_err(),
            "return {bad:?} was accepted"
        );
    }
    assert!(with_scalar(serde_json::json!(0), serde_json::json!("2147483648")).is_err());
}

#[test]
fn loader_checks_output_names_lengths_and_return_types() {
    let e = load_error(|v| v["args"][0]["kind"] = "out_span".into());
    assert!(e.contains("missing output"), "{e}");
    let e = load_error(|v| v["signature"]["result"] = "i64".into());
    assert!(e.contains("result type `i64` is not supported"), "{e}");
    let e = load_error(|v| {
        v["cases"][0]["expect"]["outputs"] = serde_json::json!({ "a": "00" });
    });
    assert!(e.contains("unexpected output"), "{e}");
    let e = load_error(|v| {
        v["args"][0]["kind"] = "out_span".into();
        v["cases"][0]["expect"]["outputs"] = serde_json::json!({ "a": "00" });
    });
    assert!(e.contains("complete in-bounds span"), "{e}");
    for void in [true, false] {
        let e = load_error(|v| {
            v["schema_version"] = 2.into();
            if void {
                v["signature"]["result"] = serde_json::Value::Null;
            } else {
                v["cases"][0]["expect"]["return"] = serde_json::Value::Null;
            }
        });
        assert!(e.contains("return does not match"), "{e}");
    }
    let e = load_error(|v| {
        v["schema_version"] = 2.into();
        v["signature"]["params"] = serde_json::json!(["i32", "i32", "i32"]);
        v["args"][1]["fixed_bytes"] = 2.into();
    });
    assert!(e.contains("no len"), "{e}");
}
