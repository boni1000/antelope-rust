//! Comprehensive tests for the indexed WIRE v1 / BLAKE3 snapshot reader,
//! runtime `ChainSpec` gating, and untrusted-index security guards.

use std::path::Path;
use std::str::FromStr;

use antelope_primitives::sysio::{SysioHeader, SysioPublicKey};
use antelope_primitives::{
    BlockSlot, ChainSpec, Checksum256, FcEncode, FcWriter, Name, WireBlsPublicKey, WirePublicKey,
};
use antelope_snapshot::{
    SnapshotError, SnapshotFormat, WIRE_FOOTER_SIZE, WIRE_HEADER_SIZE, WireAccountMetadataRow,
    WireAccountRow, WireAuthority, WireBlockStateRow, WireBlockSummaryRow, WireChainConfig,
    WireChainSnapshotHeader, WireCodeRow, WireContractRootRow, WireDynamicGlobalPropertyRow,
    WireFinalityCore, WireGlobalPropertyRow, WireKvIndexRow, WireKvRow, WirePermissionLinkRow,
    WirePermissionRow, WireProtocolStateRow, WireQcLink, WireResourceLimitsConfigRow,
    WireResourceLimitsStateRow, WireResourcePendingRow, WireResourceRow, WireSnapshotSection,
    WireTransactionDedupRow, WireV1ReadOptions, WireV1SnapshotReader, WireV1SnapshotWriter,
    WireWasmConfig,
};

fn n(s: &str) -> Name {
    Name::from_str(s).expect("valid name")
}

fn wire_spec() -> ChainSpec {
    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let spec_path = manifest_dir.join("../../../specs/wire-testnet.toml");
    ChainSpec::from_toml_file(spec_path).expect("load wire-testnet.toml")
}

fn spring_spec() -> ChainSpec {
    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let spec_path = manifest_dir.join("../../../specs/vaulta.toml");
    ChainSpec::from_toml_file(spec_path).expect("load vaulta.toml")
}

fn sample_block_state(block_num: u32) -> WireBlockStateRow {
    let mut id_bytes = [0xABu8; 32];
    id_bytes[..4].copy_from_slice(&block_num.to_be_bytes());
    let block_id = Checksum256::from_bytes(id_bytes);

    let mut prev_bytes = [0x01u8; 32];
    prev_bytes[..4].copy_from_slice(&block_num.saturating_sub(1).to_be_bytes());

    let header = SysioHeader {
        timestamp: BlockSlot(86_400),
        producer: n("sysio"),
        previous: Checksum256::from_bytes(prev_bytes),
        ..SysioHeader::default()
    };

    WireBlockStateRow {
        block_id,
        header,
        activated_protocol_features: Some(Vec::new()),
        core: WireFinalityCore {
            links: vec![WireQcLink {
                source_block_num: block_num,
                target_block_num: block_num,
                is_strong: false,
            }],
            refs: Vec::new(),
            genesis_timestamp: BlockSlot(86_400),
        },
        active_finalizer_policy: None,
        active_proposer_policy: None,
        latest_proposed_proposer_policy: None,
        latest_pending_proposer_policy: None,
        proposed_finalizer_policies: Vec::new(),
        pending_finalizer_policy: None,
        latest_qc_claim_block_active_finalizer_policy: None,
        finalizer_policy_generation: 1,
        last_pending_finalizer_policy_digest: Checksum256::ZERO,
        last_pending_finalizer_policy_start_timestamp: BlockSlot(86_400),
        valid: None,
    }
}

struct SyntheticFixtureConfig {
    chain_id: Checksum256,
    header_version: u32,
    include_contract_roots: bool,
    omit_section: Option<WireSnapshotSection>,
    extra_unknown_section: Option<&'static str>,
    duplicate_dedup: bool,
    child_before_parent_perm: bool,
    preactivated_feature: bool,
    empty_kv_key: bool,
    block_summary_count: usize,
}

impl SyntheticFixtureConfig {
    fn valid(chain_id: Checksum256) -> Self {
        Self {
            chain_id,
            header_version: 1,
            include_contract_roots: false,
            omit_section: None,
            extra_unknown_section: None,
            duplicate_dedup: false,
            child_before_parent_perm: false,
            preactivated_feature: false,
            empty_kv_key: false,
            block_summary_count: 2,
        }
    }
}

fn build_synthetic_wire_snapshot(cfg: &SyntheticFixtureConfig) -> (Vec<u8>, [u8; 32]) {
    let mut w = WireV1SnapshotWriter::new();

    let maybe_write = |w: &mut WireV1SnapshotWriter,
                       sec: WireSnapshotSection,
                       write_fn: &dyn Fn(&mut WireV1SnapshotWriter)| {
        if cfg.omit_section != Some(sec) {
            write_fn(w);
        }
    };

    maybe_write(&mut w, WireSnapshotSection::ChainSnapshotHeader, &|w| {
        w.write_section(
            WireSnapshotSection::ChainSnapshotHeader,
            &[WireChainSnapshotHeader {
                version: cfg.header_version,
            }],
        )
        .expect("header");
    });

    maybe_write(&mut w, WireSnapshotSection::BlockState, &|w| {
        w.write_section(WireSnapshotSection::BlockState, &[sample_block_state(42)])
            .expect("block_state");
    });

    maybe_write(&mut w, WireSnapshotSection::Account, &|w| {
        w.write_section(
            WireSnapshotSection::Account,
            &[
                WireAccountRow {
                    name: n("sysio"),
                    recv_sequence: 10,
                    auth_sequence: 11,
                },
                WireAccountRow {
                    name: n("sysio.prods"),
                    recv_sequence: 0,
                    auth_sequence: 0,
                },
            ],
        )
        .expect("account");
    });

    maybe_write(&mut w, WireSnapshotSection::AccountMetadata, &|w| {
        w.write_section(
            WireSnapshotSection::AccountMetadata,
            &[WireAccountMetadataRow {
                name: n("sysio"),
                code_sequence: 1,
                abi_sequence: 1,
                code_hash: Checksum256::ZERO,
                abi: Vec::new(),
                last_code_update: 1_735_689_600_000_000,
                flags: 1,
                vm_type: 0,
                vm_version: 0,
            }],
        )
        .expect("account_metadata");
    });

    maybe_write(&mut w, WireSnapshotSection::GlobalProperty, &|w| {
        w.write_section(
            WireSnapshotSection::GlobalProperty,
            &[WireGlobalPropertyRow {
                configuration: WireChainConfig {
                    max_kv_key_size: 256,
                    max_kv_value_size: 262_144,
                    max_kv_secondary_key_size: 256,
                    ..WireChainConfig::default()
                },
                chain_id: cfg.chain_id,
                wasm_configuration: WireWasmConfig::default(),
            }],
        )
        .expect("global_property");
    });

    maybe_write(&mut w, WireSnapshotSection::ProtocolState, &|w| {
        let preactivated = if cfg.preactivated_feature {
            vec![Checksum256::from_bytes([0x55; 32])]
        } else {
            Vec::new()
        };
        w.write_section(
            WireSnapshotSection::ProtocolState,
            &[WireProtocolStateRow {
                activated_protocol_features: Vec::new(),
                preactivated_protocol_features: preactivated,
                whitelisted_intrinsics: Vec::new(),
            }],
        )
        .expect("protocol_state");
    });

    maybe_write(&mut w, WireSnapshotSection::DynamicGlobalProperty, &|w| {
        w.write_section(
            WireSnapshotSection::DynamicGlobalProperty,
            &[WireDynamicGlobalPropertyRow {
                global_action_sequence: 123,
            }],
        )
        .expect("dynamic_global_property");
    });

    maybe_write(&mut w, WireSnapshotSection::BlockSummary, &|w| {
        let summaries = vec![
            WireBlockSummaryRow {
                block_id: Checksum256::ZERO,
            };
            cfg.block_summary_count
        ];
        w.write_section(WireSnapshotSection::BlockSummary, &summaries)
            .expect("block_summary");
    });

    maybe_write(&mut w, WireSnapshotSection::Code, &|w| {
        w.write_section::<WireCodeRow>(WireSnapshotSection::Code, &[])
            .expect("code");
    });

    maybe_write(&mut w, WireSnapshotSection::TransactionDedup, &|w| {
        let mut rows = vec![
            WireTransactionDedupRow {
                trx_id: Checksum256::from_bytes([0x11; 32]),
                expiration: 1_735_700_000,
            },
            WireTransactionDedupRow {
                trx_id: Checksum256::from_bytes([0x22; 32]),
                expiration: 1_735_700_005,
            },
        ];
        if cfg.duplicate_dedup {
            rows[1].trx_id = rows[0].trx_id;
        }
        w.write_section(WireSnapshotSection::TransactionDedup, &rows)
            .expect("transaction_dedup");
    });

    maybe_write(&mut w, WireSnapshotSection::KvObject, &|w| {
        let key = if cfg.empty_kv_key {
            Vec::new()
        } else {
            b"primary-key-1".to_vec()
        };
        w.write_section(
            WireSnapshotSection::KvObject,
            &[WireKvRow {
                code: n("sysio"),
                payer: n("sysio"),
                key,
                value: b"hello-wire".to_vec(),
                table_id: 1,
            }],
        )
        .expect("kv_object");
    });

    maybe_write(&mut w, WireSnapshotSection::KvIndexObject, &|w| {
        w.write_section(
            WireSnapshotSection::KvIndexObject,
            &[WireKvIndexRow {
                code: n("sysio"),
                payer: n("sysio"),
                sec_key: b"sec-1".to_vec(),
                pri_key: b"primary-key-1".to_vec(),
                table_id: 1,
            }],
        )
        .expect("kv_index_object");
    });

    maybe_write(&mut w, WireSnapshotSection::Permission, &|w| {
        let owner_perm = WirePermissionRow {
            parent: Name::EMPTY,
            owner: n("sysio"),
            name: n("owner"),
            last_updated: 1_735_689_600_000_000,
            auth: WireAuthority {
                threshold: 1,
                keys: vec![
                    (SysioPublicKey::Standard(WirePublicKey::K1([0x02; 33])), 1),
                    (SysioPublicKey::Bls(WireBlsPublicKey([0xAA; 96])), 1),
                ],
                accounts: Vec::new(),
                waits: Vec::new(),
            },
        };
        let active_perm = WirePermissionRow {
            parent: n("owner"),
            owner: n("sysio"),
            name: n("active"),
            last_updated: 1_735_689_600_000_000,
            auth: WireAuthority {
                threshold: 1,
                keys: vec![(SysioPublicKey::Standard(WirePublicKey::K1([0x03; 33])), 1)],
                accounts: Vec::new(),
                waits: Vec::new(),
            },
        };
        let rows = if cfg.child_before_parent_perm {
            vec![active_perm, owner_perm]
        } else {
            vec![owner_perm, active_perm]
        };
        w.write_section(WireSnapshotSection::Permission, &rows)
            .expect("permission");
    });

    maybe_write(&mut w, WireSnapshotSection::PermissionLink, &|w| {
        w.write_section(
            WireSnapshotSection::PermissionLink,
            &[WirePermissionLinkRow {
                account: n("sysio"),
                code: n("sysio"),
                message_type: n("onblock"),
                required_permission: n("active"),
            }],
        )
        .expect("permission_link");
    });

    maybe_write(&mut w, WireSnapshotSection::Resource, &|w| {
        w.write_section(
            WireSnapshotSection::Resource,
            &[WireResourceRow {
                owner: n("sysio"),
                net_weight: -1,
                cpu_weight: -1,
                ram_bytes: -1,
                ..WireResourceRow::default()
            }],
        )
        .expect("resource");
    });

    maybe_write(&mut w, WireSnapshotSection::ResourcePending, &|w| {
        w.write_section::<WireResourcePendingRow>(WireSnapshotSection::ResourcePending, &[])
            .expect("resource_pending");
    });

    maybe_write(&mut w, WireSnapshotSection::ResourceLimitsState, &|w| {
        w.write_section(
            WireSnapshotSection::ResourceLimitsState,
            &[WireResourceLimitsStateRow::default()],
        )
        .expect("resource_limits_state");
    });

    maybe_write(&mut w, WireSnapshotSection::ResourceLimitsConfig, &|w| {
        w.write_section(
            WireSnapshotSection::ResourceLimitsConfig,
            &[WireResourceLimitsConfigRow::default()],
        )
        .expect("resource_limits_config");
    });

    if cfg.include_contract_roots {
        w.write_section(
            WireSnapshotSection::ContractRoot,
            &[WireContractRootRow {
                contract: n("sysio"),
                root_name: n("main"),
                block_num: 42,
                prev_root_bn: 41,
                root_id: Checksum256::from_bytes([0x33; 32]),
                prev_root_id: Checksum256::from_bytes([0x22; 32]),
                merkle_root: Checksum256::from_bytes([0x44; 32]),
            }],
        )
        .expect("contract_root");
    }

    if let Some(unknown_name) = cfg.extra_unknown_section {
        w.write_raw_section(unknown_name, 0, &[]);
    }

    w.finish()
}

/// Locates an index entry's fixed 56-byte metadata start (`data_offset`, `data_size`,
/// `row_count`, `hash`) inside a serialized WIRE v1 snapshot buffer.
fn find_index_entry_meta_offset(bytes: &[u8], section_name: &str) -> usize {
    let footer_start = bytes.len() - WIRE_FOOTER_SIZE;
    let index_offset = u64::from_le_bytes(
        bytes[footer_start + 36..footer_start + 44]
            .try_into()
            .unwrap(),
    ) as usize;
    let mut pos = index_offset;
    while pos < footer_start {
        let nul = bytes[pos..footer_start]
            .iter()
            .position(|&b| b == 0)
            .expect("nul");
        let name = std::str::from_utf8(&bytes[pos..pos + nul]).expect("utf8");
        let meta_start = pos + nul + 1;
        if name == section_name {
            return meta_start;
        }
        pos = meta_start + 56;
    }
    panic!("section {section_name} not found in index");
}

#[test]
fn valid_synthetic_wire_v1_snapshot_roundtrips_and_gates_by_chain_spec() {
    let w_spec = wire_spec();
    let s_spec = spring_spec();

    assert_eq!(SnapshotFormat::for_spec(&w_spec), SnapshotFormat::WireV1);
    assert_eq!(SnapshotFormat::for_spec(&s_spec), SnapshotFormat::SpringV8);

    let cfg = SyntheticFixtureConfig::valid(w_spec.network.chain_id);
    let (bytes, expected_root) = build_synthetic_wire_snapshot(&cfg);

    // Spring spec must be rejected without touching the payload.
    let spring_err =
        WireV1SnapshotReader::open_for_spec(&s_spec, &bytes, WireV1ReadOptions::default())
            .expect_err("Spring ChainSpec must reject WIRE v1 reader");
    assert!(spring_err.to_string().contains("wire_sysio_v1"));

    // Wire spec opens, verifies BLAKE3 hashes + root hash, and decodes all 18 sections strictly.
    let reader = WireV1SnapshotReader::open_for_spec(&w_spec, &bytes, WireV1ReadOptions::default())
        .expect("valid synthetic WIRE v1 snapshot must open");
    assert_eq!(reader.root_hash(), expected_root);
    assert_eq!(reader.index_entries().len(), 18);

    let summary = reader
        .validate_all_sections(None)
        .expect("all 18 sections must validate");
    assert_eq!(summary.schema_version, 1);
    assert_eq!(summary.root_hash, expected_root);
    assert_eq!(summary.chain_id, w_spec.network.chain_id);
    assert_eq!(summary.head_block_num, 42);
    assert_eq!(summary.section_count, 18);
    assert_eq!(summary.section_rows[&WireSnapshotSection::Account], 2);
    assert_eq!(
        summary.section_rows[&WireSnapshotSection::TransactionDedup],
        2
    );
    assert_eq!(summary.section_rows[&WireSnapshotSection::Permission], 2);
    assert_eq!(summary.section_rows[&WireSnapshotSection::KvObject], 1);
}

#[test]
fn optional_contract_roots_section_gated_by_processor_option() {
    let w_spec = wire_spec();
    let mut cfg = SyntheticFixtureConfig::valid(w_spec.network.chain_id);
    cfg.include_contract_roots = true;
    let (bytes, _) = build_synthetic_wire_snapshot(&cfg);

    // Rejected when Merkle processor is NOT enabled.
    let err = WireV1SnapshotReader::open_for_spec(&w_spec, &bytes, WireV1ReadOptions::default())
        .expect_err("unexpected contract_root_object must be rejected");
    assert!(err.to_string().contains("contract_root_object"));

    // Accepted when Merkle processor IS enabled.
    let reader = WireV1SnapshotReader::open_for_spec(
        &w_spec,
        &bytes,
        WireV1ReadOptions {
            expect_contract_roots: true,
            ..WireV1ReadOptions::default()
        },
    )
    .expect("contract_root_object must open when expected");
    let summary = reader
        .validate_all_sections(None)
        .expect("all 19 sections must validate");
    assert_eq!(summary.section_count, 19);
    assert_eq!(summary.section_rows[&WireSnapshotSection::ContractRoot], 1);

    // Conversely, missing contract_root_object when expected MUST be rejected.
    let mut cfg_no_roots = SyntheticFixtureConfig::valid(w_spec.network.chain_id);
    cfg_no_roots.include_contract_roots = false;
    let (bytes_no_roots, _) = build_synthetic_wire_snapshot(&cfg_no_roots);
    let missing = WireV1SnapshotReader::open_for_spec(
        &w_spec,
        &bytes_no_roots,
        WireV1ReadOptions {
            expect_contract_roots: true,
            ..WireV1ReadOptions::default()
        },
    )
    .expect_err("missing expected contract_root_object must be rejected");
    assert!(matches!(
        missing,
        SnapshotError::MissingSection("sysio::chain::contract_root_object")
    ));
}

#[test]
fn tampered_payload_section_hash_and_root_hash_are_rejected() {
    let w_spec = wire_spec();
    let cfg = SyntheticFixtureConfig::valid(w_spec.network.chain_id);
    let (orig, _) = build_synthetic_wire_snapshot(&cfg);

    // 1. Tamper 1 byte in account_object payload -> section BLAKE3 mismatch.
    let mut tampered_payload = orig.clone();
    let meta = find_index_entry_meta_offset(
        &tampered_payload,
        WireSnapshotSection::Account.section_name(),
    );
    let acct_offset =
        u64::from_le_bytes(tampered_payload[meta..meta + 8].try_into().unwrap()) as usize;
    tampered_payload[acct_offset] ^= 0xFF;
    let err = WireV1SnapshotReader::open_for_spec(
        &w_spec,
        &tampered_payload,
        WireV1ReadOptions::default(),
    )
    .expect_err("tampered payload must fail BLAKE3 check");
    assert!(err.to_string().contains("BLAKE3 section hash mismatch"));

    // 2. Tamper 1 byte in stored section hash inside index -> section BLAKE3 mismatch.
    let mut tampered_sec_hash = orig.clone();
    tampered_sec_hash[meta + 24] ^= 0x01;
    let err = WireV1SnapshotReader::open_for_spec(
        &w_spec,
        &tampered_sec_hash,
        WireV1ReadOptions::default(),
    )
    .expect_err("tampered section hash must fail BLAKE3 check");
    assert!(err.to_string().contains("BLAKE3 section hash mismatch"));

    // 3. Tamper 1 byte in footer root_hash -> root BLAKE3 mismatch.
    let mut tampered_root = orig.clone();
    let footer_start = tampered_root.len() - WIRE_FOOTER_SIZE;
    tampered_root[footer_start + 4] ^= 0x80;
    let err =
        WireV1SnapshotReader::open_for_spec(&w_spec, &tampered_root, WireV1ReadOptions::default())
            .expect_err("tampered root hash must fail BLAKE3 check");
    assert!(err.to_string().contains("BLAKE3 root hash mismatch"));
}

#[test]
fn untrusted_huge_zero_and_mutated_row_counts_are_rejected_without_allocation() {
    let w_spec = wire_spec();
    let cfg = SyntheticFixtureConfig::valid(w_spec.network.chain_id);
    let (orig, _) = build_synthetic_wire_snapshot(&cfg);
    let acct_meta =
        find_index_entry_meta_offset(&orig, WireSnapshotSection::Account.section_name());

    // 1. Huge row_count = u64::MAX (index metadata is NOT hashed, so digests remain valid!).
    let mut huge_rows = orig.clone();
    huge_rows[acct_meta + 16..acct_meta + 24].copy_from_slice(&u64::MAX.to_le_bytes());
    let err =
        WireV1SnapshotReader::open_for_spec(&w_spec, &huge_rows, WireV1ReadOptions::default())
            .expect_err("u64::MAX row_count must be rejected immediately");
    assert!(err.to_string().contains("exceeds payload byte size"));

    // 2. Huge row_count = 1_000_000_000 on a 48-byte account section -> rejected immediately.
    let mut billion_rows = orig.clone();
    billion_rows[acct_meta + 16..acct_meta + 24].copy_from_slice(&1_000_000_000u64.to_le_bytes());
    let err =
        WireV1SnapshotReader::open_for_spec(&w_spec, &billion_rows, WireV1ReadOptions::default())
            .expect_err("1e9 row_count must be rejected immediately");
    assert!(err.to_string().contains("exceeds payload byte size"));

    // 3. Mutate row_count to 0 on non-empty section -> rejected immediately (cannot hide rows).
    let mut zero_rows = orig.clone();
    zero_rows[acct_meta + 16..acct_meta + 24].copy_from_slice(&0u64.to_le_bytes());
    let err =
        WireV1SnapshotReader::open_for_spec(&w_spec, &zero_rows, WireV1ReadOptions::default())
            .expect_err("row_count=0 on non-empty section must be rejected");
    assert!(err.to_string().contains("row_count 0"));

    // 4. Mutate row_count down (1 instead of 2) -> rejected by exact byte consumption!
    let mut fewer_rows = orig.clone();
    fewer_rows[acct_meta + 16..acct_meta + 24].copy_from_slice(&1u64.to_le_bytes());
    let reader =
        WireV1SnapshotReader::open_for_spec(&w_spec, &fewer_rows, WireV1ReadOptions::default())
            .expect("container opens before row decode");
    let err = reader
        .validate_all_sections(None)
        .expect_err("row_count mutated down must leave trailing unread bytes and fail");
    assert!(err.to_string().contains("trailing unread bytes"));

    // 5. Mutate row_count up (3 instead of 2, still <= data_size=48) -> rejected on decode EOF!
    let mut extra_rows = orig.clone();
    extra_rows[acct_meta + 16..acct_meta + 24].copy_from_slice(&3u64.to_le_bytes());
    let reader =
        WireV1SnapshotReader::open_for_spec(&w_spec, &extra_rows, WireV1ReadOptions::default())
            .expect("container opens before row decode");
    let err = reader
        .validate_all_sections(None)
        .expect_err("row_count mutated up must fail with decode EOF");
    assert!(err.to_string().contains("row 2 decode failed"));
}

#[test]
fn unknown_missing_and_swapped_offset_sections_are_rejected() {
    let w_spec = wire_spec();

    // 1. Unknown section name (even with valid BLAKE3 digests) -> rejected.
    let mut cfg_unk = SyntheticFixtureConfig::valid(w_spec.network.chain_id);
    cfg_unk.extra_unknown_section = Some("sysio::chain::evil_unknown_object");
    let (bytes_unk, _) = build_synthetic_wire_snapshot(&cfg_unk);
    let err =
        WireV1SnapshotReader::open_for_spec(&w_spec, &bytes_unk, WireV1ReadOptions::default())
            .expect_err("unknown section must be rejected");
    assert!(err.to_string().contains("unknown WIRE v1 snapshot section"));

    // 2. Missing required section (omit transaction_dedup) -> MissingSection.
    let mut cfg_missing = SyntheticFixtureConfig::valid(w_spec.network.chain_id);
    cfg_missing.omit_section = Some(WireSnapshotSection::TransactionDedup);
    let (bytes_missing, _) = build_synthetic_wire_snapshot(&cfg_missing);
    let err =
        WireV1SnapshotReader::open_for_spec(&w_spec, &bytes_missing, WireV1ReadOptions::default())
            .expect_err("missing required section must be rejected");
    assert!(matches!(
        err,
        SnapshotError::MissingSection("sysio::chain::transaction_dedup")
    ));

    // 3. Swapped offsets between two equal-sized sections (valid BLAKE3 hashes!) -> rejected by
    //    physical section order check.
    let cfg = SyntheticFixtureConfig::valid(w_spec.network.chain_id);
    let (mut swapped, _) = build_synthetic_wire_snapshot(&cfg);
    // Account (2*24=48 bytes) vs BlockSummary (2*32=64 bytes): swap offsets & hashes of
    // Account and BlockSummary and recompute root hash so all digests pass!
    let acct_meta =
        find_index_entry_meta_offset(&swapped, WireSnapshotSection::Account.section_name());
    let bsum_meta =
        find_index_entry_meta_offset(&swapped, WireSnapshotSection::BlockSummary.section_name());
    let acct_slice: [u8; 56] = swapped[acct_meta..acct_meta + 56].try_into().unwrap();
    let bsum_slice: [u8; 56] = swapped[bsum_meta..bsum_meta + 56].try_into().unwrap();
    swapped[acct_meta..acct_meta + 56].copy_from_slice(&bsum_slice);
    swapped[bsum_meta..bsum_meta + 56].copy_from_slice(&acct_slice);
    // Recompute footer root_hash in stored index order.
    let footer_start = swapped.len() - WIRE_FOOTER_SIZE;
    let index_offset = u64::from_le_bytes(
        swapped[footer_start + 36..footer_start + 44]
            .try_into()
            .unwrap(),
    ) as usize;
    let mut pos = index_offset;
    let mut root_hasher = blake3::Hasher::new();
    while pos < footer_start {
        let nul = swapped[pos..footer_start]
            .iter()
            .position(|&b| b == 0)
            .unwrap();
        let meta = pos + nul + 1;
        root_hasher.update(&swapped[meta + 24..meta + 56]);
        pos = meta + 56;
    }
    swapped[footer_start + 4..footer_start + 36].copy_from_slice(root_hasher.finalize().as_bytes());
    let err = WireV1SnapshotReader::open_for_spec(&w_spec, &swapped, WireV1ReadOptions::default())
        .expect_err("swapped section offsets must be rejected by physical sequence guard");
    assert!(err.to_string().contains("physical section offset"));
}

#[test]
fn semantic_and_import_gate_invariants_are_enforced() {
    let w_spec = wire_spec();

    // 1. Wrong chain_id (with valid BLAKE3 hashes) -> rejected.
    let wrong_id = Checksum256::from_bytes([0x99; 32]);
    let (bytes, _) = build_synthetic_wire_snapshot(&SyntheticFixtureConfig::valid(wrong_id));
    let reader = WireV1SnapshotReader::open_for_spec(&w_spec, &bytes, WireV1ReadOptions::default())
        .expect("container valid");
    let err = reader
        .validate_all_sections(None)
        .expect_err("mismatched chain_id must be rejected");
    assert!(err.to_string().contains("chain_id"));

    // 2. Wrong chain_snapshot_header version (e.g. 8 instead of 1) -> UnsupportedVersion.
    let mut cfg_v8 = SyntheticFixtureConfig::valid(w_spec.network.chain_id);
    cfg_v8.header_version = 8;
    let (bytes, _) = build_synthetic_wire_snapshot(&cfg_v8);
    let reader = WireV1SnapshotReader::open_for_spec(&w_spec, &bytes, WireV1ReadOptions::default())
        .expect("container valid");
    let err = reader
        .validate_all_sections(None)
        .expect_err("schema version 8 must be rejected for WIRE v1");
    assert!(matches!(
        err,
        SnapshotError::UnsupportedVersion { found: 8, .. }
    ));

    // 3. Duplicate transaction ID in transaction_dedup -> rejected.
    let mut cfg_dup = SyntheticFixtureConfig::valid(w_spec.network.chain_id);
    cfg_dup.duplicate_dedup = true;
    let (bytes, _) = build_synthetic_wire_snapshot(&cfg_dup);
    let reader = WireV1SnapshotReader::open_for_spec(&w_spec, &bytes, WireV1ReadOptions::default())
        .expect("container valid");
    let err = reader
        .validate_all_sections(None)
        .expect_err("duplicate dedup trx_id must be rejected");
    assert!(err.to_string().contains("duplicate transaction ID"));

    // 4. Child permission before parent permission -> rejected.
    let mut cfg_perm = SyntheticFixtureConfig::valid(w_spec.network.chain_id);
    cfg_perm.child_before_parent_perm = true;
    let (bytes, _) = build_synthetic_wire_snapshot(&cfg_perm);
    let reader = WireV1SnapshotReader::open_for_spec(&w_spec, &bytes, WireV1ReadOptions::default())
        .expect("container valid");
    let err = reader
        .validate_all_sections(None)
        .expect_err("child permission before parent must be rejected");
    assert!(err.to_string().contains("before it was defined"));

    // 5. Non-empty preactivated protocol features -> rejected.
    let mut cfg_pre = SyntheticFixtureConfig::valid(w_spec.network.chain_id);
    cfg_pre.preactivated_feature = true;
    let (bytes, _) = build_synthetic_wire_snapshot(&cfg_pre);
    let reader = WireV1SnapshotReader::open_for_spec(&w_spec, &bytes, WireV1ReadOptions::default())
        .expect("container valid");
    let err = reader
        .validate_all_sections(None)
        .expect_err("preactivated protocol features must be rejected");
    assert!(err.to_string().contains("preactivated"));

    // 6. Empty KV key -> rejected.
    let mut cfg_kv = SyntheticFixtureConfig::valid(w_spec.network.chain_id);
    cfg_kv.empty_kv_key = true;
    let (bytes, _) = build_synthetic_wire_snapshot(&cfg_kv);
    let reader = WireV1SnapshotReader::open_for_spec(&w_spec, &bytes, WireV1ReadOptions::default())
        .expect("container valid");
    let err = reader
        .validate_all_sections(None)
        .expect_err("empty KV key must be rejected");
    assert!(err.to_string().contains("1..=1024"));

    // 7. Strict import gate rejects < 65,536 block summaries.
    let (bytes_small_bsum, _) =
        build_synthetic_wire_snapshot(&SyntheticFixtureConfig::valid(w_spec.network.chain_id));
    let reader = WireV1SnapshotReader::open_for_spec(
        &w_spec,
        &bytes_small_bsum,
        WireV1ReadOptions::strict_import(false),
    )
    .expect("container valid");
    let err = reader
        .validate_all_sections(None)
        .expect_err("strict import must require 65,536 block summaries");
    assert!(err.to_string().contains("65536"));
}

#[test]
fn container_bounds_and_section_limit_guards() {
    let w_spec = wire_spec();
    let cfg = SyntheticFixtureConfig::valid(w_spec.network.chain_id);
    let (orig, _) = build_synthetic_wire_snapshot(&cfg);

    // 1. Truncated below minimum size -> rejected.
    assert!(
        WireV1SnapshotReader::open_for_spec(&w_spec, &orig[..20], WireV1ReadOptions::default())
            .is_err()
    );

    // 2. num_sections > 256 -> rejected immediately.
    let mut too_many = orig.clone();
    let footer_start = too_many.len() - WIRE_FOOTER_SIZE;
    too_many[footer_start..footer_start + 4].copy_from_slice(&257u32.to_le_bytes());
    let err = WireV1SnapshotReader::open_for_spec(&w_spec, &too_many, WireV1ReadOptions::default())
        .expect_err("num_sections=257 must be rejected");
    assert!(err.to_string().contains("maximum 256"));

    // 3. index_offset pointing inside 8-byte header -> rejected.
    let mut bad_idx = orig.clone();
    bad_idx[footer_start + 36..footer_start + 44]
        .copy_from_slice(&((WIRE_HEADER_SIZE as u64) - 1).to_le_bytes());
    let err = WireV1SnapshotReader::open_for_spec(&w_spec, &bad_idx, WireV1ReadOptions::default())
        .expect_err("index_offset inside header must be rejected");
    assert!(err.to_string().contains("out of bounds"));

    // 4. Overlapping ranges (set AccountMetadata offset = Account offset) -> rejected.
    let mut overlap = orig.clone();
    let acct_meta =
        find_index_entry_meta_offset(&overlap, WireSnapshotSection::Account.section_name());
    let meta_meta = find_index_entry_meta_offset(
        &overlap,
        WireSnapshotSection::AccountMetadata.section_name(),
    );
    let acct_off: [u8; 8] = overlap[acct_meta..acct_meta + 8].try_into().unwrap();
    overlap[meta_meta..meta_meta + 8].copy_from_slice(&acct_off);
    let err = WireV1SnapshotReader::open_for_spec(&w_spec, &overlap, WireV1ReadOptions::default())
        .expect_err("overlapping section ranges must be rejected");
    assert!(err.to_string().contains("overlap"));

    // Ensure unused FcEncode/FcWriter sanity check: WireChainSnapshotHeader encodes to 4 bytes.
    let mut fw = FcWriter::new();
    WireChainSnapshotHeader { version: 1 }
        .fc_encode(&mut fw)
        .unwrap();
    assert_eq!(fw.as_slice(), &1u32.to_le_bytes());
}

#[test]
fn unhashed_gaps_and_conflicting_expected_chain_id_are_rejected() {
    let w_spec = wire_spec();
    let cfg = SyntheticFixtureConfig::valid(w_spec.network.chain_id);
    let (orig, _) = build_synthetic_wire_snapshot(&cfg);

    // 1. Insert a 16-byte unhashed trailing gap between the last section payload and the index.
    //    All section offsets, sizes, hashes, and the footer root_hash remain valid!
    let footer_start = orig.len() - WIRE_FOOTER_SIZE;
    let orig_index_offset = u64::from_le_bytes(
        orig[footer_start + 36..footer_start + 44]
            .try_into()
            .unwrap(),
    ) as usize;
    let mut trailing_gap = Vec::with_capacity(orig.len() + 16);
    trailing_gap.extend_from_slice(&orig[..orig_index_offset]);
    trailing_gap.extend_from_slice(&[0xDEu8; 16]); // unhashed gap!
    trailing_gap.extend_from_slice(&orig[orig_index_offset..]);
    let new_footer_start = trailing_gap.len() - WIRE_FOOTER_SIZE;
    let new_index_offset = (orig_index_offset + 16) as u64;
    trailing_gap[new_footer_start + 36..new_footer_start + 44]
        .copy_from_slice(&new_index_offset.to_le_bytes());

    let err =
        WireV1SnapshotReader::open_for_spec(&w_spec, &trailing_gap, WireV1ReadOptions::default())
            .expect_err("unhashed trailing gap before index must be rejected");
    assert!(err.to_string().contains("unhashed trailing gap"));

    // 2. Insert an 8-byte unhashed gap between the 8-byte header and the first section payload.
    let mut leading_gap = Vec::with_capacity(orig.len() + 8);
    leading_gap.extend_from_slice(&orig[..WIRE_HEADER_SIZE]);
    leading_gap.extend_from_slice(&[0xAAu8; 8]); // unhashed gap!
    leading_gap.extend_from_slice(&orig[WIRE_HEADER_SIZE..]);
    // Shift every section's data_offset and index_offset by +8 so all hashes still match!
    let lg_footer_start = leading_gap.len() - WIRE_FOOTER_SIZE;
    let lg_index_offset = (orig_index_offset + 8) as u64;
    leading_gap[lg_footer_start + 36..lg_footer_start + 44]
        .copy_from_slice(&lg_index_offset.to_le_bytes());
    let mut pos = lg_index_offset as usize;
    while pos < lg_footer_start {
        let nul = leading_gap[pos..lg_footer_start]
            .iter()
            .position(|&b| b == 0)
            .unwrap();
        let meta = pos + nul + 1;
        let off = u64::from_le_bytes(leading_gap[meta..meta + 8].try_into().unwrap()) + 8;
        leading_gap[meta..meta + 8].copy_from_slice(&off.to_le_bytes());
        pos = meta + 56;
    }
    let err =
        WireV1SnapshotReader::open_for_spec(&w_spec, &leading_gap, WireV1ReadOptions::default())
            .expect_err("unhashed gap before first section must be rejected");
    assert!(err.to_string().contains("unhashed gap"));

    // 3. Conflicting caller `expected_chain_id` vs spec-bound `chain_id` MUST error instead of
    //    silently overriding.
    let reader = WireV1SnapshotReader::open_for_spec(&w_spec, &orig, WireV1ReadOptions::default())
        .expect("valid container");
    let other_id = Checksum256::from_bytes([0x42; 32]);
    let err = reader
        .validate_all_sections(Some(other_id))
        .expect_err("conflicting caller expected_chain_id must be rejected");
    assert!(
        err.to_string()
            .contains("conflicts with ChainSpec chain_id")
    );
    // Matching caller `expected_chain_id` succeeds.
    reader
        .validate_all_sections(Some(w_spec.network.chain_id))
        .expect("matching caller expected_chain_id must succeed");
}
