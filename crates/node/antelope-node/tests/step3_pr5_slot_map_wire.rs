//! Step 3 PR 5 exhaustive raw-slot byte (`0..=255`) and corrupt/truncated payload refusal tests
//! across the node wire boundaries:
//! - `crates/node/antelope-node/src/deep_api.rs` (`finalized_scan_prefix_bounded`,
//!   `is_contract_table_slot`, `MSG_SCAN_PREFIX`, `MSG_SUBSCRIBE_DELTAS`, `BLOCK_APPLIED` /
//!   `BLOCK_REVERTED` mutation decoding)
//! - `crates/node/antelope-node/src/wormwire.rs` (`is_contract_table_slot`,
//!   `decode_exec_block_applied`, `WormDbPushConfig::validate`, `matches_mutation`)

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use antelope_node::deep_api::{
    DeepApiClient, DeepApiConfig, DeepApiError, DeepApiStatus, DeepDeltaArchive, DeepScanResult,
    DeepStateSource, ERR_BAD_REQUEST, MSG_BLOCK_APPLIED, MSG_BLOCK_REVERTED, ScanSlotPolicy,
    decode_stream_event_with_slot_map, decode_subscribe_filter_with_slot_map,
    finalized_scan_prefix_bounded, finalized_scan_prefix_bounded_with_slot_map,
    is_contract_table_slot_with_slot_map as deep_is_contract_table_slot_with_slot_map,
};
use antelope_node::wormwire::{
    WormDbExecBlockApplied, WormDbMutationRecord, WormDbPushConfig, WormWireError,
    decode_exec_block_applied, decode_exec_block_applied_with_slot_map, encode_exec_block_applied,
    is_contract_table_slot,
    is_contract_table_slot_with_slot_map as worm_is_contract_table_slot_with_slot_map,
};
use antelope_node::{ModuleTableDeclaration, SlotMap};
use antelope_primitives::Checksum256;
use antelope_state::{MemBackend, NUM_STORAGE_SLOTS, StorageSlot};

const CONTRACT_SLOTS: [u8; 12] = [
    StorageSlot::TableId as u8,
    StorageSlot::KeyValue as u8,
    StorageSlot::Index64 as u8,
    StorageSlot::Index128 as u8,
    StorageSlot::Index256 as u8,
    StorageSlot::IndexDouble as u8,
    StorageSlot::IndexLongDouble as u8,
    StorageSlot::Index64BySecondary as u8,
    StorageSlot::Index128BySecondary as u8,
    StorageSlot::Index256BySecondary as u8,
    StorageSlot::IndexDoubleBySecondary as u8,
    StorageSlot::IndexLongDoubleBySecondary as u8,
];

fn test_v0_slot_map() -> SlotMap {
    SlotMap::from_declarations(&[
        ModuleTableDeclaration::new("test_v0_state"),
        ModuleTableDeclaration::new("test_v0_hot_lookup").with_l1_point_lookup_cache(),
    ])
    .expect("valid test_v0 slot map")
}

/// Builds a raw `SUBSCRIBE_DELTAS` wire payload with a single raw `table_id` entry.
fn build_raw_subscribe_payload(raw_table_id: u8) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&1u32.to_be_bytes()); // start_block_num
    out.extend_from_slice(&16u32.to_be_bytes()); // initial_credits
    out.push(0x01); // flags = SUB_FLAG_INCLUDE_MUTATIONS
    out.extend_from_slice(&1u32.to_be_bytes()); // tables_len = 1
    out.push(raw_table_id);
    out.extend_from_slice(&0u32.to_be_bytes()); // contract_codes_len = 0
    out.extend_from_slice(&0u32.to_be_bytes()); // action_filters_len = 0
    out
}

/// Builds a raw `BLOCK_APPLIED` wire payload containing one mutation with `raw_table_id`.
fn build_raw_block_applied_payload(raw_table_id: u8) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&10u32.to_be_bytes()); // block_num
    out.extend_from_slice(&[0x10; 32]); // block_id
    out.extend_from_slice(&[0x09; 32]); // previous_id
    out.extend_from_slice(&1_000_000i64.to_be_bytes()); // timestamp_us
    out.extend_from_slice(&42u64.to_be_bytes()); // producer
    out.extend_from_slice(&5u32.to_be_bytes()); // lib_block_num
    out.extend_from_slice(&1u32.to_be_bytes()); // mutations_len = 1
    out.push(0); // is_delete = false
    out.push(raw_table_id);
    out.extend_from_slice(&2u32.to_be_bytes()); // key_len
    out.extend_from_slice(b"k1");
    out.extend_from_slice(&2u32.to_be_bytes()); // val_len
    out.extend_from_slice(b"v1");
    out.push(0); // decoded_json = None
    out.extend_from_slice(&0u32.to_be_bytes()); // actions_len = 0
    out
}

/// Builds a raw `BLOCK_REVERTED` wire payload containing one restore mutation with `raw_table_id`.
fn build_raw_block_reverted_payload(raw_table_id: u8) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&10u32.to_be_bytes()); // block_num
    out.extend_from_slice(&[0x10; 32]); // block_id
    out.extend_from_slice(&9u32.to_be_bytes()); // new_head_block_num
    out.extend_from_slice(&[0x09; 32]); // new_head_block_id
    out.extend_from_slice(&1u32.to_be_bytes()); // restore_len = 1
    out.push(1); // is_delete = true
    out.push(raw_table_id);
    out.extend_from_slice(&2u32.to_be_bytes()); // key_len
    out.extend_from_slice(b"k1");
    out.extend_from_slice(&0u32.to_be_bytes()); // val_len = 0
    out.push(0); // decoded_json = None
    out
}

#[test]
fn deep_api_exhaustive_raw_slot_bytes_0_to_255_and_corrupt_payloads() {
    let backend = MemBackend::new();
    let spring_map = SlotMap::spring();
    let tv0_map = test_v0_slot_map();

    for raw in 0u8..=u8::MAX {
        // 1. `finalized_scan_prefix_bounded` (Spring) & `_with_slot_map` (test_v0):
        //    Only core slots `0..=33` succeed; retired `34`/`35`, unmapped core `36..=63`,
        //    unassigned module `66..=255`, and non-core module slots `64`/`65` fail with 400.
        let spring_scan = finalized_scan_prefix_bounded(&backend, raw, b"", None, 10, 4096);
        let tv0_scan = finalized_scan_prefix_bounded_with_slot_map(
            &backend, &tv0_map, raw, b"", None, 10, 4096,
        );
        if (raw as usize) < NUM_STORAGE_SLOTS {
            assert!(
                spring_scan.is_ok(),
                "Spring scan core slot {raw} must succeed"
            );
            assert!(
                tv0_scan.is_ok(),
                "test_v0 scan core slot {raw} must succeed"
            );
        } else {
            assert!(
                matches!(
                    spring_scan,
                    Err(DeepApiError::ServerError {
                        code: ERR_BAD_REQUEST,
                        ..
                    })
                ),
                "Spring scan raw slot {raw} must fail with ERR_BAD_REQUEST, got {spring_scan:?}"
            );
            assert!(
                matches!(
                    tv0_scan,
                    Err(DeepApiError::ServerError {
                        code: ERR_BAD_REQUEST,
                        ..
                    })
                ),
                "test_v0 scan raw slot {raw} must fail with ERR_BAD_REQUEST, got {tv0_scan:?}"
            );
            if let Err(DeepApiError::ServerError { message, .. }) = &tv0_scan {
                assert!(
                    !message.contains("test_v0_state") && !message.contains("test_v0_hot_lookup"),
                    "SCAN_PREFIX error must not leak internal module table names: {message}"
                );
            }
        }

        // 2. `is_contract_table_slot_with_slot_map`: strictly the 12 core contract slots.
        let expected_contract = CONTRACT_SLOTS.contains(&raw);
        assert_eq!(
            deep_is_contract_table_slot_with_slot_map(&spring_map, raw),
            expected_contract,
            "Spring is_contract_table_slot({raw})"
        );
        assert_eq!(
            deep_is_contract_table_slot_with_slot_map(&tv0_map, raw),
            expected_contract,
            "test_v0 is_contract_table_slot({raw})"
        );

        // 3. `decode_subscribe_filter_with_slot_map` (core-only, matching SCAN_PREFIX):
        let sub_payload = build_raw_subscribe_payload(raw);
        let spring_sub = decode_subscribe_filter_with_slot_map(&sub_payload, &spring_map);
        let tv0_sub = decode_subscribe_filter_with_slot_map(&sub_payload, &tv0_map);
        if (raw as usize) < NUM_STORAGE_SLOTS {
            assert!(spring_sub.is_ok(), "Spring subscribe core slot {raw}");
            assert!(tv0_sub.is_ok(), "test_v0 subscribe core slot {raw}");
        } else {
            assert!(
                spring_sub.is_err(),
                "Spring subscribe must refuse retired/unmapped slot {raw}"
            );
            assert!(
                tv0_sub.is_err(),
                "test_v0 subscribe must refuse non-core/retired/unmapped slot {raw}"
            );
        }

        // 4. `decode_stream_event_with_slot_map` (`BLOCK_APPLIED` + `BLOCK_REVERTED` restore):
        for (msg_type, payload) in [
            (MSG_BLOCK_APPLIED, build_raw_block_applied_payload(raw)),
            (MSG_BLOCK_REVERTED, build_raw_block_reverted_payload(raw)),
        ] {
            let spring_ev = decode_stream_event_with_slot_map(msg_type, &payload, &spring_map);
            let tv0_ev = decode_stream_event_with_slot_map(msg_type, &payload, &tv0_map);
            if (raw as usize) < NUM_STORAGE_SLOTS {
                assert!(spring_ev.is_ok());
                assert!(tv0_ev.is_ok());
            } else {
                assert!(
                    spring_ev.is_err(),
                    "Spring stream event 0x{msg_type:02x} must refuse slot {raw}"
                );
                if raw == 64 || raw == 65 {
                    assert!(tv0_ev.is_ok());
                } else {
                    assert!(
                        tv0_ev.is_err(),
                        "test_v0 stream event 0x{msg_type:02x} must refuse slot {raw}"
                    );
                }
            }
        }
    }

    // Corrupt / truncated payloads must fail closed at every cut point.
    let valid_sub = build_raw_subscribe_payload(StorageSlot::KeyValue as u8);
    for cut in 0..valid_sub.len() {
        assert!(decode_subscribe_filter_with_slot_map(&valid_sub[..cut], &spring_map).is_err());
    }
    let valid_applied = build_raw_block_applied_payload(StorageSlot::KeyValue as u8);
    for cut in 0..valid_applied.len() {
        assert!(
            decode_stream_event_with_slot_map(
                MSG_BLOCK_APPLIED,
                &valid_applied[..cut],
                &spring_map
            )
            .is_err()
        );
    }
    let valid_reverted = build_raw_block_reverted_payload(StorageSlot::KeyValue as u8);
    for cut in 0..valid_reverted.len() {
        // 72 bytes is a valid legacy BLOCK_REVERTED frame with empty restore list.
        if cut == 72 {
            continue;
        }
        assert!(
            decode_stream_event_with_slot_map(
                MSG_BLOCK_REVERTED,
                &valid_reverted[..cut],
                &spring_map
            )
            .is_err(),
            "cut at {cut} must fail"
        );
    }
}

struct StubDeepState {
    backend: Arc<MemBackend>,
    slot_map: SlotMap,
}

impl DeepStateSource for StubDeepState {
    fn status(&self) -> DeepApiStatus {
        DeepApiStatus {
            chain_id: Checksum256([0x11; 32]),
            head_block_num: 1,
            head_block_id: Checksum256([0x22; 32]),
            lib_block_num: 1,
            lib_block_id: Checksum256([0x22; 32]),
            latest_state_commitment: None,
            delta_begin_block: 0,
            delta_end_block: 0,
        }
    }

    fn scan_prefix(
        &self,
        slot_id: u8,
        prefix: &[u8],
        after_key: Option<&[u8]>,
        limit: usize,
    ) -> Result<DeepScanResult, DeepApiError> {
        finalized_scan_prefix_bounded_with_slot_map(
            &*self.backend,
            &self.slot_map,
            slot_id,
            prefix,
            after_key,
            limit,
            0,
        )
    }

    fn scan_contract_rows(
        &self,
        _code: u64,
        _scope: Option<u64>,
        _table: Option<u64>,
        _after_key: Option<&[u8]>,
        _limit: usize,
    ) -> Result<DeepScanResult, DeepApiError> {
        Ok(DeepScanResult {
            lib_block_num: 1,
            lib_block_id: Checksum256([0x22; 32]),
            rows: vec![],
            next_cursor: None,
            has_more: false,
        })
    }

    fn raw_abi(&self, _account: u64) -> Option<Vec<u8>> {
        None
    }
}

#[tokio::test]
async fn deep_api_live_server_refuses_all_retired_and_unknown_slot_ids_0_to_255() {
    let tv0_map = test_v0_slot_map();
    let backend = Arc::new(MemBackend::new());
    let state: Arc<dyn DeepStateSource> = Arc::new(StubDeepState {
        backend,
        slot_map: tv0_map.clone(),
    });
    let archive = Arc::new(DeepDeltaArchive::new(16));
    let mut cfg = DeepApiConfig::new(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0));
    cfg.scan_slots = ScanSlotPolicy::All;
    cfg.slot_map = tv0_map;

    let server = antelope_node::deep_api::DeepApiServer::bind(cfg, state, archive)
        .await
        .expect("bind deep api server");
    let addr = server.local_addr();
    let mut client =
        DeepApiClient::connect_with_options(addr, None, 1024 * 1024, Duration::from_secs(5))
            .await
            .expect("connect deep api client");

    for raw in 0u8..=u8::MAX {
        let res = client.scan_prefix(raw, b"", None, 1, false).await;
        if (raw as usize) < NUM_STORAGE_SLOTS {
            assert!(res.is_ok(), "live SCAN_PREFIX core slot {raw} must succeed");
        } else {
            assert!(
                matches!(
                    res,
                    Err(DeepApiError::ServerError {
                        code: ERR_BAD_REQUEST,
                        ..
                    })
                ),
                "live SCAN_PREFIX slot {raw} must fail with ERR_BAD_REQUEST, got {res:?}"
            );
            if let Err(DeepApiError::ServerError { message, .. }) = &res {
                assert!(
                    !message.contains("test_v0_state") && !message.contains("test_v0_hot_lookup"),
                    "live SCAN_PREFIX error must not leak internal module table names: {message}"
                );
            }
        }
    }

    let _ = server.shutdown().await;
}

#[test]
fn wormwire_exhaustive_raw_slot_bytes_0_to_255_and_corrupt_exec_payloads() {
    let spring_map = SlotMap::spring();
    let tv0_map = test_v0_slot_map();

    for raw in 0u8..=u8::MAX {
        // 1. `is_contract_table_slot` & `_with_slot_map`
        let expected_contract = CONTRACT_SLOTS.contains(&raw);
        assert_eq!(is_contract_table_slot(raw), expected_contract);
        assert_eq!(
            worm_is_contract_table_slot_with_slot_map(&spring_map, raw),
            expected_contract
        );
        assert_eq!(
            worm_is_contract_table_slot_with_slot_map(&tv0_map, raw),
            expected_contract
        );

        // 2. `decode_exec_block_applied` & `_with_slot_map`
        let payload = WormDbExecBlockApplied {
            previous_id: Checksum256([0x11; 32]),
            timestamp_us: 1_234_567,
            producer: 77,
            lib_block_num: 10,
            flags: 0,
            mutations: vec![WormDbMutationRecord::upsert(
                raw,
                b"k".to_vec(),
                b"v".to_vec(),
            )],
            actions: vec![],
        };
        let wire = encode_exec_block_applied(&payload).expect("encode exec payload");
        let spring_dec = decode_exec_block_applied(&wire);
        let tv0_dec = decode_exec_block_applied_with_slot_map(&wire, &tv0_map);

        if (raw as usize) < NUM_STORAGE_SLOTS {
            assert_eq!(spring_dec.expect("valid core slot"), payload);
            assert_eq!(tv0_dec.expect("valid core slot"), payload);
        } else {
            assert!(
                matches!(spring_dec, Err(WormWireError::Codec(_))),
                "Spring EXEC decode must refuse slot {raw}"
            );
            if raw == 64 || raw == 65 {
                assert_eq!(tv0_dec.expect("registered test_v0 module slot"), payload);
            } else {
                assert!(
                    matches!(tv0_dec, Err(WormWireError::Codec(_))),
                    "test_v0 EXEC decode must refuse slot {raw}"
                );
            }
        }

        // 3. `WormDbPushConfig::validate` & `matches_mutation`
        let spring_cfg = WormDbPushConfig {
            tables: vec![raw],
            slot_map: spring_map.clone(),
            ..WormDbPushConfig::default()
        };
        let tv0_cfg = WormDbPushConfig {
            tables: vec![raw],
            slot_map: tv0_map.clone(),
            ..WormDbPushConfig::default()
        };
        let mut_rec = WormDbMutationRecord::upsert(raw, b"k".to_vec(), b"v".to_vec());
        if (raw as usize) < NUM_STORAGE_SLOTS {
            assert!(spring_cfg.validate().is_ok());
            assert!(tv0_cfg.validate().is_ok());
            assert!(spring_cfg.matches_mutation(&mut_rec));
            assert!(tv0_cfg.matches_mutation(&mut_rec));
        } else {
            assert!(
                matches!(spring_cfg.validate(), Err(WormWireError::InvalidConfig(_))),
                "Spring WormDbPushConfig::validate must refuse slot {raw}"
            );
            assert!(
                !spring_cfg.matches_mutation(&mut_rec),
                "Spring matches_mutation must refuse slot {raw}"
            );
            if raw == 64 || raw == 65 {
                assert!(tv0_cfg.validate().is_ok());
                assert!(tv0_cfg.matches_mutation(&mut_rec));
            } else {
                assert!(
                    matches!(tv0_cfg.validate(), Err(WormWireError::InvalidConfig(_))),
                    "test_v0 WormDbPushConfig::validate must refuse slot {raw}"
                );
                assert!(
                    !tv0_cfg.matches_mutation(&mut_rec),
                    "test_v0 matches_mutation must refuse slot {raw}"
                );
            }
        }
    }

    // Truncated & corrupt EXEC payloads must fail closed.
    let valid_wire = encode_exec_block_applied(&WormDbExecBlockApplied {
        previous_id: Checksum256([0x11; 32]),
        timestamp_us: 1,
        producer: 2,
        lib_block_num: 3,
        flags: 0,
        mutations: vec![WormDbMutationRecord::upsert(
            StorageSlot::KeyValue as u8,
            b"abc".to_vec(),
            b"def".to_vec(),
        )],
        actions: vec![],
    })
    .unwrap();
    for cut in 0..valid_wire.len() {
        assert!(
            decode_exec_block_applied(&valid_wire[..cut]).is_err(),
            "truncated EXEC payload at {cut} must fail"
        );
    }
    let mut bad_ver = valid_wire.clone();
    bad_ver[0] = 99;
    assert!(decode_exec_block_applied(&bad_ver).is_err());

    let mut trailing = valid_wire;
    trailing.push(0x00);
    assert!(decode_exec_block_applied(&trailing).is_err());
}
