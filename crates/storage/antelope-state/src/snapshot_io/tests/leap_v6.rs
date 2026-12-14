use super::*;
use crate::{Float64Key, Float128Key, Key256, MdbxBackend, MdbxOptions};

// Only the block state is from the public WAX archive. All account and contract
// data is synthetic; this is a format and recovery test, not a mainnet state root.
const LEGACY: &[u8] = include_bytes!(
    "../../../../../core/antelope-chain/tests/fixtures/wax_471480332_v6_block_state.fc"
);

fn section(out: &mut Vec<u8>, name: &str, rows: u64, payload: &[u8]) {
    let size = (9 + name.len() + payload.len()) as u64;
    out.extend_from_slice(&size.to_le_bytes());
    out.extend_from_slice(&rows.to_le_bytes());
    out.extend_from_slice(name.as_bytes());
    out.push(0);
    out.extend_from_slice(payload);
}

fn image(name: &str, rows: u64, tables: &[u8]) -> Vec<u8> {
    let mut out = MAGIC.to_le_bytes().to_vec();
    out.extend_from_slice(&FILE_FORMAT_VERSION.to_le_bytes());
    section(&mut out, SEC_HEADER, 1, &6u32.to_le_bytes());
    section(&mut out, SEC_BLOCK_STATE, 1, LEGACY);
    let state = minimal_state_with_singletons();
    for (name, slot) in [
        (SEC_GLOBAL_PROP, StorageSlot::GlobalProperty),
        (SEC_PROTOCOL_STATE, StorageSlot::ProtocolState),
        (SEC_DYN_GLOBAL_PROP, StorageSlot::DynamicGlobalProperty),
        (SEC_RESOURCE_LIMITS_STATE, StorageSlot::ResourceLimitsState),
        (
            SEC_RESOURCE_LIMITS_CONFIG,
            StorageSlot::ResourceLimitsConfig,
        ),
    ] {
        let mut raw = state.get_slot(slot, &SINGLETON_KEY).unwrap().unwrap();
        if name == SEC_GLOBAL_PROP {
            // Add a proposed height, nonzero KV limits, and a distinctive WASM limit.
            raw.splice(..1, [1, 3, 0, 0, 0]);
            let wasm = raw.len() - 11 * 4;
            raw[wasm..wasm + 4].copy_from_slice(&1234u32.to_le_bytes());
            raw.splice(wasm..wasm, [0xde; 12]);
        }
        section(&mut out, name, 1, &raw);
    }
    // Spring exports the complete 16-bit TaPoS ring even when most slots are zero.
    let mut ring = vec![0; 65_536 * 32];
    let bs = crate::types::BlockHeaderStateLegacyV3::decode(&mut BinReader::new(LEGACY)).unwrap();
    let offset = usize::from(bs.block_num as u16) * 32;
    ring[offset..offset + 32].copy_from_slice(&bs.id);
    section(&mut out, SEC_BLOCK_SUMMARY, 65_536, &ring);
    for empty in [
        SEC_ACCOUNT,
        SEC_ACCOUNT_META,
        SEC_ACCOUNT_RAM_CORR,
        SEC_TRANSACTION,
        SEC_GEN_TRANSACTION,
        SEC_CODE,
        SEC_PERMISSION,
        SEC_PERMISSION_LINK,
        SEC_RESOURCE_LIMITS,
        SEC_RESOURCE_USAGE,
    ] {
        section(&mut out, empty, 0, &[]);
    }
    section(&mut out, name, rows, tables);
    out.extend_from_slice(&u64::MAX.to_le_bytes());
    out
}

fn table(code: u64, count: u32) -> BinWriter {
    let mut w = BinWriter::new();
    TableIdRow {
        code,
        scope: 2,
        table: 3,
        payer: 4,
        count,
    }
    .encode(&mut w);
    w
}

#[test]
fn mainnet_checkpoint_and_all_six_groups_survive_spill_restart_and_v8_export() {
    let key_bytes = std::array::from_fn(|i| (i + 1) as u8);
    let quad_bytes = 0x3fff_1122_3344_5566_7788_99aa_bbcc_ddeeu128.to_le_bytes();
    let mut w = table(9, 1);
    w.write_u8(1);
    w.write_u64(42);
    w.write_u64(4);
    w.write_bytes(b"other table");
    w.write_raw(&[0; 5]);
    w.write_raw(table(1, 205).as_slice());
    w.write_varuint32(200);
    for pk in 0..200 {
        w.write_u64(pk);
        w.write_u64(7);
        w.write_bytes(&[pk as u8; 140]);
    }
    for secondary in [
        &17u64.to_le_bytes()[..],
        &19u128.to_le_bytes(),
        &key_bytes,
        &(-0.0f64).to_le_bytes(),
        &quad_bytes,
    ] {
        w.write_u8(1);
        w.write_u64(42);
        w.write_u64(8);
        w.write_raw(secondary);
    }
    let raw = image("contract_tables", 220, w.as_slice());
    let tmp = TempDir::new().unwrap();
    let path = tmp.path().join("wax.bin.zst");
    std::fs::write(&path, zstd::encode_all(raw.as_slice(), 1).unwrap()).unwrap();
    let db = tmp.path().join("state");
    let load = MdbxBackend::bulk_import_v8_snapshot_into_dir(
        &db,
        MdbxOptions::default(),
        SnapshotInput::Path(&path),
        SnapshotLoadOptions {
            sort_memory_bytes: 32768,
            temp_dir: Some(tmp.path().join("sort")),
        },
    )
    .unwrap();
    assert_eq!(
        (
            load.version,
            load.standard_sections_loaded,
            load.head_block_num
        ),
        (6, 19, Some(471480332))
    );
    let state =
        ChainState::open_mdbx(&db, DurabilityMode::Durable, ReversibleLimits::default()).unwrap();
    assert!(!state.has_incomplete_snapshot_load().unwrap());
    let ckpt = state.get_finalized_checkpoint().unwrap().unwrap();
    assert_eq!(
        Checksum256::from_bytes(ckpt.block_id).to_string(),
        "1c1a380ce943b7f9bd12373cafefeddfcc6c8931c83b3cd57c79d2b123f25d5e"
    );
    assert_eq!(
        state.get_block_state_raw().unwrap().unwrap(),
        [&[1][..], LEGACY, &[0]].concat()
    );
    let gp = state.get_global_property().unwrap().unwrap();
    assert_eq!(gp.proposed_schedule_block_num, Some(3));
    assert_eq!(gp.chain_id, [0xcc; 32]);
    assert_eq!(gp.wasm_configuration.max_mutable_global_bytes, 1234);
    assert_eq!(
        state.kv_get_value(9, 2, 3, 42).unwrap().unwrap(),
        b"other table"
    );
    assert_eq!(state.kv_get_value(1, 2, 3, 42).unwrap().unwrap(), [42; 140]);
    assert_eq!(state.get_table_id(1, 2, 3).unwrap().unwrap().count, 205);
    assert_eq!(
        state.idx64_find_secondary(1, 2, 3, 17).unwrap(),
        Some((42, 17))
    );
    assert_eq!(
        state.idx128_find_secondary(1, 2, 3, 19).unwrap(),
        Some((42, 19))
    );
    let key = Key256::from_le_bytes(key_bytes);
    assert_eq!(
        state.idx256_find_secondary(1, 2, 3, key).unwrap(),
        Some((42, key))
    );
    let zero = Float64Key::new(0.0).unwrap();
    assert_eq!(
        state
            .idx_double_find_secondary(1, 2, 3, zero)
            .unwrap()
            .unwrap()
            .0,
        42
    );
    let quad = Float128Key::from_bytes(quad_bytes).unwrap();
    assert_eq!(
        state.idx_long_double_find_secondary(1, 2, 3, quad).unwrap(),
        Some((42, quad))
    );

    let mut out = Vec::new();
    state.export_to_v8_snapshot_writer(&mut out).unwrap();
    let mut copy = ChainState::new_in_memory(ReversibleLimits::default());
    let sum = copy.load_from_v8_snapshot(out.as_slice()).unwrap();
    assert_eq!(
        (
            sum.version,
            sum.standard_sections_loaded,
            sum.trailing_extensions_preserved
        ),
        (8, 25, 0)
    );
    for slot in StorageSlot::ALL {
        let entries = |backend: &dyn FinalizedBackend| {
            let mut digest = Sha256::new();
            backend
                .for_each_in_slot(slot, &mut |k, v| {
                    digest.update((k.len() as u64).to_le_bytes());
                    digest.update(k);
                    digest.update((v.len() as u64).to_le_bytes());
                    digest.update(v);
                    Ok(())
                })
                .unwrap();
            digest.finalize()
        };
        assert_eq!(
            entries(&state.backend),
            entries(&copy.backend),
            "slot {slot:?}"
        );
    }
}

fn assert_incomplete<B: FinalizedBackend>(state: &ChainState<B>) {
    assert!(state.has_incomplete_snapshot_load().unwrap());
    assert!(state.get_finalized_checkpoint().is_err());
    assert!(
        state
            .backend
            .get(StorageSlot::SnapshotMeta, META_CHECKPOINT_KEY)
            .unwrap()
            .is_none()
    );
}

fn reject(raw: &[u8], reason: &str) {
    let mut state = ChainState::new_in_memory(ReversibleLimits::default());
    let err = state.load_from_v8_snapshot(raw).unwrap_err();
    assert!(err.to_string().contains(reason), "expected {reason}: {err}");
    assert_incomplete(&state);
}

#[test]
fn cross_run_duplicate_rejects_mdbx_import_even_after_reopen() {
    let mut w = table(1, 3);
    w.write_u8(3);
    for (pk, val) in [(1, b'a'), (2, b'b'), (1, b'c')] {
        w.write_u64(pk);
        w.write_u64(7);
        // Each row alone exceeds a 16 KiB sort run. The two writes to pk=1
        // can only meet in the merge, not in the in-memory deduplication pass.
        w.write_bytes(&[val; 20 * 1024]);
    }
    w.write_raw(&[0; 5]);
    let raw = image("contract_tables", 10, w.as_slice());
    let tmp = TempDir::new().unwrap();
    let db = tmp.path().join("db");
    let err = MdbxBackend::bulk_import_v8_snapshot_into_dir(
        &db,
        MdbxOptions::default(),
        SnapshotInput::Bytes(&raw),
        SnapshotLoadOptions {
            sort_memory_bytes: 32 * 1024,
            temp_dir: Some(tmp.path().join("sort")),
        },
    )
    .unwrap_err();
    assert!(err.to_string().contains("duplicate storage keys"), "{err}");
    let reopened =
        ChainState::open_mdbx(&db, DurabilityMode::Durable, ReversibleLimits::default()).unwrap();
    assert_incomplete(&reopened);
}

#[test]
fn every_mandatory_section_and_exact_singleton_boundary_is_required() {
    let raw = image("contract_tables", 0, &[]);
    let (mut reader, _, _) = open_snapshot_stream(SnapshotInput::Bytes(&raw)).unwrap();
    read_u32_io(&mut reader, "magic").unwrap();
    read_u32_io(&mut reader, "version").unwrap();
    read_next_section(&mut reader)
        .unwrap()
        .unwrap()
        .2
        .read_all_bounded(4)
        .unwrap();
    let mut start = reader.bytes_consumed as usize;
    while let Some((name, rows, mut sec)) = read_next_section(&mut reader).unwrap() {
        let mut payload = sec.read_all_bounded(MAX_SIZE_OF_BYTE_ARRAYS).unwrap();
        let end = sec.stream_offset() as usize;
        let mut broken = raw[..start].to_vec();
        broken.extend_from_slice(&raw[end..]);
        reject(&broken, &format!("missing Leap v6 section '{name}'"));
        if rows == 1 {
            for extra in [true, false] {
                if extra {
                    payload.push(0xab);
                } else {
                    payload.truncate(payload.len() - 2);
                }
                broken.truncate(start);
                section(&mut broken, &name, rows, &payload);
                broken.extend_from_slice(&raw[end..]);
                reject(
                    &broken,
                    &format!(
                        "{} {name}",
                        if extra { "trailing bytes in" } else { "decode" }
                    ),
                );
            }
        }
        start = end;
    }
}

#[test]
fn spring_v8_cannot_smuggle_a_grouped_contract_section() {
    let mut out = Vec::new();
    minimal_state_with_singletons()
        .export_to_v8_snapshot_writer(&mut out)
        .unwrap();
    out.truncate(out.len() - 8);
    section(&mut out, "contract_tables", 0, &[]);
    out.extend_from_slice(&u64::MAX.to_le_bytes());
    reject(&out, "unexpected Leap contract_tables");
}

#[test]
fn incomplete_mixed_and_malformed_tables_never_publish_a_checkpoint() {
    let mut empty = table(1, 0);
    empty.write_raw(&[0; 6]);
    let zero = empty.as_slice();
    let mut overflow = table(1, 0);
    overflow.write_raw(&[0x80, 0x80, 0x80, 0x80, 0x10, 0, 0, 0, 0, 0]);
    let mut short = table(1, 1);
    short.write_raw(&[0; 6]);
    let mut excess = table(1, 1);
    excess.write_u8(2);
    let mut overlong = table(1, 0);
    overlong.write_raw(&[0x80, 0, 0, 0, 0, 0, 0]);
    let mut oversized = table(1, 1);
    oversized.write_u8(1);
    oversized.write_u64(42);
    oversized.write_u64(8);
    oversized.write_varuint32(MAX_SIZE_OF_BYTE_ARRAYS as u32 + 1);
    let mut conflicting = table(1, 2);
    conflicting.write_raw(&[0, 2]);
    for secondary in [9, 10] {
        conflicting.write_u64(42);
        conflicting.write_u64(7);
        conflicting.write_u64(secondary);
    }
    conflicting.write_raw(&[0; 4]);
    for (group, nan) in [
        (4, &f64::NAN.to_le_bytes()[..]),
        (
            5,
            &0x7fff_8000_0000_0000_0000_0000_0000_0000u128.to_le_bytes()[..],
        ),
    ] {
        let mut w = table(1, 1);
        w.write_raw(&[0; 5][..group]);
        w.write_u8(1);
        w.write_u64(42);
        w.write_u64(7);
        w.write_raw(nan);
        w.write_raw(&[0; 5][group..]);
        reject(&image("contract_tables", 8, w.as_slice()), "NaN");
    }
    for (name, rows, data, reason) in [
        (SEC_INDEX64, 0, &[][..], "split table"),
        ("not_contract_tables", 0, &[], "missing Leap"),
        ("contract_tables", 8, zero, "row_count"),
        ("contract_tables", 8, short.as_slice(), "table count"),
        (
            "contract_tables",
            8,
            excess.as_slice(),
            "group exceeds table count",
        ),
        (
            "contract_tables",
            7,
            overlong.as_slice(),
            "noncanonical varuint32",
        ),
        (
            "contract_tables",
            8,
            oversized.as_slice(),
            "exceeds MAX_SIZE_OF_BYTE_ARRAYS",
        ),
        (
            "contract_tables",
            9,
            conflicting.as_slice(),
            "duplicate storage keys",
        ),
        (
            "contract_tables",
            7,
            overflow.as_slice(),
            "malformed varuint32",
        ),
        ("contract_tables", 14, &[zero, zero].concat(), "duplicate"),
        ("contract_tables", 7, &zero[..41], "contract_tables"),
    ] {
        reject(&image(name, rows, data), reason);
    }
}

#[test]
fn seekable_kv_reader_does_not_wrap_a_length_past_u32() {
    let mut max = &[0xff, 0xff, 0xff, 0xff, 0x0f][..];
    assert_eq!(read_varuint32_from_read(&mut max).unwrap(), (u32::MAX, 5));
    let mut too_large = &[0x80, 0x80, 0x80, 0x80, 0x10][..];
    assert!(read_varuint32_from_read(&mut too_large).is_err());
}
