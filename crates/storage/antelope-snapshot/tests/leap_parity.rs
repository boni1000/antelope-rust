//! Compare native Leap bytes directly to a separately encoded Spring export. Only the
//! block state is from WAX; no state importer or exporter constructs either input.

use std::{fs, process::Command};

use antelope_primitives::{Checksum256, Name};
use antelope_snapshot::{
    CompareOptions, RowDiffKind, SnapshotDiffReport, SnapshotError, SnapshotSection as S,
    SnapshotVersion, compare_leap_reference, compare_snapshots, summarize_snapshot,
};
use hyperion_snapshot::types::{
    GlobalPropertyRow, Index64Row, Index128Row, Index256Row, IndexDoubleRow, IndexLongDoubleRow,
    KeyValueRow, SectionData, TableIdRow, WasmConfig,
};
use hyperion_snapshot::{BinWriter, SnapshotBuilder};
use sha2::{Digest, Sha256};

const BLOCK: &[u8] =
    include_bytes!("../../../core/antelope-chain/tests/fixtures/wax_471480332_v6_block_state.fc");
const QUAD: u128 = 0x3fff_1122_3344_5566_7788_99aa_bbcc_ddee;
const ROWS: u64 = 2 * 7 + 6 + 1; // Table header and six group counts per table, plus data.

fn base(version: u32, global_tail: &[u8]) -> SnapshotBuilder {
    let mut image = SnapshotBuilder::with_version(version);
    let global = GlobalPropertyRow {
        proposed_schedule_block_num: Some(123),
        chain_id: [0x56; 32],
        wasm_configuration: WasmConfig {
            max_mutable_global_bytes: 4321,
            max_call_depth: 17,
            ..Default::default()
        },
        ..Default::default()
    };
    if version == 6 {
        image.push_raw_section(S::BlockState.section_name(), 1, BLOCK);
        let mut w = BinWriter::new();
        global.encode(&mut w);
        let mut bytes = w.into_bytes();
        // Leap alone packs three KV limits between chain_id and the eleven WASM limits.
        let wasm = bytes.len() - 11 * 4;
        bytes.splice(wasm..wasm, [0xad; 12]);
        bytes.extend_from_slice(global_tail);
        image.push_raw_section(S::GlobalProperty.section_name(), 1, &bytes);
    } else {
        let block = [&[1][..], BLOCK, &[0]].concat(); // bs_l present, bs absent
        image.push_raw_section(S::BlockState.section_name(), 1, &block);
        image.push_section(&SectionData::GlobalProperty(global));
    }
    for singleton in [
        SectionData::ProtocolState(Default::default()),
        SectionData::DynamicGlobalProperty(Default::default()),
        SectionData::ResourceLimitsState(Default::default()),
        SectionData::ResourceLimitsConfig(Default::default()),
    ] {
        image.push_section(&singleton);
    }
    image.push_raw_section(S::BlockSummary.section_name(), 1, &[0x31; 32]);
    for section in [
        S::Account,
        S::AccountMetadata,
        S::AccountRamCorrection,
        S::Transaction,
        S::GeneratedTransaction,
        S::Code,
        S::Permission,
        S::PermissionLink,
        S::ResourceLimits,
        S::ResourceUsage,
    ] {
        image.push_raw_section(section.section_name(), 0, &[]);
    }
    image
}

fn table(scope: &str, count: u32) -> TableIdRow {
    let name = |s: &str| s.parse::<Name>().unwrap().as_u64();
    TableIdRow {
        code: name("eosio.token"),
        scope: name(scope),
        table: name("accounts"),
        payer: name("carol"),
        count,
    }
}

fn native_tables() -> Vec<u8> {
    let mut w = BinWriter::new();
    table("alice", 6).encode(&mut w);
    w.write_varuint32(1);
    w.write_u64(42);
    w.write_u64(7);
    w.write_bytes(b"wax");
    let mut index256 = [0; 32];
    index256[0] = 23;
    index256[16] = 29;
    for key in [
        &17u64.to_le_bytes()[..],
        &19u128.to_le_bytes(),
        &index256,
        &(-0.0f64).to_le_bytes(),
        &QUAD.to_le_bytes(),
    ] {
        w.write_varuint32(1);
        w.write_u64(42);
        w.write_u64(8);
        w.write_raw(key);
    }
    table("bob", 1).encode(&mut w);
    w.write_varuint32(1);
    w.write_u64(42);
    w.write_u64(9);
    w.write_bytes(b"other");
    w.write_raw(&[0; 5]);
    w.into_bytes()
}

fn leap(rows: u64, tables: &[u8]) -> Vec<u8> {
    let mut image = base(6, &[]);
    image.push_raw_section("contract_tables", rows, tables);
    image.finish()
}

fn spring(value: &[u8], double: f64) -> Vec<u8> {
    let mut image = base(8, &[]);
    // Reverse the physical table order, reusing pk=42 in both scopes.
    image.push_section(&SectionData::TableId(vec![
        table("bob", 1),
        table("alice", 6),
    ]));
    image.push_section(&SectionData::KeyValue(vec![
        KeyValueRow {
            table_id: 0,
            primary_key: 42,
            payer: 9,
            value: b"other".to_vec(),
        },
        KeyValueRow {
            table_id: 1,
            primary_key: 42,
            payer: 7,
            value: value.to_vec(),
        },
    ]));
    image.push_section(&SectionData::Index64(vec![Index64Row {
        table_id: 1,
        primary_key: 42,
        payer: 8,
        secondary_key: 17,
    }]));
    image.push_section(&SectionData::Index128(vec![Index128Row {
        table_id: 1,
        primary_key: 42,
        payer: 8,
        secondary_key: 19,
    }]));
    image.push_section(&SectionData::Index256(vec![Index256Row {
        table_id: 1,
        primary_key: 42,
        payer: 8,
        secondary_key: [23, 29],
    }]));
    image.push_section(&SectionData::IndexDouble(vec![IndexDoubleRow {
        table_id: 1,
        primary_key: 42,
        payer: 8,
        secondary_key_bits: double.to_bits(),
    }]));
    image.push_section(&SectionData::IndexLongDouble(vec![IndexLongDoubleRow {
        table_id: 1,
        primary_key: 42,
        payer: 8,
        secondary_key_bits: QUAD.to_le_bytes(),
    }]));
    image.finish()
}

#[test]
fn native_reference_preserves_physical_identity_but_matches_the_spring_root() {
    let tables = native_tables();
    let lhs = leap(ROWS, &tables);
    let rhs = spring(b"wax", -0.0);
    let options = CompareOptions {
        compute_raw_sha256: true,
        require_all_25_sections: true,
        ..Default::default()
    };
    let report = compare_leap_reference(&lhs, &rhs, options).unwrap();
    assert!(report.is_equivalent(), "{report:?}");
    assert_eq!(report.sections_matched, 25);
    assert_eq!(report.block_num, 471_480_332);
    let reference = &report.lhs_summary;
    let candidate = summarize_snapshot(&rhs, options).unwrap();
    assert_eq!(report.rhs_summary, candidate);
    assert_eq!(reference.version, SnapshotVersion::V6);
    assert_eq!(candidate.version, SnapshotVersion::V8);
    assert_eq!(reference.standard_sections_present, 25);
    assert_eq!(candidate.standard_sections_present, 25);
    let mut physical_rows = 0;
    let mut physical_bytes = 0;
    for (section, logical, declared) in [
        (S::TableId, 2, 2),
        (S::KeyValue, 2, 4),
        (S::Index64, 1, 3),
        (S::Index128, 1, 3),
        (S::Index256, 1, 3),
        (S::IndexDouble, 1, 3),
        (S::IndexLongDouble, 1, 3),
    ] {
        let summary = reference
            .section_summaries
            .iter()
            .find(|s| s.section == section)
            .unwrap();
        assert_eq!(summary.logical_rows, logical, "{section:?}");
        assert_eq!(summary.declared_rows, declared, "{section:?}");
        physical_rows += summary.declared_rows;
        physical_bytes += summary.payload_bytes;
    }
    assert_eq!(physical_rows, ROWS);
    assert_eq!(physical_bytes, tables.len() as u64);
    assert_eq!(reference.block_id, candidate.block_id);
    assert_eq!(
        reference.block_id.unwrap().to_string(),
        "1c1a380ce943b7f9bd12373cafefeddfcc6c8931c83b3cd57c79d2b123f25d5e"
    );
    assert_eq!(reference.canonical_root_hash, candidate.canonical_root_hash);
    assert!(reference.unknown_sections.is_empty());
    assert!(reference.trailing_byte_sections.is_empty());
    assert_eq!(reference.uncompressed_bytes, lhs.len() as u64);
    assert_eq!(
        report.reference_integrity_hash,
        Some(Checksum256::from_bytes(Sha256::digest(&lhs).into()))
    );
    assert_eq!(
        report.candidate_integrity_hash,
        Some(Checksum256::from_bytes(Sha256::digest(&rhs).into()))
    );
}

#[test]
fn pass_two_resolves_scope_and_primary_key_for_value_and_signed_zero_changes() {
    let lhs = leap(ROWS, &native_tables());
    for (section, rhs) in [
        (S::KeyValue, spring(b"way", -0.0)),
        (S::IndexDouble, spring(b"wax", 0.0)),
    ] {
        let report = compare_leap_reference(&lhs, &rhs, CompareOptions::default()).unwrap();
        assert!(!report.is_equivalent());
        assert_ne!(
            report.lhs_summary.canonical_root_hash,
            report.rhs_summary.canonical_root_hash
        );
        let [diff] = report.diffs.as_slice() else {
            panic!("{report:?}")
        };
        assert_eq!(diff.section, section);
        let [row] = diff.row_diffs.as_slice() else {
            panic!("{diff:?}")
        };
        assert_eq!(row.kind, RowDiffKind::ValueMismatch);
        assert_eq!(
            row.logical_key,
            "table(code=eosio.token, scope=alice, table=accounts) pk=42"
        );
    }
}

#[test]
fn malformed_native_framing_is_not_normalized_away() {
    let rhs = spring(b"wax", -0.0);
    let reject = |lhs: Vec<u8>| {
        compare_leap_reference(&lhs, &rhs, CompareOptions::default()).unwrap_err();
    };
    let mut tables = native_tables();
    reject(leap(ROWS - 1, &tables));
    reject(leap(ROWS + 1, &tables));
    reject(leap(ROWS, &tables[..tables.len() - 1])); // Missing final empty group.
    reject(base(6, &[]).finish());
    let mut mixed = base(6, &[]);
    mixed.push_raw_section("contract_tables", ROWS, &tables);
    mixed.push_raw_section(S::Index64.section_name(), 0, &[]);
    reject(mixed.finish());
    let mut duplicate = base(6, &[]);
    duplicate.push_raw_section("contract_tables", ROWS, &tables);
    duplicate.push_raw_section("contract_tables", 0, &[]);
    reject(duplicate.finish());
    let mut oversized = tables.clone();
    // First table header, group counter, primary key and payer precede the length.
    oversized.splice(53..54, [0xff, 0xff, 0xff, 0xff, 0x0f]);
    reject(leap(ROWS, &oversized));
    let mut tail = base(6, &[0xff]);
    tail.push_raw_section("contract_tables", ROWS, &tables);
    reject(tail.finish());
    // Overlong varuint32 for the final empty group still decodes numerically to zero.
    let last = tables.len() - 1;
    tables.insert(last, 0x80);
    reject(leap(ROWS, &tables));
    tables.remove(last);
    tables[32..36].copy_from_slice(&5u32.to_le_bytes()); // Six data rows, not five.
    reject(leap(ROWS, &tables));
}

#[test]
fn leap_is_opt_in_reference_only_and_has_no_shared_physical_order() {
    let lhs = leap(ROWS, &native_tables());
    let rhs = spring(b"wax", -0.0);
    let options = CompareOptions::default();
    assert!(matches!(
        compare_snapshots(&lhs, &rhs, options),
        Err(SnapshotError::UnsupportedVersion { found: 6, .. })
    ));
    assert!(compare_leap_reference(&rhs, &rhs, options).is_err());
    assert!(compare_leap_reference(&lhs, &lhs, options).is_err());
    let strict = CompareOptions {
        normalize_by_id_order: false,
        ..options
    };
    assert!(compare_leap_reference(&lhs, &rhs, strict).is_err());
}

#[test]
fn cli_requires_explicit_leap_reference_and_reports_both_versions() {
    let dir = std::env::temp_dir().join(format!("leap-parity-{}", std::process::id()));
    fs::create_dir_all(&dir).unwrap();
    let lhs = dir.join("leap.bin.zst");
    let rhs = dir.join("spring.bin");
    let compressed = ruzstd::encoding::compress_to_vec(
        leap(ROWS, &native_tables()).as_slice(),
        ruzstd::encoding::CompressionLevel::Fastest,
    );
    fs::write(&lhs, compressed).unwrap();
    fs::write(&rhs, spring(b"wax", -0.0)).unwrap();
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_antelope-snapshot-diff"));
    cmd.arg("--lhs")
        .arg(&lhs)
        .arg("--rhs")
        .arg(&rhs)
        .args(["--require-all-25", "--json"]);
    let default = cmd.output().unwrap();
    let direct = cmd.arg("--leap-reference").output().unwrap();
    fs::remove_dir_all(dir).unwrap();
    assert_eq!(default.status.code(), Some(2));
    assert!(
        direct.status.success(),
        "{}",
        String::from_utf8_lossy(&direct.stderr)
    );
    let report: SnapshotDiffReport = serde_json::from_slice(&direct.stdout).unwrap();
    assert!(report.is_equivalent());
    assert_eq!(report.lhs_summary.version, SnapshotVersion::V6);
    assert_eq!(report.rhs_summary.version, SnapshotVersion::V8);
}
