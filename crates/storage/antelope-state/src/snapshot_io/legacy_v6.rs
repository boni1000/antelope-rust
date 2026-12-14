//! Normalize the two singleton layouts that differ from Spring v8. The outer
//! importer still owns section bounds, extension bytes, durability and export.

use hyperion_snapshot::SnapshotError;
use hyperion_snapshot::types::{
    BlockHeaderStateLegacyV3, ChainConfig, ProducerAuthoritySchedule, WasmConfig,
};

use super::*;

pub(super) const SPLIT_TABLES: [&str; 7] = [
    SEC_TABLE_ID,
    SEC_KEY_VALUE,
    SEC_INDEX64,
    SEC_INDEX128,
    SEC_INDEX256,
    SEC_INDEX_DOUBLE,
    SEC_INDEX_LONG_DOUBLE,
];

pub(super) fn require_sections(seen: &BTreeSet<String>) -> Result<(), StateError> {
    // Leap writes even empty indices. In particular, an absent contract_tables
    // section must never be mistaken for a chain with no contract state.
    for name in [
        SEC_BLOCK_STATE,
        SEC_ACCOUNT,
        SEC_ACCOUNT_META,
        SEC_ACCOUNT_RAM_CORR,
        SEC_GLOBAL_PROP,
        SEC_PROTOCOL_STATE,
        SEC_DYN_GLOBAL_PROP,
        SEC_BLOCK_SUMMARY,
        SEC_TRANSACTION,
        SEC_GEN_TRANSACTION,
        SEC_CODE,
        legacy_tables::SECTION,
        SEC_PERMISSION,
        SEC_PERMISSION_LINK,
        SEC_RESOURCE_LIMITS,
        SEC_RESOURCE_USAGE,
        SEC_RESOURCE_LIMITS_STATE,
        SEC_RESOURCE_LIMITS_CONFIG,
    ] {
        if !seen.contains(name) {
            return Err(StateError::Snapshot(format!(
                "missing Leap v6 section '{name}'"
            )));
        }
    }
    Ok(())
}

pub(super) fn block_state(raw: &mut Vec<u8>) -> Result<(BlockStateDataV8, usize), SnapshotError> {
    let mut r = BinReader::new(raw);
    let legacy = BlockHeaderStateLegacyV3::decode(&mut r)?;
    let end = raw.len() - r.remaining();
    // Insert the optional tags around the exact FC bytes, not around any fork tail.
    raw.reserve(2);
    raw.insert(end, 0);
    raw.insert(0, 1);
    Ok((
        BlockStateDataV8 {
            legacy: Some(legacy),
            savanna: None,
        },
        end + 2,
    ))
}

pub(super) fn global_property(raw: &mut Vec<u8>) -> Result<usize, SnapshotError> {
    // As in Spring's snapshot_global_property_object_v5::initialize_from path,
    // discard the obsolete kv_database_config only. The schedule is variable length.
    let mut r = BinReader::new(raw);
    r.read_opt("global_property.proposed_schedule_block_num", |r| {
        r.read_u32("block_num")
    })?;
    ProducerAuthoritySchedule::decode(&mut r)?;
    ChainConfig::decode(&mut r)?;
    r.read_array::<32>("global_property.chain_id")?;
    let kv_start = raw.len() - r.remaining();
    r.read_array::<12>("global_property.kv_configuration")?;
    let kv_end = raw.len() - r.remaining();
    WasmConfig::decode(&mut r)?;
    let trailing = r.remaining();
    raw.drain(kv_start..kv_end);
    Ok(raw.len() - trailing)
}
