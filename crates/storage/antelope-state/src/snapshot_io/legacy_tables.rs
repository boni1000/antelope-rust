//! Leap v6 interleaves all six contract row kinds under each natural table key.

use std::path::Path;

use hyperion_snapshot::MAX_SIZE_OF_BYTE_ARRAYS;

use super::{BoundedSectionReader, PROGRESS_ROW_MASK, ProgressTracker, varuint32_len};
use crate::backend::BulkLoadWriter;
use crate::bulk_sort::SlotSorter;
use crate::keys::{
    Float64Key, Float128Key, INLINE_KEY_MAX_LEN, Key256,
    encode_idx_double_secondary_key_with_prefix, encode_idx_long_double_secondary_key_with_prefix,
    encode_idx64_secondary_key_with_prefix, encode_idx128_secondary_key_with_prefix,
    encode_idx256_secondary_key_with_prefix, encode_primary_row_key_with_prefix, encode_table_key,
};
use crate::slot_map::SlotMap;
use crate::store::StateError;
use crate::tables::StorageSlot;

pub(super) const SECTION: &str = "contract_tables";
const GROUPS: [StorageSlot; 6] = [
    StorageSlot::KeyValue,
    StorageSlot::Index64,
    StorageSlot::Index128,
    StorageSlot::Index256,
    StorageSlot::IndexDouble,
    StorageSlot::IndexLongDouble,
];

/// Decodes a tagged Leap v6 `contract_tables` sort key (`[slot_tag: u8][key_bytes...]`),
/// routing the raw slot tag strictly through [`SlotMap::resolve`] (via [`SlotMap::resolve_core`])
/// and refusing empty keys, retired IDs `34`/`35`, unmapped core/module IDs, and non-core slots.
#[inline]
pub fn decode_legacy_sort_tagged_key<'a>(
    slot_map: &SlotMap,
    tagged: &'a [u8],
) -> Result<(StorageSlot, &'a [u8]), StateError> {
    let (&tag, key) = tagged
        .split_first()
        .ok_or_else(|| StateError::Snapshot(format!("{SECTION}: missing sort key slot")))?;
    let slot = slot_map.resolve_core(tag).map_err(|e| {
        StateError::Snapshot(format!("{SECTION}: invalid sort key slot {tag}: {e}"))
    })?;
    Ok((slot, key))
}

#[allow(clippy::too_many_arguments)]
pub(super) fn load(
    sec: &mut BoundedSectionReader<'_, '_>,
    declared: u64,
    sort_mem: usize,
    temp_base: Option<&Path>,
    slot_map: &SlotMap,
    bulk: &mut dyn BulkLoadWriter,
    progress: &mut ProgressTracker,
    total_rows_loaded: &mut u64,
) -> Result<(), StateError> {
    let mut sorter = SlotSorter::new(sort_mem, temp_base.map(Path::to_path_buf));
    let mut value = Vec::with_capacity(40);
    let mut rows_left = declared;
    let mut loaded = *total_rows_loaded;
    while sec.remaining != 0 {
        let raw = sec.read_array::<36>("contract_tables.table_id")?;
        let code = u64::from_le_bytes(raw[..8].try_into().expect("8 bytes"));
        let scope = u64::from_le_bytes(raw[8..16].try_into().expect("8 bytes"));
        let table = u64::from_le_bytes(raw[16..24].try_into().expect("8 bytes"));
        let count = u32::from_le_bytes(raw[32..].try_into().expect("4 bytes"));
        let prefix = encode_table_key(code, scope, table);

        // The section counts the table and all six counters, even the zeroes. The
        // table's own count covers only data rows, not framing or lookup entries.
        let framed = 1 + GROUPS.len() as u64 + u64::from(count);
        rows_left = rows_left.checked_sub(framed).ok_or_else(|| {
            StateError::Snapshot(format!("{SECTION}: exceeds declared row_count {declared}"))
        })?;
        push(&mut sorter, StorageSlot::TableId, &prefix, &raw)?;
        loaded += 1;
        progress.maybe_log(SECTION, "reading", loaded);

        let mut data_left = count;
        for slot in GROUPS {
            let size = read_size(sec, "contract_tables.group_size")?;
            data_left = data_left.checked_sub(size).ok_or_else(|| {
                StateError::Snapshot(format!(
                    "{SECTION}: {slot:?} group exceeds table count {count} for ({code}, {scope}, {table})"
                ))
            })?;
            for _ in 0..size {
                read_row(sec, &mut sorter, slot, &prefix, &mut value)?;
                loaded += 1;
                progress.maybe_log(SECTION, "reading", loaded);
            }
        }
        if data_left != 0 {
            return Err(StateError::Snapshot(format!(
                "{SECTION}: table count {count} for ({code}, {scope}, {table}) exceeds data rows by {data_left}"
            )));
        }
    }
    if rows_left != 0 {
        return Err(StateError::Snapshot(format!(
            "{SECTION}: declared row_count {declared} exceeds framing and data rows by {rows_left}"
        )));
    }
    drop(value);

    // SlotSorter accounts for duplicates both within and across compressed runs.
    // Fail before the caller can finish the bulk load or publish its checkpoint.
    let mut merged = 0u64;
    let (_, duplicates) = sorter.drain_into_counted(|tagged, value| {
        let (slot, key) = decode_legacy_sort_tagged_key(slot_map, tagged)?;
        bulk.append_sorted(slot, key, value)?;
        merged += 1;
        if merged & PROGRESS_ROW_MASK == 0 {
            progress.maybe_log_unmasked(SECTION, "merging", loaded);
        }
        Ok(())
    })?;
    if duplicates != 0 {
        return Err(StateError::Snapshot(format!(
            "{SECTION}: {duplicates} duplicate storage keys"
        )));
    }
    *total_rows_loaded = loaded;
    Ok(())
}

// A transient slot byte lets all twelve destinations share one sort budget, even
// when a single table or one row kind dominates the entire section.
#[inline]
fn push(
    sorter: &mut SlotSorter,
    slot: StorageSlot,
    key: &[u8],
    value: &[u8],
) -> Result<(), StateError> {
    let mut tagged = [0; 1 + INLINE_KEY_MAX_LEN];
    tagged[0] = slot as u8;
    tagged[1..=key.len()].copy_from_slice(key);
    sorter.push(&tagged[..=key.len()], value)
}

fn read_size(sec: &mut BoundedSectionReader<'_, '_>, ctx: &'static str) -> Result<u32, StateError> {
    let before = sec.remaining;
    let size = sec.read_varuint32(ctx)?;
    if before - sec.remaining != varuint32_len(size) {
        return Err(StateError::Snapshot(format!(
            "noncanonical varuint32 in {ctx}"
        )));
    }
    Ok(size)
}

fn read_row(
    sec: &mut BoundedSectionReader<'_, '_>,
    sorter: &mut SlotSorter,
    slot: StorageSlot,
    prefix: &[u8; 24],
    value: &mut Vec<u8>,
) -> Result<(), StateError> {
    let pk = sec.read_u64("contract_tables.primary_key")?;
    value.clear();
    value.extend_from_slice(&sec.read_array::<8>("contract_tables.payer")?);
    match slot {
        StorageSlot::KeyValue => {
            let len = read_size(sec, "kv.value")? as usize;
            if len > MAX_SIZE_OF_BYTE_ARRAYS {
                return Err(StateError::Snapshot(format!(
                    "kv.value length {len} exceeds MAX_SIZE_OF_BYTE_ARRAYS"
                )));
            }
            sec.read_exact_append_into(value, len, "kv.value")?;
        }
        StorageSlot::Index64 => {
            let secondary = sec.read_u64("idx64.secondary_key")?;
            value.extend_from_slice(&secondary.to_le_bytes());
            let key = encode_idx64_secondary_key_with_prefix(prefix, secondary, pk);
            push(sorter, StorageSlot::Index64BySecondary, &key, &[])?;
        }
        StorageSlot::Index128 => {
            let secondary = sec.read_u128("idx128.secondary_key")?;
            value.extend_from_slice(&secondary.to_le_bytes());
            let key = encode_idx128_secondary_key_with_prefix(prefix, secondary, pk);
            push(sorter, StorageSlot::Index128BySecondary, &key, &[])?;
        }
        StorageSlot::Index256 => {
            let raw = sec.read_array::<32>("idx256.secondary_key")?;
            value.extend_from_slice(&raw);
            let key =
                encode_idx256_secondary_key_with_prefix(prefix, Key256::from_le_bytes(raw), pk);
            push(sorter, StorageSlot::Index256BySecondary, &key, &[])?;
        }
        StorageSlot::IndexDouble => {
            let raw = sec.read_array::<8>("idx_double.secondary_key")?;
            let secondary = Float64Key::from_bits(u64::from_le_bytes(raw))?;
            value.extend_from_slice(&raw);
            let key = encode_idx_double_secondary_key_with_prefix(prefix, secondary, pk);
            push(sorter, StorageSlot::IndexDoubleBySecondary, &key, &raw)?;
        }
        StorageSlot::IndexLongDouble => {
            let raw = sec.read_array::<16>("idx_long_double.secondary_key")?;
            let secondary = Float128Key::from_bytes(raw)?;
            value.extend_from_slice(&raw);
            let key = encode_idx_long_double_secondary_key_with_prefix(prefix, secondary, pk);
            push(sorter, StorageSlot::IndexLongDoubleBySecondary, &key, &raw)?;
        }
        _ => unreachable!("only contract groups have rows"),
    }
    let primary = encode_primary_row_key_with_prefix(prefix, pk);
    push(sorter, slot, &primary, value)
}
