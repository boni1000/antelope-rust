//! Leap v6 stores all six contract row groups immediately after each table header.

use hyperion_snapshot::types::{
    ChainConfig, GlobalPropertyRow, ProducerAuthoritySchedule, WasmConfig,
};
use hyperion_snapshot::{BinReader, MAX_SIZE_OF_BYTE_ARRAYS};

use crate::stream::SectionStream;
use crate::{SnapshotError, SnapshotSection};

pub(super) const TABLES: &str = "contract_tables";

/// Project the typed fields retained by Spring. The three legacy KV limits
/// between chain_id and wasm_configuration have no v8 representation.
pub(super) fn global_property(
    r: &mut BinReader<'_>,
) -> Result<GlobalPropertyRow, hyperion_snapshot::SnapshotError> {
    let proposed_schedule_block_num = r
        .read_opt("global_property.proposed_schedule_block_num", |r| {
            r.read_u32("block_num")
        })?;
    let proposed_schedule = ProducerAuthoritySchedule::decode(r)?;
    let configuration = ChainConfig::decode(r)?;
    let chain_id = r.read_array::<32>("global_property.chain_id")?;
    r.read_array::<12>("global_property.kv_configuration")?;
    Ok(GlobalPropertyRow {
        proposed_schedule_block_num,
        proposed_schedule,
        configuration,
        chain_id,
        wasm_configuration: WasmConfig::decode(r)?,
    })
}

pub(super) const SECTIONS: [SnapshotSection; 7] = [
    SnapshotSection::TableId,
    SnapshotSection::KeyValue,
    SnapshotSection::Index64,
    SnapshotSection::Index128,
    SnapshotSection::Index256,
    SnapshotSection::IndexDouble,
    SnapshotSection::IndexLongDouble,
];

// In wire order: variable-length primary value, then raw secondary key widths.
const GROUP_WIDTHS: [Option<usize>; 6] = [None, Some(8), Some(16), Some(32), Some(8), Some(16)];

fn malformed(detail: String) -> SnapshotError {
    SnapshotError::MalformedSection {
        section: TABLES.to_owned(),
        detail,
    }
}

fn read_size(stream: &mut SectionStream<'_, '_>, ctx: &'static str) -> Result<u32, SnapshotError> {
    let before = stream.remaining();
    let n = stream.read_varuint32(ctx)?;
    let encoded_len = (u32::BITS - n.leading_zeros()).max(1).div_ceil(7);
    if before - stream.remaining() != u64::from(encoded_len) {
        return Err(malformed(format!("noncanonical varuint32 in {ctx}")));
    }
    Ok(n)
}

/// Emit normalized Spring keys and values, but account for the original physical
/// rows and bytes. Each group owns its counter even when it contains no data.
pub(super) fn stream_tables(
    stream: &mut SectionStream<'_, '_>,
    declared_rows: u64,
    mut on_row: impl FnMut(usize, &[u8], &[u8]),
) -> Result<[(u64, u64); 7], SnapshotError> {
    let mut stats = [(0u64, 0u64); 7];
    let mut rows_left = declared_rows;
    let mut value = vec![0; 8 + 32]; // payer + widest secondary key; grows only for KV
    while stream.remaining() > 0 {
        let mut table = stream.read_array::<36>("table_id")?;
        let count = super::read_u32_le(&table[32..]);
        // One table header and six counters, plus exactly `count` data rows.
        rows_left = rows_left.checked_sub(7 + u64::from(count)).ok_or_else(|| {
            malformed(format!(
                "table with {count} data rows exceeds remaining physical row count {rows_left}"
            ))
        })?;
        on_row(0, &table[..24], &table[24..]);
        stats[0].0 += 1;
        stats[0].1 += 36;

        let mut data_left = count;
        for (group, width) in GROUP_WIDTHS.into_iter().enumerate() {
            let index = group + 1;
            let before = stream.remaining();
            let rows = read_size(stream, "contract_tables.group_count")?;
            data_left = data_left.checked_sub(rows).ok_or_else(|| {
                malformed(format!(
                    "{} group with {rows} rows exceeds remaining table count {data_left}",
                    SECTIONS[index].section_name()
                ))
            })?;
            for _ in 0..rows {
                // Reuse the header's payer slot to append the primary key to code/scope/table.
                stream.read_exact(&mut table[24..32], "contract_tables.primary_key")?;
                let len = if let Some(width) = width {
                    stream.read_exact(&mut value[..8 + width], "secondary_index.payer_and_key")?;
                    8 + width
                } else {
                    read_kv_value(stream, &mut value)?
                };
                on_row(index, &table[..32], &value[..len]);
            }
            stats[index].0 += 1 + u64::from(rows);
            stats[index].1 += before - stream.remaining();
        }
        if data_left != 0 {
            return Err(malformed(format!(
                "table count {count} exceeds grouped data rows by {data_left}"
            )));
        }
    }
    if rows_left != 0 {
        return Err(malformed(format!(
            "declared {declared_rows} physical rows, missing {rows_left}"
        )));
    }
    Ok(stats)
}

// Read directly into the canonical payer || u32 LE length || payload buffer.
// Grow incrementally so a truncated input cannot force a full-size allocation.
fn read_kv_value(
    stream: &mut SectionStream<'_, '_>,
    value: &mut Vec<u8>,
) -> Result<usize, SnapshotError> {
    stream.read_exact(&mut value[..8], "key_value.payer")?;
    let len = read_size(stream, "key_value.value")?;
    if len as usize > MAX_SIZE_OF_BYTE_ARRAYS || u64::from(len) > stream.remaining() {
        return Err(malformed(format!(
            "invalid key_value.value length {len} (limit {MAX_SIZE_OF_BYTE_ARRAYS}, remaining {})",
            stream.remaining()
        )));
    }
    value[8..12].copy_from_slice(&len.to_le_bytes());
    let end = 12 + len as usize;
    let mut offset = 12;
    while offset < end {
        let next = end.min(offset + 64 * 1024);
        if next > value.len() {
            value.resize(next, 0);
        }
        stream.read_exact(&mut value[offset..next], "key_value.value")?;
        offset = next;
    }
    Ok(end)
}
