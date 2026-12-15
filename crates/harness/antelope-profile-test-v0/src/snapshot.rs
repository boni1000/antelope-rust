//! Step 3 PR 6 snapshot section and profile-scoped meta-key declarations for the dev-only
//! `test_v0` protocol profile module.
//!
//! Exercises:
//! - One module snapshot section (`test_v0::state_bundle_object`) mapping into multiple
//!   module-owned storage tables (`test_v0_state` [slot 64] and `test_v0_hot_lookup` [slot 65]).
//! - Profile-scoped module meta keys (`module/test_v0/snapshot_tag:v1`,
//!   `module/test_v0/counter:v1`) prefixed automatically by core.
//! - Deterministic round-trip export/import strictly under `test_v0` while built-in `spring`
//!   exports stay byte-identical and refuse `test_v0`'s section on import.

use antelope_node::{
    ModuleSectionOutput, ModuleSnapshotError, ModuleSnapshotSection, ModuleSnapshotSectionInput,
    ModuleSnapshotTableReader, ModuleSnapshotTableWriter, ProfileSnapshotSchema,
};

use crate::slot_map::{TEST_V0_HOT_LOOKUP_TABLE_NAME, TEST_V0_STATE_TABLE_NAME};

/// Snapshot section owned exclusively by `test_v0`.
pub const TEST_V0_SNAPSHOT_SECTION_NAME: &str = "test_v0::state_bundle_object";

/// Declared module meta-key suffix for `test_v0`'s snapshot tag
/// (full key: `module/test_v0/snapshot_tag:v1`).
pub const TEST_V0_META_KEY_SNAPSHOT_TAG: &str = "snapshot_tag:v1";

/// Declared module meta-key suffix for `test_v0`'s monotonic counter
/// (full key: `module/test_v0/counter:v1`).
pub const TEST_V0_META_KEY_COUNTER: &str = "counter:v1";

const RECORD_TAG_STATE_ROW: u8 = 0;
const RECORD_TAG_HOT_LOOKUP_ROW: u8 = 1;
const RECORD_TAG_META_SNAPSHOT_TAG: u8 = 2;
const RECORD_TAG_META_COUNTER: u8 = 3;

const TEST_V0_SECTION_TABLES: &[&str] = &[TEST_V0_STATE_TABLE_NAME, TEST_V0_HOT_LOOKUP_TABLE_NAME];

/// Module snapshot sections registered by `test_v0`.
pub const TEST_V0_SNAPSHOT_SECTIONS: &[ModuleSnapshotSection] = &[ModuleSnapshotSection {
    name: TEST_V0_SNAPSHOT_SECTION_NAME,
    tables: TEST_V0_SECTION_TABLES,
    read: read_test_v0_state_bundle,
    write: write_test_v0_state_bundle,
}];

/// Relative module meta-key suffixes declared by `test_v0` (core prepends `module/test_v0/`).
pub const TEST_V0_META_KEYS: &[&str] = &[TEST_V0_META_KEY_SNAPSHOT_TAG, TEST_V0_META_KEY_COUNTER];

/// Complete static snapshot schema registered by `test_v0`.
pub const TEST_V0_SNAPSHOT_SCHEMA: ProfileSnapshotSchema = ProfileSnapshotSchema {
    sections: TEST_V0_SNAPSHOT_SECTIONS,
    meta_keys: TEST_V0_META_KEYS,
};

fn write_varuint32(out: &mut Vec<u8>, mut val: u32) {
    loop {
        let mut byte = (val & 0x7f) as u8;
        val >>= 7;
        if val != 0 {
            byte |= 0x80;
        }
        out.push(byte);
        if val == 0 {
            break;
        }
    }
}

fn push_len_prefixed(out: &mut Vec<u8>, bytes: &[u8]) -> Result<(), ModuleSnapshotError> {
    let len = u32::try_from(bytes.len())
        .map_err(|_| ModuleSnapshotError::new("encoded field exceeds u32::MAX"))?;
    write_varuint32(out, len);
    out.extend_from_slice(bytes);
    Ok(())
}

fn read_test_v0_state_bundle(
    input: &mut ModuleSnapshotSectionInput<'_>,
    writer: &mut ModuleSnapshotTableWriter<'_>,
) -> Result<(), ModuleSnapshotError> {
    for _ in 0..input.declared_rows() {
        let tag = input.read_u8()?;
        match tag {
            RECORD_TAG_STATE_ROW => {
                let key = input.read_len_prefixed()?;
                let val = input.read_len_prefixed()?;
                writer.put(TEST_V0_STATE_TABLE_NAME, key, val)?;
            }
            RECORD_TAG_HOT_LOOKUP_ROW => {
                let key = input.read_len_prefixed()?;
                let val = input.read_len_prefixed()?;
                writer.put(TEST_V0_HOT_LOOKUP_TABLE_NAME, key, val)?;
            }
            RECORD_TAG_META_SNAPSHOT_TAG => {
                let val = input.read_len_prefixed()?;
                writer.put_meta(TEST_V0_META_KEY_SNAPSHOT_TAG, val)?;
            }
            RECORD_TAG_META_COUNTER => {
                let val = input.read_len_prefixed()?;
                writer.put_meta(TEST_V0_META_KEY_COUNTER, val)?;
            }
            other => {
                return Err(ModuleSnapshotError::new(format!(
                    "unknown test_v0 state_bundle record tag {other}"
                )));
            }
        }
    }
    Ok(())
}

fn write_test_v0_state_bundle(
    reader: &ModuleSnapshotTableReader<'_>,
    out: &mut ModuleSectionOutput,
) -> Result<(), ModuleSnapshotError> {
    let mut row = Vec::new();
    reader.for_each(TEST_V0_STATE_TABLE_NAME, |k, v| {
        row.clear();
        row.push(RECORD_TAG_STATE_ROW);
        push_len_prefixed(&mut row, k)?;
        push_len_prefixed(&mut row, v)?;
        out.push_row(&row)
    })?;
    reader.for_each(TEST_V0_HOT_LOOKUP_TABLE_NAME, |k, v| {
        row.clear();
        row.push(RECORD_TAG_HOT_LOOKUP_ROW);
        push_len_prefixed(&mut row, k)?;
        push_len_prefixed(&mut row, v)?;
        out.push_row(&row)
    })?;
    if let Some(tag) = reader.get_meta(TEST_V0_META_KEY_SNAPSHOT_TAG)? {
        row.clear();
        row.push(RECORD_TAG_META_SNAPSHOT_TAG);
        push_len_prefixed(&mut row, &tag)?;
        out.push_row(&row)?;
    }
    if let Some(counter) = reader.get_meta(TEST_V0_META_KEY_COUNTER)? {
        row.clear();
        row.push(RECORD_TAG_META_COUNTER);
        push_len_prefixed(&mut row, &counter)?;
        out.push_row(&row)?;
    }
    Ok(())
}
