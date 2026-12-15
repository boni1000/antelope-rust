//! Step 3 PR 8 module SHiP table declaration and pure bounded row encoder for `test_v0`.
//!
//! Exercises:
//! - Appending a profile-scoped module SHiP table strictly after Spring's 19 core SHiP tables
//!   only while `test_v0` is active (100% absent under `"spring"`, keeping Spring's SHiP ABI,
//!   greeting, table order, and row encodings byte-identical).
//! - Keying the module SHiP table to its registry-assigned module storage slot (`64`,
//!   `test_v0_state`) resolved strictly through `SlotMap::resolve`, while leaving `test_v0`'s
//!   second module storage slot (`65`, `test_v0_hot_lookup`) intentionally unregistered in SHiP
//!   so tests verify that a delta on an unregistered slot fails closed with an explicit error.
//! - A strictly pure, bounded row encoder (`fn(&[u8], &[u8]) -> Result<Vec<u8>, ModuleShipEncodeError>`).

use antelope_node::{
    ModuleShipEncodeError, ModuleShipTable, ProfileShipTables, ShipAbiField, ShipAbiStruct,
};
use antelope_primitives::{FcDecode, FcEncode, FcReader, FcWriter};

use crate::slot_map::{TEST_V0_STATE_SLOT_ID, TEST_V0_STATE_TABLE_NAME};

/// SHiP `table_delta` name registered by `test_v0` (appended after Spring's 19 core tables).
pub const TEST_V0_SHIP_TABLE_NAME: &str = "test_v0_state";

/// SHiP ABI row struct name registered by `test_v0`.
pub const TEST_V0_SHIP_ROW_STRUCT_NAME: &str = "test_v0_state_v0";

/// ABI fields of `test_v0_state_v0`.
pub const TEST_V0_SHIP_FIELDS: &[ShipAbiField] = &[
    ShipAbiField::new("id", "uint64"),
    ShipAbiField::new("payload", "bytes"),
];

/// ABI key names of `test_v0_state`.
pub const TEST_V0_SHIP_KEY_NAMES: &[&str] = &["id"];

/// Pure bounded row encoder for `test_v0_state`:
/// - `key`: exact 8-byte little-endian `u64` primary key (`id`).
/// - `raw_val`: arbitrary payload bytes.
/// - Output: `fc::raw` `test_v0_state` variant (`varuint32(0)` + `u64 id` + `bytes payload`).
pub fn encode_test_v0_state_row(
    key: &[u8],
    raw_val: &[u8],
) -> Result<Vec<u8>, ModuleShipEncodeError> {
    let id_bytes: [u8; 8] = key.try_into().map_err(|_| {
        ModuleShipEncodeError::new(format!(
            "test_v0_state key must be 8-byte little-endian u64, got {} bytes",
            key.len()
        ))
    })?;
    let id = u64::from_le_bytes(id_bytes);
    let mut w = FcWriter::new();
    w.write_varuint32(0); // `test_v0_state_v0` variant index
    id.fc_encode(&mut w)
        .map_err(|e| ModuleShipEncodeError::new(format!("encode id: {e}")))?;
    w.write_bytes(raw_val)
        .map_err(|e| ModuleShipEncodeError::new(format!("encode payload: {e}")))?;
    Ok(w.into_bytes())
}

/// Decodes one `test_v0_state` SHiP row encoded by [`encode_test_v0_state_row`].
pub fn decode_test_v0_state_ship_row(bytes: &[u8]) -> Result<(u64, Vec<u8>), String> {
    let mut r = FcReader::new(bytes);
    let tag = r.read_varuint32().map_err(|e| format!("read tag: {e}"))?;
    if tag != 0 {
        return Err(format!("unexpected test_v0_state variant tag {tag}"));
    }
    let id = u64::fc_decode(&mut r).map_err(|e| format!("read id: {e}"))?;
    let payload = r
        .read_bytes()
        .map_err(|e| format!("read payload: {e}"))?
        .to_vec();
    if r.remaining() != 0 {
        return Err(format!("unexpected {} trailing bytes", r.remaining()));
    }
    Ok((id, payload))
}

/// Module SHiP tables registered by `test_v0` (appended after Spring's 19 core tables).
pub const TEST_V0_SHIP_TABLE_LIST: &[ModuleShipTable] = &[ModuleShipTable {
    name: TEST_V0_SHIP_TABLE_NAME,
    slot_id: TEST_V0_STATE_SLOT_ID,
    storage_table: TEST_V0_STATE_TABLE_NAME,
    row_struct: ShipAbiStruct {
        name: TEST_V0_SHIP_ROW_STRUCT_NAME,
        fields: TEST_V0_SHIP_FIELDS,
    },
    key_names: TEST_V0_SHIP_KEY_NAMES,
    encoder: encode_test_v0_state_row,
}];

/// Complete static SHiP table declaration registered by `test_v0`.
pub const TEST_V0_SHIP_TABLES: ProfileShipTables = ProfileShipTables {
    tables: TEST_V0_SHIP_TABLE_LIST,
};
