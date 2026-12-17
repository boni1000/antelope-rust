//! Profile-scoped SHiP registry: the immutable startup [`ShipTableRegistry`] plus the SHiP ABI
//! JSON text served to clients, both fixed at startup for the active profile.
//!
//! # Invariants
//! - Built-in `"spring"` (and any profile that registers zero SHiP tables) serves the exact
//!   verbatim [`SHIP_ABI_JSON`] and Spring's 19 core tables in exact order — byte-identical with
//!   or without other profile modules compiled in.
//! - A profile's module SHiP tables are appended after the core ABI: each adds one row struct
//!   (after the last core struct), one variant (after the last core variant), and one table
//!   (after the 19 core tables). The core ABI text is never reordered or rewritten.
//! - Module ABI definitions are validated fail closed at startup: identifier grammar, no
//!   collision with any core SHiP ABI struct/variant/type name or another module definition,
//!   known field types only, and key names drawn from the row struct's fields.

use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::sync::{Arc, OnceLock};

use antelope_chain::{
    MAX_SHIP_ABI_FIELDS, ModuleShipTable, ProfileShipTables, ShipRegistryError, ShipTableRegistry,
    validate_ship_identifier,
};
use antelope_state::SlotMap;

use crate::ship_server::{SHIP_ABI_JSON, ShipAbiText};

/// Built-in ABI 1.1 types accepted as module SHiP ABI field types.
const BUILTIN_ABI_TYPES: &[&str] = &[
    "bool",
    "int8",
    "uint8",
    "int16",
    "uint16",
    "int32",
    "uint32",
    "int64",
    "uint64",
    "int128",
    "uint128",
    "varint32",
    "varuint32",
    "float32",
    "float64",
    "float128",
    "time_point",
    "time_point_sec",
    "block_timestamp_type",
    "name",
    "bytes",
    "string",
    "checksum160",
    "checksum256",
    "checksum512",
    "public_key",
    "signature",
    "symbol",
    "symbol_code",
    "asset",
    "extended_asset",
];

/// Insertion anchors inside [`SHIP_ABI_JSON`] (end of the `structs`, `variants`, and `tables`
/// arrays, plus the `action_receipt` variant entry).
const STRUCTS_END_ANCHOR: &str = "\n    ],\n    \"types\": [";
const VARIANTS_END_ANCHOR: &str = "\n    ],\n    \"tables\": [";
const TABLES_END_ANCHOR: &str = "\n    ]\n}";
const ACTION_RECEIPT_VARIANT_ANCHOR: &str =
    "{ \"name\": \"action_receipt\", \"types\": [\"action_receipt_v0\"] }";
const ACTION_RECEIPT_VARIANT_EXTENDED: &str =
    "{ \"name\": \"action_receipt\", \"types\": [\"action_receipt_v0\", \"action_receipt_v1\"] }";
const ACTION_RECEIPT_EXTENSION_STRUCTS: &str = concat!(
    ",\n        {\n",
    "            \"name\": \"action_receipt_extension_v0\", \"fields\": [\n",
    "                { \"name\": \"domain\", \"type\": \"string\" },\n",
    "                { \"name\": \"payload\", \"type\": \"bytes\" }\n",
    "            ]\n",
    "        },\n",
    "        {\n",
    "            \"name\": \"action_receipt_v1\", \"base\": \"action_receipt_v0\", \"fields\": [\n",
    "                { \"name\": \"extension\", \"type\": \"action_receipt_extension_v0\" }\n",
    "            ]\n",
    "        }"
);

/// Struct, variant, and type names defined by the core Spring SHiP ABI.
fn core_abi_names() -> &'static BTreeSet<String> {
    static NAMES: OnceLock<BTreeSet<String>> = OnceLock::new();
    NAMES.get_or_init(|| {
        let abi: serde_json::Value =
            serde_json::from_str(SHIP_ABI_JSON).expect("SHIP_ABI_JSON is valid JSON");
        let mut names = BTreeSet::new();
        for (section, key) in [
            ("structs", "name"),
            ("variants", "name"),
            ("types", "new_type_name"),
        ] {
            for entry in abi[section].as_array().into_iter().flatten() {
                if let Some(name) = entry[key].as_str() {
                    names.insert(name.to_owned());
                }
            }
        }
        names
    })
}

/// Immutable startup SHiP registry for one profile: table registry plus served ABI text.
#[derive(Debug, Clone)]
pub struct ShipRegistry {
    tables: Arc<ShipTableRegistry>,
    abi: ShipAbiText,
}

impl ShipRegistry {
    /// Built-in `"spring"` registry: 19 core tables and the exact static [`SHIP_ABI_JSON`].
    #[must_use]
    pub fn spring() -> Self {
        Self {
            tables: Arc::new(ShipTableRegistry::spring().clone()),
            abi: ShipAbiText::SPRING,
        }
    }

    /// Builds and validates a profile's SHiP registry from its startup [`SlotMap`] and declared
    /// module SHiP tables. Zero declared tables yields the exact Spring ABI text.
    pub fn build(
        slot_map: &SlotMap,
        declared: ProfileShipTables,
    ) -> Result<Self, ShipRegistryError> {
        Self::build_with_receipt_extension(slot_map, declared, false)
    }

    /// Builds and validates a profile's SHiP registry, optionally appending `action_receipt_v1`
    /// (`action_receipt_extension_v0`) when the active profile registers a receipt extension hook.
    ///
    /// Built-in `"spring"` (and any profile with zero module SHiP tables and no receipt extension
    /// hook) returns the exact verbatim [`SHIP_ABI_JSON`].
    pub fn build_with_receipt_extension(
        slot_map: &SlotMap,
        declared: ProfileShipTables,
        has_receipt_extension: bool,
    ) -> Result<Self, ShipRegistryError> {
        let tables = ShipTableRegistry::build(slot_map, declared)?;
        let abi = if declared.is_empty() && !has_receipt_extension {
            ShipAbiText::SPRING
        } else {
            ShipAbiText::shared(Arc::from(compose_ship_abi(
                declared.tables,
                has_receipt_extension,
            )?))
        };
        Ok(Self {
            tables: Arc::new(tables),
            abi,
        })
    }

    /// The immutable SHiP table registry (core tables first, then module tables).
    #[must_use]
    pub const fn tables(&self) -> &Arc<ShipTableRegistry> {
        &self.tables
    }

    /// SHiP ABI JSON text served to clients on connect.
    #[must_use]
    pub fn abi_json(&self) -> &str {
        self.abi.as_str()
    }

    /// SHiP ABI text handle for [`crate::ship_server::ShipServerConfig::abi`].
    #[must_use]
    pub fn abi_text(&self) -> ShipAbiText {
        self.abi.clone()
    }

    /// All SHiP table names in served order (19 core tables, then module tables).
    #[must_use]
    pub fn table_names(&self) -> Vec<&'static str> {
        self.tables.table_names()
    }
}

fn invalid_abi(table: &ModuleShipTable, reason: impl Into<String>) -> ShipRegistryError {
    ShipRegistryError::InvalidAbi {
        name: table.name.to_owned(),
        reason: reason.into(),
    }
}

/// Splits an ABI field type into its base type, rejecting unsupported suffix forms.
fn abi_base_type(ty: &str) -> &str {
    let ty = ty
        .strip_suffix('$')
        .or_else(|| ty.strip_suffix('?'))
        .unwrap_or(ty);
    ty.strip_suffix("[]").unwrap_or(ty)
}

/// Validates every module ABI definition and returns the composed SHiP ABI JSON text.
fn compose_ship_abi(
    tables: &[ModuleShipTable],
    has_receipt_extension: bool,
) -> Result<String, ShipRegistryError> {
    let core = core_abi_names();

    // Pass 1: names (module variants = table names, module structs = row struct names).
    let mut module_names: BTreeSet<&'static str> = BTreeSet::new();
    for table in tables {
        for name in [table.name, table.row_struct.name] {
            validate_ship_identifier(name)?;
            if core.contains(name) {
                return Err(invalid_abi(
                    table,
                    format!("'{name}' collides with a core SHiP ABI type name"),
                ));
            }
            if !module_names.insert(name) {
                return Err(ShipRegistryError::DuplicateName {
                    name: name.to_owned(),
                });
            }
        }
    }

    // Pass 2: fields, field types, and key names.
    for table in tables {
        let fields = table.row_struct.fields;
        if fields.is_empty() || fields.len() > MAX_SHIP_ABI_FIELDS {
            return Err(invalid_abi(
                table,
                format!(
                    "row struct must declare 1..={MAX_SHIP_ABI_FIELDS} fields, got {}",
                    fields.len()
                ),
            ));
        }
        let mut field_names = BTreeSet::new();
        for field in fields {
            validate_ship_identifier(field.name)?;
            if !field_names.insert(field.name) {
                return Err(invalid_abi(
                    table,
                    format!("duplicate field '{}'", field.name),
                ));
            }
            let base = abi_base_type(field.ty);
            let known = BUILTIN_ABI_TYPES.contains(&base)
                || core.contains(base)
                || module_names.contains(base);
            if !known || validate_ship_identifier(base).is_err() {
                return Err(invalid_abi(
                    table,
                    format!("field '{}' has unknown ABI type '{}'", field.name, field.ty),
                ));
            }
        }
        let mut keys = BTreeSet::new();
        for key in table.key_names {
            if !field_names.contains(key) {
                return Err(invalid_abi(
                    table,
                    format!("key name '{key}' is not a row struct field"),
                ));
            }
            if !keys.insert(*key) {
                return Err(invalid_abi(table, format!("duplicate key name '{key}'")));
            }
        }
    }

    let mut structs = String::new();
    let mut variants = String::new();
    let mut abi_tables = String::new();
    if has_receipt_extension {
        structs.push_str(ACTION_RECEIPT_EXTENSION_STRUCTS);
    }
    for table in tables {
        let row = table.row_struct;
        let _ = write!(
            structs,
            ",\n        {{\n            \"name\": \"{}\", \"fields\": [",
            row.name
        );
        for (i, field) in row.fields.iter().enumerate() {
            let sep = if i + 1 == row.fields.len() { "" } else { "," };
            let _ = write!(
                structs,
                "\n                {{ \"name\": \"{}\", \"type\": \"{}\" }}{sep}",
                field.name, field.ty
            );
        }
        structs.push_str("\n            ]\n        }");
        let _ = write!(
            variants,
            ",\n        {{ \"name\": \"{}\", \"types\": [\"{}\"] }}",
            table.name, row.name
        );
        let keys = table
            .key_names
            .iter()
            .map(|k| format!("\"{k}\""))
            .collect::<Vec<_>>()
            .join(", ");
        let _ = write!(
            abi_tables,
            ",\n        {{ \"name\": \"{}\", \"type\": \"{}\", \"key_names\": [{keys}] }}",
            table.name, table.name
        );
    }

    let structs_at = SHIP_ABI_JSON
        .find(STRUCTS_END_ANCHOR)
        .expect("SHIP_ABI_JSON structs array end");
    let variants_at = SHIP_ABI_JSON
        .find(VARIANTS_END_ANCHOR)
        .expect("SHIP_ABI_JSON variants array end");
    let tables_at = SHIP_ABI_JSON
        .rfind(TABLES_END_ANCHOR)
        .expect("SHIP_ABI_JSON tables array end");
    debug_assert!(structs_at < variants_at && variants_at < tables_at);

    let mut out = String::with_capacity(
        SHIP_ABI_JSON.len() + structs.len() + variants.len() + abi_tables.len() + 32,
    );
    out.push_str(&SHIP_ABI_JSON[..structs_at]);
    out.push_str(&structs);
    if has_receipt_extension {
        let middle = &SHIP_ABI_JSON[structs_at..variants_at];
        let replaced = middle.replacen(
            ACTION_RECEIPT_VARIANT_ANCHOR,
            ACTION_RECEIPT_VARIANT_EXTENDED,
            1,
        );
        debug_assert_ne!(
            replaced, middle,
            "SHIP_ABI_JSON must contain action_receipt variant anchor"
        );
        out.push_str(&replaced);
    } else {
        out.push_str(&SHIP_ABI_JSON[structs_at..variants_at]);
    }
    out.push_str(&variants);
    out.push_str(&SHIP_ABI_JSON[variants_at..tables_at]);
    out.push_str(&abi_tables);
    out.push_str(&SHIP_ABI_JSON[tables_at..]);

    // The composed ABI must remain valid JSON with core tables first, module tables appended.
    let err_table_name = tables.first().map_or("action_receipt_v1", |t| t.name);
    let parsed: serde_json::Value =
        serde_json::from_str(&out).map_err(|e| ShipRegistryError::InvalidAbi {
            name: err_table_name.to_owned(),
            reason: format!("composed SHiP ABI is not valid JSON: {e}"),
        })?;
    let served: Vec<&str> = parsed["tables"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|t| t["name"].as_str())
        .collect();
    let expected: Vec<&str> = ShipTableRegistry::spring()
        .table_names()
        .into_iter()
        .chain(tables.iter().map(|t| t.name))
        .collect();
    if served != expected {
        return Err(ShipRegistryError::InvalidAbi {
            name: err_table_name.to_owned(),
            reason: format!(
                "composed SHiP ABI table order {served:?} != registry order {expected:?}"
            ),
        });
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use antelope_chain::{ModuleShipEncodeError, ShipAbiField, ShipAbiStruct};
    use antelope_state::ModuleTableDeclaration;

    use super::*;

    fn echo(_key: &[u8], value: &[u8]) -> Result<Vec<u8>, ModuleShipEncodeError> {
        Ok(value.to_vec())
    }

    const FIELDS: &[ShipAbiField] = &[
        ShipAbiField::new("id", "uint64"),
        ShipAbiField::new("payload", "bytes"),
    ];

    static TABLES: [ModuleShipTable; 1] = [ModuleShipTable {
        name: "probe_ship",
        slot_id: 64,
        storage_table: "probe_storage",
        row_struct: ShipAbiStruct {
            name: "probe_ship_v0",
            fields: FIELDS,
        },
        key_names: &["id"],
        encoder: echo,
    }];

    #[test]
    fn anchors_exist_exactly_once_in_spring_abi() {
        assert_eq!(SHIP_ABI_JSON.matches(STRUCTS_END_ANCHOR).count(), 1);
        assert_eq!(SHIP_ABI_JSON.matches(VARIANTS_END_ANCHOR).count(), 1);
        assert!(SHIP_ABI_JSON.ends_with(TABLES_END_ANCHOR));
    }

    #[test]
    fn spring_and_empty_profiles_serve_exact_spring_abi() {
        let spring = ShipRegistry::spring();
        assert_eq!(spring.abi_json(), SHIP_ABI_JSON);
        let empty = ShipRegistry::build(&SlotMap::spring(), ProfileShipTables::NONE).unwrap();
        assert_eq!(empty.abi_json(), SHIP_ABI_JSON);
        assert!(empty.abi_text().is_spring());
    }

    #[test]
    fn module_abi_is_appended_and_core_text_preserved() {
        let map =
            SlotMap::from_declarations(&[ModuleTableDeclaration::new("probe_storage")]).unwrap();
        let reg = ShipRegistry::build(&map, ProfileShipTables { tables: &TABLES }).unwrap();
        let abi = reg.abi_json();
        assert!(abi.len() > SHIP_ABI_JSON.len());
        let parsed: serde_json::Value = serde_json::from_str(abi).unwrap();
        let tables = parsed["tables"].as_array().unwrap();
        assert_eq!(tables.len(), 20);
        assert_eq!(tables[19]["name"], "probe_ship");
        assert_eq!(tables[19]["key_names"][0], "id");
        // Removing the appended fragments restores the exact Spring text.
        let stripped = abi
            .replace(
                ",\n        {\n            \"name\": \"probe_ship_v0\", \"fields\": [\n                { \"name\": \"id\", \"type\": \"uint64\" },\n                { \"name\": \"payload\", \"type\": \"bytes\" }\n            ]\n        }",
                "",
            )
            .replace(
                ",\n        { \"name\": \"probe_ship\", \"types\": [\"probe_ship_v0\"] }",
                "",
            )
            .replace(
                ",\n        { \"name\": \"probe_ship\", \"type\": \"probe_ship\", \"key_names\": [\"id\"] }",
                "",
            );
        assert_eq!(stripped, SHIP_ABI_JSON);
    }
}
