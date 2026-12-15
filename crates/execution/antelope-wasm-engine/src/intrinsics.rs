//! Compact numeric identifiers (`IntrinsicId`, `BuiltinExtensionId`, `HostFunctionId`)
//! and unified [`HostFunctionRegistry`] re-exported from `antelope-wasm-frontend`.
//!
//! Engines resolve import names from the validated [`HostFunctionRegistry`] once at
//! module link time and pass the resulting `u16` to [`crate::HostContext::call_host_id`],
//! skipping per-call string hashing and `&str` matching on hot host-call paths across
//! core intrinsics, built-in extensions, and profile-module host functions.

pub use antelope_wasm_frontend::{
    ALL_BUILTIN_EXTENSION_IDS, ALL_INTRINSIC_IDS, BUILTIN_EXTENSION_ID_COUNT,
    BUILTIN_HOST_FUNCTION_COUNT, BuiltinExtensionId, HostActivation, HostActivationPolicy,
    HostFunctionEntry, HostFunctionId, HostFunctionOwnership, HostFunctionRegistry,
    HostRegistryError, INTRINSIC_ID_COUNT, IntrinsicId, ModuleHostFunctionSpec,
    SPRING_INTRINSIC_ID_COUNT, UNKNOWN_INTRINSIC_ID, lookup_builtin_host_function_id,
    lookup_intrinsic_id,
};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn intrinsic_id_roundtrip_and_lookup_cover_all_200_core_and_11_extensions() {
        assert_eq!(ALL_INTRINSIC_IDS.len(), INTRINSIC_ID_COUNT);
        assert_eq!(ALL_BUILTIN_EXTENSION_IDS.len(), BUILTIN_EXTENSION_ID_COUNT);
        assert_eq!(core::mem::size_of::<IntrinsicId>(), 2);
        assert_eq!(core::mem::size_of::<Option<IntrinsicId>>(), 2);
        assert_eq!(core::mem::size_of::<HostFunctionId>(), 2);

        for (idx, &id) in ALL_INTRINSIC_IDS.iter().enumerate() {
            let raw = id.as_u16();
            assert_eq!(usize::from(raw), idx);
            assert_eq!(IntrinsicId::from_u16(raw), Some(id));
            assert_eq!(lookup_intrinsic_id(id.name()), Some(id));
            assert_eq!(
                lookup_builtin_host_function_id(id.name()),
                Some(id.host_id())
            );
        }

        for (offset, &ext) in ALL_BUILTIN_EXTENSION_IDS.iter().enumerate() {
            let expected_id = HostFunctionId::from_raw((INTRINSIC_ID_COUNT + offset) as u16);
            assert_eq!(ext.builtin_host_id(), expected_id);
            assert_eq!(
                BuiltinExtensionId::from_builtin_host_id(expected_id.as_u16()),
                Some(ext)
            );
            assert_eq!(lookup_intrinsic_id(ext.name()), None);
            assert_eq!(
                lookup_builtin_host_function_id(ext.name()),
                Some(expected_id)
            );
        }

        assert_eq!(IntrinsicId::from_u16(INTRINSIC_ID_COUNT as u16), None);
        assert_eq!(IntrinsicId::from_u16(UNKNOWN_INTRINSIC_ID), None);
        assert_eq!(lookup_intrinsic_id("nonexistent_host_fn"), None);
        assert_eq!(lookup_builtin_host_function_id("nonexistent_host_fn"), None);
        assert_eq!(lookup_intrinsic_id(""), None);
    }
}
