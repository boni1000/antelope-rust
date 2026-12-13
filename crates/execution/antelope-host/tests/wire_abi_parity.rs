//! Comprehensive unit and adversarial parity tests for the runtime-selected Wire `sysio` v1
//! Host ABI profile (`HostAbiProfile::WireSysioV1` vs `HostAbiProfile::Spring`), 115-entry
//! Wire genesis intrinsic allowlist & fail-closed WASM signature validation, `blake2b_256`
//! (`31/32/33` output lengths + RFC 7693 vectors), and checked guest-buffer bounds helpers.

use std::collections::HashSet;

use antelope_host::{
    AbiImportError, ActivationGate, HOST_INTRINSICS, HostAbiProfile, HostError,
    InMemoryHostBackend, LinearMemoryView, PointerError, SPRING_HOST_SIGNATURES,
    WIRE_BLAKE2B_256_DIGEST_LEN, WIRE_DEFAULT_MAX_WASM_SECTION_ELEMENTS,
    WIRE_GENESIS_INTRINSIC_COUNT, WIRE_GENESIS_INTRINSICS, WIRE_ONLY_HOST_INTRINSICS,
    WIRE_ONLY_INTRINSIC_COUNT, WIRE_SHARED_INTRINSIC_COUNT, WasmValType, blake2b_256,
    blake2b_256_checked, compute_wire_slice_copy_range, dispatch_wire_blake2b_256,
    lookup_intrinsic, lookup_wire_genesis_intrinsic, lookup_wire_only_intrinsic,
    validate_env_import_signature, validate_wasm_setcode_imports, validate_wire_byte_span,
    validate_wire_kv_read_buffers, validate_wire_non_aliasing, validate_wire_table_id,
    validate_wire_u32_out_ptr, validate_wire_wasm_setcode_imports, write_wire_u32_le,
};
use antelope_primitives::{Name, ProtocolProfile};

/// Encodes an unsigned LEB128 `u32`.
fn push_varuint32(out: &mut Vec<u8>, mut val: u32) {
    loop {
        let mut byte = (val & 0x7F) as u8;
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

/// Builds a minimal valid WebAssembly 1.0 MVP binary declaring the given function imports.
fn build_wasm_with_imports(imports: &[(&str, &str, &[WasmValType], &[WasmValType])]) -> Vec<u8> {
    let mut wasm = Vec::new();
    wasm.extend_from_slice(b"\0asm");
    wasm.extend_from_slice(&[1, 0, 0, 0]);

    // Section 1: Type
    let mut type_sec = Vec::new();
    push_varuint32(&mut type_sec, imports.len() as u32);
    for &(_, _, params, results) in imports {
        type_sec.push(0x60);
        push_varuint32(&mut type_sec, params.len() as u32);
        for &p in params {
            type_sec.push(p as u8);
        }
        type_sec.push(results.len() as u8);
        for &r in results {
            type_sec.push(r as u8);
        }
    }
    wasm.push(1);
    push_varuint32(&mut wasm, type_sec.len() as u32);
    wasm.extend_from_slice(&type_sec);

    // Section 2: Import
    let mut imp_sec = Vec::new();
    push_varuint32(&mut imp_sec, imports.len() as u32);
    for (idx, &(module, name, _, _)) in imports.iter().enumerate() {
        push_varuint32(&mut imp_sec, module.len() as u32);
        imp_sec.extend_from_slice(module.as_bytes());
        push_varuint32(&mut imp_sec, name.len() as u32);
        imp_sec.extend_from_slice(name.as_bytes());
        imp_sec.push(0x00); // func import
        push_varuint32(&mut imp_sec, idx as u32);
    }
    wasm.push(2);
    push_varuint32(&mut wasm, imp_sec.len() as u32);
    wasm.extend_from_slice(&imp_sec);

    wasm
}

#[test]
fn profile_derivation_and_distinct_cache_tags() {
    assert_eq!(
        HostAbiProfile::from(ProtocolProfile::Spring),
        HostAbiProfile::Spring
    );
    assert_eq!(
        HostAbiProfile::from(ProtocolProfile::WireSysioV1),
        HostAbiProfile::WireSysioV1
    );
    assert_ne!(
        HostAbiProfile::Spring.cache_namespace_tag(),
        HostAbiProfile::WireSysioV1.cache_namespace_tag()
    );
    assert!(HostAbiProfile::Spring.is_spring());
    assert!(!HostAbiProfile::Spring.is_wire_sysio_v1());
    assert!(HostAbiProfile::WireSysioV1.is_wire_sysio_v1());
    assert!(!HostAbiProfile::WireSysioV1.is_spring());
}

#[test]
fn wire_genesis_115_exact_composition_and_all_29_spring_gated_included_at_genesis() {
    assert_eq!(WIRE_GENESIS_INTRINSICS.len(), WIRE_GENESIS_INTRINSIC_COUNT);
    assert_eq!(WIRE_GENESIS_INTRINSIC_COUNT, 115);
    assert_eq!(WIRE_SHARED_INTRINSIC_COUNT, 86);
    assert_eq!(WIRE_ONLY_INTRINSIC_COUNT, 29);

    let wire_set: HashSet<&str> = WIRE_GENESIS_INTRINSICS.iter().map(|s| s.sig.name).collect();
    assert_eq!(wire_set.len(), 115);

    // All 29 Spring protocol-feature-gated intrinsics MUST be present in Wire genesis!
    let mut spring_gated_count = 0usize;
    for h in &HOST_INTRINSICS {
        if h.gate != ActivationGate::Genesis {
            assert!(
                wire_set.contains(h.name),
                "Spring-gated intrinsic `{}` missing from Wire genesis 115",
                h.name
            );
            spring_gated_count += 1;
        }
    }
    assert_eq!(spring_gated_count, 29);

    // None of the 29 Wire-only symbols may leak into Spring's lookup_intrinsic().
    for w in &WIRE_ONLY_HOST_INTRINSICS {
        assert_eq!(lookup_intrinsic(w.name), None);
        assert_eq!(lookup_wire_only_intrinsic(w.name), Some(w));
        assert!(lookup_wire_genesis_intrinsic(w.name).is_some());
    }
}

#[test]
fn all_115_wire_genesis_intrinsics_pass_setcode_under_wire_and_29_wire_only_rejected_under_spring()
{
    // 1. Single WASM module importing ALL 115 Wire genesis intrinsics simultaneously.
    let all_115_imports: Vec<(&str, &str, &[WasmValType], &[WasmValType])> =
        WIRE_GENESIS_INTRINSICS
            .iter()
            .map(|s| ("env", s.sig.name, s.sig.params, s.sig.results))
            .collect();
    let wasm_all_115 = build_wasm_with_imports(&all_115_imports);

    let validated =
        validate_wire_wasm_setcode_imports(&wasm_all_115, WIRE_DEFAULT_MAX_WASM_SECTION_ELEMENTS)
            .expect("all 115 Wire genesis intrinsics must pass under WireSysioV1");
    assert_eq!(validated.len(), 115);
    assert_eq!(
        validate_wasm_setcode_imports(
            HostAbiProfile::WireSysioV1,
            &wasm_all_115,
            WIRE_DEFAULT_MAX_WASM_SECTION_ELEMENTS,
        ),
        Ok(validated)
    );

    // H2: dynamic `max_section_elements` from active WASM config is enforced (rejects 115 > 114).
    assert!(matches!(
        validate_wire_wasm_setcode_imports(&wasm_all_115, 114),
        Err(AbiImportError::InvalidWasm(ref msg)) if msg.contains("max_section_elements")
    ));

    // H3: Wire WASM validator explicitly rejects HostAbiProfile::Spring so Spring can never bypass
    // `antelope-wasm-frontend` (custom_intrinsics + dynamic feature gates).
    assert_eq!(
        validate_wasm_setcode_imports(
            HostAbiProfile::Spring,
            &wasm_all_115,
            WIRE_DEFAULT_MAX_WASM_SECTION_ELEMENTS,
        ),
        Err(AbiImportError::SpringValidatorRequired)
    );

    // 2. Every single one of the 115 Wire genesis intrinsics individually:
    //    accepted under WireSysioV1; all 29 Wire-only rejected under Spring even when all 11 Spring
    //    feature gates are active; all 86 shared accepted under Spring when their gates are active.
    for spec in &WIRE_GENESIS_INTRINSICS {
        let is_wire_only = lookup_wire_only_intrinsic(spec.sig.name).is_some();
        let single_wasm =
            build_wasm_with_imports(&[("env", spec.sig.name, spec.sig.params, spec.sig.results)]);
        assert_eq!(
            validate_wire_wasm_setcode_imports(
                &single_wasm,
                WIRE_DEFAULT_MAX_WASM_SECTION_ELEMENTS
            ),
            Ok(vec![spec.sig.name.to_owned()])
        );
        if is_wire_only {
            assert_eq!(
                validate_env_import_signature(
                    HostAbiProfile::Spring,
                    "env",
                    spec.sig.name,
                    spec.sig.params,
                    spec.sig.results,
                    &ActivationGate::ALL_FEATURE_GATES,
                ),
                Err(AbiImportError::ForbiddenImport {
                    profile: HostAbiProfile::Spring,
                    name: spec.sig.name.to_owned(),
                }),
                "Wire-only intrinsic `{}` must be rejected under Spring",
                spec.sig.name
            );
        } else {
            assert_eq!(
                validate_env_import_signature(
                    HostAbiProfile::Spring,
                    "env",
                    spec.sig.name,
                    spec.sig.params,
                    spec.sig.results,
                    &ActivationGate::ALL_FEATURE_GATES,
                ),
                Ok(()),
                "Shared intrinsic `{}` must be accepted under Spring when gates are active",
                spec.sig.name
            );
        }
    }
}

#[test]
fn all_111_spring_only_intrinsics_rejected_under_wire_and_wrong_signatures_rejected() {
    let wire_set: HashSet<&str> = WIRE_GENESIS_INTRINSICS.iter().map(|s| s.sig.name).collect();

    let mut spring_only_count = 0usize;
    for sig in &SPRING_HOST_SIGNATURES {
        if !wire_set.contains(sig.name) {
            spring_only_count += 1;
            let wasm = build_wasm_with_imports(&[("env", sig.name, sig.params, sig.results)]);
            // Accepted under Spring, rejected under WireSysioV1!
            assert_eq!(
                validate_env_import_signature(
                    HostAbiProfile::Spring,
                    "env",
                    sig.name,
                    sig.params,
                    sig.results,
                    &ActivationGate::ALL_FEATURE_GATES,
                ),
                Ok(())
            );
            assert_eq!(
                validate_wire_wasm_setcode_imports(&wasm, WIRE_DEFAULT_MAX_WASM_SECTION_ELEMENTS),
                Err(AbiImportError::ForbiddenImport {
                    profile: HostAbiProfile::WireSysioV1,
                    name: sig.name.to_owned(),
                }),
                "Spring-only intrinsic `{}` must be rejected under WireSysioV1",
                sig.name
            );
        }
    }
    assert_eq!(spring_only_count, 111);

    // Wrong signatures under WireSysioV1 must fail with SignatureMismatch.
    use WasmValType::{I32, I64};
    // kv_idx_store swaps payer(I64) and table_id(I32) -> must reject!
    let bad_kv_idx_store =
        build_wasm_with_imports(&[("env", "kv_idx_store", &[I32, I64, I32, I32, I32, I32], &[])]);
    assert!(matches!(
        validate_wire_wasm_setcode_imports(
            &bad_kv_idx_store,
            WIRE_DEFAULT_MAX_WASM_SECTION_ELEMENTS,
        ),
        Err(AbiImportError::SignatureMismatch {
            profile: HostAbiProfile::WireSysioV1,
            ref name,
            ..
        }) if name == "kv_idx_store"
    ));

    // kv_set returning I32 instead of I64 -> must reject!
    let bad_kv_set =
        build_wasm_with_imports(&[("env", "kv_set", &[I32, I64, I32, I32, I32, I32], &[I32])]);
    assert!(matches!(
        validate_wire_wasm_setcode_imports(&bad_kv_set, WIRE_DEFAULT_MAX_WASM_SECTION_ELEMENTS),
        Err(AbiImportError::SignatureMismatch {
            profile: HostAbiProfile::WireSysioV1,
            ref name,
            ..
        }) if name == "kv_set"
    ));

    // blake2b_256 missing return I32 -> must reject!
    let bad_blake = build_wasm_with_imports(&[("env", "blake2b_256", &[I32, I32, I32, I32], &[])]);
    assert!(matches!(
        validate_wire_wasm_setcode_imports(&bad_blake, WIRE_DEFAULT_MAX_WASM_SECTION_ELEMENTS),
        Err(AbiImportError::SignatureMismatch {
            profile: HostAbiProfile::WireSysioV1,
            ref name,
            ..
        }) if name == "blake2b_256"
    ));

    // Non-"env" modules (including sysio_injection / eosio_injection) rejected at setcode.
    let bad_mod = build_wasm_with_imports(&[("sysio_injection", "_sysio_f32_add", &[], &[])]);
    assert!(matches!(
        validate_wire_wasm_setcode_imports(&bad_mod, WIRE_DEFAULT_MAX_WASM_SECTION_ELEMENTS),
        Err(AbiImportError::NonEnvImportModule { ref module, .. }) if module == "sysio_injection"
    ));

    // Alternating profiles on `set_finalizers`:
    // Wire genesis allows it with no gates; Spring with empty active gates rejects it; Spring with Savanna accepts it.
    assert!(
        validate_env_import_signature(
            HostAbiProfile::WireSysioV1,
            "env",
            "set_finalizers",
            &[I64, I32, I32],
            &[],
            &[],
        )
        .is_ok()
    );
    assert!(matches!(
        validate_env_import_signature(
            HostAbiProfile::Spring,
            "env",
            "set_finalizers",
            &[I64, I32, I32],
            &[],
            &[],
        ),
        Err(AbiImportError::ForbiddenImport {
            profile: HostAbiProfile::Spring,
            ref name
        }) if name == "set_finalizers"
    ));
    assert!(
        validate_env_import_signature(
            HostAbiProfile::Spring,
            "env",
            "set_finalizers",
            &[I64, I32, I32],
            &[],
            &[ActivationGate::Savanna],
        )
        .is_ok()
    );

    // Direct API check for wrong module.
    assert!(matches!(
        validate_env_import_signature(HostAbiProfile::WireSysioV1, "wasi", "abort", &[], &[], &[]),
        Err(AbiImportError::NonEnvImportModule { .. })
    ));
}

#[test]
fn malformed_wasm_out_of_order_sections_unknown_ids_and_non_function_imports_rejected() {
    // 1. Invalid magic / truncated header.
    assert!(matches!(
        validate_wire_wasm_setcode_imports(b"notwasm", WIRE_DEFAULT_MAX_WASM_SECTION_ELEMENTS),
        Err(AbiImportError::InvalidWasm(_))
    ));
    assert!(matches!(
        validate_wire_wasm_setcode_imports(
            b"\0asm\x02\x00\x00\x00",
            WIRE_DEFAULT_MAX_WASM_SECTION_ELEMENTS,
        ),
        Err(AbiImportError::InvalidWasm(_))
    ));

    // 2. Out-of-order Import section (id 2) AFTER Function section (id 3) MUST fail closed!
    let mut out_of_order = Vec::new();
    out_of_order.extend_from_slice(b"\0asm\x01\x00\x00\x00");
    // Type section (id 1): 1 type () -> ()
    out_of_order.extend_from_slice(&[1, 4, 1, 0x60, 0, 0]);
    // Function section (id 3): 0 functions
    out_of_order.extend_from_slice(&[3, 1, 0]);
    // Import section (id 2) placed illegally AFTER section 3! (payload = 13 bytes)
    out_of_order.extend_from_slice(&[
        2, 13, 1, 3, b'e', b'n', b'v', 5, b'a', b'b', b'o', b'r', b't', 0x00, 0,
    ]);
    assert!(matches!(
        validate_wire_wasm_setcode_imports(&out_of_order, WIRE_DEFAULT_MAX_WASM_SECTION_ELEMENTS),
        Err(AbiImportError::InvalidWasm(ref msg)) if msg.contains("out-of-order")
    ));

    // 3. Unknown non-MVP section ID > 11 (e.g., 12 = DataCount, 99 = bogus) AFTER section 3 MUST fail closed!
    let mut unknown_sec12 = Vec::new();
    unknown_sec12.extend_from_slice(b"\0asm\x01\x00\x00\x00");
    unknown_sec12.extend_from_slice(&[3, 1, 0]); // empty Function section
    unknown_sec12.extend_from_slice(&[12, 1, 0]); // non-MVP DataCount section 12
    assert!(matches!(
        validate_wire_wasm_setcode_imports(&unknown_sec12, WIRE_DEFAULT_MAX_WASM_SECTION_ELEMENTS),
        Err(AbiImportError::InvalidWasm(ref msg)) if msg.contains("unknown non-MVP WASM section id 12")
    ));

    let mut unknown_sec99 = Vec::new();
    unknown_sec99.extend_from_slice(b"\0asm\x01\x00\x00\x00");
    unknown_sec99.extend_from_slice(&[99, 0]);
    assert!(matches!(
        validate_wire_wasm_setcode_imports(&unknown_sec99, WIRE_DEFAULT_MAX_WASM_SECTION_ELEMENTS),
        Err(AbiImportError::InvalidWasm(ref msg)) if msg.contains("99")
    ));

    // 4. Truncated section payload AFTER section 3 MUST fail closed!
    let mut trunc_trailing = Vec::new();
    trunc_trailing.extend_from_slice(b"\0asm\x01\x00\x00\x00");
    trunc_trailing.extend_from_slice(&[3, 1, 0]); // valid Function section
    trunc_trailing.extend_from_slice(&[10, 5, 0x00]); // Code section declares 5 bytes, only 1 present
    assert!(matches!(
        validate_wire_wasm_setcode_imports(&trunc_trailing, WIRE_DEFAULT_MAX_WASM_SECTION_ELEMENTS,),
        Err(AbiImportError::InvalidWasm(_))
    ));

    // 5. Overlong LEB128 result_count (0x81 0x00) rejected by single-byte MVP read (eos-vm / PRR-032).
    let mut overlong_res = Vec::new();
    overlong_res.extend_from_slice(b"\0asm\x01\x00\x00\x00");
    overlong_res.extend_from_slice(&[1, 6, 1, 0x60, 0, 0x81, 0x00, 0x7F]);
    assert!(matches!(
        validate_wire_wasm_setcode_imports(&overlong_res, WIRE_DEFAULT_MAX_WASM_SECTION_ELEMENTS),
        Err(AbiImportError::InvalidWasm(_))
    ));

    // 6. Non-function import (memory import kind 0x02) -> NonFunctionImport!
    let mut mem_import = Vec::new();
    mem_import.extend_from_slice(b"\0asm\x01\x00\x00\x00");
    // Import section: 1 entry: env.memory kind=0x02 limits=(0x00, 1)
    let mut imp = Vec::new();
    imp.push(1);
    imp.push(3);
    imp.extend_from_slice(b"env");
    imp.push(6);
    imp.extend_from_slice(b"memory");
    imp.push(0x02); // memory import
    imp.push(0x00);
    imp.push(1);
    mem_import.push(2);
    push_varuint32(&mut mem_import, imp.len() as u32);
    mem_import.extend_from_slice(&imp);
    assert_eq!(
        validate_wire_wasm_setcode_imports(&mem_import, WIRE_DEFAULT_MAX_WASM_SECTION_ELEMENTS),
        Err(AbiImportError::NonFunctionImport {
            module: "env".to_owned(),
            name: "memory".to_owned(),
        })
    );
}

#[test]
fn blake2b_256_rfc7693_vectors_and_output_length_31_32_33_validation() {
    // Verified against Python hashlib.blake2b(..., digest_size=32) & BoringSSL BLAKE2B256 (RFC 7693).
    assert_eq!(
        hex::encode(blake2b_256(b"")),
        "0e5751c026e543b2e8ab2eb06099daa1d1e5df47778f7787faab45cdf12fe3a8"
    );
    assert_eq!(
        hex::encode(blake2b_256(b"abc")),
        "bddd813c634239723171ef3fee98579b94964e3bb1cb3e427262c8c068d52319"
    );
    let seq_128: Vec<u8> = (0u8..128).collect();
    assert_eq!(
        hex::encode(blake2b_256(&seq_128)),
        "c3582f71ebb2be66fa5dd750f80baae97554f3b015663c8be377cfcb2488c1d1"
    );
    let seq_129: Vec<u8> = (0..129).map(|i| (i % 256) as u8).collect();
    assert_eq!(
        hex::encode(blake2b_256(&seq_129)),
        "f7f3c46ba2564ff4c4c162da1f5b605f9f1c4aa6a20652a9f9a337c1a2f5b9c9"
    );
    let seq_256: Vec<u8> = (0..256).map(|i| (i % 256) as u8).collect();
    assert_eq!(
        hex::encode(blake2b_256(&seq_256)),
        "39a7eb9fedc19aabc83425c6755dd90e6f9d0c804964a1f4aaeea3b9fb599835"
    );
    assert_eq!(
        hex::encode(blake2b_256(b"The quick brown fox jumps over the lazy dog")),
        "01718cec35cd3d796dd00020e0bfecb473ad23457d063b75eff29c0ffa2e58a9"
    );

    // Output length 31 / 32 / 33 via blake2b_256_checked & dispatch_wire_blake2b_256.
    let backend = InMemoryHostBackend::new(Name::from_raw(1));
    let mut out_31 = [0xCCu8; 31];
    assert_eq!(blake2b_256_checked(b"abc", &mut out_31, &backend), Ok(-1));
    assert_eq!(out_31, [0xCCu8; 31], "31-byte buffer must remain untouched");

    let mut out_33 = [0xDDu8; 33];
    assert_eq!(blake2b_256_checked(b"abc", &mut out_33, &backend), Ok(-1));
    assert_eq!(out_33, [0xDDu8; 33], "33-byte buffer must remain untouched");

    let mut out_32 = [0u8; WIRE_BLAKE2B_256_DIGEST_LEN];
    assert_eq!(blake2b_256_checked(b"abc", &mut out_32, &backend), Ok(0));
    assert_eq!(
        hex::encode(out_32),
        "bddd813c634239723171ef3fee98579b94964e3bb1cb3e427262c8c068d52319"
    );

    // Guest-memory dispatch: 31 -> -1, 32 -> 0, 33 -> -1, aliasing -> error, OOB -> error, short args -> error.
    let mut mem = vec![0xEEu8; 512];
    mem[16..19].copy_from_slice(b"abc");
    let view = LinearMemoryView::with_bytes(mem.len() as u32);

    assert!(matches!(
        dispatch_wire_blake2b_256(&[16, 3, 64], &mut mem, view, &backend),
        Err(HostError::Execution { .. })
    ));

    // Mismatched view.byte_len > mem.len() returns checked error instead of panicking.
    let oversize_view = LinearMemoryView::with_bytes(4096);
    assert!(matches!(
        dispatch_wire_blake2b_256(&[1000, 3, 2000, 32], &mut mem, oversize_view, &backend),
        Err(HostError::Execution { .. })
    ));

    assert_eq!(
        dispatch_wire_blake2b_256(&[16, 3, 64, 31], &mut mem, view, &backend),
        Ok(-1)
    );
    assert!(mem[64..95].iter().all(|&b| b == 0xEE));

    assert_eq!(
        dispatch_wire_blake2b_256(&[16, 3, 64, 33], &mut mem, view, &backend),
        Ok(-1)
    );
    assert!(mem[64..97].iter().all(|&b| b == 0xEE));

    assert_eq!(
        dispatch_wire_blake2b_256(&[16, 3, 64, 32], &mut mem, view, &backend),
        Ok(0)
    );
    assert_eq!(
        hex::encode(&mem[64..96]),
        "bddd813c634239723171ef3fee98579b94964e3bb1cb3e427262c8c068d52319"
    );

    // Aliasing buffers rejected.
    assert!(matches!(
        dispatch_wire_blake2b_256(&[64, 16, 64, 32], &mut mem, view, &backend),
        Err(HostError::Execution { .. })
    ));

    // OOB / u32::MAX overflow rejected.
    assert!(matches!(
        dispatch_wire_blake2b_256(&[500, 32, 64, 32], &mut mem, view, &backend),
        Err(HostError::Pointer(PointerError::OutOfBounds { .. }))
    ));
    assert!(matches!(
        dispatch_wire_blake2b_256(&[u32::MAX as u64, 4, 64, 32], &mut mem, view, &backend),
        Err(HostError::Pointer(PointerError::OutOfBounds { .. }))
    ));
}

#[test]
fn wire_guest_buffer_bounds_helpers_cover_overflow_null_zero_len_and_aliasing() {
    assert_eq!(validate_wire_table_id(65_535), Ok(65_535));
    assert!(matches!(
        validate_wire_table_id(65_536),
        Err(HostError::Database { .. })
    ));

    let view = LinearMemoryView::with_bytes(256);
    // Zero-length at exact end succeeds; +1 traps.
    assert_eq!(validate_wire_byte_span(view, 256, 0), Ok(256..256));
    assert!(matches!(
        validate_wire_byte_span(view, 257, 0),
        Err(HostError::Pointer(PointerError::OutOfBounds { .. }))
    ));
    // u32::MAX wraparound traps.
    assert!(matches!(
        validate_wire_byte_span(view, u32::MAX, 2),
        Err(HostError::Pointer(PointerError::OutOfBounds { .. }))
    ));
    // No memory section traps even (0, 0).
    assert!(matches!(
        validate_wire_byte_span(LinearMemoryView::no_memory(), 0, 0),
        Err(HostError::Pointer(PointerError::NoMemorySection))
    ));

    // aligned_ptr<uint32_t> (`LegacyAlign = 4` -> `is_legacy() == true`) rejects null (0)
    // and partial OOB (253..257), accepts 252..256.
    assert!(matches!(
        validate_wire_u32_out_ptr(view, 0),
        Err(HostError::Pointer(PointerError::NullLegacyPointer))
    ));
    assert!(matches!(
        validate_wire_u32_out_ptr(view, 253),
        Err(HostError::Pointer(PointerError::OutOfBounds { .. }))
    ));
    assert_eq!(validate_wire_u32_out_ptr(view, 252), Ok(252..256));

    let (dest_r, sz_r) = validate_wire_kv_read_buffers(view, 32, 16, 64).unwrap();
    assert_eq!(dest_r, 32..48);
    assert_eq!(sz_r, 64..68);
    assert!(validate_wire_non_aliasing(&[&dest_r, &sz_r]).is_ok());

    let mut mem = [0u8; 256];
    write_wire_u32_le(&mut mem, sz_r, 0x1234_5678).unwrap();
    assert_eq!(&mem[64..68], &0x1234_5678u32.to_le_bytes());
    // Checked errors on wrong length or OOB range (H5).
    assert!(matches!(
        write_wire_u32_le(&mut mem, 64..67, 1),
        Err(HostError::Execution { .. })
    ));
    assert!(matches!(
        write_wire_u32_le(&mut mem, 254..258, 1),
        Err(HostError::Execution { .. })
    ));

    // Overflow-safe offset copy range calculations.
    assert_eq!(compute_wire_slice_copy_range(0, 10, 4), 0..4);
    assert_eq!(compute_wire_slice_copy_range(8, 10, 4), 8..10);
    assert_eq!(compute_wire_slice_copy_range(10, 10, 4), 0..0);
    assert_eq!(compute_wire_slice_copy_range(u32::MAX, 10, 4), 0..0);
    assert_eq!(compute_wire_slice_copy_range(0, 10, 0), 0..0);
}
