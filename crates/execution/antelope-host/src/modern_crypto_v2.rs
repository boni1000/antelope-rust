//! ModernCryptoV2 guest ABI. Validate all spans before interpreting their
//! contents and commit a result only after the final deadline check.

use antelope_crypto::{
    curve_ops::{
        ed25519_point_add, ed25519_scalar_mult_base, ed25519_weighted_sum, secp256k1_point_add,
        secp256k1_weighted_sum,
    },
    ed25519_batch::verify_ed25519_batch,
    verify_schnorr_bip340,
};

use crate::{
    BuiltinExtensionId, GuardPageSemantics, HostError, LinearMemoryView,
    MAX_MODERN_CRYPTO_MESSAGE_LEN, builtins::check_no_aliasing,
};

const INVALID: u64 = u32::MAX as u64;

#[inline(never)]
pub(crate) fn dispatch_id(
    ext_id: BuiltinExtensionId,
    args: &[u64],
    mem: &mut [u8],
    view: LinearMemoryView,
    check_deadline: &dyn Fn() -> Result<(), HostError>,
) -> Result<u64, HostError> {
    let arity = match ext_id {
        BuiltinExtensionId::Ed25519ScalarMultBase => 4,
        BuiltinExtensionId::Ed25519VerifyBatch => 8,
        _ => 6,
    };
    if args.len() != arity {
        return Err(HostError::Execution {
            reason: format!(
                "{} requires {arity} arguments, got {}",
                ext_id.name(),
                args.len()
            ),
        });
    }
    let span =
        |i: usize| GuardPageSemantics::validate_span(view, args[i] as u32, args[i + 1] as u32, 1);
    let checktime = || check_deadline();
    let a = span(0)?;
    let b = span(2)?;
    // Spring `core_precondition` (`preconditions.hpp:131-143`) applies to every span of a
    // host function, read-only or not: no two non-empty spans may overlap. The check runs
    // after every span is validated and before any length rule. The existing V1 Schnorr
    // intrinsic retains its own return convention and over-cap behavior.
    if ext_id == BuiltinExtensionId::Ed25519VerifyBatch {
        let sigs = span(4)?;
        let pubs = span(6)?;
        check_no_aliasing(&[&a, &b, &sigs, &pubs])?;
        let ok = verify_ed25519_batch(&mem[a], &mem[b], &mem[sigs], &mem[pubs], checktime)?;
        checktime()?;
        return Ok(if ok { 0 } else { INVALID });
    }
    if ext_id == BuiltinExtensionId::Bip340Verify {
        let pk = span(4)?;
        check_no_aliasing(&[&a, &b, &pk])?;
        let ok = a.len() <= MAX_MODERN_CRYPTO_MESSAGE_LEN
            && verify_schnorr_bip340(&mem[pk], &mem[a], &mem[b]).unwrap_or(false);
        checktime()?;
        return Ok(if ok { 0 } else { INVALID });
    }
    // The two inputs may not overlap each other either: to double a point, a contract
    // passes two copies. This matches the BLS and alt_bn128 point functions.
    let (second, out) = if arity == 4 { (0..0, b) } else { (b, span(4)?) };
    check_no_aliasing(&[&a, &second, &out])?;
    let width = if matches!(
        ext_id,
        BuiltinExtensionId::Secp256k1PointAdd | BuiltinExtensionId::Secp256k1WeightedSum
    ) {
        33
    } else {
        32
    };
    if out.len() != width {
        return Ok(INVALID);
    }
    let x = &mem[a];
    let y = &mem[second];
    // Keep the result off guest memory until success. This also keeps
    // failed decodes and point-at-infinity sums from touching the output.
    macro_rules! write_point {
        ($result:expr) => {{
            let point = $result;
            checktime()?;
            let Some(bytes) = point else {
                return Ok(INVALID);
            };
            mem[out].copy_from_slice(&bytes);
            Ok(0)
        }};
    }
    match ext_id {
        BuiltinExtensionId::Ed25519PointAdd => write_point!(ed25519_point_add(x, y)),
        BuiltinExtensionId::Ed25519ScalarMultBase => write_point!(ed25519_scalar_mult_base(x)),
        BuiltinExtensionId::Ed25519WeightedSum => write_point!(ed25519_weighted_sum(x, y)),
        BuiltinExtensionId::Secp256k1PointAdd => write_point!(secp256k1_point_add(x, y)),
        BuiltinExtensionId::Secp256k1WeightedSum => write_point!(secp256k1_weighted_sum(x, y)),
        _ => Err(HostError::UnimplementedIntrinsic {
            name: ext_id.name(),
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        ActivationGate, HostRuntime, InMemoryHostBackend, MODERN_CRYPTO_V2_HOST_INTRINSICS,
        intrinsics_for_gate, lookup_intrinsic, lookup_intrinsic_id,
    };
    use antelope_primitives::Name;

    fn runtime() -> HostRuntime<InMemoryHostBackend> {
        let mut backend = InMemoryHostBackend::new(Name::from_raw(1));
        backend.context_free = true;
        backend.modern_crypto_v2_active = true;
        HostRuntime::new(backend)
    }

    #[test]
    fn v1_does_not_enable_v2_and_all_spans_trap_on_oob() {
        assert_eq!(
            intrinsics_for_gate(ActivationGate::ModernCryptoV2).count(),
            7
        );
        for meta in &MODERN_CRYPTO_V2_HOST_INTRINSICS {
            assert_eq!(lookup_intrinsic(meta.name), Some(meta));
            assert!(lookup_intrinsic_id(meta.name).is_none());
            let mut rt = runtime().with_modern_crypto_v1(true);
            rt.backend_mut().modern_crypto_v2_active = false;
            assert!(matches!(
                rt.dispatch(meta.name, &[], None),
                Err(HostError::FeatureGateInactive {
                    gate: ActivationGate::ModernCryptoV2,
                    ..
                })
            ));
            rt.backend_mut().modern_crypto_v2_active = true;
            let n = match meta.name {
                "ed25519_verify_batch" => 8,
                "ed25519_scalar_mult_base" => 4,
                _ => 6,
            };
            let mut mem = [0x5a; 64];
            let mut args = vec![0; n];
            assert!(matches!(
                rt.dispatch(meta.name, &args, None),
                Err(HostError::Pointer(_))
            ));
            assert_eq!(
                rt.dispatch(meta.name, &args, Some(&mut mem)).unwrap(),
                Some(INVALID)
            );
            for i in (0..n).step_by(2) {
                args[i] = 64;
                args[i + 1] = 1;
                assert!(matches!(
                    rt.dispatch(meta.name, &args, Some(&mut mem)),
                    Err(HostError::Pointer(_))
                ));
                args[i] = 0;
                args[i + 1] = 0;
            }
            assert_eq!(mem, [0x5a; 64]);
        }
    }

    #[test]
    fn writable_spans_never_alias_and_failure_does_not_write() {
        let mut rt = runtime();
        let mut mem = [0; 160];
        mem[0] = 1;
        mem[64..].fill(0xaa);
        let original = mem;
        for name in [
            "ed25519_point_add",
            "ed25519_weighted_sum",
            "secp256k1_point_add",
            "secp256k1_weighted_sum",
        ] {
            for out in [1, 63] {
                assert!(matches!(
                    rt.dispatch(name, &[0, 32, 32, 32, out, 32], Some(&mut mem)),
                    Err(HostError::Execution { .. })
                ));
            }
        }
        let base = "ed25519_scalar_mult_base";
        assert!(matches!(
            rt.dispatch(base, &[0, 32, 31, 32], Some(&mut mem)),
            Err(HostError::Execution { .. })
        ));
        for args in [[0, 31, 64, 32], [0, 32, 64, 31], [0, 32, 64, 33]] {
            assert_eq!(
                rt.dispatch(base, &args, Some(&mut mem)).unwrap(),
                Some(INVALID)
            );
        }
        // Two malformed points in separate spans: a result code, not a trap.
        assert_eq!(
            rt.dispatch(
                "secp256k1_point_add",
                &[0, 33, 100, 33, 64, 33],
                Some(&mut mem)
            )
            .unwrap(),
            Some(INVALID)
        );
        rt.backend_mut().deadline_exceeded = true;
        assert_eq!(
            rt.dispatch(base, &[0, 32, 64, 32], Some(&mut mem)),
            Err(HostError::DeadlineExceeded)
        );
        assert_eq!(mem, original);
        rt.backend_mut().deadline_exceeded = false;
        // Two inputs may not overlap either, wholly or by one byte, and nothing is written.
        for name in [
            "ed25519_point_add",
            "ed25519_weighted_sum",
            "secp256k1_point_add",
            "secp256k1_weighted_sum",
        ] {
            for second in [0, 31] {
                assert!(
                    matches!(
                        rt.dispatch(name, &[0, 32, second, 32, 64, 32], Some(&mut mem)),
                        Err(HostError::Execution { .. })
                    ),
                    "{name} second={second}"
                );
            }
        }
        assert_eq!(mem, original);
        // Empty spans never overlap anything.
        assert_eq!(
            rt.dispatch("ed25519_point_add", &[0, 32, 0, 0, 64, 32], Some(&mut mem))
                .unwrap(),
            Some(INVALID)
        );
        assert_eq!(mem, original);
        // Doubling takes two copies of the point (here the identity).
        mem[32] = 1;
        assert_eq!(
            rt.dispatch(
                "ed25519_point_add",
                &[0, 32, 32, 32, 64, 32],
                Some(&mut mem)
            )
            .unwrap(),
            Some(0)
        );
        assert_eq!(&mem[64..96], &mem[..32]);
        assert_eq!(&mem[96..], &original[96..]);
    }

    #[test]
    fn bip340_alias_and_v1_have_independent_returns() {
        let mut rt = runtime().with_modern_crypto_v1(true);
        let mut mem = vec![0; MAX_MODERN_CRYPTO_MESSAGE_LEN + 128];
        mem[..96].copy_from_slice(
            &hex::decode(concat!(
                "F9308A019258C31049344F85F89D5229B531C845836F99B08601F113BCE036F9",
                "E907831F80848D1069A5371B402410364BDF1C5F8307B0084C55F1CE2DCA8215",
                "25F66A4A85EA8B71E482A74F382D2CE5EBEEE8FDB2172F477DF4900D310536C0",
            ))
            .unwrap(),
        );
        let mut args = [96, 32, 32, 64, 0, 32];
        for (v1, v2) in [(1, 0), (0, INVALID)] {
            assert_eq!(
                rt.dispatch("schnorr_bip340_verify", &args, Some(&mut mem))
                    .unwrap(),
                Some(v1)
            );
            assert_eq!(
                rt.dispatch("bip340_verify", &args, Some(&mut mem)).unwrap(),
                Some(v2)
            );
            mem[96] ^= 1;
        }
        args[1] = MAX_MODERN_CRYPTO_MESSAGE_LEN as u64 + 1;
        assert_eq!(
            rt.dispatch("bip340_verify", &args, Some(&mut mem)).unwrap(),
            Some(INVALID)
        );
        assert!(matches!(
            rt.dispatch("schnorr_bip340_verify", &args, Some(&mut mem)),
            Err(HostError::Crypto { .. })
        ));
    }
}
