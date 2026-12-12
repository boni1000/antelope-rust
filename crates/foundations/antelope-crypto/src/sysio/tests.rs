use super::*;
use crate::{
    PrivateKey, base64url, is_canonical_k1, keccak256, recover_em, sha256, sign_ed_wire,
    sign_k1_compact, sign_r1_compact,
};
use antelope_primitives::sysio::SysioHeader;
use antelope_primitives::{FcEncode, Name, WireWebAuthnPublicKey, WireWebAuthnSignature};
use curve25519_dalek::constants::{ED25519_BASEPOINT_POINT, EIGHT_TORSION};
use curve25519_dalek::scalar::Scalar;
use ed25519_dalek::{Signer, SigningKey};
use k256::elliptic_curve::bigint::U256;
use sha2::Sha512;

const K1_ORDER: U256 =
    U256::from_be_hex("fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141");
const R1_ORDER: U256 =
    U256::from_be_hex("ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551");
const SECRET: [u8; 32] = [0x42; 32];

fn high_s(mut sig: [u8; 65], order: U256) -> [u8; 65] {
    let s = U256::from_be_slice(&sig[33..]);
    sig[33..].copy_from_slice(&order.wrapping_sub(&s).to_be_bytes());
    sig[0] = 27 + ((sig[0] - 27) ^ 1);
    sig
}

fn em(mut compact: [u8; 65]) -> WireSignature {
    compact.rotate_left(1);
    WireSignature::Em(compact)
}

#[test]
fn secp256k1_signing_domains_and_high_s() {
    let digest = sha256(b"sysio transaction");
    let envelope = [
        b"\x19Ethereum Signed Message:\n32".as_slice(),
        digest.as_bytes(),
    ]
    .concat();
    let WirePublicKey::K1(key) = PrivateKey::K1(SECRET).public_key() else {
        unreachable!()
    };
    for (hash, expected) in [
        (digest, WirePublicKey::K1(key)),
        (keccak256(&envelope), WirePublicKey::Em(key)),
    ] {
        let low = sign_k1_compact(&SECRET, &hash).unwrap();
        let high = high_s(low, K1_ORDER);
        assert_eq!(normalize_for_k256(&high).unwrap(), low);
        assert!(recover_k1(&hash, &high, CanonicalCheckMode::EnforceCanonical).is_err());
        for mut compact in [low, high] {
            for _ in 0..2 {
                let signature = if hash == digest {
                    WireSignature::K1(compact)
                } else {
                    em(compact)
                };
                assert_eq!(
                    recover_transaction_key(&digest, &signature).unwrap(),
                    expected
                );
                compact[0] -= 4;
            }
        }
        if let WireSignature::Em(mut bytes) = em(high) {
            bytes[64] -= 4;
            assert!(recover_em(&digest, &bytes).is_err());
        }
    }
}

#[test]
fn secp256k1_compact_headers_and_scalar_boundaries() {
    let digest = sha256(b"compact");
    // r=2 is a valid secp256k1 x-coordinate both directly and after adding
    // the curve order. The leading zero bytes fail Spring DER minimality.
    let mut sig = [0; 65];
    sig[32] = 2;
    sig[64] = 1;
    assert!(!is_canonical_k1(&sig));
    for header in 27..=30 {
        sig[0] = header;
        let mut alternate = sig;
        alternate[0] += 4;
        for wrap in [WireSignature::K1 as fn([u8; 65]) -> WireSignature, em] {
            let recovered = recover_transaction_key(&digest, &wrap(sig)).unwrap();
            assert_eq!(
                recover_transaction_key(&digest, &wrap(alternate)),
                Ok(recovered)
            );
        }
    }
    for header in [0, 26, 35, 255] {
        sig[0] = header;
        assert!(recover_transaction_key(&digest, &WireSignature::K1(sig)).is_err());
        assert!(recover_transaction_key(&digest, &em(sig)).is_err());
    }
    sig[0] = 31;
    for start in [1, 33] {
        for scalar in [U256::ZERO, K1_ORDER] {
            let mut invalid = sig;
            invalid[start..start + 32].copy_from_slice(&scalar.to_be_bytes());
            assert!(recover_transaction_key(&digest, &WireSignature::K1(invalid)).is_err());
            assert!(recover_transaction_key(&digest, &em(invalid)).is_err());
        }
    }
}

#[test]
fn r1_and_webauthn_have_different_header_and_s_rules() {
    let digest = sha256(b"assertion challenge");
    let mut compact = sign_r1_compact(&SECRET, &digest).unwrap();
    let expected = PrivateKey::R1(SECRET).public_key();
    let high = high_s(compact, R1_ORDER);
    assert!(recover_transaction_key(&digest, &WireSignature::R1(high)).is_err());
    compact[0] -= 4;
    assert_eq!(
        recover_transaction_key(&digest, &WireSignature::R1(compact)).unwrap(),
        expected
    );
    for header in [26, 35] {
        compact[0] = header;
        assert!(recover_transaction_key(&digest, &WireSignature::R1(compact)).is_err());
    }

    let rpid = b"example.org";
    let mut auth_data = vec![0; 37];
    auth_data[..32].copy_from_slice(sha256(rpid).as_bytes());
    auth_data[32] = 5;
    let json = |kind: &str, scheme: &str| {
        format!(
            r#"{{"type":"{kind}","origin":"{scheme}://example.org:443","challenge":"{}"}}"#,
            base64url::encode(digest.as_bytes())
        )
        .into_bytes()
    };
    let client_json = json("webauthn.get", "https");
    let hash = sha256(&[auth_data.as_slice(), sha256(&client_json).as_bytes()].concat());
    let wa = WireWebAuthnSignature {
        compact_signature: high_s(sign_r1_compact(&SECRET, &hash).unwrap(), R1_ORDER),
        auth_data,
        client_json,
    };
    let WirePublicKey::R1(key_data) = expected else {
        unreachable!()
    };
    assert_eq!(
        recover_transaction_key(&digest, &WireSignature::WebAuthn(wa.clone())),
        Ok(WirePublicKey::WebAuthn(WireWebAuthnPublicKey {
            key_data,
            user_verification_type: 2,
            rpid: rpid.to_vec(),
        }))
    );
    assert!(recover_transaction_key(&hash, &WireSignature::WebAuthn(wa.clone())).is_err());
    for case in 0..6 {
        let mut invalid = wa.clone();
        match case {
            0 => invalid.compact_signature[0] -= 4,
            1 => invalid.compact_signature[0] = 35,
            2 => invalid.auth_data.truncate(36),
            3 => invalid.auth_data[0] ^= 1,
            4 => invalid.client_json = json("webauthn.create", "https"),
            _ => invalid.client_json = json("webauthn.get", "http"),
        }
        assert!(recover_transaction_key(&digest, &WireSignature::WebAuthn(invalid)).is_err());
    }
}

fn sign_ed(message: &[u8]) -> [u8; 96] {
    let sk = SigningKey::from_bytes(&SECRET);
    let mut sig = [0; 96];
    sig[..32].copy_from_slice(sk.verifying_key().as_bytes());
    sig[32..].copy_from_slice(&sk.sign(message).to_bytes());
    sig
}

#[test]
fn ed_authenticates_only_lowercase_ascii_hex() {
    let digest = Checksum256([0xad; 32]);
    let valid = sign_ed(&b"ad".repeat(32));
    assert_eq!(
        recover_transaction_key(&digest, &WireSignature::Ed(valid)),
        Ok(WirePublicKey::Ed(crate::ed25519_public_key_from_seed(
            &SECRET
        )))
    );
    for invalid in [
        sign_ed(digest.as_bytes()),
        sign_ed(&b"AD".repeat(32)),
        sign_ed_wire(&SECRET, &digest),
    ] {
        assert!(recover_transaction_key(&digest, &WireSignature::Ed(invalid)).is_err());
    }
}

#[test]
fn ed_rejects_noncanonical_encodings_and_torsion() {
    let digest = Checksum256([0xad; 32]);
    let message = b"ad".repeat(32);
    let valid = sign_ed(&message);
    let reject = |sig| assert!(recover_transaction_key(&digest, &WireSignature::Ed(sig)).is_err());
    // S + L represents the same scalar, but is not a canonical signature.
    let order =
        U256::from_be_hex("1000000000000000000000000000000014def9dea2f79cd65812631a5cf5d3ed");
    let mut malleated = valid;
    let s = U256::from_le_slice(&valid[64..]);
    malleated[64..].copy_from_slice(&s.wrapping_add(&order).to_le_bytes());
    reject(malleated);
    let mut y = [255; 32];
    y[0] = 0xf0; // p + 3 reduces to a non-small-order point under ZIP-215.
    y[31] = 0x7f;
    for start in [0, 32] {
        let mut invalid = valid;
        invalid[start..start + 32].copy_from_slice(&y);
        reject(invalid);
    }

    // A = identity, R = B, S = 1 satisfies the equation for every message.
    let mut forged = [0; 96];
    forged[0] = 1;
    forged[32..64].copy_from_slice(ED25519_BASEPOINT_POINT.compress().as_bytes());
    forged[64] = 1;
    reject(forged);
    // A = B, R = rB + T, S = r + H(R,A,M). For r=0,T=0, R is
    // small order. For r=1,T!=0 only the cofactored equation holds.
    for (r, point) in [
        (Scalar::ZERO, EIGHT_TORSION[0]),
        (Scalar::ONE, ED25519_BASEPOINT_POINT + EIGHT_TORSION[1]),
    ] {
        forged[..32].copy_from_slice(ED25519_BASEPOINT_POINT.compress().as_bytes());
        forged[32..64].copy_from_slice(point.compress().as_bytes());
        let h = Sha512::new()
            .chain_update(&forged[32..64])
            .chain_update(&forged[..32])
            .chain_update(&message)
            .finalize();
        forged[64..]
            .copy_from_slice(&(r + Scalar::from_bytes_mod_order_wide(&h.into())).to_bytes());
        reject(forged);
    }
}

fn scheduled_block() -> (SysioSignedBlock, SysioProducerAuthority) {
    let producer: Name = "alice".parse().unwrap();
    let header = SysioHeader {
        producer,
        ..Default::default()
    };
    let id = header.block_id().unwrap();
    let k1 = PrivateKey::K1(SECRET);
    let r1 = PrivateKey::R1(SECRET);
    let signatures = vec![k1.sign_digest(&id).unwrap(), r1.sign_digest(&id).unwrap()];
    let authority = SysioProducerAuthority {
        producer_name: producer,
        threshold: 3,
        keys: vec![
            (SysioPublicKey::Standard(k1.public_key()), 1),
            (SysioPublicKey::Standard(r1.public_key()), 2),
        ],
    };
    let block = SysioSignedBlock {
        header,
        producer_signatures: signatures,
        transactions: vec![],
        qc: None,
    };
    (block, authority)
}

#[test]
fn producer_count_tags_and_bytes_fail_before_recovery() {
    let (mut block, authority) = scheduled_block();
    let reject = |block: &SysioSignedBlock| {
        assert!(verify_with(block, &authority, |_, _| panic!("unexpected recovery")).is_err());
    };
    block.producer_signatures.push(WireSignature::K1([0; 65]));
    reject(&block);
    block.producer_signatures.pop();
    block.producer_signatures[1] = block.producer_signatures[0].clone();
    reject(&block);
    let pq = WireSignature::MlDsa {
        key_hint: [0; 32],
        sig: Box::new([0; 4627]),
    };
    assert!(recover_transaction_key(&Checksum256::ZERO, &pq).is_err());
    for invalid in [WireSignature::Em([0; 65]), WireSignature::Ed([0; 96]), pq] {
        block.producer_signatures[1] = invalid;
        reject(&block);
    }
    block.producer_signatures.clear();
    reject(&block);
}

#[test]
fn producer_weight_binds_distinct_scheduled_signers_to_native_id() {
    let (mut block, mut authority) = scheduled_block();
    verify_producer_signatures(&block, &authority).unwrap();
    let second = block.producer_signatures.pop().unwrap();
    assert!(verify_producer_signatures(&block, &authority).is_err());
    let WireSignature::K1(first) = block.producer_signatures[0] else {
        unreachable!()
    };
    let alternate = WireSignature::K1(high_s(first, K1_ORDER));
    authority.threshold = 1;
    block.producer_signatures.push(alternate.clone());
    assert!(verify_producer_signatures(&block, &authority).is_err());
    block.producer_signatures = vec![alternate, second];
    verify_producer_signatures(&block, &authority).unwrap();
    let raw = sha256(&block.header.to_fc_bytes().unwrap());
    block.producer_signatures[1] = WireSignature::R1(sign_r1_compact(&SECRET, &raw).unwrap());
    assert!(verify_producer_signatures(&block, &authority).is_err());
    block.producer_signatures.pop();
    authority.producer_name = "bob".parse().unwrap();
    assert!(verify_producer_signatures(&block, &authority).is_err());
}

#[test]
fn r1_recovery_uses_field_x_and_inclusive_half_order_s() {
    let digest = Checksum256([0x11; 32]);
    let mut sig = [0; 65];
    sig[0] = 31;
    // n+3 is a valid field x coordinate. With s=0 the recovered key is
    // -digest/3 times the base point, not a conventional ECDSA signature.
    sig[1..33].copy_from_slice(&R1_ORDER.wrapping_add(&U256::from_u8(3)).to_be_bytes());
    let WirePublicKey::R1(key) = recover_transaction_key(&digest, &WireSignature::R1(sig)).unwrap()
    else {
        unreachable!()
    };
    assert_eq!(
        hex::encode(key),
        "03421b58123840ba6f7206788495b46cad7894ac8bf856e456321280cf80aa06b4"
    );
    let half = R1_ORDER.shr_vartime(1);
    sig[33..].copy_from_slice(&half.to_be_bytes());
    assert!(recover_transaction_key(&digest, &WireSignature::R1(sig)).is_ok());
    sig[64] += 1;
    assert!(recover_transaction_key(&digest, &WireSignature::R1(sig)).is_err());
}

#[test]
fn non_signing_authority_keys_carry_no_producer_weight() {
    let (block, mut authority) = scheduled_block();
    let bls = crate::bls_public_key_to_spring_le(&bls12_381::G1Affine::generator());
    authority.keys.push((
        SysioPublicKey::Bls(antelope_primitives::WireBlsPublicKey(bls)),
        10,
    ));
    authority.keys.push((
        SysioPublicKey::Standard(WirePublicKey::Ed(crate::ed25519_public_key_from_seed(
            &SECRET,
        ))),
        10,
    ));
    verify_producer_signatures(&block, &authority).unwrap();
    authority.threshold += 1;
    assert!(verify_producer_signatures(&block, &authority).is_err());
}
