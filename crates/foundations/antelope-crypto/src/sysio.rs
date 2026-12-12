//! Wire sysio v1 signature rules. These operate on already profile-decoded
//! values; neither the Spring canonicality policy nor Alcor wallet text applies.

use antelope_primitives::sysio::{
    MAX_AUTHORITY_KEYS, SysioProducerAuthority, SysioPublicKey, SysioSignedBlock,
};
use antelope_primitives::{Checksum256, WirePublicKey, WireSignature};
use curve25519_dalek::edwards::CompressedEdwardsY;
use ed25519_dalek::{Signature, VerifyingKey};
use sha3::{Digest, Keccak256};

use crate::ecdsa::recover_webauthn_key;
use crate::{CanonicalCheckMode, CryptoError, recover_k1, recover_r1};

/// Recover a transaction signer from the transaction signing digest (not the
/// transaction ID). Tags outside 0–4, including the PQ meaning of tag 5 in
/// other profiles, cannot produce a Wire transaction key.
pub fn recover_transaction_key(
    digest: &Checksum256,
    signature: &WireSignature,
) -> Result<WirePublicKey, CryptoError> {
    match signature {
        WireSignature::K1(sig) => recover_secp256k1(digest, sig).map(WirePublicKey::K1),
        WireSignature::R1(sig) => recover_r1(digest, sig).map(WirePublicKey::R1),
        WireSignature::WebAuthn(sig) => {
            let key = recover_webauthn_key(digest, sig)?;
            if key.rpid.is_empty() {
                return Err(CryptoError::InvalidPublicKey {
                    reason: "empty WebAuthn relying party ID",
                });
            }
            Ok(WirePublicKey::WebAuthn(key))
        }
        WireSignature::Em(sig) => {
            // EIP-191 personal_sign of exactly the 32 digest bytes. EM moves
            // the same compact recovery header from the front to the end.
            let message = Keccak256::new()
                .chain_update(b"\x19Ethereum Signed Message:\n32")
                .chain_update(digest.as_bytes())
                .finalize();
            let mut compact = [0; 65];
            compact[0] = sig[64];
            compact[1..].copy_from_slice(&sig[..64]);
            recover_secp256k1(&Checksum256(message.into()), &compact).map(WirePublicKey::Em)
        }
        WireSignature::Ed(sig) => recover_ed(digest, sig).map(WirePublicKey::Ed),
        _ => Err(CryptoError::InvalidSignature {
            reason: "not a recoverable sysio transaction signature",
        }),
    }
}

fn recover_secp256k1(digest: &Checksum256, sig: &[u8; 65]) -> Result<[u8; 33], CryptoError> {
    // Native libsecp256k1 recovery permits high S; the wasm k256 backend
    // performs a low-S verification as part of recovery.
    #[cfg(target_arch = "wasm32")]
    let sig = &normalize_for_k256(sig)?;
    recover_k1(digest, sig, CanonicalCheckMode::AllowNonCanonicalK1)
}

#[cfg(any(target_arch = "wasm32", test))]
fn normalize_for_k256(sig: &[u8; 65]) -> Result<[u8; 65], CryptoError> {
    if !(27..=34).contains(&sig[0]) {
        return Err(CryptoError::InvalidSignature {
            reason: "sysio recovery header out of range",
        });
    }
    let parsed = k256::ecdsa::Signature::from_slice(&sig[1..]).map_err(|_| {
        CryptoError::InvalidSignature {
            reason: "invalid sysio secp256k1 scalars",
        }
    })?;
    let low = parsed.normalize_s();
    if parsed == low {
        return Ok(*sig);
    }
    // Replacing s by n-s negates R; flip y parity, not the x-reduction bit.
    let mut compact = [0; 65];
    compact[0] = 27 + ((sig[0] - 27) ^ 1);
    compact[1..].copy_from_slice(&low.to_bytes());
    Ok(compact)
}

fn recover_ed(digest: &Checksum256, sig: &[u8; 96]) -> Result<[u8; 32], CryptoError> {
    let (public, detached) = sig.split_first_chunk::<32>().unwrap();
    // Dalek's ordinary public-key parser allows noncanonical ZIP-215 encodings.
    // Require canonical A here. Strict verification rejects small-order A/R,
    // requires S < L, and compares encoded R using the uncofactored equation.
    let point =
        CompressedEdwardsY(*public)
            .decompress_rfc8032()
            .ok_or(CryptoError::InvalidPublicKey {
                reason: "invalid or noncanonical sysio Ed25519 key",
            })?;
    let signature = Signature::from_bytes(detached.try_into().unwrap());
    let mut message = [0; 64];
    hex::encode_to_slice(digest.as_bytes(), &mut message)
        .expect("32 bytes encode to 64 hex digits");
    VerifyingKey::from(point)
        .verify_strict(&message, &signature)
        .map_err(|_| CryptoError::InvalidSignature {
            reason: "invalid sysio Ed25519 signature",
        })?;
    Ok(*public)
}

/// Verify all producer signatures against the scheduled authority over the
/// height-prefixed native block ID. The caller selects the schedule/slot.
pub fn verify_producer_signatures(
    block: &SysioSignedBlock,
    authority: &SysioProducerAuthority,
) -> Result<(), CryptoError> {
    verify_with(block, authority, recover_transaction_key)
}

fn verify_with(
    block: &SysioSignedBlock,
    authority: &SysioProducerAuthority,
    recover: impl Fn(&Checksum256, &WireSignature) -> Result<WirePublicKey, CryptoError>,
) -> Result<(), CryptoError> {
    let signatures = &block.producer_signatures;
    if signatures.is_empty() || signatures.len() > authority.keys.len() {
        return Err(CryptoError::InvalidSignature {
            reason: "sysio producer signature count outside scheduled authority bounds",
        });
    }
    if block.header.producer != authority.producer_name {
        return Err(CryptoError::InvalidSignature {
            reason: "sysio block producer does not match scheduled authority",
        });
    }
    authority
        .validate()
        .map_err(|_| CryptoError::InvalidPublicKey {
            reason: "invalid sysio producer authority",
        })?;
    // At most five entries. Preflight the whole vector, even for blocks
    // constructed in memory, without allocating a signature set.
    for (i, signature) in signatures.iter().enumerate() {
        if !matches!(signature, WireSignature::K1(_) | WireSignature::R1(_)) {
            return Err(CryptoError::InvalidSignature {
                reason: "sysio producers must sign with K1 or R1",
            });
        }
        if signatures[..i].contains(signature) {
            return Err(CryptoError::InvalidSignature {
                reason: "duplicate sysio producer signature",
            });
        }
    }
    let id = block
        .header
        .block_id()
        .map_err(|_| CryptoError::InvalidSignature {
            reason: "cannot compute sysio block ID",
        })?;
    let mut credited = [false; MAX_AUTHORITY_KEYS];
    let mut weight = 0u32;
    for signature in signatures {
        let key = recover(&id, signature)?;
        let Some(index) = authority.keys.iter().position(
            |(candidate, _)| matches!(candidate, SysioPublicKey::Standard(k) if *k == key),
        ) else {
            return Err(CryptoError::InvalidSignature {
                reason: "unexpected sysio producer signer",
            });
        };
        if credited[index] {
            return Err(CryptoError::InvalidSignature {
                reason: "duplicate recovered sysio producer key",
            });
        }
        credited[index] = true;
        weight += u32::from(authority.keys[index].1);
    }
    if weight < authority.threshold {
        return Err(CryptoError::InvalidSignature {
            reason: "insufficient sysio producer signing weight",
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests;
