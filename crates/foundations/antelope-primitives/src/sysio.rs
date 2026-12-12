//! Native Savanna block codec. See `specs/wire-sysio-parity.md` for the FC
//! layout. No Spring header is synthesized on the way to an ID or digest.

mod policy;
mod receipt;
pub use policy::*;
pub use receipt::{SysioReceipt, decode_packed_transaction, transaction_id};

use crate::{
    BlockHeader, BlockSlot, Checksum256, CodecError, Extension, FcDecode, FcEncode, FcReader,
    FcWriter, MAX_NUM_ARRAY_ELEMENTS, Name, ProtocolFeatureActivation, Qc, QcClaim, WireSignature,
    savanna_merkle_root,
};
use sha2::{Digest, Sha256};

const MAX_POLICY_SIZE: usize = u16::MAX as usize + 1;
const fn invalid(reason: &'static str) -> CodecError {
    CodecError::InvalidValue { reason }
}

/// A header may commit to several contract roots, including several for one contract.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContractRoot {
    pub contract_name: Name,
    pub previous_s_id: Checksum256,
    pub current_s_id: Checksum256,
    pub current_s_root: Checksum256,
    pub previous_block_num: u32,
}
impl FcEncode for ContractRoot {
    fn fc_encode(&self, w: &mut FcWriter) -> Result<(), CodecError> {
        self.contract_name.fc_encode(w)?;
        self.previous_s_id.fc_encode(w)?;
        self.current_s_id.fc_encode(w)?;
        self.current_s_root.fc_encode(w)?;
        self.previous_block_num.fc_encode(w)
    }
}
impl FcDecode for ContractRoot {
    fn fc_decode(r: &mut FcReader<'_>) -> Result<Self, CodecError> {
        Ok(Self {
            contract_name: Name::fc_decode(r)?,
            previous_s_id: Checksum256::fc_decode(r)?,
            current_s_id: Checksum256::fc_decode(r)?,
            current_s_root: Checksum256::fc_decode(r)?,
            previous_block_num: u32::fc_decode(r)?,
        })
    }
}

fn check_extension(index: usize, ext: &Extension) -> Result<(), CodecError> {
    match ext.kind {
        0 if index == 0 => {
            ProtocolFeatureActivation::from_fc_bytes_exact(&ext.data, "sysio activations")?;
        }
        1 => {
            ContractRoot::from_fc_bytes_exact(&ext.data, "sysio contract root")?;
        }
        _ => {
            return Err(CodecError::InvalidExtension {
                reason: "unknown, repeated or out-of-order sysio header extension",
            });
        }
    }
    Ok(())
}

fn check_finalizers(diff: &SysioFinalizerPolicyDiff) -> Result<(), CodecError> {
    policy::validate_diff(&diff.finalizers_diff, MAX_POLICY_SIZE)?;
    for (_, entry) in &diff.finalizers_diff.insert_indexes {
        if entry.description.len() > 256 || entry.weight == 0 {
            return Err(invalid("invalid sysio finalizer description or weight"));
        }
        validate_finalizer_key(&entry.public_key)?;
    }
    Ok(())
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SysioHeader {
    pub timestamp: BlockSlot,
    pub producer: Name,
    pub previous: Checksum256,
    pub transaction_mroot: Checksum256,
    pub finality_mroot: Checksum256,
    pub qc_claim: QcClaim,
    pub new_finalizer_policy_diff: Option<SysioFinalizerPolicyDiff>,
    pub new_proposer_policy_diff: Option<SysioProposerPolicyDiff>,
    pub header_extensions: Vec<Extension>,
}

impl SysioHeader {
    #[must_use]
    pub const fn block_num(&self) -> u32 {
        BlockHeader::num_from_id(&self.previous).wrapping_add(1)
    }

    pub fn digest(&self) -> Result<Checksum256, CodecError> {
        Ok(Checksum256(Sha256::digest(self.to_fc_bytes()?).into()))
    }

    pub fn block_id(&self) -> Result<Checksum256, CodecError> {
        let mut id = self.digest()?;
        id.0[..4].copy_from_slice(&self.block_num().to_be_bytes());
        Ok(id)
    }
}

impl FcEncode for SysioHeader {
    fn fc_encode(&self, w: &mut FcWriter) -> Result<(), CodecError> {
        if let Some(diff) = &self.new_finalizer_policy_diff {
            check_finalizers(diff)?;
        }
        for (i, ext) in self.header_extensions.iter().enumerate() {
            check_extension(i, ext)?;
        }
        self.timestamp.fc_encode(w)?;
        self.producer.fc_encode(w)?;
        self.previous.fc_encode(w)?;
        self.transaction_mroot.fc_encode(w)?;
        self.finality_mroot.fc_encode(w)?;
        self.qc_claim.fc_encode(w)?;
        self.new_finalizer_policy_diff.fc_encode(w)?;
        self.new_proposer_policy_diff.fc_encode(w)?;
        self.header_extensions.fc_encode(w)
    }
}

impl FcDecode for SysioHeader {
    fn fc_decode(r: &mut FcReader<'_>) -> Result<Self, CodecError> {
        let timestamp = BlockSlot::fc_decode(r)?;
        let producer = Name::fc_decode(r)?;
        let previous = Checksum256::fc_decode(r)?;
        let transaction_mroot = Checksum256::fc_decode(r)?;
        let finality_mroot = Checksum256::fc_decode(r)?;
        let qc_claim = QcClaim::fc_decode(r)?;
        let new_finalizer_policy_diff = if r.read_bool()? {
            let diff = SysioFinalizerPolicyDiff {
                generation: u32::fc_decode(r)?,
                threshold: u64::fc_decode(r)?,
                finalizers_diff: policy::decode_diff(r, MAX_POLICY_SIZE)?,
            };
            check_finalizers(&diff)?;
            Some(diff)
        } else {
            None
        };
        let new_proposer_policy_diff = Option::fc_decode(r)?;
        // Repeated roots are legal. Validate each entry before growing the
        // vector, rather than inheriting Spring's unique-extension limit.
        let count = r.read_varuint32()? as usize;
        if count > MAX_NUM_ARRAY_ELEMENTS {
            return Err(CodecError::ArrayTooLarge { len: count });
        }
        let mut header_extensions = Vec::new();
        for i in 0..count {
            let ext = Extension::fc_decode(r)?;
            check_extension(i, &ext)?;
            header_extensions.push(ext);
        }
        Ok(Self {
            timestamp,
            producer,
            previous,
            transaction_mroot,
            finality_mroot,
            qc_claim,
            new_finalizer_policy_diff,
            new_proposer_policy_diff,
            header_extensions,
        })
    }
}

/// Reject the wrong tag before a Spring decoder can consume a PQ payload.
/// BLS has no recovery and is forbidden in either signature vector.
fn decode_signatures(
    r: &mut FcReader<'_>,
    producer: bool,
) -> Result<Vec<WireSignature>, CodecError> {
    let n = r.read_varuint32()? as usize;
    let cap = if producer {
        MAX_AUTHORITY_KEYS
    } else {
        MAX_NUM_ARRAY_ELEMENTS
    };
    if n > cap || n > r.remaining() / 66 {
        return Err(invalid("invalid sysio signature count"));
    }
    let mut signatures = Vec::with_capacity(n.min(16));
    for _ in 0..n {
        let tag = r.clone().read_varuint32()?;
        if tag > if producer { 1 } else { 4 } {
            return Err(CodecError::InvalidVariantTag {
                kind: "sysio recoverable signature",
                tag,
            });
        }
        let sig = WireSignature::fc_decode(r)?;
        if producer && signatures.contains(&sig) {
            return Err(invalid("duplicate sysio producer signature"));
        }
        signatures.push(sig);
    }
    Ok(signatures)
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SysioSignedBlock {
    pub header: SysioHeader,
    pub producer_signatures: Vec<WireSignature>,
    pub transactions: Vec<SysioReceipt>,
    /// Keep both aggregate signatures out of line; Spring and blocks with
    /// unchanged claims do not need space for a dual-policy proof.
    pub qc: Option<Box<Qc>>,
}

impl SysioSignedBlock {
    pub fn block_id(&self) -> Result<Checksum256, CodecError> {
        self.header.block_id()
    }

    pub fn compute_transaction_mroot(&self) -> Result<Checksum256, CodecError> {
        receipt::check_block_budget(&self.transactions)?;
        match self.transactions.as_slice() {
            [] => Ok(Checksum256::ZERO),
            [only] => only.digest(),
            receipts => {
                let leaves = receipts
                    .iter()
                    .map(SysioReceipt::digest)
                    .collect::<Result<Vec<_>, _>>()?;
                Ok(savanna_merkle_root(&leaves))
            }
        }
    }

    /// An exact repeat of the parent *core* claim (not the genesis header
    /// claim) is the only case in which the proof must be absent.
    pub fn check_parent_claim(&self, parent: QcClaim) -> Result<(), CodecError> {
        if self.header.qc_claim < parent || (self.header.qc_claim == parent) == self.qc.is_some() {
            return Err(invalid("regressive, missing or redundant sysio QC"));
        }
        self.check_qc()
    }

    /// FC decoding only establishes a canonical curve point. Check each
    /// aggregate before admission, even when the parent policy isn't known
    /// yet. This does not authenticate the signers or their voting weights.
    pub fn check_qc_points(&self) -> Result<(), CodecError> {
        if let Some(qc) = &self.qc {
            for sig in std::iter::once(&qc.active_policy_sig).chain(qc.pending_policy_sig.iter()) {
                let point = crate::bls_wire::decode_g2_le(&sig.sig.0).map_err(invalid)?;
                if bool::from(point.is_identity()) || !bool::from(point.is_torsion_free()) {
                    return Err(invalid("invalid sysio QC aggregate subgroup or identity"));
                }
            }
        }
        Ok(())
    }

    fn check_qc(&self) -> Result<(), CodecError> {
        if self.header.qc_claim.block_num > BlockHeader::num_from_id(&self.header.previous) {
            return Err(invalid("sysio QC claim above parent"));
        }
        if let Some(qc) = &self.qc {
            if self.header.qc_claim != qc.to_qc_claim() {
                return Err(invalid("sysio QC proof does not match claim"));
            }
            for sig in std::iter::once(&qc.active_policy_sig).chain(qc.pending_policy_sig.iter()) {
                sig.sig.validate_wire_encoding()?;
            }
        }
        Ok(())
    }
}
impl FcEncode for SysioSignedBlock {
    fn fc_encode(&self, w: &mut FcWriter) -> Result<(), CodecError> {
        if self.producer_signatures.len() > MAX_AUTHORITY_KEYS
            || self
                .producer_signatures
                .iter()
                .enumerate()
                .any(|(i, s)| s.key_type_tag() > 1 || self.producer_signatures[..i].contains(s))
        {
            return Err(invalid("invalid sysio producer signatures"));
        }
        self.check_qc()?;
        receipt::check_block_budget(&self.transactions)?;
        self.header.fc_encode(w)?;
        self.producer_signatures.fc_encode(w)?;
        self.transactions.fc_encode(w)?;
        self.qc.is_some().fc_encode(w)?;
        if let Some(proof) = &self.qc {
            proof.fc_encode(w)?;
        }
        w.write_varuint32(0); // No block extensions supported in v1.
        Ok(())
    }
}
impl FcDecode for SysioSignedBlock {
    fn fc_decode(r: &mut FcReader<'_>) -> Result<Self, CodecError> {
        let header = SysioHeader::fc_decode(r)?;
        let producer_signatures = decode_signatures(r, true)?;
        let transactions = receipt::decode_receipts(r)?;
        let qc = Option::<Qc>::fc_decode(r)?.map(Box::new);
        if r.read_varuint32()? != 0 {
            return Err(CodecError::InvalidExtension {
                reason: "sysio v1 block extensions must be empty",
            });
        }
        let block = Self {
            header,
            producer_signatures,
            transactions,
            qc,
        };
        block.check_qc()?;
        Ok(block)
    }
}
