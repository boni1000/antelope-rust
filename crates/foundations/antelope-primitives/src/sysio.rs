//! Native Savanna block codec. See `specs/wire-sysio-parity.md` for the FC
//! layout. No Spring header is synthesized on the way to an ID or digest.

mod policy;
pub use policy::*;

use crate::{
    BlockHeader, BlockSlot, Checksum256, CodecError, CompressionType, Extension, FcDecode,
    FcEncode, FcReader, FcSha256Writer, FcWriter, FinalizerPolicyDiff, MAX_NUM_ARRAY_ELEMENTS,
    Name, PackedTransaction, ProtocolFeatureActivation, Qc, QcClaim, Transaction, VarUint32,
    WireSignature, savanna_merkle_root,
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

fn check_finalizers(diff: &FinalizerPolicyDiff) -> Result<(), CodecError> {
    policy::validate_diff(&diff.finalizers_diff)?;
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
    pub new_finalizer_policy_diff: Option<FinalizerPolicyDiff>,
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
            let diff = FinalizerPolicyDiff {
                generation: u32::fc_decode(r)?,
                threshold: u64::fc_decode(r)?,
                finalizers_diff: policy::decode_diff(r)?,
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

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SysioReceipt {
    pub cpu_usage_us: Vec<VarUint32>,
    pub trx: PackedTransaction,
}
impl SysioReceipt {
    fn check_envelope(&self) -> Result<(), CodecError> {
        if self.trx.compression != CompressionType::None
            || self.trx.signatures.iter().any(|s| s.key_type_tag() > 4)
        {
            return Err(invalid("compressed or non-recoverable sysio transaction"));
        }
        Ok(())
    }

    /// Unlike Spring, this digest commits to the canonical transaction ID,
    /// not the compressed envelope or a hash of prunable bytes.
    pub fn packed_digest(&self) -> Result<Checksum256, CodecError> {
        self.check_envelope()?;
        let trx = Transaction::from_fc_bytes_exact(&self.trx.packed_trx, "sysio transaction")?;
        if trx.header.delay_sec.0 != 0 || !trx.transaction_extensions.is_empty() {
            return Err(invalid("delayed or extended sysio transaction"));
        }
        let mut w = FcSha256Writer::new();
        let n = self.trx.signatures.len();
        w.write_varuint32(
            n.try_into()
                .map_err(|_| CodecError::ArrayTooLarge { len: n })?,
        );
        for sig in &self.trx.signatures {
            sig.write_to_sha256(&mut w)?;
        }
        w.write_bytes(&self.trx.packed_context_free_data)?;
        w.write_checksum(&trx.id()?);
        Ok(w.finalize())
    }

    pub fn digest(&self) -> Result<Checksum256, CodecError> {
        let mut w = FcSha256Writer::new();
        let n = self.cpu_usage_us.len();
        w.write_varuint32(
            n.try_into()
                .map_err(|_| CodecError::ArrayTooLarge { len: n })?,
        );
        for usage in &self.cpu_usage_us {
            w.write_varuint32(usage.0);
        }
        w.write_checksum(&self.packed_digest()?);
        Ok(w.finalize())
    }
}
impl FcEncode for SysioReceipt {
    fn fc_encode(&self, w: &mut FcWriter) -> Result<(), CodecError> {
        self.check_envelope()?;
        self.cpu_usage_us.fc_encode(w)?;
        self.trx.fc_encode(w)
    }
}
impl FcDecode for SysioReceipt {
    fn fc_decode(r: &mut FcReader<'_>) -> Result<Self, CodecError> {
        let cpu_usage_us = r.read_vec_bounded(r.remaining())?;
        let signatures = decode_signatures(r, false)?;
        let compression = CompressionType::fc_decode(r)?;
        if compression != CompressionType::None {
            return Err(invalid("compressed sysio transaction"));
        }
        let packed_context_free_data = r.read_bytes()?.to_vec();
        let raw = r.read_bytes()?;
        // Smallest possible unsigned transaction: fixed header, three
        // variable integers, three empty vectors. Don't inflate empty records.
        if raw.len() < 16 {
            return Err(invalid("truncated sysio transaction"));
        }
        Ok(Self {
            cpu_usage_us,
            trx: PackedTransaction {
                signatures,
                compression,
                packed_context_free_data,
                packed_trx: raw.to_vec(),
            },
        })
    }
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

    fn check_qc(&self) -> Result<(), CodecError> {
        if self.header.qc_claim.block_num > BlockHeader::num_from_id(&self.header.previous) {
            return Err(invalid("sysio QC claim above parent"));
        }
        if let Some(qc) = &self.qc {
            if self.header.qc_claim != qc.to_qc_claim() {
                return Err(invalid("sysio QC proof does not match claim"));
            }
            for sig in std::iter::once(&qc.active_policy_sig).chain(qc.pending_policy_sig.iter()) {
                let point = crate::bls_wire::decode_g2_le(&sig.sig.0).map_err(invalid)?;
                if bool::from(point.is_identity()) || !bool::from(point.is_torsion_free()) {
                    return Err(invalid("invalid sysio QC aggregate subgroup or identity"));
                }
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
        let transactions = r.read_vec_bounded(r.remaining() / 21)?;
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
