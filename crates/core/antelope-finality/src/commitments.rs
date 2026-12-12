//! Savanna commitments shared by the native Spring and Wire header codecs.

use std::collections::BTreeSet;
use std::sync::Arc;

use antelope_crypto::sha256;
use antelope_primitives::{BlockSlot, Checksum256, CodecError, FcEncode, FcSha256Writer, FcWriter};

use crate::{FinalityCore, FinalityError, FinalizerPolicy};

/// Borrowed state **after** processing the header. The proposer policy codec, like
/// the header codec, belongs to the selected protocol; neither is a tagged union
/// in the digest. Only the profile-specific entry points select these codecs.
#[derive(Debug)]
pub struct SavannaCommitmentContext<'a, P> {
    /// Core including this block's QC link and the parent reference.
    pub core: &'a FinalityCore,
    /// Policy governing this block's votes.
    pub active_finalizer_policy: &'a FinalizerPolicy,
    /// Proposed policies in proposal order, with their block numbers.
    pub proposed_finalizer_policies: &'a [(u32, Arc<FinalizerPolicy>)],
    /// Pending policy with the block number at which it became pending.
    pub pending_finalizer_policy: Option<(u32, &'a FinalizerPolicy)>,
    /// Slot at which the most recent pending policy became pending, even if now active.
    pub last_pending_finalizer_policy_start_timestamp: BlockSlot,
    /// Active schedule and its proposal slot.
    pub active_proposer_policy: &'a P,
    /// Latest proposal awaiting finalization.
    pub latest_proposed_proposer_policy: Option<&'a P>,
    /// Latest schedule awaiting activation.
    pub latest_pending_proposer_policy: Option<&'a P>,
    /// Activated feature digests through this block, in canonical order.
    pub activated_protocol_features: &'a BTreeSet<Checksum256>,
}

impl<P: FcEncode> SavannaCommitmentContext<'_, P> {
    pub(crate) fn base_digest(&self, header: &impl FcEncode) -> Result<Checksum256, FinalityError> {
        let mut writer = FcWriter::new();
        header.fc_encode(&mut writer)?;
        self.core.pack_for_digest(&mut writer)?;

        let len = self.proposed_finalizer_policies.len();
        writer.write_varuint32(u32::try_from(len).map_err(|_| CodecError::ArrayTooLarge { len })?);
        for (height, policy) in self.proposed_finalizer_policies {
            writer.write_u32(*height);
            writer.write_bool(true); // Non-null policy pointer inside the pair.
            policy.fc_encode(&mut writer)?;
        }
        writer.write_bool(self.pending_finalizer_policy.is_some());
        if let Some((height, policy)) = self.pending_finalizer_policy {
            writer.write_u32(height);
            writer.write_bool(true);
            policy.fc_encode(&mut writer)?;
        }

        // The active schedule is dereferenced; the other two retain pointer presence.
        self.active_proposer_policy.fc_encode(&mut writer)?;
        for policy in [
            self.latest_proposed_proposer_policy,
            self.latest_pending_proposer_policy,
        ] {
            writer.write_bool(policy.is_some());
            if let Some(policy) = policy {
                policy.fc_encode(&mut writer)?;
            }
        }
        let len = self.activated_protocol_features.len();
        writer.write_varuint32(u32::try_from(len).map_err(|_| CodecError::ArrayTooLarge { len })?);
        for digest in self.activated_protocol_features {
            digest.fc_encode(&mut writer)?;
        }
        Ok(sha256(writer.as_slice()))
    }

    pub(crate) fn l2_digest(
        &self,
        timestamp: BlockSlot,
        base_digest: Checksum256,
        last_pending_policy_digest: Checksum256,
    ) -> Result<Checksum256, FinalityError> {
        let mut l3 = FcSha256Writer::new();
        l3.write_checksum(&self.core.get_reversible_blocks_mroot()?);
        let target = self.core.latest_qc_claim().block_num;
        l3.write_u32(target);
        // At genesis the core claims itself, but has no corresponding ancestor.
        let (digest, slot) = if self.core.is_genesis_core() {
            (Checksum256::ZERO, BlockSlot::ZERO)
        } else {
            let reference = self.core.get_block_reference(target)?;
            (reference.finality_digest, reference.timestamp)
        };
        l3.write_checksum(&digest);
        l3.write_block_slot(slot);
        l3.write_block_slot(timestamp);
        l3.write_checksum(&base_digest);

        let mut l2 = FcSha256Writer::new();
        l2.write_checksum(&last_pending_policy_digest);
        l2.write_block_slot(self.last_pending_finalizer_policy_start_timestamp);
        l2.write_checksum(&l3.finalize());
        Ok(l2.finalize())
    }
}
