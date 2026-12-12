//! Wire sysio v1 Savanna vote inputs. Hashing authenticated post-state is not
//! header admission, policy promotion, QC verification or transaction execution.

use std::collections::BTreeSet;

use antelope_crypto::savanna_weak_digest;
use antelope_primitives::sysio::{SysioHeader, SysioProposerPolicy, validate_finalizer_key};
use antelope_primitives::{
    BlockSlot, ChainSpec, Checksum256, FinalityLeafNode, ProtocolProfile, WireBlsPublicKey,
    WirePublicKey,
};

use crate::{
    FinalityCore, FinalityError, FinalizerAuthority, FinalizerPolicy, QcClaim,
    SavannaCommitmentContext, compute_finality_digest_v1,
};

/// Native block 1, before any proposals or feature activations. The header's
/// empty QC claim is not the initial claim of the core used to process block 2.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SysioGenesis {
    /// Unsigned native header with the genesis slot and no producer.
    pub header: SysioHeader,
    /// Core initialized with the weak self-link at height one.
    pub core: FinalityCore,
    /// Initial one-member policy, also used as the last pending policy.
    pub active_finalizer_policy: FinalizerPolicy,
    /// Initial version-zero proposer schedule.
    pub active_proposer_policy: SysioProposerPolicy,
    /// Block 1 commitments and vote messages.
    pub digests: SysioFinalityDigests,
}

impl SysioGenesis {
    /// Constructs the initial commitments from a Wire spec and authenticated
    /// genesis inputs. `timestamp` is the initial time converted to a block slot
    /// using that spec's timing. This does not authenticate a genesis file.
    pub fn new(
        spec: &ChainSpec,
        timestamp: BlockSlot,
        producer_key: WirePublicKey,
        finalizer_key: WireBlsPublicKey,
    ) -> Result<Self, FinalityError> {
        if spec.extensions.profile != ProtocolProfile::WireSysioV1 {
            return Err(FinalityError::InvalidBootstrap {
                reason: "sysio genesis requires the Wire sysio v1 profile".into(),
            });
        }
        spec.validate()
            .map_err(|err| FinalityError::InvalidBootstrap {
                reason: err.to_string(),
            })?;
        let system = spec.identity.system_account;
        let active_proposer_policy = SysioProposerPolicy::genesis(timestamp, system, producer_key);
        validate_finalizer_key(&finalizer_key)?;
        let active_finalizer_policy = FinalizerPolicy {
            generation: 1,
            threshold: 1,
            finalizers: vec![FinalizerAuthority {
                description: system.to_string(),
                weight: 1,
                public_key: finalizer_key.into(),
            }],
        };
        let header = SysioHeader {
            timestamp,
            ..SysioHeader::default()
        };
        let core = FinalityCore::create_for_genesis_block(header.block_id()?, timestamp);
        let digests = SavannaCommitmentContext {
            core: &core,
            active_finalizer_policy: &active_finalizer_policy,
            proposed_finalizer_policies: &[],
            pending_finalizer_policy: None,
            last_pending_finalizer_policy_start_timestamp: timestamp,
            active_proposer_policy: &active_proposer_policy,
            latest_proposed_proposer_policy: None,
            latest_pending_proposer_policy: None,
            activated_protocol_features: &BTreeSet::new(),
        }
        .sysio_digests(&header, BlockSlot::ZERO)?;
        Ok(Self {
            header,
            core,
            active_finalizer_policy,
            active_proposer_policy,
            digests,
        })
    }
}

/// Wire commitments from one header and its corresponding finality core.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SysioFinalityDigests {
    /// Hash of the native header and committed state.
    pub base_digest: Checksum256,
    /// Hash binding the last pending policy to the level-three commitments.
    pub l2_commitments_digest: Checksum256,
    /// Strong QC message, including the header's finality root.
    pub strong_digest: Checksum256,
    /// Weak QC message (strong digest followed by the literal bytes `WEAK`).
    pub weak_digest: [u8; 36],
    block_num: u32,
    timestamp: BlockSlot,
    parent_timestamp: BlockSlot,
}

impl SysioFinalityDigests {
    /// The action root comes from execution, not the header's `finality_mroot`.
    #[must_use]
    pub fn finality_leaf(&self, action_mroot: Checksum256) -> FinalityLeafNode {
        FinalityLeafNode::new(
            self.block_num,
            self.timestamp,
            self.parent_timestamp,
            self.strong_digest,
            action_mroot,
        )
    }
}

impl SavannaCommitmentContext<'_, SysioProposerPolicy> {
    /// Computes Wire vote inputs for a descendant of [`SysioGenesis`]. The caller
    /// supplies authenticated policies and activated features after processing the
    /// block, not the parent state. This checks the header/core binding but does
    /// not verify the QC or derive the state transition.
    pub fn compute_sysio_finality(
        &self,
        header: &SysioHeader,
    ) -> Result<SysioFinalityDigests, FinalityError> {
        let parent = self.core.refs().back().ok_or(FinalityError::InvalidTransition {
            reason: "sysio descendants require a parent reference; use SysioGenesis for block 1",
        })?;
        let block_num = header.block_num();
        if block_num < 2
            || self.core.links().back().map(|link| link.source_block_num) != Some(block_num)
            || parent.block_num.checked_add(1) != Some(block_num)
            || self.core.genesis_timestamp() != BlockSlot::ZERO
        {
            return Err(FinalityError::InvalidTransition {
                reason: "sysio header height or genesis context does not match finality core",
            });
        }
        if parent.block_id != header.previous {
            return Err(FinalityError::InvalidLinkage {
                expected_previous: parent.block_id,
                actual_previous: header.previous,
            });
        }
        if header.timestamp <= parent.timestamp {
            return Err(FinalityError::InvalidTimestamp {
                prev_slot: parent.timestamp,
                block_slot: header.timestamp,
            });
        }
        let claim = QcClaim::from(header.qc_claim);
        if claim != self.core.latest_qc_claim() || claim.block_num == 0 {
            return Err(FinalityError::InvalidQcClaim {
                block_num,
                reason: "sysio header claim does not match the descendant core".into(),
            });
        }
        if self.active_finalizer_policy.generation == 0
            || self.last_pending_finalizer_policy_start_timestamp > header.timestamp
        {
            return Err(FinalityError::InvalidPolicy {
                block_num,
                reason: "invalid sysio active generation or last pending policy start slot".into(),
            });
        }
        if let Some((height, _)) = self.pending_finalizer_policy {
            let start = if height == block_num {
                header.timestamp
            } else {
                self.core.get_block_reference(height)?.timestamp
            };
            if self.last_pending_finalizer_policy_start_timestamp != start {
                return Err(FinalityError::InvalidPolicy {
                    block_num,
                    reason: "inconsistent pending finalizer policy generation or start slot".into(),
                });
            }
        }
        // Proposer schedules (including nested key tags) are checked by their
        // native FC encoder. Finalizer policies use the shared Savanna encoder.
        self.active_finalizer_policy.validate()?;
        let mut generation = self.active_finalizer_policy.generation;
        for (height, policy) in self.pending_finalizer_policy.into_iter().chain(
            self.proposed_finalizer_policies
                .iter()
                .map(|(height, policy)| (*height, policy.as_ref())),
        ) {
            if height == 0 || height > block_num || policy.generation <= generation {
                return Err(FinalityError::InvalidPolicy {
                    block_num,
                    reason: "invalid sysio policy height or generation order".into(),
                });
            }
            policy.validate()?;
            generation = policy.generation;
        }
        self.sysio_digests(header, parent.timestamp)
    }

    fn sysio_digests(
        &self,
        header: &SysioHeader,
        parent_timestamp: BlockSlot,
    ) -> Result<SysioFinalityDigests, FinalityError> {
        let last_pending = self
            .pending_finalizer_policy
            .map_or(self.active_finalizer_policy, |(_, policy)| policy);
        let base_digest = self.base_digest(header)?;
        let l2_commitments_digest =
            self.l2_digest(header.timestamp, base_digest, last_pending.digest()?)?;
        let strong_digest = compute_finality_digest_v1(
            self.active_finalizer_policy.generation,
            last_pending.generation,
            header.finality_mroot,
            l2_commitments_digest,
        )?;
        Ok(SysioFinalityDigests {
            base_digest,
            l2_commitments_digest,
            strong_digest,
            weak_digest: savanna_weak_digest(&strong_digest),
            block_num: header.block_num(),
            timestamp: header.timestamp,
            parent_timestamp,
        })
    }
}
