//! Synthetic vectors, not Testnet captures. Expected values were calculated with
//! Python struct.pack (LE integers, one-byte short counts) and hashlib.sha256,
//! independently of the Rust FC codecs. Both keys are standard curve generators.

use std::collections::BTreeSet;
use std::sync::Arc;

use antelope_finality::{
    BlockRef, FinalityCore, FinalityError, QcClaim, QcLink, SavannaCommitmentContext,
    SysioFinalityDigests, SysioGenesis,
};
use antelope_primitives::sysio::{SysioHeader, SysioProposerPolicy, SysioPublicKey};
use antelope_primitives::{
    BlockSlot, ChainSpec, Checksum256, ForkExtensions, IdentitySpec, NetworkSpec, ProtocolProfile,
    TimingSpec, WireBlsPublicKey, WirePublicKey,
};

const SLOT: u32 = 86_400;

fn spec() -> ChainSpec {
    ChainSpec {
        network: NetworkSpec {
            name: "synthetic".into(),
            chain_id: Checksum256([0x42; 32]),
        },
        timing: TimingSpec {
            block_interval_ms: 500,
            epoch_ms: 1_735_689_600_000,
            blocks_per_round: 12,
        },
        identity: IdentitySpec {
            system_account: "sysio".parse().unwrap(),
            system_account_prefix: "sysio.".into(),
            default_key_prefix: "SYS".into(),
        },
        extensions: ForkExtensions {
            profile: ProtocolProfile::WireSysioV1,
            key_types: ["K1", "R1", "WA", "EM", "ED", "BLS"]
                .map(String::from)
                .into(),
            ..Default::default()
        },
    }
}

fn producer_key() -> WirePublicKey {
    let mut key = [0; 33];
    hex::decode_to_slice(
        "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798",
        &mut key,
    )
    .unwrap();
    WirePublicKey::K1(key)
}

fn finalizer_key() -> WireBlsPublicKey {
    let mut key = [0; 96];
    hex::decode_to_slice(
        concat!(
            "bbc622db0af03afbef1a7af93fe8556c58ac1b173f3a4ea105b974974f8c68c30faca94f8c63952694d79731a7d3f117",
            "e1e7c5462923aa0ce48a88a244c73cd0edb3042ccb18db00f60ad0d595e0f5fce48a1d74ed309ea0f1a0aae381f4b308"
        ),
        &mut key,
    )
    .unwrap();
    WireBlsPublicKey(key)
}

fn genesis() -> SysioGenesis {
    SysioGenesis::new(
        &spec(),
        BlockSlot::new(SLOT),
        producer_key(),
        finalizer_key(),
    )
    .unwrap()
}

fn assert_digests(d: &SysioFinalityDigests, base: &str, l2: &str, strong: &str, leaf: &str) {
    assert_eq!(d.base_digest.to_string(), base);
    assert_eq!(d.l2_commitments_digest.to_string(), l2);
    assert_eq!(d.strong_digest.to_string(), strong);
    assert_eq!(&d.weak_digest[..32], d.strong_digest.as_bytes());
    assert_eq!(&d.weak_digest[32..], b"WEAK");
    let action_leaf = d.finality_leaf(Checksum256([0xa1; 32]));
    assert_eq!(action_leaf.digest().unwrap().to_string(), leaf);
}

fn second_block(genesis: &SysioGenesis) -> (SysioHeader, FinalityCore) {
    let id = genesis.header.block_id().unwrap();
    let parent = BlockRef::new(
        id,
        genesis.header.timestamp,
        genesis.digests.strong_digest,
        1,
        0,
    );
    let claim = genesis.core.latest_qc_claim();
    let header = SysioHeader {
        timestamp: BlockSlot::new(SLOT + 1),
        producer: spec().identity.system_account,
        previous: id,
        qc_claim: claim.into(),
        ..Default::default()
    };
    (header, genesis.core.next(parent, claim).unwrap())
}

fn context<'a>(
    genesis: &'a SysioGenesis,
    core: &'a FinalityCore,
    features: &'a BTreeSet<Checksum256>,
) -> SavannaCommitmentContext<'a, SysioProposerPolicy> {
    SavannaCommitmentContext {
        core,
        active_finalizer_policy: &genesis.active_finalizer_policy,
        proposed_finalizer_policies: &[],
        pending_finalizer_policy: None,
        last_pending_finalizer_policy_start_timestamp: genesis.header.timestamp,
        active_proposer_policy: &genesis.active_proposer_policy,
        latest_proposed_proposer_policy: None,
        latest_pending_proposer_policy: None,
        activated_protocol_features: features,
    }
}

#[test]
fn sysio_native_genesis_and_block_two_vote_vectors() {
    let g = genesis();
    assert_eq!(
        g.header.block_id().unwrap().to_string(),
        "0000000159093c5b79114262f035d413243f3a1861a5dac4561b5942c33867b6"
    );
    assert_eq!(QcClaim::from(g.header.qc_claim), QcClaim::default());
    assert_eq!(
        g.core.latest_qc_claim(),
        QcClaim {
            block_num: 1,
            is_strong: false,
        }
    );
    // The 195-byte base preimage starts with 116 native header bytes, then
    // a single (1,1,false) link, zero refs and the nonzero genesis timestamp.
    assert_digests(
        &g.digests,
        "40f97d75591a59c5d578aa6dd7ae0626b9b59650515ba4c4236e7a6be4f8daf0",
        "89c05990708dc5f8d37bd80420c3dff7e0aa1e35a957ba5560d4e8d809801214",
        "84fe698b280df2e0b6abcd1307c95b789eee547131d3c9bd2f06669839b6f369",
        "8cdc4f7578ddc7b66f086c30df873d000b38505ef8ceafec91f832b356a3e5fd",
    );
    let (header, core) = second_block(&g);
    let digests = context(&g, &core, &BTreeSet::new())
        .compute_sysio_finality(&header)
        .unwrap();
    assert_digests(
        &digests,
        "0d11d5497939a87e3715eb7399a7ccf521088e7585861b541de0f814db74423e",
        "15fc772e30f090b90fdcbbb48ae678e05e992ec7ff4a3d579fb3abe8fa0abf8f",
        "36fe8561a29754f03693d0d614eb91b65cdb5a4c9a4a25165aee2c339bc7734d",
        "209b9ab37e4ba5aa0e9a9504a995fd4d32be80c2e15c4dbf2b918304608bcc3c",
    );
}

#[test]
fn sysio_commits_pending_and_proposed_policies_and_reversible_root() {
    let g = genesis();
    let ancestor = |num: u8, slot: u32, digest: u8| {
        let mut id = [num; 32];
        id[..4].copy_from_slice(&u32::from(num).to_be_bytes());
        BlockRef::new(
            Checksum256(id),
            BlockSlot::new(slot),
            Checksum256([digest; 32]),
            1,
            0,
        )
    };
    let parent = ancestor(7, SLOT + 11, 0x77);
    let header = SysioHeader {
        timestamp: BlockSlot::new(SLOT + 12),
        producer: spec().identity.system_account,
        previous: parent.block_id,
        transaction_mroot: Checksum256([0x12; 32]),
        finality_mroot: Checksum256([0x34; 32]),
        qc_claim: antelope_primitives::QcClaim {
            block_num: 7,
            is_strong_qc: true,
        },
        ..Default::default()
    };
    let core = FinalityCore::from_parts(
        vec![
            QcLink {
                source_block_num: 7,
                target_block_num: 6,
                is_strong: false,
            },
            QcLink {
                source_block_num: 8,
                target_block_num: 7,
                is_strong: true,
            },
        ],
        vec![ancestor(6, SLOT + 10, 0x66), parent],
        BlockSlot::ZERO,
    )
    .unwrap();
    let mut pending = g.active_finalizer_policy.clone();
    pending.generation = 2;
    let mut proposed = pending.clone();
    proposed.generation = 3;
    let mut pending_schedule = g.active_proposer_policy.clone();
    pending_schedule.proposal_time = BlockSlot::new(SLOT + 10);
    pending_schedule.version = 1;
    let mut proposed_schedule = pending_schedule.clone();
    proposed_schedule.proposal_time = BlockSlot::new(SLOT + 11);
    proposed_schedule.version = 2;
    proposed_schedule.producers[0].keys[0].0 = SysioPublicKey::Bls(finalizer_key());
    let features = BTreeSet::from([Checksum256([0x55; 32]), Checksum256([0x22; 32])]);
    let mut input = context(&g, &core, &features);
    let proposals = [(7, Arc::new(proposed))];
    input.proposed_finalizer_policies = &proposals;
    input.pending_finalizer_policy = Some((7, &pending));
    input.latest_pending_proposer_policy = Some(&pending_schedule);
    input.latest_proposed_proposer_policy = Some(&proposed_schedule);
    input.last_pending_finalizer_policy_start_timestamp = BlockSlot::new(SLOT + 11);
    // Proposed schedule: tag 5 + non-null + 96 bytes. Direct finalizer keys:
    // length 96 + 96 bytes. The signed generations are (1, 2), not (1, 3).
    assert_digests(
        &input.compute_sysio_finality(&header).unwrap(),
        "0b67e559a21eba47a1e1736b773815b2ac21460aa52588600b16e1c020d40d1c",
        "c6ce7a9a23908e917c91c115dcd09ac2f36e4c5d6dabe4638210887408efe51b",
        "de28ac587711a74ea03268ff7ca7539487db793bb356406f330e265f2db0d3f4",
        "388effc7347943c1558a115e49320c22a4eeffea586deb4093745248bf708a09",
    );
    input.last_pending_finalizer_policy_start_timestamp = header.timestamp;
    assert!(matches!(
        input.compute_sysio_finality(&header),
        Err(FinalityError::InvalidPolicy { .. })
    ));
}

#[test]
fn sysio_rejects_wrong_profile_and_invalid_genesis_keys() {
    let mut spring = spec();
    spring.extensions = ForkExtensions::default();
    let timestamp = BlockSlot::new(SLOT);
    assert!(matches!(
        SysioGenesis::new(&spring, timestamp, producer_key(), finalizer_key()),
        Err(FinalityError::InvalidBootstrap { .. })
    ));
    assert!(
        SysioGenesis::new(
            &spec(),
            timestamp,
            producer_key(),
            WireBlsPublicKey([0; 96])
        )
        .is_err()
    );
    let pq = WirePublicKey::MlDsa(Box::new([0; 2592]));
    assert!(SysioGenesis::new(&spec(), timestamp, pq, finalizer_key()).is_err());
}

#[test]
fn sysio_rejects_parent_claim_height_and_slot_mismatches() {
    let g = genesis();
    let (mut header, core) = second_block(&g);
    let features = BTreeSet::new();
    let input = context(&g, &core, &features);
    assert!(
        context(&g, &g.core, &features)
            .compute_sysio_finality(&header)
            .is_err()
    );
    header.previous.0[31] ^= 1;
    assert!(matches!(
        input.compute_sysio_finality(&header),
        Err(FinalityError::InvalidLinkage { .. })
    ));
    header.previous.0[31] ^= 1;
    header.previous.0[3] = 2;
    assert!(matches!(
        input.compute_sysio_finality(&header),
        Err(FinalityError::InvalidTransition { .. })
    ));
    header.previous.0[3] = 1;
    header.qc_claim.is_strong_qc = true;
    assert!(matches!(
        input.compute_sysio_finality(&header),
        Err(FinalityError::InvalidQcClaim { .. })
    ));
    header.qc_claim = g.header.qc_claim;
    assert!(matches!(
        input.compute_sysio_finality(&header),
        Err(FinalityError::InvalidQcClaim { .. })
    ));
    header.qc_claim = core.latest_qc_claim().into();
    header.timestamp = g.header.timestamp;
    assert!(matches!(
        input.compute_sysio_finality(&header),
        Err(FinalityError::InvalidTimestamp { .. })
    ));
}

#[test]
fn sysio_rejects_malformed_policy_context() {
    let g = genesis();
    let (header, core) = second_block(&g);
    let features = BTreeSet::new();
    let mut input = context(&g, &core, &features);
    let mut bad_schedule = g.active_proposer_policy.clone();
    bad_schedule.producers.clear();
    input.latest_pending_proposer_policy = Some(&bad_schedule);
    assert!(input.compute_sysio_finality(&header).is_err());
    input.latest_pending_proposer_policy = None;
    let proposals = [(2, Arc::new(g.active_finalizer_policy.clone()))];
    input.proposed_finalizer_policies = &proposals;
    assert!(matches!(
        input.compute_sysio_finality(&header),
        Err(FinalityError::InvalidPolicy { .. })
    ));
    input.proposed_finalizer_policies = &[];
    let mut invalid = g.active_finalizer_policy.clone();
    invalid.threshold = 2;
    input.active_finalizer_policy = &invalid;
    assert!(matches!(
        input.compute_sysio_finality(&header),
        Err(FinalityError::Quorum(_))
    ));
}
