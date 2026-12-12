//! Testnet vectors are FC reconstructions from public `get_raw_block` JSON,
//! with the independently returned `get_block.id` below. Decode K1 Base58 and
//! BLS base64url (strip checksums), pack bit strings LSB first and use the 2025
//! epoch. All four captures report v1.0.0-6508c9e8f4044df8d5acb082a7af3be6a80cd9a0.
//!
//! The separate block-* fixtures are actual FC bytes from Wire-Network/wire-sysio
//! at that commit, unittests/test-data/consensus_blockchain/blocks.log (SHA256
//! 551cd05454e230eba77478431259302bb1632649ff28c7518ec1c18832b66a80). Offsets
//! and sizes, excluding each trailer: 231+120, 359+186, 44656+2720, 48178+587,
//! 53029+650. IDs come from the next header's previous field. NOT Testnet.

use antelope_primitives::sysio::{
    ContractRoot, SysioHeader, SysioProducerAuthority, SysioProposerPolicyDiff, SysioPublicKey,
    SysioSignedBlock,
};
use antelope_primitives::{
    BlockSlot, ChainSpec, Checksum256, DecodedBlock, DecodedHeader, Extension, FcDecode, FcEncode,
    Name, OrderedDiff, QcClaim, VarUint32, WireBlsPublicKey, WirePublicKey, WireSignature,
};

const SPEC: &str = include_str!("../../../../specs/wire-testnet.toml");
macro_rules! fixture {
    ($file:literal) => {
        hex::decode(include_str!(concat!("fixtures/sysio/", $file, ".hex")).trim()).unwrap()
    };
}
fn wire(bytes: &[u8]) -> SysioSignedBlock {
    let DecodedBlock::Sysio(b) = ChainSpec::from_toml_str(SPEC)
        .unwrap()
        .decode_signed_block(bytes)
        .unwrap()
    else {
        panic!("not Wire")
    };
    b
}

#[test]
fn exact_testnet_and_nodeop_blocks_match_independent_ids_and_roots() {
    let spec = ChainSpec::from_toml_str(SPEC).unwrap();
    for (bytes, id) in [
        (
            fixture!("testnet-1"),
            "000000012fdf78889e4c7210b63f56607f294a9b9d90058c053a218103192187",
        ),
        (
            fixture!("testnet-17"),
            "00000011338bdaa9cbcdcddf905b2b9edc93302e276e0e8fdaafb8cd01428e79",
        ),
        (
            fixture!("testnet-21"),
            "00000015a36d73f89df786369dfbaedcfc0eda122074bc6a6b685d497bc45f58",
        ),
        (
            fixture!("testnet-9267560"),
            "008d696898a5179fdfd8f6d67b445154ec1d12daeac7cc6f108d7a1345a86860",
        ),
        (
            fixture!("block-1"),
            "00000001cbe9c4c147bc3f3434f9d82409e76d09ea58905aefe7fb5415912d9a",
        ),
        (
            fixture!("block-2"),
            "0000000261e1e9fd247d62d5d0659aec25d2501fb9a24d489439cce4a807c56a",
        ),
        (
            fixture!("block-4"),
            "000000043c6b8087afe088cc6175aa2eb8f761660cf50f50968caa88b79f0ac3",
        ),
        (
            fixture!("block-7"),
            "00000007e2c7af5d1fa67f48d48522daf323fd2755e428492d1605d1c2e0755e",
        ),
        (
            fixture!("block-13"),
            "0000000d37f379ff8231d429688a396f249321b9961d8358f0dd8ccf269886f3",
        ),
    ] {
        let block = spec.decode_signed_block(&bytes).unwrap();
        assert_eq!(block.block_id().unwrap().to_string(), id);
        block.verify_transaction_mroot().unwrap();
        assert_eq!(block.to_fc_bytes().unwrap(), bytes);
        let DecodedBlock::Sysio(b) = block else {
            panic!()
        };
        let raw_header = b.header.to_fc_bytes().unwrap();
        assert!(bytes.starts_with(&raw_header));
        let h = spec.decode_header(&raw_header).unwrap();
        assert_eq!(h.to_fc_bytes().unwrap(), raw_header);
        assert_eq!(h, DecodedHeader::Sysio(b.header));
    }
}

#[test]
fn activation_order_and_dual_policy_qc() {
    let second = wire(&fixture!("testnet-17"));
    assert_eq!(second.header.producer.to_string(), "sysio");
    assert_eq!(
        hex::encode(&second.header.header_extensions[0].data),
        "013c1aa49149823e40c890b6daa2d605c55d75da860aa4c4fb45d4b5b4dd08745f"
    );
    assert_eq!(
        hex::encode(&wire(&fixture!("testnet-21")).header.header_extensions[0].data),
        "01c1a809f66a9ee810e6e9dfc9bfda8bb790a3a8f1b3f64c23ad8f88fb7f5d51ba"
    );
    let b = wire(&fixture!("block-7"));
    let qc = b.qc.as_ref().unwrap();
    assert_eq!(qc.active_policy_sig.strong_votes.as_ref().unwrap().len(), 1);
    assert_eq!(
        qc.pending_policy_sig
            .as_ref()
            .unwrap()
            .strong_votes
            .as_ref()
            .unwrap()
            .count_ones(),
        4
    );
    b.check_parent_claim(QcClaim {
        block_num: 6,
        is_strong_qc: false,
    })
    .unwrap();
    assert!(b.check_parent_claim(qc.to_qc_claim()).is_err());
    let b = wire(&fixture!("block-2"));
    b.check_parent_claim(QcClaim {
        block_num: 1,
        is_strong_qc: false,
    })
    .unwrap();
    assert!(b.check_parent_claim(QcClaim::default()).is_err());
}

#[test]
fn receipt_billing_and_producer_signatures_do_not_enter_header_id() {
    let mut b = wire(&fixture!("block-4"));
    let id = b.block_id().unwrap();
    let diff = b.header.new_finalizer_policy_diff.as_ref().unwrap();
    assert_eq!(
        (
            diff.generation,
            diff.threshold,
            diff.finalizers_diff.insert_indexes.len()
        ),
        (2, 3, 4)
    );
    assert_eq!(b.transactions[0].cpu_usage_us, [VarUint32(2000)]);
    b.transactions[0].cpu_usage_us[0].0 += 1;
    b.producer_signatures.push(WireSignature::R1([1; 65]));
    assert_eq!(b.block_id().unwrap(), id);
    assert!(DecodedBlock::Sysio(b).verify_transaction_mroot().is_err());
}

#[test]
fn runtime_selection_is_not_network_name_or_trial_decoding() {
    let mut spec = ChainSpec::from_toml_str(SPEC).unwrap();
    spec.network.name = "wax".into();
    let raw = fixture!("testnet-1");
    let block = spec.decode_signed_block(&raw).unwrap();
    assert_eq!(block.block_num(), 1);
    let DecodedBlock::Sysio(b) = block else {
        panic!()
    };
    assert_eq!(
        spec.timing
            .slot_to_timestamp_ms(b.header.timestamp)
            .unwrap(),
        1_792_435_795_500
    );
    for spring in [
        include_str!("../../../../specs/wax.toml"),
        include_str!("../../../../specs/pq-devnet.toml"),
    ] {
        let s = ChainSpec::from_toml_str(spring).unwrap();
        assert!(s.decode_signed_block(&raw).is_err());
        assert!(spec.decode_signed_block(&raw).is_ok());
    }
    assert!(ChainSpec::from_toml_str(&SPEC.replace("wire_sysio_v1", "wire_sysio_v2")).is_err());
    assert!(ChainSpec::from_toml_str(&SPEC.replace("BLS", "MLDSA")).is_err());
    assert!(
        ChainSpec::from_toml_str(&format!(
            "{SPEC}\ncustom_features = ['pq_savanna_finality']"
        ))
        .is_err()
    );
}

#[test]
fn repeatable_roots_and_non_signing_bls_schedule_key_have_native_layouts() {
    let root = ContractRoot {
        contract_name: "sysio".parse().unwrap(),
        previous_s_id: Checksum256([1; 32]),
        current_s_id: Checksum256([2; 32]),
        current_s_root: Checksum256([3; 32]),
        previous_block_num: 7,
    };
    let ext = Extension {
        kind: 1,
        data: root.to_fc_bytes().unwrap(),
    };
    let key = SysioPublicKey::Bls(WireBlsPublicKey([8; 96]));
    let bytes = key.to_fc_bytes().unwrap();
    assert_eq!(&bytes[..2], &[5, 1]);
    assert_eq!(bytes.len(), 98);
    assert!(WirePublicKey::from_fc_bytes_exact(&bytes, "PQ key").is_err());
    assert!(SysioPublicKey::from_fc_bytes(&[5, 0]).is_err());
    let auth = SysioProducerAuthority {
        producer_name: Name::EMPTY,
        threshold: 1,
        keys: vec![(key, 1)],
    };
    let mut h = SysioHeader {
        header_extensions: vec![ext.clone(), ext],
        new_proposer_policy_diff: Some(SysioProposerPolicyDiff {
            version: 5,
            proposal_time: BlockSlot(99),
            producer_auth_diff: OrderedDiff {
                remove_indexes: vec![],
                insert_indexes: vec![(0, auth)],
            },
        }),
        ..Default::default()
    };
    let raw = h.to_fc_bytes().unwrap();
    assert_eq!(&raw[115..123], &[5, 0, 0, 0, 99, 0, 0, 0]);
    assert_eq!(SysioHeader::from_fc_bytes_exact(&raw, "header").unwrap(), h);
    h.header_extensions.push(
        wire(&fixture!("testnet-17"))
            .header
            .header_extensions
            .remove(0),
    );
    assert!(h.to_fc_bytes().is_err());
}

#[test]
fn malformed_claims_signatures_and_envelopes_are_rejected() {
    let spec = ChainSpec::from_toml_str(SPEC).unwrap();
    let mut raw = fixture!("testnet-9267560");
    let mut wrong_claim = raw.clone();
    wrong_claim[108] ^= 1;
    assert!(spec.decode_signed_block(&wrong_claim).is_err());
    for end in [0, 115, 116, raw.len() - 1] {
        assert!(spec.decode_signed_block(&raw[..end]).is_err());
    }
    raw.push(0);
    assert!(spec.decode_signed_block(&raw).is_err());
    let mut block = fixture!("block-2");
    block[116] = 6;
    assert!(spec.decode_signed_block(&block).is_err());
    block[116] = 2;
    let sig = block[117..183].to_owned();
    block.splice(183..183, sig);
    assert!(spec.decode_signed_block(&block).is_err());
    let mut b = wire(&fixture!("block-13"));
    b.qc.as_mut().unwrap().active_policy_sig.sig.0.fill(0);
    let canonical = b.to_fc_bytes().unwrap();
    assert!(wire(&canonical).check_qc_points().is_err());
    let mut b = wire(&fixture!("block-4"));
    b.header
        .new_finalizer_policy_diff
        .as_mut()
        .unwrap()
        .finalizers_diff
        .insert_indexes[0]
        .1
        .public_key
        .0
        .fill(0);
    assert!(b.to_fc_bytes().is_err());
}

#[test]
fn native_finalizer_descriptions_commit_to_raw_fc_bytes() {
    let mut b = wire(&fixture!("block-4"));
    let original = b.block_id().unwrap();
    b.header
        .new_finalizer_policy_diff
        .as_mut()
        .unwrap()
        .finalizers_diff
        .insert_indexes[0]
        .1
        .description = vec![0xff; 256].into();
    let encoded = b.to_fc_bytes().unwrap();
    assert_eq!(wire(&encoded), b);
    assert_ne!(original, b.block_id().unwrap());
    b.header
        .new_finalizer_policy_diff
        .as_mut()
        .unwrap()
        .finalizers_diff
        .insert_indexes[0]
        .1
        .description
        .0
        .push(0);
    assert!(b.to_fc_bytes().is_err());
}

#[test]
fn proposer_limit_is_not_the_finalizer_limit() {
    use antelope_primitives::sysio::SysioProposerPolicy;
    let mut policy =
        SysioProposerPolicy::genesis(BlockSlot(1), Name::EMPTY, WirePublicKey::K1([1; 33]));
    for i in 1..125 {
        let mut entry = policy.producers[0].clone();
        entry.producer_name = Name::from_raw(i);
        policy.producers.push(entry);
    }
    let mut bytes = policy.to_fc_bytes().unwrap();
    assert_eq!(SysioProposerPolicy::from_fc_bytes(&bytes).unwrap(), policy);
    let mut extra = policy.producers[0].clone();
    extra.producer_name = Name::from_raw(125);
    bytes[8] = 126;
    bytes.extend(extra.to_fc_bytes().unwrap());
    assert!(SysioProposerPolicy::from_fc_bytes(&bytes).is_err());
    policy.producers.push(extra);
    assert!(policy.validate().is_err());
    let mut diff = SysioProposerPolicyDiff::default();
    diff.producer_auth_diff.remove_indexes.push(124);
    let mut bytes = diff.to_fc_bytes().unwrap();
    bytes[9] = 125;
    assert!(SysioProposerPolicyDiff::from_fc_bytes(&bytes).is_err());
}

#[test]
fn weak_pending_policy_changes_the_header_claim_even_with_a_strong_active_qc() {
    let mut b = wire(&fixture!("block-7"));
    let pending = b.qc.as_mut().unwrap().pending_policy_sig.as_mut().unwrap();
    pending.weak_votes = pending.strong_votes.take();
    assert!(b.to_fc_bytes().is_err());
    b.header.qc_claim.is_strong_qc = false;
    let decoded = wire(&b.to_fc_bytes().unwrap());
    let proof = decoded.qc.unwrap();
    assert!(proof.active_policy_sig.is_strong());
    assert!(proof.is_weak());
    assert_eq!(proof.to_qc_claim(), decoded.header.qc_claim);
}
