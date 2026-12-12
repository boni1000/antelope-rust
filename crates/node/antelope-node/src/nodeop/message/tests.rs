use super::*;
use antelope_primitives::sysio::SysioHeader;
use antelope_primitives::{BlockSlot, QcClaim, WireBlsPublicKey, WireBlsSignature};

fn decode(bytes: &[u8]) -> Result<Message, CodecError> {
    Message::from_fc_bytes_exact(bytes, "sysio net_message")
}

// Each expected payload is assembled from wire literals, never by an FC
// encoder. A truncated last field and an extra byte must both fail per tag.
fn fixture(message: Message, fields: &[&[u8]]) -> Vec<u8> {
    let mut bytes = fields.concat();
    assert_eq!(message.to_fc_bytes().unwrap(), bytes);
    assert_eq!(decode(&bytes).unwrap(), message);
    assert!(decode(&bytes[..bytes.len() - 1]).is_err());
    bytes.push(0);
    assert!(decode(&bytes).is_err());
    bytes.pop();
    bytes
}

fn fixed<const N: usize>(hex: &str) -> [u8; N] {
    let mut out = [0; N];
    hex::decode_to_slice(hex, &mut out).unwrap();
    out
}

#[test]
fn native_handshake_has_three_distinct_heads_and_signed_generation() {
    let h = Handshake {
        network_version: 1,
        chain_id: Checksum256([1; 32]),
        node_id: Checksum256([2; 32]),
        fork_db_root_id: Checksum256([3; 32]),
        fork_db_head_id: Checksum256([5; 32]),
        chain_head_id: Checksum256([4; 32]),
        generation: -2,
        p2p_address: "abc".into(),
        agent: "v1".into(),
    };
    let mut bytes = fixture(
        Message::Handshake(h),
        &[
            &[0, 1, 0],
            &[1; 32],
            &[2; 32],
            &[3; 32],
            &[5; 32],
            &[4; 32],
            &[0xfe, 0xff],
            b"\x03abc\x02v1",
        ],
    );
    bytes[67] = 6; // Root number exceeds fork head, compared big endian.
    assert!(decode(&bytes).is_err());
}

#[test]
fn handshake_text_limits_are_in_bytes_and_apply_per_field() {
    let mut prefix = vec![0; 165]; // tag + fixed fields
    prefix[1] = 1;
    let max = [&[0x80, 3][..], &[b'a'; 384]].concat();
    let over = [&[0x81, 3][..], &[b'a'; 385]].concat();
    assert!(decode(&[&prefix[..], &max, &max].concat()).is_ok());
    for invalid in [
        &over[..],
        b"\x01\n",
        b"\x01\x7f",
        b"\x01\xff",
        b"\x01\"",
        b"\x01\\",
    ] {
        assert!(decode(&[&prefix[..], invalid, b"\0"].concat()).is_err());
        assert!(decode(&[&prefix[..], b"\x01a", invalid].concat()).is_err());
    }
    prefix.extend_from_slice(&[0, 0]);
    assert!(decode(&prefix).is_err());
}

#[test]
fn native_go_away_omits_two_spring_reasons() {
    for (code, reason) in [
        (0, GoAwayReason::NoReason),
        (1, GoAwayReason::SelfConnect),
        (2, GoAwayReason::Duplicate),
        (3, GoAwayReason::WrongChain),
        (4, GoAwayReason::WrongVersion),
        (5, GoAwayReason::Forked),
        (6, GoAwayReason::Validation),
        (7, GoAwayReason::BenignOther),
        (8, GoAwayReason::FatalOther),
        (9, GoAwayReason::Authentication),
    ] {
        fixture(
            Message::GoAway(GoAwayMessage {
                reason,
                node_id: Checksum256([8; 32]),
            }),
            &[&[1, code, 0, 0, 0], &[8; 32]],
        );
    }
    assert!(decode(&[&[1, 10, 0, 0, 0][..], &[8; 32]].concat()).is_err());
    let spring = Message::GoAway(GoAwayMessage {
        reason: GoAwayReason::Unlinkable,
        node_id: Checksum256::ZERO,
    });
    assert!(spring.to_fc_bytes().is_err());
}

#[test]
fn native_time_status_and_requests() {
    fixture(
        Message::Time(TimeMessage {
            org: -1,
            rec: 2,
            xmt: 3,
            dst: 4,
        }),
        &[
            &[2],
            &[0xff; 8],
            &[2, 0, 0, 0, 0, 0, 0, 0],
            &[3, 0, 0, 0, 0, 0, 0, 0],
            &[4, 0, 0, 0, 0, 0, 0, 0],
        ],
    );
    let mut status = fixture(
        Message::Status(Status {
            lib_sync: true,
            fork_db_root_id: Checksum256([1; 32]),
            fork_db_head_id: Checksum256([2; 32]),
            earliest_available_block_num: 0x0403_0201,
        }),
        &[&[3, 1], &[1; 32], &[2; 32], &[1, 2, 3, 4]],
    );
    status[1] = 2;
    assert_eq!(decode(&status), Err(CodecError::InvalidBool(2)));
    fixture(
        Message::BlockRequest(Checksum256([3; 32])),
        &[&[4], &[3; 32]],
    );
    let sync = Message::Sync(SyncRequestMessage {
        start_block: 42,
        end_block: 43,
    });
    fixture(sync.clone(), &[&[5, 42, 0, 0, 0, 43, 0, 0, 0]]);
    // FC accepts a redundant varuint byte; a tag peek must agree.
    assert_eq!(decode(&[0x85, 0, 42, 0, 0, 0, 43, 0, 0, 0]), Ok(sync));
}

#[test]
fn native_block_uses_signature_vector_and_optional_qc() {
    let block = SysioSignedBlock {
        header: SysioHeader {
            timestamp: BlockSlot(0x0403_0201),
            producer: Name(0x0807_0605_0403_0201),
            previous: Checksum256([1; 32]),
            transaction_mroot: Checksum256([2; 32]),
            finality_mroot: Checksum256([3; 32]),
            qc_claim: QcClaim {
                block_num: 42,
                is_strong_qc: true,
            },
            ..Default::default()
        },
        producer_signatures: vec![WireSignature::K1([11; 65])],
        ..Default::default()
    };
    let mut payload = fixture(
        Message::Block(Box::new(block)),
        &[
            &[6, 1, 2, 3, 4],
            &[1, 2, 3, 4, 5, 6, 7, 8],
            &[1; 32],
            &[2; 32],
            &[3; 32],
            &[42, 0, 0, 0, 1, 0, 0, 0],
            &[1, 0],
            &[11; 65],
            &[0, 0, 0],
        ],
    );
    let tag = payload.len() - 69;
    payload[tag] = 5;
    assert!(matches!(
        decode(&payload),
        Err(CodecError::InvalidVariantTag { tag: 5, .. })
    ));
}

#[test]
fn transaction_prefix_hashes_only_unsigned_transaction() {
    // One regular action, one permission, empty action data and extensions.
    let raw = fixed::<50>(concat!(
        "0102030405060708090a0000000001",
        "0102030405060708090a0b0c0d0e0f10",
        "011112131415161718191a1b1c1d1e1f200000",
    ));
    let id = fixed("665906f38784d1b92e9bb1819202041078329068c24722724e4472417a995b3b");
    let trx = PackedTransaction {
        signatures: vec![WireSignature::R1([7; 65])],
        packed_trx: raw.to_vec(),
        ..Default::default()
    };
    let mut payload = fixture(
        Message::Transaction {
            id: Checksum256(id),
            trx: trx.clone(),
        },
        &[&[7], &id, &[1, 1], &[7; 65], &[0, 0, 50], &raw],
    );
    payload[1] ^= 1;
    assert!(decode(&payload).is_err());
    let wrong = Message::Transaction {
        id: Checksum256::ZERO,
        trx,
    };
    assert!(wrong.to_fc_bytes().is_err());
    payload[1] ^= 1;
    payload[34] = 5;
    assert!(matches!(
        decode(&payload),
        Err(CodecError::InvalidVariantTag { tag: 5, .. })
    ));
}

#[test]
fn native_vote_binds_id_to_strength_and_length_prefixed_key_not_signature() {
    // BLS12-381 generators in little-endian affine coordinates. These are
    // valid subgroup points, not a cryptographic vote over any chain.
    let key = fixed(concat!(
        "bbc622db0af03afbef1a7af93fe8556c58ac1b173f3a4ea105b974974f8c68c30faca94f8c63952694d79731a7d3f117",
        "e1e7c5462923aa0ce48a88a244c73cd0edb3042ccb18db00f60ad0d595e0f5fce48a1d74ed309ea0f1a0aae381f4b308",
    ));
    let sig = fixed(concat!(
        "b8bd21c1c85680d4efbb05a82603ac0b77d1e37a640b51b4023b40fad47ae4c65110c52d27050826910a8ff0b2a24a02",
        "7e2b045d057dace5575d941312f14c3349507fdcbb61dab51ab62099d0d06b59654f2788a0d3ac7d609f7152602be013",
        "0128b808865493e189a2ac3bccc93a922cd16051699a426da7d3bd8caa9bfdad1a352edac6cdc98c116e7d7227d5e50c",
        "be795ff05f07a9aaa11dec5c270d373fab992e57ab927426af63a7857e283ecb998bc22bb0d2ac32cc34a72ea0c40606",
    ));
    let id = fixed::<32>("99dfbcf0747c52ff5a8ce52b06f454c6a800d72c08875988b54c9c58a3114d8c");
    let mut vote = VoteMessage {
        block_id: Checksum256([9; 32]),
        strong: true,
        finalizer_key: WireBlsPublicKey(key),
        sig: WireBlsSignature(sig),
    };
    let mut payload = fixture(
        Message::Vote(Box::new(vote.clone())),
        &[&[8], &id, &[9; 32], &[1, 96], &key, &[0xc0, 1], &sig],
    );
    for index in [1, 33, 65, 66] {
        payload[index] ^= 1;
        assert!(decode(&payload).is_err());
        payload[index] ^= 1;
    }
    payload[165..].fill(0); // Identity in G2; vote ID remains correct.
    assert!(decode(&payload).is_err());
    vote.finalizer_key.0.fill(0);
    assert!(Message::Vote(Box::new(vote.clone())).to_fc_bytes().is_err());
    vote.finalizer_key.0[48] = 2; // (0, 2) is on the curve but has order three.
    assert!(Message::Vote(Box::new(vote)).to_fc_bytes().is_err());
}

#[test]
fn native_nack_recovery_and_notices() {
    let a = Checksum256([1; 32]);
    let b = Checksum256([2; 32]);
    fixture(Message::BlockNack(a), &[&[9], &[1; 32]]);
    fixture(
        Message::NackRequest {
            target_id: a,
            my_head_id: b,
        },
        &[&[10], &[1; 32], &[2; 32]],
    );
    fixture(
        Message::BlockNotice { previous: a, id: b },
        &[&[11], &[1; 32], &[2; 32]],
    );
    fixture(Message::TransactionNotice(b), &[&[13], &[2; 32]]);
}

#[test]
fn native_gossip_preserves_versioned_bytes_and_bounds_peer_records() {
    let peer = SignedBpPeer {
        version: 129,
        producer_name: Name(0x0807_0605_0403_0201),
        bp_peer_info: vec![1, b'a', 0, 1, 2, 3, 4],
        sig: WireSignature::K1([9; 65]),
    };
    let mut bytes = fixture(
        Message::Gossip(vec![peer]),
        &[
            &[12, 1, 0x81, 1],
            &[1, 2, 3, 4, 5, 6, 7, 8],
            &[7, 1, b'a', 0, 1, 2, 3, 4],
            &[0],
            &[9; 65],
        ],
    );
    bytes[20] = 5;
    assert!(matches!(
        decode(&bytes),
        Err(CodecError::InvalidVariantTag { tag: 5, .. })
    ));
    let oversized = [&bytes[..12], &[0x81, 8], &[0; 1025], &[0; 66]].concat();
    assert!(decode(&oversized).is_err());
    let mut too_many = vec![12, 0x81, 8];
    too_many.resize(3 + 1025 * 76, 0);
    assert!(matches!(
        decode(&too_many),
        Err(CodecError::ArrayTooLarge { .. })
    ));
}

#[test]
fn native_peer_auth_demands_matching_supported_curves_before_body_decode() {
    for (tag, key, sig) in [
        (0, WirePublicKey::K1([2; 33]), WireSignature::K1([31; 65])),
        (1, WirePublicKey::R1([2; 33]), WireSignature::R1([31; 65])),
    ] {
        let mut payload = fixture(
            Message::PeerAuth { key, sig },
            &[&[14, tag], &[2; 33], &[tag], &[31; 65]],
        );
        payload[35] ^= 1;
        assert!(decode(&payload).is_err());
        for bad in [2, 3, 4, 5, 6] {
            payload[35] = bad;
            for bytes in [&[14, bad][..], &payload[..36]] {
                assert!(matches!(
                    decode(bytes),
                    Err(CodecError::InvalidVariantTag { tag, .. }) if tag == u32::from(bad)
                ));
            }
        }
    }
    let unsupported = Message::PeerAuth {
        key: WirePublicKey::Em([2; 33]),
        sig: WireSignature::Em([1; 65]),
    };
    assert!(unsupported.to_fc_bytes().is_err());
}

#[test]
fn rejects_unknown_truncated_and_variant_oversize_before_decoding_fields() {
    for bytes in [&[][..], &[0x80], &[15], &[0x80, 1]] {
        assert!(decode(bytes).is_err());
    }
    for tag in [0, 1, 2, 3, 4, 5, 8, 9, 10, 11, 12, 13, 14] {
        assert!(check_payload_size(tag, 16 * 1024 * 1024).is_err());
    }
    for tag in [6, 7] {
        assert!(check_payload_size(tag, 16 * 1024 * 1024).is_ok());
        assert!(check_payload_size(tag, 16 * 1024 * 1024 + 1).is_err());
    }
    assert!(Message::from_fc_bytes(&[5; 14]).is_err());
    assert!(Message::from_fc_bytes(&[0; 1024]).is_err());
}
