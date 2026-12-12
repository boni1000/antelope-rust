use super::*;
use antelope_primitives::{FcEncode, FcWriter, sysio::SysioSignedBlock};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

fn fixture(n: u32) -> Vec<u8> {
    let hex = match n {
        1 => include_str!(
            "../../../../foundations/antelope-primitives/tests/fixtures/sysio/block-1.hex"
        ),
        2 => include_str!(
            "../../../../foundations/antelope-primitives/tests/fixtures/sysio/block-2.hex"
        ),
        _ => unreachable!(),
    };
    hex::decode(hex.trim()).unwrap()
}

fn block(n: u32) -> SysioSignedBlock {
    SysioSignedBlock::from_fc_bytes_exact(&fixture(n), "test block").unwrap()
}

fn identity(n: u8) -> Identity {
    Identity {
        chain: Checksum256([7; 32]),
        node: Checksum256([n; 32]),
        pinned: None,
        signer: None,
    }
}

fn hello() -> Handshake {
    let Message::Handshake(h) = identity(2).hello(block(1).block_id().unwrap()) else {
        unreachable!()
    };
    h
}

#[test]
fn handshake_pins_identity_chain_and_sequential_generation() {
    let me = identity(1);
    let h = hello();
    me.check(&h, None).unwrap();
    for invalid in [
        Handshake {
            network_version: 0x04c0,
            ..h.clone()
        },
        Handshake {
            network_version: 2,
            ..h.clone()
        },
        Handshake {
            chain_id: Checksum256::ZERO,
            ..h.clone()
        },
        Handshake {
            node_id: me.node,
            ..h.clone()
        },
        Handshake {
            generation: 2,
            ..h.clone()
        },
    ] {
        assert!(me.check(&invalid, None).is_err());
    }
    let next = Handshake {
        generation: 2,
        ..h.clone()
    };
    me.check(&next, Some(&h)).unwrap();
    assert!(me.check(&h, Some(&h)).is_err());
    assert!(
        me.check(
            &Handshake {
                node_id: Checksum256([4; 32]),
                ..next
            },
            Some(&h)
        )
        .is_err()
    );
}

#[test]
fn authentication_is_directional_and_requires_the_pinned_signer() {
    for key in [
        PrivateKey::from_k1_bytes([1; 32]).unwrap(),
        PrivateKey::from_r1_bytes([2; 32]).unwrap(),
    ] {
        let mut a = identity(1);
        let mut b = identity(2);
        a.pinned = Some(key.public_key());
        b.signer = Some(key);
        let Message::PeerAuth { key, sig } = b.proof(a.node).unwrap().unwrap() else {
            unreachable!()
        };
        assert!(a.authenticates(b.node, &key, &sig));
        assert!(!a.authenticates(a.node, &key, &sig));
        a.pinned = Some(PrivateKey::from_k1_bytes([3; 32]).unwrap().public_key());
        assert!(!a.authenticates(b.node, &key, &sig));
    }
}

fn packet(body: &[u8]) -> Vec<u8> {
    [(body.len() as u32).to_le_bytes().as_slice(), body].concat()
}

async fn read_packet(peer: &mut TcpStream) -> Vec<u8> {
    let n = peer.read_u32_le().await.unwrap();
    let mut body = vec![0; n as usize];
    peer.read_exact(&mut body).await.unwrap();
    body
}

#[tokio::test]
async fn fragmented_handshake_coalesced_range_live_notice_and_pinned_auth() {
    let tmp = tempfile::tempdir().unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let stream = TcpStream::connect(listener.local_addr().unwrap())
        .await
        .unwrap();
    let (mut peer, _) = listener.accept().await.unwrap();
    let mut local = identity(1);
    let signer = PrivateKey::from_k1_bytes([5; 32]).unwrap();
    local.pinned = Some(signer.public_key());
    let local_key = PrivateKey::from_r1_bytes([6; 32]).unwrap();
    let local_public = local_key.public_key();
    local.signer = Some(local_key);
    let session = Session {
        role: Role::Listener,
        identity: local,
        follow: Follow::new(Checksum256::ZERO, None).unwrap(),
        history: None,
        cap: MAX_FRAME,
        output: tmp.path(),
    };
    let nodeop = async {
        let sent = read_packet(&mut peer).await;
        assert_eq!(&sent[..3], &[0, 1, 0]);
        let id1 = block(1).block_id().unwrap();
        let id2 = block(2).block_id().unwrap();
        // Independent native layout. Controller head deliberately trails the fork head.
        let handshake = packet(
            &[
                &[0, 1, 0][..],
                &[7; 32],
                &[2; 32],
                &id1.0,
                &id1.0,
                &[0; 32],
                &[1, 0, 1, b'p', 0],
            ]
            .concat(),
        );
        for part in handshake.chunks(3) {
            peer.write_all(part).await.unwrap();
        }
        let ping = packet(&[&[2][..], &[0; 16], &9i64.to_le_bytes(), &[0; 8]].concat());
        peer.write_all(&ping).await.unwrap();
        let answer = read_packet(&mut peer).await;
        assert_eq!(&answer[..9], &[2, 9, 0, 0, 0, 0, 0, 0, 0]); // No sync before proof.
        let digest =
            Checksum256(Sha256::digest([&sent[35..67], &[2; 32], &[7; 32]].concat()).into());
        let auth = packet(
            &[
                &[14][..],
                &signer.public_key().to_fc_bytes().unwrap(),
                &signer.sign_digest(&digest).unwrap().to_fc_bytes().unwrap(),
            ]
            .concat(),
        );
        peer.write_all(&auth).await.unwrap();
        let proof = read_packet(&mut peer).await;
        let Message::PeerAuth { key, sig } =
            Message::from_fc_bytes_exact(&proof, "local proof").unwrap()
        else {
            panic!("expected our proof after peer authentication");
        };
        let mut remote = identity(2);
        remote.pinned = Some(local_public);
        assert!(remote.authenticates(identity(1).node, &key, &sig));
        assert_eq!(read_packet(&mut peer).await, [5, 1, 0, 0, 0, 1, 0, 0, 0]);
        let first = packet(&[&[6][..], &fixture(1)].concat());
        let notice = packet(&[&[11][..], &id1.0, &id2.0].concat());
        peer.write_all(&[first.clone(), first, notice].concat())
            .await
            .unwrap();
        assert_eq!(read_packet(&mut peer).await, [5, 2, 0, 0, 0, 2, 0, 0, 0]);
        let end = packet(&[&[1][..], &[0; 36]].concat());
        peer.write_all(&[packet(&[&[6][..], &fixture(2)].concat()), end].concat())
            .await
            .unwrap();
    };
    let (result, ()) = timeout(std::time::Duration::from_secs(5), async {
        tokio::join!(session.run(stream), nodeop)
    })
    .await
    .unwrap();
    assert!(result.unwrap_err().to_string().contains("NoReason"));
    for n in [1, 2] {
        assert_eq!(fs::read(filename(tmp.path(), n)).unwrap(), fixture(n));
    }
    assert!(save(tmp.path(), 2, &[0]).is_err());
    assert_eq!(fs::read(filename(tmp.path(), 2)).unwrap(), fixture(2));
}

#[tokio::test]
async fn two_pinned_instances_exchange_proofs_and_sync_trusted_history() {
    let source = tempfile::tempdir().unwrap();
    let capture = tempfile::tempdir().unwrap();
    let outbound = tempfile::tempdir().unwrap();
    save(source.path(), 2, &fixture(2)).unwrap();
    let id1 = block(1).block_id().unwrap();
    let id2 = block(2).block_id().unwrap();
    let listener_key = PrivateKey::from_r1_bytes([1; 32]).unwrap();
    let dialer_key = PrivateKey::from_k1_bytes([2; 32]).unwrap();
    let listener_public = listener_key.public_key();
    let server = Session {
        role: Role::Listener,
        identity: Identity {
            pinned: Some(dialer_key.public_key()),
            signer: Some(listener_key),
            ..identity(1)
        },
        follow: Follow::new(id2, None).unwrap(),
        history: Some(History::open(source.path().into(), 2, id2, MAX_FRAME).unwrap()),
        cap: MAX_FRAME,
        output: outbound.path(),
    };
    let client = Session {
        role: Role::Dialer,
        identity: Identity {
            pinned: Some(listener_public),
            signer: Some(dialer_key),
            ..identity(2)
        },
        follow: Follow::new(id1, Some(2)).unwrap(),
        history: None,
        cap: MAX_FRAME,
        output: capture.path(),
    };
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dial = TcpStream::connect(listener.local_addr().unwrap())
        .await
        .unwrap();
    let (accept, _) = listener.accept().await.unwrap();
    timeout(std::time::Duration::from_secs(5), async {
        tokio::select! {
            biased;
            result = client.run(dial) => result.unwrap(),
            result = server.run(accept) => panic!("server stopped before sync: {result:?}"),
        }
    })
    .await
    .expect("mutual authentication stalled");
    assert_eq!(fs::read(filename(capture.path(), 2)).unwrap(), fixture(2));
    assert!(!filename(outbound.path(), 2).exists());
}

#[test]
fn status_branch_recovery_and_fail_closed_continuity() {
    let id1 = block(1).block_id().unwrap();
    let id2 = block(2).block_id().unwrap();
    let mut cursor = Follow::new(id1, Some(2)).unwrap();
    let status = Status {
        lib_sync: false,
        fork_db_root_id: id1,
        fork_db_head_id: id2,
        earliest_available_block_num: 1,
    };
    assert!(
        cursor
            .status(&Status {
                earliest_available_block_num: 3,
                ..status
            })
            .is_err()
    );
    assert_eq!(
        cursor.status(&status).unwrap(),
        Some(Message::BlockRequest(id1))
    );
    let mut bad = block(2);
    bad.header.transaction_mroot = id2;
    let mut unannounced = Follow::new(id1, None).unwrap();
    assert!(
        unannounced
            .accept(&bad)
            .unwrap_err()
            .to_string()
            .contains("transaction root")
    );
    assert_eq!(unannounced.cursor, id1);
    assert!(cursor.accept(&bad).is_err());
    assert!(cursor.accept(&block(2)).unwrap());
    assert!(!cursor.accept(&block(2)).unwrap());
    let mut start = Follow::new(Checksum256::ZERO, None).unwrap();
    assert!(start.accept(&block(2)).is_err());
    assert_eq!(
        start.notice(id1, id2).unwrap(),
        Some(Message::NackRequest {
            target_id: id1,
            my_head_id: Checksum256::ZERO
        })
    );
    assert!(start.notice(id2, id2).is_err());
    assert!(Follow::new(id1, Some(1)).is_err());
}

#[test]
fn only_pinned_history_extends_cancels_and_detects_changes() {
    let tmp = tempfile::tempdir().unwrap();
    for n in [1, 2] {
        save(tmp.path(), n, &fixture(n)).unwrap();
    }
    let mut history =
        History::open(tmp.path().into(), 1, block(2).block_id().unwrap(), 2048).unwrap();
    history.range(1, 1).unwrap();
    history.range(2, 2).unwrap();
    history.range(1, 1).unwrap();
    assert_eq!(
        history.next(2048).unwrap(),
        Message::Block(Box::new(block(1)))
    );
    assert!(history.active());
    history.range(0, 0).unwrap();
    assert!(!history.active());
    assert!(history.range(2, 3).is_err());
    history.range(2, 2).unwrap();
    let mut b = block(2);
    b.producer_signatures.clear(); // Same ID, different proof bytes.
    fs::write(filename(tmp.path(), 2), b.to_fc_bytes().unwrap()).unwrap();
    assert!(history.next(2048).is_err());
}

#[test]
fn an_unverified_capture_cannot_be_served_as_history() {
    let tmp = tempfile::tempdir().unwrap();
    save(tmp.path(), 1, &fixture(1)).unwrap();
    fs::write(tmp.path().join(history::CAPTURE_MARKER), []).unwrap();
    assert!(History::open(tmp.path().into(), 1, block(1).block_id().unwrap(), 2048).is_err());
}

#[tokio::test]
async fn preadmission_and_boundaries_reject_without_waiting_for_rest_of_body() {
    let oversized = crate::bp_peering::transport::MAX_BP_FRAME_BYTES as u32 + 1;
    let (mut r, mut w) = tokio::io::duplex(4);
    w.write_u32_le(oversized).await.unwrap();
    assert!(
        timeout(
            std::time::Duration::from_secs(1),
            receive(&mut r, MAX_FRAME, false)
        )
        .await
        .unwrap()
        .is_err()
    );
    for len in [0, 513, MAX_FRAME + 1] {
        let (mut reader, mut writer) = tokio::io::duplex(16);
        writer.write_u32_le(len as u32).await.unwrap();
        let cap = if len == 513 { 512 } else { usize::MAX };
        assert!(
            timeout(
                std::time::Duration::from_secs(1),
                receive(&mut reader, cap, true)
            )
            .await
            .unwrap()
            .is_err()
        );
    }
    for tag in [3, 6, 7, 8, 10, 11, 13, 15, 0x86] {
        let mut input = &[2, 0, 0, 0, tag, 99][..];
        assert!(receive(&mut input, MAX_FRAME, false).await.is_err());
        assert_eq!(input, &[99]);
    }
}

#[tokio::test]
async fn complete_native_transaction_at_local_and_protocol_ceiling() {
    for cap in [65536, MAX_FRAME] {
        // Both length varuints use 3 or 4 bytes respectively. One action,
        // empty auth, no signatures, no CFD or extensions; exact wire size.
        let width = if cap == MAX_FRAME { 4 } else { 3 };
        let mut raw = FcWriter::new();
        raw.write_raw(&[0; 14]);
        raw.write_u8(1);
        raw.write_raw(&[0; 17]);
        raw.write_bytes(&vec![42; cap - 69 - 2 * width]).unwrap();
        raw.write_u8(0);
        let raw = raw.into_bytes();
        let mut body = FcWriter::new();
        body.write_u8(7);
        body.write_raw(&Sha256::digest(&raw));
        body.write_raw(&[0; 3]);
        body.write_bytes(&raw).unwrap();
        let bytes = body.into_bytes();
        assert_eq!(bytes.len(), cap);
        let prefix = (cap as u32).to_le_bytes();
        let mut reader = prefix.as_slice().chain(bytes.as_slice());
        let mut spring = &[3u8; 33][..];
        let mut frame = crate::p2p::FrameBody::default();
        let (wire, ordinary) =
            tokio::join!(receive(&mut reader, cap, true), frame.read(&mut spring, 33));
        assert_eq!(ordinary.unwrap(), [3; 33]);
        let wire = wire.unwrap();
        assert!(matches!(
            Message::from_fc_bytes_exact(&wire, "max frame").unwrap(),
            Message::Transaction { .. }
        ));
    }
}
