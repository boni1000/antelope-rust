//! Wire v1 `net_message` payloads, excluding the transport's u32 length.
//! A reader here is always confined to one frame. Neither the message tags
//! nor all of the inner variant discriminants have Spring's meanings.

use antelope_primitives::sysio::{
    SysioSignedBlock, decode_packed_transaction, transaction_id, validate_finalizer_key,
};
use antelope_primitives::{
    BlockHeader, Checksum256, CodecError, FcDecode, FcEncode, FcReader, FcSha256Writer, FcWriter,
    Name, PackedTransaction, WirePublicKey, WireSignature, bls_wire,
};

use crate::p2p::{GoAwayMessage, GoAwayReason, SyncRequestMessage, TimeMessage, VoteMessage};

const MAX_HANDSHAKE_STRING: usize = 384;
const MAX_PAYLOAD: usize = 16 * 1024 * 1024;
// Local admission bounds: room for eight records per producer in a full
// 125-producer schedule, and two endpoint strings plus the expiration slot.
const MAX_GOSSIP_PEERS: usize = 1024;
const MAX_PEER_INFO: usize = 1024;

const fn invalid(reason: &'static str) -> CodecError {
    CodecError::InvalidValue { reason }
}

/// Includes the tag. Check this before growing a receive buffer and again
/// for callers decoding directly from bytes. FC accepts up to five bytes
/// per varuint, even for tags and otherwise fixed-size BLS byte arrays.
pub(super) fn check_payload_size(tag: u32, len: usize) -> Result<(), CodecError> {
    const VAR: usize = 5;
    let max = match tag {
        0 => VAR + 164 + 2 * (VAR + MAX_HANDSHAKE_STRING),
        1 => VAR + 4 + 32,
        2 | 4 | 9 | 13 => VAR + 32,
        3 => VAR + 1 + 64 + 4,
        5 => VAR + 8,
        6 | 7 => MAX_PAYLOAD,
        8 => VAR + 64 + 1 + VAR + 96 + VAR + 192,
        10 | 11 => VAR + 64,
        12 => VAR + VAR + MAX_GOSSIP_PEERS * (VAR + 8 + VAR + MAX_PEER_INFO + VAR + 96),
        14 => VAR + VAR + 33 + VAR + 65,
        _ => {
            return Err(CodecError::InvalidVariantTag {
                kind: "sysio net_message",
                tag,
            });
        }
    };
    if len == 0 || len > max {
        return Err(invalid("invalid sysio message size for tag"));
    }
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Handshake {
    pub network_version: u16,
    pub chain_id: Checksum256,
    pub node_id: Checksum256,
    pub fork_db_root_id: Checksum256,
    pub fork_db_head_id: Checksum256,
    pub chain_head_id: Checksum256,
    pub generation: i16,
    pub p2p_address: String,
    pub agent: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Status {
    pub lib_sync: bool,
    pub fork_db_root_id: Checksum256,
    pub fork_db_head_id: Checksum256,
    pub earliest_available_block_num: u32,
}

fn check_heads(root: &Checksum256, head: &Checksum256) -> Result<(), CodecError> {
    if BlockHeader::num_from_id(root) > BlockHeader::num_from_id(head) {
        return Err(invalid("sysio fork root above fork head"));
    }
    Ok(())
}

impl Handshake {
    fn validate(&self) -> Result<(), CodecError> {
        check_heads(&self.fork_db_root_id, &self.fork_db_head_id)?;
        if self.p2p_address.is_empty() {
            return Err(invalid("empty sysio p2p address"));
        }
        for s in [&self.p2p_address, &self.agent] {
            if s.len() > MAX_HANDSHAKE_STRING
                || s.bytes()
                    .any(|b| b.is_ascii_control() || matches!(b, b'"' | b'\\'))
            {
                return Err(invalid("unsafe or oversized sysio handshake string"));
            }
        }
        Ok(())
    }
}

/// The signed record commits to the original versioned byte string, not
/// to a repacked v1 endpoint. Initial gossip may have empty peer info.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct SignedBpPeer {
    pub version: u32,
    pub producer_name: Name,
    pub bp_peer_info: Vec<u8>,
    pub sig: WireSignature,
}

fn check_gossip_signature(tag: u32) -> Result<(), CodecError> {
    // BP gossip excludes WebAuthn. Tag 5 is BLS, not Spring's ML-DSA.
    match tag {
        0 | 1 | 3 | 4 => Ok(()),
        _ => Err(CodecError::InvalidVariantTag {
            kind: "sysio BP peer signature",
            tag,
        }),
    }
}

impl FcEncode for SignedBpPeer {
    fn fc_encode(&self, w: &mut FcWriter) -> Result<(), CodecError> {
        check_gossip_signature(self.sig.key_type_tag())?;
        if self.bp_peer_info.len() > MAX_PEER_INFO {
            return Err(invalid("oversized sysio BP peer info"));
        }
        w.write_varuint32(self.version);
        self.producer_name.fc_encode(w)?;
        w.write_bytes(&self.bp_peer_info)?;
        self.sig.fc_encode(w)
    }
}

impl FcDecode for SignedBpPeer {
    fn fc_decode(r: &mut FcReader<'_>) -> Result<Self, CodecError> {
        let version = r.read_varuint32()?;
        let producer_name = Name::fc_decode(r)?;
        let info = r.read_bytes()?;
        if info.len() > MAX_PEER_INFO {
            return Err(invalid("oversized sysio BP peer info"));
        }
        check_gossip_signature(r.clone().read_varuint32()?)?;
        let sig = WireSignature::fc_decode(r)?;
        Ok(Self {
            version,
            producer_name,
            bp_peer_info: info.to_vec(),
            sig,
        })
    }
}

// Sysio omits Spring's Unlinkable and BadTransaction between Forked and
// Validation. Only the semantic names are shared, not the enum codec.
const GO_AWAY: [GoAwayReason; 10] = [
    GoAwayReason::NoReason,
    GoAwayReason::SelfConnect,
    GoAwayReason::Duplicate,
    GoAwayReason::WrongChain,
    GoAwayReason::WrongVersion,
    GoAwayReason::Forked,
    GoAwayReason::Validation,
    GoAwayReason::BenignOther,
    GoAwayReason::FatalOther,
    GoAwayReason::Authentication,
];

fn check_auth_tag(tag: u32) -> Result<(), CodecError> {
    if tag > 1 {
        return Err(CodecError::InvalidVariantTag {
            kind: "sysio peer auth key or signature",
            tag,
        });
    }
    Ok(())
}

fn check_auth_pair(key: u32, sig: u32) -> Result<(), CodecError> {
    check_auth_tag(sig)?;
    if key != sig {
        return Err(invalid("mismatched sysio peer auth curves"));
    }
    Ok(())
}

/// The vote deduplication ID commits to the canonical FC key (including
/// its length), not the signature. Signature verification needs chain state.
fn vote_id(vote: &VoteMessage) -> Result<Checksum256, CodecError> {
    let mut w = FcSha256Writer::new();
    w.write_checksum(&vote.block_id);
    w.write_bool(vote.strong);
    w.write_bytes(vote.finalizer_key.as_bytes())?;
    Ok(w.finalize())
}

fn check_vote(vote: &VoteMessage) -> Result<(), CodecError> {
    validate_finalizer_key(&vote.finalizer_key)?;
    let sig = bls_wire::decode_g2_le(vote.sig.as_bytes()).map_err(invalid)?;
    if bool::from(sig.is_identity()) || !bool::from(sig.is_torsion_free()) {
        return Err(invalid("invalid sysio vote signature subgroup or identity"));
    }
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Message {
    Handshake(Handshake),
    GoAway(GoAwayMessage),
    Time(TimeMessage),
    Status(Status),
    BlockRequest(Checksum256),
    Sync(SyncRequestMessage),
    Block(Box<SysioSignedBlock>),
    Transaction {
        id: Checksum256,
        trx: PackedTransaction,
    },
    Vote(Box<VoteMessage>),
    BlockNack(Checksum256),
    NackRequest {
        target_id: Checksum256,
        my_head_id: Checksum256,
    },
    BlockNotice {
        previous: Checksum256,
        id: Checksum256,
    },
    Gossip(Vec<SignedBpPeer>),
    TransactionNotice(Checksum256),
    PeerAuth {
        key: WirePublicKey,
        sig: WireSignature,
    },
}

impl FcEncode for Message {
    fn fc_encode(&self, w: &mut FcWriter) -> Result<(), CodecError> {
        let start = w.as_slice().len();
        match self {
            Self::Handshake(h) => {
                h.validate()?;
                w.write_varuint32(0);
                h.network_version.fc_encode(w)?;
                h.chain_id.fc_encode(w)?;
                h.node_id.fc_encode(w)?;
                h.fork_db_root_id.fc_encode(w)?;
                h.fork_db_head_id.fc_encode(w)?;
                h.chain_head_id.fc_encode(w)?;
                h.generation.fc_encode(w)?;
                h.p2p_address.fc_encode(w)?;
                h.agent.fc_encode(w)?;
            }
            Self::GoAway(m) => {
                let reason = GO_AWAY
                    .iter()
                    .position(|reason| *reason == m.reason)
                    .ok_or(invalid("unsupported sysio go-away reason"))?;
                w.write_varuint32(1);
                w.write_u32(reason as u32);
                m.node_id.fc_encode(w)?;
            }
            Self::Time(m) => {
                w.write_varuint32(2);
                m.fc_encode(w)?;
            }
            Self::Status(s) => {
                check_heads(&s.fork_db_root_id, &s.fork_db_head_id)?;
                w.write_varuint32(3);
                w.write_bool(s.lib_sync);
                s.fork_db_root_id.fc_encode(w)?;
                s.fork_db_head_id.fc_encode(w)?;
                w.write_u32(s.earliest_available_block_num);
            }
            Self::BlockRequest(id) => {
                w.write_varuint32(4);
                id.fc_encode(w)?;
            }
            Self::Sync(m) => {
                w.write_varuint32(5);
                m.fc_encode(w)?;
            }
            Self::Block(block) => {
                w.write_varuint32(6);
                block.fc_encode(w)?;
            }
            Self::Transaction { id, trx } => {
                if transaction_id(trx)? != *id {
                    return Err(invalid("sysio transaction ID mismatch"));
                }
                w.write_varuint32(7);
                id.fc_encode(w)?;
                trx.fc_encode(w)?;
            }
            Self::Vote(vote) => {
                check_vote(vote)?;
                w.write_varuint32(8);
                vote_id(vote)?.fc_encode(w)?;
                vote.block_id.fc_encode(w)?;
                w.write_bool(vote.strong);
                vote.finalizer_key.fc_encode(w)?;
                vote.sig.fc_encode(w)?;
            }
            Self::BlockNack(id) => {
                w.write_varuint32(9);
                id.fc_encode(w)?;
            }
            Self::NackRequest {
                target_id,
                my_head_id,
            } => {
                w.write_varuint32(10);
                target_id.fc_encode(w)?;
                my_head_id.fc_encode(w)?;
            }
            Self::BlockNotice { previous, id } => {
                w.write_varuint32(11);
                previous.fc_encode(w)?;
                id.fc_encode(w)?;
            }
            Self::Gossip(peers) => {
                if peers.len() > MAX_GOSSIP_PEERS {
                    return Err(invalid("too many sysio BP peers"));
                }
                w.write_varuint32(12);
                peers.fc_encode(w)?;
            }
            Self::TransactionNotice(id) => {
                w.write_varuint32(13);
                id.fc_encode(w)?;
            }
            Self::PeerAuth { key, sig } => {
                check_auth_tag(key.key_type_tag())?;
                check_auth_pair(key.key_type_tag(), sig.key_type_tag())?;
                w.write_varuint32(14);
                key.fc_encode(w)?;
                sig.fc_encode(w)?;
            }
        }
        if w.as_slice().len() - start > MAX_PAYLOAD {
            return Err(invalid("oversized sysio message"));
        }
        Ok(())
    }
}

impl FcDecode for Message {
    fn fc_decode(r: &mut FcReader<'_>) -> Result<Self, CodecError> {
        let len = r.remaining();
        let tag = r.read_varuint32()?;
        check_payload_size(tag, len)?;
        Ok(match tag {
            0 => {
                let h = Handshake {
                    network_version: u16::fc_decode(r)?,
                    chain_id: Checksum256::fc_decode(r)?,
                    node_id: Checksum256::fc_decode(r)?,
                    fork_db_root_id: Checksum256::fc_decode(r)?,
                    fork_db_head_id: Checksum256::fc_decode(r)?,
                    chain_head_id: Checksum256::fc_decode(r)?,
                    generation: i16::fc_decode(r)?,
                    p2p_address: r.read_string()?,
                    agent: r.read_string()?,
                };
                h.validate()?;
                Self::Handshake(h)
            }
            1 => {
                let code = u32::fc_decode(r)?;
                let reason = *GO_AWAY
                    .get(code as usize)
                    .ok_or(invalid("unsupported sysio go-away reason"))?;
                Self::GoAway(GoAwayMessage {
                    reason,
                    node_id: Checksum256::fc_decode(r)?,
                })
            }
            2 => Self::Time(TimeMessage::fc_decode(r)?),
            3 => {
                let s = Status {
                    lib_sync: r.read_bool()?,
                    fork_db_root_id: Checksum256::fc_decode(r)?,
                    fork_db_head_id: Checksum256::fc_decode(r)?,
                    earliest_available_block_num: u32::fc_decode(r)?,
                };
                check_heads(&s.fork_db_root_id, &s.fork_db_head_id)?;
                Self::Status(s)
            }
            4 => Self::BlockRequest(Checksum256::fc_decode(r)?),
            5 => Self::Sync(SyncRequestMessage::fc_decode(r)?),
            6 => Self::Block(Box::new(SysioSignedBlock::fc_decode(r)?)),
            7 => {
                let id = Checksum256::fc_decode(r)?;
                let (computed, trx) = decode_packed_transaction(r)?;
                if computed != id {
                    return Err(invalid("sysio transaction ID mismatch"));
                }
                Self::Transaction { id, trx }
            }
            8 => {
                let id = Checksum256::fc_decode(r)?;
                let vote = VoteMessage::fc_decode(r)?;
                if vote_id(&vote)? != id {
                    return Err(invalid("sysio vote ID mismatch"));
                }
                check_vote(&vote)?;
                Self::Vote(Box::new(vote))
            }
            9 => Self::BlockNack(Checksum256::fc_decode(r)?),
            10 => Self::NackRequest {
                target_id: Checksum256::fc_decode(r)?,
                my_head_id: Checksum256::fc_decode(r)?,
            },
            11 => Self::BlockNotice {
                previous: Checksum256::fc_decode(r)?,
                id: Checksum256::fc_decode(r)?,
            },
            12 => {
                // Even empty peer info takes a version, name, length and
                // tagged 65-byte signature. Bound allocation by actual bytes.
                Self::Gossip(r.read_vec_bounded(MAX_GOSSIP_PEERS.min(r.remaining() / 76))?)
            }
            13 => Self::TransactionNotice(Checksum256::fc_decode(r)?),
            14 => {
                let key_tag = r.clone().read_varuint32()?;
                check_auth_tag(key_tag)?;
                let key = WirePublicKey::fc_decode(r)?;
                check_auth_pair(key_tag, r.clone().read_varuint32()?)?;
                let sig = WireSignature::fc_decode(r)?;
                Self::PeerAuth { key, sig }
            }
            _ => unreachable!("check_payload_size rejects unknown tags"),
        })
    }
}

#[cfg(test)]
mod tests;
