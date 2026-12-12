//! One frame at a time; the stream is discarded on any error or timeout.
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use antelope_crypto::{PrivateKey, sysio::recover_transaction_key};
use antelope_primitives::{Checksum256, FcEncode, WirePublicKey};
use anyhow::{Context, Result, ensure};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::time::timeout;

use super::message::{Handshake, Message, check_payload_size};
use crate::p2p::{FrameBody, GoAwayReason, TimeMessage};

pub(super) const MAX_FRAME: usize = 16 * 1024 * 1024;
pub(super) const IO_TIMEOUT: Duration = Duration::from_secs(30);

pub(super) async fn receive(
    reader: &mut (impl AsyncRead + Unpin),
    cap: usize,
    admitted: bool,
) -> Result<Vec<u8>> {
    let len = timeout(IO_TIMEOUT, reader.read_u32_le())
        .await
        .context("nodeop header timeout")?? as usize;
    let ceiling = if admitted {
        MAX_FRAME
    } else {
        crate::bp_peering::transport::MAX_BP_FRAME_BYTES
    };
    ensure!(
        (1..=cap.min(ceiling)).contains(&len),
        "nodeop frame size {len} out of bounds"
    );
    timeout(IO_TIMEOUT, async {
        let mut body = FrameBody::default();
        // All nodeop v1 tags are one byte. Never peek into the next frame,
        // or allocate for a variant we cannot accept at this stage.
        let tag = reader.read_u8().await?;
        ensure!(
            admitted || matches!(tag, 0..=2 | 14),
            "nodeop data before admission"
        );
        check_payload_size(u32::from(tag), len)?;
        let first = [tag];
        Ok(body.read(&mut first.as_slice().chain(reader), len).await?)
    })
    .await
    .context("nodeop body timeout")?
}

pub(super) async fn send(
    writer: &mut (impl AsyncWrite + Unpin),
    message: Message,
    cap: usize,
) -> Result<()> {
    let body = message.to_fc_bytes()?;
    ensure!(
        body.len() <= cap.min(MAX_FRAME),
        "outgoing nodeop frame too large"
    );
    timeout(IO_TIMEOUT, async {
        writer.write_u32_le(body.len() as u32).await?;
        writer.write_all(&body).await
    })
    .await
    .context("nodeop write timeout")??;
    Ok(())
}

fn timestamp() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos() as i64
}

pub(super) fn pong(org: i64) -> Message {
    let now = timestamp();
    Message::Time(TimeMessage {
        org,
        rec: now,
        xmt: now,
        dst: 0,
    })
}

fn auth_digest(receiver: Checksum256, sender: Checksum256, chain: Checksum256) -> Checksum256 {
    Checksum256(
        Sha256::new()
            .chain_update(receiver.0)
            .chain_update(sender.0)
            .chain_update(chain.0)
            .finalize()
            .into(),
    )
}

pub(super) struct Identity {
    pub chain: Checksum256,
    pub node: Checksum256,
    pub pinned: Option<WirePublicKey>,
    pub signer: Option<PrivateKey>,
}

impl Identity {
    pub fn hello(&self, anchor: Checksum256) -> Message {
        Message::Handshake(Handshake {
            network_version: 1,
            chain_id: self.chain,
            node_id: self.node,
            fork_db_root_id: anchor,
            fork_db_head_id: anchor,
            chain_head_id: anchor,
            generation: 1,
            p2p_address: "0.0.0.0:0 - antelope-node".into(),
            agent: concat!("antelope-node/", env!("CARGO_PKG_VERSION")).into(),
        })
    }

    pub fn check(
        &self,
        remote: &Handshake,
        previous: Option<&Handshake>,
    ) -> Result<(), GoAwayReason> {
        if remote.network_version != 1 {
            return Err(GoAwayReason::WrongVersion);
        }
        if remote.chain_id != self.chain {
            return Err(GoAwayReason::WrongChain);
        }
        if remote.node_id == self.node {
            return Err(GoAwayReason::SelfConnect);
        }
        let expected = previous.map_or(1, |p| p.generation.checked_add(1).unwrap_or(2));
        if remote.node_id.is_zero()
            || remote.generation != expected
            || previous.is_some_and(|p| p.node_id != remote.node_id)
        {
            return Err(GoAwayReason::Validation);
        }
        Ok(())
    }

    pub fn proof(&self, remote: Checksum256) -> Result<Option<Message>> {
        let Some(key) = &self.signer else {
            return Ok(None);
        };
        let sig = key.sign_digest(&auth_digest(remote, self.node, self.chain))?;
        Ok(Some(Message::PeerAuth {
            key: key.public_key(),
            sig,
        }))
    }

    pub fn authenticates(
        &self,
        remote: Checksum256,
        key: &WirePublicKey,
        sig: &antelope_primitives::WireSignature,
    ) -> bool {
        self.pinned.as_ref() == Some(key)
            && recover_transaction_key(&auth_digest(self.node, remote, self.chain), sig)
                .is_ok_and(|k| &k == key)
    }
}
