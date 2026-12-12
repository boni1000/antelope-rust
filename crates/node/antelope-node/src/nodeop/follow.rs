//! A download cursor, never a fork database, LIB or executed chain head.
use antelope_crypto::sysio::recover_transaction_key;
use antelope_primitives::{BlockHeader, BlockSlot, Checksum256, QcClaim, sysio::SysioSignedBlock};
use anyhow::{Result, ensure};

use super::message::{Message, Status};
use crate::p2p::SyncRequestMessage;

pub(super) fn height(id: Checksum256) -> u32 {
    BlockHeader::num_from_id(&id)
}

#[derive(Default)]
pub(super) struct Follow {
    pub cursor: Checksum256,
    pub to: Option<u32>,
    pub requested: u32,
    pub remote_root: Checksum256,
    pub remote_head: Checksum256,
    parent: Option<(BlockSlot, QcClaim)>,
    // A zero-root handshake cannot use nodeop's branch service: nodeop
    // interprets root 0 as not having received our handshake yet.
    ranges_only: bool,
}

impl Follow {
    pub fn new(anchor: Checksum256, to: Option<u32>) -> Result<Self> {
        let n = height(anchor);
        ensure!(n != 0 || anchor.is_zero(), "invalid height-zero anchor");
        ensure!(
            n < u32::MAX && to.is_none_or(|end| n < end),
            "empty or overflowing sync interval"
        );
        Ok(Self {
            cursor: anchor,
            to,
            ranges_only: anchor.is_zero(),
            ..Self::default()
        })
    }

    pub fn status(&mut self, peer: &Status) -> Result<Option<Message>> {
        let cursor = height(self.cursor);
        let root = height(peer.fork_db_root_id);
        let head = height(peer.fork_db_head_id);
        ensure!(root <= head, "peer root above fork head");
        ensure!(
            root != cursor || peer.fork_db_root_id == self.cursor,
            "peer root conflicts with cursor"
        );
        ensure!(
            head != cursor || peer.fork_db_head_id == self.cursor,
            "peer head conflicts with cursor"
        );
        ensure!(
            head <= cursor || peer.earliest_available_block_num <= cursor.saturating_add(1),
            "peer history starts after required block"
        );
        self.remote_root = peer.fork_db_root_id;
        self.remote_head = peer.fork_db_head_id;
        Ok(self.request(peer.lib_sync))
    }

    pub fn request(&mut self, lib_sync: bool) -> Option<Message> {
        let n = height(self.cursor);
        let stop = self.to.unwrap_or(u32::MAX);
        let head = height(self.remote_head).min(stop);
        if n >= head || n < self.requested {
            return None;
        }
        let root = height(self.remote_root).min(stop);
        if self.ranges_only || (lib_sync && n < root) {
            let target = if n < root { root } else { head };
            self.requested = target.min(n.saturating_add(100));
            Some(Message::Sync(SyncRequestMessage {
                start_block: n + 1,
                end_block: self.requested,
            }))
        } else {
            self.requested = head;
            Some(Message::BlockRequest(self.cursor))
        }
    }

    pub fn notice(&mut self, previous: Checksum256, id: Checksum256) -> Result<Option<Message>> {
        let n = height(id);
        ensure!(
            height(previous).checked_add(1) == Some(n),
            "invalid block notice"
        );
        let cursor = height(self.cursor);
        if n <= cursor {
            return Ok(None);
        }
        if n > height(self.remote_head) {
            self.remote_head = id;
        }
        if self.requested > cursor {
            return Ok(None);
        }
        if height(previous) > cursor {
            // NACK asks for a branch beginning at the target, not everything
            // after my_head_id. A wider hole requires an explicit range.
            if height(previous) == cursor + 1 {
                self.requested = n;
                return Ok(Some(Message::NackRequest {
                    target_id: previous,
                    my_head_id: self.cursor,
                }));
            }
            self.requested = (n - 1)
                .min(cursor.saturating_add(100))
                .min(self.to.unwrap_or(u32::MAX));
            return Ok(Some(Message::Sync(SyncRequestMessage {
                start_block: cursor + 1,
                end_block: self.requested,
            })));
        }
        ensure!(previous == self.cursor, "notice on a different branch");
        Ok(self.request(false))
    }

    /// Returns false for a duplicate from overlapping branch/range deliveries.
    /// A gap or fork is not an instruction to rewind or replace an existing file.
    pub fn accept(&mut self, block: &SysioSignedBlock) -> Result<bool> {
        let n = block.header.block_num();
        let cursor = height(self.cursor);
        ensure!(n > 0, "wrapped block height");
        if n < cursor {
            return Ok(false);
        }
        let id = block.block_id()?;
        if n == cursor {
            ensure!(id == self.cursor, "conflicting block at current height");
            return Ok(false);
        }
        ensure!(
            block.header.previous == self.cursor,
            "discontinuous nodeop branch at #{n}"
        );
        for advertised in [self.remote_root, self.remote_head] {
            ensure!(
                height(advertised) != n || advertised == id,
                "block #{n} conflicts with advertised ID"
            );
        }
        if let Some((slot, claim)) = self.parent {
            ensure!(block.header.timestamp > slot, "non-increasing slot at #{n}");
            block.check_parent_claim(claim)?;
        }
        ensure!(
            block.compute_transaction_mroot()? == block.header.transaction_mroot,
            "transaction root mismatch at #{n}"
        );
        block.check_qc_points()?;
        if n > 1 {
            ensure!(!block.producer_signatures.is_empty(), "unsigned block #{n}");
            let mut keys = Vec::with_capacity(block.producer_signatures.len());
            for signature in &block.producer_signatures {
                let key = recover_transaction_key(&id, signature)?;
                ensure!(!keys.contains(&key), "duplicate producer signer at #{n}");
                keys.push(key);
            }
        }
        let claim = if n == 1 {
            QcClaim {
                block_num: 1,
                is_strong_qc: false,
            }
        } else {
            block.header.qc_claim
        };
        self.parent = Some((block.header.timestamp, claim));
        self.cursor = id;
        Ok(true)
    }
}
