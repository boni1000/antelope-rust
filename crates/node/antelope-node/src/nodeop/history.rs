//! Serving is explicit and limited to an operator-trusted prefix. Never make
//! downloaded blocks a source of history for other peers.
use antelope_primitives::{Checksum256, FcDecode, sysio::SysioSignedBlock};
use anyhow::{Context, Result, ensure};
use sha2::{Digest, Sha256};
use std::{
    fs::File,
    io::Read,
    path::{Path, PathBuf},
};

use super::follow::{Follow, height};
use super::message::Message;

pub(super) fn filename(dir: &Path, num: u32) -> PathBuf {
    dir.join(format!("{num:010}.bin"))
}

fn load(dir: &Path, n: u32, cap: usize) -> Result<Vec<u8>> {
    let path = filename(dir, n);
    let mut buf = Vec::new();
    File::open(&path)
        .with_context(|| format!("opening history block #{n}"))?
        .take(cap as u64)
        .read_to_end(&mut buf)?;
    ensure!(buf.len() < cap, "history block #{n} exceeds payload limit");
    Ok(buf)
}

pub(super) struct History {
    dir: PathBuf,
    pub first: u32,
    pub anchor: Checksum256,
    // The block ID does not commit to the signature vector or inline proof.
    digests: Vec<[u8; 32]>,
    pending: Option<(u32, u32)>,
}

pub(super) const CAPTURE_MARKER: &str = ".nodeop-unverified";

impl History {
    pub fn open(dir: PathBuf, first: u32, anchor: Checksum256, cap: usize) -> Result<Self> {
        ensure!(
            !dir.join(CAPTURE_MARKER).try_exists()?,
            "cannot serve a nodeop capture directory"
        );
        ensure!(
            (1..=height(anchor)).contains(&first),
            "invalid history start"
        );
        let mut digests = Vec::new();
        let mut check = None;
        for n in first..=height(anchor) {
            let bytes = load(&dir, n, cap)?;
            let b = SysioSignedBlock::from_fc_bytes_exact(&bytes, "history block")?;
            ensure!(b.header.block_num() == n, "wrong history height");
            let follow = check.get_or_insert(Follow::new(b.header.previous, None)?);
            ensure!(follow.accept(&b)?, "duplicate history block");
            digests.push(Sha256::digest(bytes).into());
        }
        ensure!(
            check.is_some_and(|c| c.cursor == anchor),
            "history does not end at the supplied anchor"
        );
        Ok(Self {
            dir,
            first,
            anchor,
            digests,
            pending: None,
        })
    }

    pub fn range(&mut self, start: u32, end: u32) -> Result<()> {
        if end == 0 {
            self.pending = None;
            return Ok(());
        }
        ensure!(
            start <= end && start >= self.first && end <= height(self.anchor),
            "requested range outside trusted history"
        );
        self.pending = Some(match self.pending {
            Some((next, through)) => (next, through.max(end)),
            None => (start, end),
        });
        Ok(())
    }

    pub fn active(&self) -> bool {
        self.pending.is_some()
    }

    pub fn next(&mut self, cap: usize) -> Result<Message> {
        let (n, end) = self.pending.context("no pending range")?;
        let bytes = load(&self.dir, n, cap)?;
        ensure!(
            <[u8; 32]>::from(Sha256::digest(&bytes)) == self.digests[(n - self.first) as usize],
            "history changed after admission"
        );
        self.pending = (n < end).then_some((n + 1, end));
        Ok(Message::Block(Box::new(
            SysioSignedBlock::from_fc_bytes_exact(&bytes, "history block")?,
        )))
    }
}
