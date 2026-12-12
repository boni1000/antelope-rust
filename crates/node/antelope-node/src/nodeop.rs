//! Wire/sysio v1 transport. Downloaded blocks are quarantined FC files, not
//! validated state, a replay log, or a source of votes or irreversible heads.
mod follow;
mod history;
mod message;
#[cfg(test)]
mod tests;
mod transport;

use crate::p2p::{GoAwayMessage, GoAwayReason};
use crate::p2p_admission::{InboundAdmission, InboundAdmissionConfig};
use antelope_crypto::{PrivateKey, parse_ecdsa_public_key_str};
use antelope_primitives::{ChainSpec, Checksum256, FcDecode, ProtocolProfile};
use anyhow::{Context, Result, bail, ensure};
use follow::{Follow, height};
use history::{History, filename};
use message::{Handshake, Message, Status};
use std::{
    fs,
    io::Write,
    net::SocketAddr,
    path::{Path, PathBuf},
};
use tokio::{
    net::{TcpListener, TcpStream},
    time::{Instant, timeout},
};
use transport::{IO_TIMEOUT, Identity, MAX_FRAME, pong, receive, send};
use zeroize::Zeroizing;

/// Collect a contiguous sequence from one peer. All heights are inclusive.
#[derive(Debug, clap::Args)]
pub struct SyncArgs {
    /// Must explicitly select wire_sysio_v1. Never auto-detect network bytes.
    #[arg(long, alias = "spec")]
    chain_spec: PathBuf,
    /// Connect to this nodeop P2P host:port, not an HTTP endpoint.
    #[arg(long, required_unless_present = "listen", conflicts_with = "listen")]
    peer: Option<String>,
    /// Accept one pinned connection. A failed handshake ends the command.
    #[arg(long, requires = "peer_key")]
    listen: Option<SocketAddr>,
    /// Operator-trusted irreversible parent ID (64 zeros to request genesis).
    #[arg(long)]
    from_id: Checksum256,
    /// Stop at this height; omit to continue streaming new blocks.
    #[arg(long)]
    to: Option<u32>,
    /// Unverified raw signed blocks. Existing files are never replaced.
    #[arg(long)]
    output_dir: PathBuf,
    /// Payload cap including the tag. The protocol ceiling is 16 MiB.
    #[arg(long, default_value_t = MAX_FRAME)]
    max_frame_bytes: usize,
    /// Require proof of this K1/R1 peer identity before starting sync.
    #[arg(long)]
    peer_key: Option<String>,
    /// Dedicated K1/R1 auth key. Dialing sends proof first, before the peer proves its pin.
    #[arg(long, requires = "peer_key")]
    auth_key_file: Option<PathBuf>,
    /// Optionally serve a separate, trusted FC history ending at --from-id.
    #[arg(long, requires = "serve_from")]
    serve_dir: Option<PathBuf>,
    /// First height in --serve-dir. Files are named as in --output-dir.
    #[arg(long, requires = "serve_dir")]
    serve_from: Option<u32>,
}

/// Select a single protocol before opening any network or state resources.
pub async fn sync(args: SyncArgs) -> Result<()> {
    let spec = ChainSpec::from_toml_file(&args.chain_spec)?;
    ensure!(
        spec.extensions.profile == ProtocolProfile::WireSysioV1,
        "blocks sync requires the wire_sysio_v1 profile"
    );
    let cap = args.max_frame_bytes.min(MAX_FRAME);
    ensure!(cap > 0, "max frame size must be positive");
    let follow = Follow::new(args.from_id, args.to)?;
    let mut node = Checksum256::ZERO;
    getrandom::fill(&mut node.0).map_err(|_| anyhow::anyhow!("node ID entropy unavailable"))?;
    let pinned = args
        .peer_key
        .as_deref()
        .map(parse_ecdsa_public_key_str)
        .transpose()?;
    let signer = if let Some(path) = &args.auth_key_file {
        let raw = Zeroizing::new(fs::read_to_string(path)?);
        let key = PrivateKey::parse_str(&raw)
            .map_err(|_| anyhow::anyhow!("invalid authentication key"))?;
        ensure!(
            key.public_key().key_type_tag() <= 1,
            "nodeop auth requires K1/R1"
        );
        Some(key)
    } else {
        None
    };
    let identity = Identity {
        chain: spec.network.chain_id,
        node,
        pinned,
        signer,
    };
    fs::create_dir_all(&args.output_dir)?;
    if let Some(dir) = &args.serve_dir {
        ensure!(
            dir.canonicalize()? != args.output_dir.canonicalize()?,
            "history and capture directories must be separate"
        );
    }
    let history = args
        .serve_dir
        .zip(args.serve_from)
        .map(|(dir, first)| History::open(dir, first, args.from_id, cap))
        .transpose()?;
    let (stream, _slot) = if let Some(bind) = args.listen {
        let listener = TcpListener::bind(bind).await?;
        eprintln!("nodeop listening on {}", listener.local_addr()?);
        let admission = InboundAdmission::new(InboundAdmissionConfig::default());
        let (socket, addr) = listener.accept().await?;
        let slot = admission
            .admit(addr.ip())
            .map_err(|_| anyhow::anyhow!("nodeop host refused"))?;
        (socket, Some(slot))
    } else {
        let addr = args.peer.context("missing nodeop peer")?;
        (
            timeout(IO_TIMEOUT, TcpStream::connect(addr))
                .await
                .context("nodeop connect timeout")??,
            None,
        )
    };
    // Mark the whole directory before publishing any untrusted history.
    fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(false)
        .open(args.output_dir.join(history::CAPTURE_MARKER))?;
    stream.set_nodelay(true)?;
    Session {
        role: if args.listen.is_some() {
            Role::Listener
        } else {
            Role::Dialer
        },
        identity,
        follow,
        history,
        cap,
        output: &args.output_dir,
    }
    .run(stream)
    .await
}

enum Role {
    Dialer,
    Listener,
}

struct Session<'a> {
    role: Role,
    identity: Identity,
    follow: Follow,
    history: Option<History>,
    cap: usize,
    output: &'a Path,
}

fn save(dir: &Path, n: u32, bytes: &[u8]) -> Result<()> {
    let mut file = tempfile::NamedTempFile::new_in(dir)?;
    file.write_all(bytes)?;
    file.as_file().sync_data()?;
    file.persist_noclobber(filename(dir, n))
        .with_context(|| format!("publishing unverified block #{n} without overwrite"))?;
    Ok(())
}

impl Session<'_> {
    fn handshake_request(&mut self, peer: &Handshake) -> Result<Option<Message>> {
        let answer = self.follow.status(&Status {
            lib_sync: true,
            fork_db_root_id: peer.fork_db_root_id,
            fork_db_head_id: peer.fork_db_head_id,
            earliest_available_block_num: 0,
        })?;
        if let Some(h) = &self.history
            && height(peer.fork_db_head_id) < height(h.anchor)
        {
            return Ok(Some(Message::Status(Status {
                lib_sync: true,
                fork_db_root_id: h.anchor,
                fork_db_head_id: h.anchor,
                earliest_available_block_num: h.first,
            })));
        }
        Ok(answer)
    }

    async fn run(mut self, mut stream: TcpStream) -> Result<()> {
        let (mut reader, mut writer) = stream.split();
        let cap = self.cap;
        send(&mut writer, self.identity.hello(self.follow.cursor), cap).await?;
        let mut remote: Option<Handshake> = None;
        let mut admitted = false;
        // A ping or a burst of unrelated transactions must not keep a stalled
        // handshake or range alive. Idle live sessions use frame deadlines.
        let mut progress = Instant::now();
        loop {
            let deadline = progress + IO_TIMEOUT;
            let was_waiting = !admitted || self.follow.requested > height(self.follow.cursor);
            let frame = receive(&mut reader, cap, admitted);
            tokio::pin!(frame);
            let bytes = loop {
                tokio::select! {
                    biased;
                    _ = tokio::time::sleep_until(deadline), if was_waiting => bail!("nodeop admission or block progress timeout"),
                    body = &mut frame => break body?,
                    _ = tokio::task::yield_now(), if self.history.as_ref().is_some_and(History::active) => {
                        let msg = self.history.as_mut().unwrap().next(cap)?;
                        send(&mut writer, msg, cap).await?;
                    }
                }
            };
            let msg = Message::from_fc_bytes_exact(&bytes, "nodeop message")?;
            let reply = match msg {
                Message::GoAway(m) => bail!("nodeop peer disconnected: {:?}", m.reason),
                Message::Time(t) => (t.org == 0 && t.xmt != 0).then(|| pong(t.xmt)),
                Message::Handshake(h) => {
                    if let Err(reason) = self.identity.check(&h, remote.as_ref()) {
                        send(&mut writer, goodbye(reason), cap).await?;
                        bail!("nodeop handshake rejected: {reason:?}");
                    }
                    if remote.is_none() {
                        // Only the operator-selected dialer initiates proof
                        // exchange so two pinned peers cannot wait on each other.
                        if matches!(self.role, Role::Dialer)
                            && let Some(proof) = self.identity.proof(h.node_id)?
                        {
                            send(&mut writer, proof, cap).await?;
                        }
                        admitted = self.identity.pinned.is_none();
                        if admitted {
                            progress = Instant::now();
                        }
                    }
                    let reply = if admitted {
                        self.handshake_request(&h)?
                    } else {
                        None
                    };
                    remote = Some(h);
                    reply
                }
                Message::PeerAuth { key, sig } => {
                    let peer = remote.as_ref().context("peer auth before handshake")?;
                    if self.identity.pinned.is_none() {
                        continue;
                    }
                    if admitted || !self.identity.authenticates(peer.node_id, &key, &sig) {
                        send(&mut writer, goodbye(GoAwayReason::Authentication), cap).await?;
                        bail!("invalid nodeop peer authentication");
                    }
                    // Never sign a node ID supplied by an unauthenticated caller.
                    if matches!(self.role, Role::Listener)
                        && let Some(proof) = self.identity.proof(peer.node_id)?
                    {
                        send(&mut writer, proof, cap).await?;
                    }
                    admitted = true;
                    progress = Instant::now();
                    self.handshake_request(peer)?
                }
                Message::Status(s) => self.follow.status(&s)?,
                Message::BlockNotice { previous, id } => self.follow.notice(previous, id)?,
                Message::Block(b) => {
                    let n = b.header.block_num();
                    if !self.follow.accept(&b)? {
                        continue;
                    }
                    save(self.output, n, &bytes[1..])?;
                    progress = Instant::now();
                    println!(
                        "{}",
                        serde_json::json!({"block_num":n, "id": self.follow.cursor, "verified":false})
                    );
                    if self.follow.to == Some(n) {
                        return Ok(());
                    }
                    self.follow.request(true)
                }
                Message::Sync(req) => {
                    if let Some(history) = &mut self.history {
                        history.range(req.start_block, req.end_block)?;
                    } else if req.end_block != 0 {
                        return Err(anyhow::anyhow!("no trusted history to serve"));
                    }
                    None
                }
                Message::BlockRequest(head) => {
                    if let Some(history) = &mut self.history {
                        let after = if head.is_zero() {
                            height(self.follow.remote_root)
                        } else {
                            height(head)
                        };
                        if after < height(history.anchor) {
                            history.range(after + 1, height(history.anchor))?;
                        }
                    }
                    None
                }
                Message::NackRequest { target_id, .. } => {
                    if let Some(history) = &mut self.history {
                        history.range(height(target_id), height(history.anchor))?;
                    }
                    None
                }
                // These frames have passed native structural checks. There is
                // no mempool, gossip relay or trusted vote accumulator here.
                Message::BlockNack(_)
                | Message::Vote(_)
                | Message::Transaction { .. }
                | Message::TransactionNotice(_)
                | Message::Gossip(_) => None,
            };
            if !was_waiting && self.follow.requested > height(self.follow.cursor) {
                progress = Instant::now();
            }
            if let Some(reply) = reply {
                send(&mut writer, reply, cap).await?;
            }
        }
    }
}

fn goodbye(reason: GoAwayReason) -> Message {
    Message::GoAway(GoAwayMessage {
        reason,
        node_id: Checksum256::ZERO,
    })
}
