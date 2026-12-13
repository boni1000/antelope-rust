//! Mutually authenticated BP extension on an existing Antelope TCP session.
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::net::IpAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use antelope_primitives::{Checksum256, FcDecode, FcEncode, Name};
use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize};
use tokio::sync::{mpsc, watch};

use super::auth::{AuthChallenge, AuthProof, AuthRole, AuthTranscript};
use super::envelope::{SignedBpPeeringKey, WireEncryptedBpEnvelope};
use crate::p2p::HandshakeMessage;
use crate::p2p_admission::HostKey;

/// Maximum complete BP network payload including its two variant tags.
pub const MAX_BP_FRAME_BYTES: usize = 16 * 1024;

#[derive(Debug, Clone, Copy, Default, Eq, PartialEq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Mode {
    #[default]
    Off,
    Prefer,
    Required,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PrivatePacket {
    Key(SignedBpPeeringKey),
    Envelope(WireEncryptedBpEnvelope),
}

/// Verified senders are bounded per session. Service implementations must use try_send and
/// never perform disk or network I/O inside the receive/authority callbacks.
pub(crate) trait BpTransport: Send + Sync {
    fn outbound_policy(&self, configured_endpoint: &str) -> (Mode, Option<Name>);
    fn timeout(&self) -> Duration;
    fn blocks_only(&self) -> bool;
    fn prove(
        &self,
        transcript: &AuthTranscript,
        now_ms: u64,
        allow_stale: bool,
    ) -> Result<AuthProof>;
    fn verify(
        &self,
        transcript: &AuthTranscript,
        proof: &AuthProof,
        now_ms: u64,
        allow_stale: bool,
    ) -> Result<()>;
    fn verified(
        &self,
        id: u64,
        proof: &AuthProof,
        out: mpsc::Sender<Arc<PrivatePacket>>,
        outbound_endpoint: Option<&str>,
        allow_stale: bool,
    ) -> Result<watch::Receiver<bool>>;
    fn current(&self, id: u64) -> bool;
    fn private_current(&self, id: u64) -> bool;
    /// Permits retention of the existing socket only, during the canonical fork switch.
    fn temporarily_suspended(&self, _id: u64) -> bool {
        false
    }
    fn permit_packet(&self, id: u64, _packet: &PrivatePacket) -> bool {
        self.private_current(id)
    }
    fn received(&self, id: u64, packet: PrivatePacket);
    fn set_healthy(&self, id: u64, healthy: bool);
    fn disconnected(&self, id: u64);
}

fn retained_session(service: &dyn BpTransport, id: u64) -> bool {
    // The writer can finish the fork between the current-authority and hold reads.
    service.current(id) || service.temporarily_suspended(id) || service.current(id)
}
pub(crate) fn supports(hs: &HandshakeMessage) -> bool {
    !hs.p2p_address.contains(":blk")
        && !hs.p2p_address.contains(":trx")
        && hs.agent.split_ascii_whitespace().any(|group| {
            group
                .strip_prefix("(+")
                .and_then(|s| s.strip_suffix(')'))
                .is_some_and(|tokens| {
                    tokens
                        .split(',')
                        .any(|s| matches!(s, "bpauth2" | "+bpauth2"))
                })
        })
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis()
        .try_into()
        .unwrap_or(u64::MAX)
}

fn payload(tag: u8, body: &impl FcEncode) -> Result<Vec<u8>> {
    let body = body.to_fc_bytes()?;
    let len = 2 + body.len();
    ensure!(len <= MAX_BP_FRAME_BYTES, "BP frame exceeds ceiling");
    let mut frame = Vec::with_capacity(4 + len);
    frame.extend_from_slice(&(len as u32).to_le_bytes());
    frame.extend_from_slice(&[16, tag]);
    frame.extend_from_slice(&body);
    Ok(frame)
}

/// Marks a malformed authentication frame, which only a misbehaving peer sends.
#[derive(Debug)]
pub(crate) struct AuthMisbehavior;

impl std::fmt::Display for AuthMisbehavior {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("malformed BP authentication frame")
    }
}

/// Whether a failed [`BpLink::authenticate`] should count against the peer's host: a
/// malformed or oversized frame, a certificate no honest issuer produces, or a proof whose
/// live signature is not over this session.
///
/// Everything else is left out on purpose, because it can happen to an honest peer or
/// reflects this node's own state: a timeout, a peer without the capability, a clock outside
/// the allowed skew, a certificate that expired or was revoked, an issuer no longer in the
/// active schedule, and a local authority that is suspended or changing.
pub(crate) fn is_auth_misbehavior(err: &anyhow::Error) -> bool {
    err.downcast_ref::<AuthMisbehavior>().is_some()
        || super::auth::is_forged_or_malformed(err)
        || matches!(
            err.downcast_ref::<crate::p2p::P2pError>(),
            Some(crate::p2p::P2pError::FrameTooLarge { .. })
        )
}

fn decode<T: FcEncode + FcDecode>(bytes: &[u8], tag: u8) -> Result<T> {
    ensure!(
        bytes.len() <= MAX_BP_FRAME_BYTES && bytes.starts_with(&[16, tag]),
        "unexpected BP frame"
    );
    let parsed = T::from_fc_bytes(&bytes[2..])?;
    ensure!(
        parsed.to_fc_bytes()? == bytes[2..],
        "non-canonical BP frame"
    );
    Ok(parsed)
}

pub(crate) async fn wait_for_deadline(deadline: Option<tokio::time::Instant>) {
    match deadline {
        Some(deadline) => tokio::time::sleep_until(deadline).await,
        None => std::future::pending().await,
    }
}

pub(crate) trait PreludeIo {
    async fn read(&mut self, timeout: Duration) -> Result<Vec<u8>>;
    async fn write(&mut self, frame: Vec<u8>, timeout: Duration) -> Result<()>;
}

impl PreludeIo for (&mut crate::p2p::P2pReadHalf, &mut crate::p2p::P2pWriteHalf) {
    async fn read(&mut self, timeout: Duration) -> Result<Vec<u8>> {
        Ok(self.0.recv_frame_payload(timeout).await?)
    }
    async fn write(&mut self, frame: Vec<u8>, timeout: Duration) -> Result<()> {
        Ok(self.1.send_raw_frame(&frame, timeout).await?)
    }
}

pub(crate) struct Link {
    service: Option<Arc<dyn BpTransport>>,
    published_id: Arc<AtomicU64>,
    ready: watch::Sender<bool>,
    outbound: mpsc::Sender<Arc<PrivatePacket>>,
    authorization: Option<watch::Receiver<bool>>,
    peer_node_id: Option<Checksum256>,
    producer: Option<Name>,
    tokens: u32,
    refill: Instant,
}

pub(crate) struct Output {
    service: Option<Arc<dyn BpTransport>>,
    id: Arc<AtomicU64>,
    queue: mpsc::Receiver<Arc<PrivatePacket>>,
    pace: SendPace,
    ready: watch::Receiver<bool>,
}

// A timed-out handshake can leave a blocking operation running. The permit lives
// in the worker so cancellation cannot release capacity until the operation exits.
async fn blocking_auth<T: Send + 'static>(
    job: impl FnOnce() -> Result<T> + Send + 'static,
) -> Result<T> {
    static JOBS: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(32);
    let permit = JOBS.try_acquire().context("BP authentication is busy")?;
    tokio::task::spawn_blocking(move || {
        let _permit = permit;
        job()
    })
    .await?
}

/// Signs this node's proof for the session and writes it.
async fn send_proof<I: PreludeIo>(
    io: &mut I,
    service: &Arc<dyn BpTransport>,
    transcript: AuthTranscript,
    allow_stale: bool,
    timeout: Duration,
    unsafe_fallback: &mut bool,
) -> Result<()> {
    let signer = Arc::clone(service);
    let proof = blocking_auth(move || signer.prove(&transcript, now_ms(), allow_stale)).await?;
    // A proof written in part cannot be followed by an ordinary session.
    *unsafe_fallback = true;
    io.write(payload(1, &proof)?, timeout).await?;
    *unsafe_fallback = false;
    Ok(())
}

// If the async caller timed out before taking ownership, undo the registration.
// Tokio drops an unclaimed spawn_blocking result after the worker finishes.
struct AdmissionTicket {
    id: u64,
    service: Arc<dyn BpTransport>,
    authorization: Option<watch::Receiver<bool>>,
}
impl Drop for AdmissionTicket {
    fn drop(&mut self) {
        if self.authorization.is_some() {
            self.service.disconnected(self.id);
        }
    }
}

impl Link {
    pub(crate) fn new(service: Option<Arc<dyn BpTransport>>) -> (Self, Output) {
        // 16 maximum-size frames fit within the 256 KiB private extension queue.
        let (outbound, queue) = mpsc::channel(16);
        let published_id = Arc::new(AtomicU64::new(0));
        let (ready, ready_rx) = watch::channel(false);
        let out = Output {
            ready: ready_rx,
            pace: SendPace::new(Instant::now()),
            service: service.clone(),
            id: published_id.clone(),
            queue,
        };
        (
            Self {
                ready,
                service,
                published_id,
                outbound,
                authorization: None,
                peer_node_id: None,
                producer: None,
                tokens: 64,
                refill: Instant::now(),
            },
            out,
        )
    }

    /// Runs before attaching normal block/vote/transaction queues. An ordinary frame received
    /// during optional negotiation is returned to the normal reader unchanged.
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn authenticate<I: PreludeIo>(
        &mut self,
        io: &mut I,
        mode: Mode,
        role: AuthRole,
        chain: Checksum256,
        local: Checksum256,
        peer: &HandshakeMessage,
        id: u64,
        expected: Option<Name>,
        endpoint: Option<&str>,
    ) -> Result<Option<Vec<u8>>> {
        if mode == Mode::Off || !supports(peer) {
            ensure!(
                mode != Mode::Required,
                "peer does not support required BP authentication"
            );
            return Ok(None);
        }
        let service = self
            .service
            .clone()
            .context("missing BP authentication service")?;
        let timeout = service.timeout();
        let allow_stale = mode == Mode::Required && expected.is_none();
        let mut ordinary = None;
        let mut unsafe_fallback = false;
        let exchange = async {
            let ours = AuthChallenge::fresh(now_ms())?;
            unsafe_fallback = true;
            io.write(payload(0, &ours)?, timeout).await?;
            unsafe_fallback = false;
            let raw = io
                .read(timeout + Duration::from_secs(1))
                .await
                .inspect_err(|_| unsafe_fallback = true)?;
            if raw.first() != Some(&16) {
                ordinary = Some(raw);
                bail!("expected BP challenge");
            }
            let theirs: AuthChallenge = decode(&raw, 0).context(AuthMisbehavior)?;
            theirs.validate(now_ms())?;
            let sending = AuthTranscript {
                signer_role: role,
                chain_id: chain,
                signer_node_id: local,
                verifier_node_id: peer.node_id,
                verifier_challenge_nonce: theirs.challenge_nonce,
                signer_challenge_nonce: ours.challenge_nonce,
            };
            // The dialer proves first, and a listener proves only to a dialer whose proof it
            // has verified. A proof names its producer and carries its certificate; a party
            // that merely completes a handshake and sends a challenge has no claim to
            // either, and an answer to it would tell anyone scanning for listeners which
            // producer each one belongs to. The dialer never waits for the listener's proof
            // before sending its own, so a peer that still proves in the old order (both
            // sides before reading) completes the exchange with this one in either role.
            if role == AuthRole::Dialer {
                send_proof(
                    io,
                    &service,
                    sending.clone(),
                    allow_stale,
                    timeout,
                    &mut unsafe_fallback,
                )
                .await?;
            }
            let raw = io
                .read(timeout + Duration::from_secs(1))
                .await
                .inspect_err(|_| unsafe_fallback = true)?;
            if raw.first() != Some(&16) {
                ordinary = Some(raw);
                bail!("expected BP proof");
            }
            let received: AuthProof = decode(&raw, 1).context(AuthMisbehavior)?;
            let receiving = AuthTranscript {
                signer_role: role.opposite(),
                chain_id: chain,
                signer_node_id: peer.node_id,
                verifier_node_id: local,
                verifier_challenge_nonce: ours.challenge_nonce,
                signer_challenge_nonce: theirs.challenge_nonce,
            };
            ensure!(
                expected.is_none_or(|p| p == received.producer),
                "BP producer does not match expected peer"
            );
            let verifier = Arc::clone(&service);
            let received = blocking_auth(move || {
                verifier.verify(&receiving, &received, now_ms(), allow_stale)?;
                Ok(received)
            })
            .await?;
            if role == AuthRole::Listener {
                // The dialer's proof holds, and nothing is registered for this session yet.
                // If this node cannot prove right now, a `prefer` session falls back to an
                // ordinary one with nothing to undo, as it did when the listener proved
                // first.
                send_proof(
                    io,
                    &service,
                    sending,
                    allow_stale,
                    timeout,
                    &mut unsafe_fallback,
                )
                .await?;
            }
            // Both proofs are on the wire and the peer's holds, so the peer may already count
            // this session as authenticated and send private frames. If registering it fails
            // from here on, the session ends; continued as an ordinary one it would read
            // those frames as misbehaviour by a peer that did nothing wrong.
            unsafe_fallback = true;
            let verifier = Arc::clone(&service);
            let outbound = self.outbound.clone();
            let endpoint = endpoint.map(str::to_owned);
            let producer = received.producer;
            let mut ticket = blocking_auth(move || {
                let authorization =
                    verifier.verified(id, &received, outbound, endpoint.as_deref(), allow_stale)?;
                Ok(AdmissionTicket {
                    id,
                    service: verifier,
                    authorization: Some(authorization),
                })
            })
            .await?;
            self.published_id.store(id, Ordering::Release);
            self.authorization = ticket.authorization.take();
            self.peer_node_id = Some(peer.node_id);
            self.producer = Some(producer);
            ensure!(
                self.current() && (allow_stale || service.private_current(id)),
                "BP authorization is no longer current"
            );
            self.ready.send_replace(true);
            Ok::<_, anyhow::Error>(())
        };
        match tokio::time::timeout(timeout, exchange).await {
            Ok(Ok(())) => Ok(None),
            // A forged or malformed credential is a verdict on the peer in every mode.
            // `prefer` falls back to an ordinary session for a peer that did not
            // authenticate, not for one that tried with a credential that cannot be genuine.
            Ok(Err(err)) if is_auth_misbehavior(&err) => Err(err),
            _ if mode == Mode::Prefer && self.peer_node_id.is_none() && !unsafe_fallback => {
                // A stalled partial frame is owned by the cancel-safe reader. Resume it on the
                // normal session; the private packet gate remains closed.
                Ok(ordinary)
            }
            Ok(Err(err)) => Err(err),
            Err(_) => bail!("BP authentication deadline expired"),
        }
    }

    fn authorized_session(&self) -> Option<(&dyn BpTransport, u64)> {
        let id = self.published_id.load(Ordering::Acquire);
        let rx = self.authorization.as_ref()?;
        (id != 0 && rx.has_changed().is_ok() && *rx.borrow())
            .then_some((self.service.as_deref()?, id))
    }

    fn current(&self) -> bool {
        self.authorized_session()
            .is_some_and(|(s, id)| s.current(id))
    }
    pub(crate) fn suppress_during_sync(&self, tag: Option<u32>) -> bool {
        self.peer_node_id.is_some()
            && needs_fresh_authority(tag)
            && !self
                .authorized_session()
                .is_some_and(|(s, id)| s.private_current(id))
    }

    pub(crate) fn producer(&self) -> Option<Name> {
        self.producer
    }
    pub(crate) fn blocks_only(&self) -> bool {
        self.peer_node_id.is_some() && self.service.as_ref().is_some_and(|s| s.blocks_only())
    }
    pub(crate) fn rehandshake(&self, peer: &HandshakeMessage) -> bool {
        self.peer_node_id.is_none_or(|node| {
            node == peer.node_id
                && supports(peer)
                && self
                    .authorized_session()
                    .is_some_and(|(s, id)| retained_session(s, id))
        })
    }
    pub(crate) fn set_healthy(&self, healthy: bool) {
        if let Some((s, id)) = self.authorized_session() {
            s.set_healthy(id, healthy);
        }
    }
    pub(crate) async fn revoked(&mut self) {
        let Some(rx) = &mut self.authorization else {
            return std::future::pending().await;
        };
        loop {
            if !*rx.borrow_and_update() || rx.changed().await.is_err() {
                return;
            }
        }
    }
    pub(crate) fn receive(&mut self, raw: &[u8]) -> Result<()> {
        ensure!(
            raw.len() > 2
                && raw.len() <= MAX_BP_FRAME_BYTES
                && raw[0] == 16
                && matches!(raw[1], 2 | 3),
            "invalid private data frame"
        );
        let (service, id) = self
            .authorized_session()
            .context("private frame on unauthenticated BP session")?;
        if !service.private_current(id) {
            // A stably authenticated block-sync link may cross a bounded fork transition
            // or a stale canonical head. Discard in-flight private data before FC decoding.
            ensure!(
                retained_session(service, id),
                "BP session is no longer authorized"
            );
            return Ok(());
        }
        let refill = self.refill.elapsed().as_secs() / 5;
        if refill > 0 {
            self.tokens = self.tokens.saturating_add(refill.min(64) as u32).min(64);
            self.refill += Duration::from_secs(5 * refill);
        }
        if self.tokens == 0 {
            return Ok(());
        }
        self.tokens -= 1;
        let packet = match raw.get(1) {
            Some(2) => PrivatePacket::Key(decode(raw, 2)?),
            Some(3) => PrivatePacket::Envelope(decode(raw, 3)?),
            _ => bail!("unexpected BP submessage"),
        };
        if let Some(s) = &self.service {
            s.received(self.published_id.load(Ordering::Acquire), packet);
        }
        Ok(())
    }
}

impl Drop for Link {
    fn drop(&mut self) {
        let id = self.published_id.swap(0, Ordering::AcqRel);
        if id != 0
            && let Some(s) = &self.service
        {
            s.disconnected(id);
        }
    }
}

/// Keep a small margin below the receiver's 64-packet burst, then match its refill
/// rate. A full roster fits in the first burst; continuous refreshes cannot exhaust it.
struct SendPace {
    credits: u32,
    refill: Instant,
}
impl SendPace {
    const BURST: u32 = 60;
    fn new(now: Instant) -> Self {
        Self {
            credits: Self::BURST,
            refill: now,
        }
    }
    fn delay(&mut self, now: Instant) -> Duration {
        let periods = now.duration_since(self.refill).as_secs() / 5;
        if periods > 0 {
            self.credits = self
                .credits
                .saturating_add(periods.min(u64::from(Self::BURST)) as u32)
                .min(Self::BURST);
            self.refill += Duration::from_secs(5 * periods);
        }
        if self.credits == 0 {
            (self.refill + Duration::from_secs(5)).saturating_duration_since(now)
        } else {
            Duration::ZERO
        }
    }
}
// Packed transactions, votes, peer gossip, transaction notices, PQ votes and topology
// reports are outside the block-sync protocol. The private extension has its own gate.
fn needs_fresh_authority(tag: Option<u32>) -> bool {
    matches!(tag, Some(8 | 9 | 12..=15))
}

impl Output {
    pub(crate) fn allows_ordinary_frame(&self, frame: &[u8]) -> bool {
        if !*self.ready.borrow() {
            return true;
        }
        let tag = frame
            .get(4..)
            .and_then(crate::p2p::NetMessage::peek_payload_tag)
            .map(|(tag, _)| tag);
        !needs_fresh_authority(tag)
            || self
                .service
                .as_deref()
                .is_some_and(|s| s.private_current(self.id.load(Ordering::Acquire)))
    }
    pub(crate) async fn next_frame(&mut self) -> Vec<u8> {
        if !*self.ready.borrow() && self.ready.wait_for(|ready| *ready).await.is_err() {
            return std::future::pending().await;
        }
        loop {
            // Wait before taking the packet. The priority writer may cancel this future
            // whenever a block or vote becomes ready.
            let delay = self.pace.delay(Instant::now());
            if !delay.is_zero() {
                tokio::time::sleep(delay).await;
                continue;
            }
            let Some(packet) = self.queue.recv().await else {
                break;
            };
            let id = self.id.load(Ordering::Acquire);
            if id == 0
                || !self
                    .service
                    .as_ref()
                    .is_some_and(|s| s.permit_packet(id, &packet))
            {
                continue;
            }
            let frame = match packet.as_ref() {
                PrivatePacket::Key(k) => payload(2, k),
                PrivatePacket::Envelope(e) => payload(3, e),
            };
            if let Ok(frame) = frame {
                self.pace.credits -= 1;
                return frame;
            }
        }
        std::future::pending().await
    }
}

/// Private handshakes that may be pending at once on one listener.
const MAX_PENDING: usize = 32;
/// Pending slots that only a host which authenticated before may take.
///
/// A pending handshake costs its sender nothing and may sit until the authentication
/// deadline, so hosts nobody has verified can keep every slot they are allowed occupied for
/// as long as they like. Without a reserved share that is the whole listener, and the
/// producers this node already peers with could not open a new session while it lasted.
const RESERVED_FOR_KNOWN: usize = 8;
/// Pending handshakes one host may hold at once.
const MAX_PENDING_PER_HOST: usize = 4;
/// Handshakes a host may start in a burst; one is given back every `HOST_REFILL_MS`.
const HOST_BURST: u8 = 6;
const HOST_REFILL_MS: u64 = 500;
/// How long an idle bucket is kept: the time in which a spent one is full again, so that
/// dropping it gives its host nothing.
const IDLE_RETENTION: Duration = Duration::from_millis(HOST_BURST as u64 * HOST_REFILL_MS);
/// Hosts with a budget entry on one listener.
const MAX_TRACKED_HOSTS: usize = 4096;
/// Hosts remembered as having authenticated; the least recently authenticated is forgotten
/// first.
const MAX_KNOWN_HOSTS: usize = 1024;

/// Hosts that completed BP authentication with this node since it started, on any of its
/// listeners or on a connection it dialed. One record for the node.
///
/// A host is an IPv4 address or an IPv6 `/64`, the unit every other inbound limit is keyed
/// on.
///
/// Being remembered is a priority for pending slots and nothing else: every session still
/// has to authenticate. The record belongs to the address, not to the credential, and it
/// does not expire. It outlives the producer's place in the schedule and the certificate
/// that earned it, and whoever holds the address later inherits it, until
/// [`MAX_KNOWN_HOSTS`] more recent hosts push it out or the node restarts. An expiry would
/// have to be refreshed by live sessions to be of use, because the peers the reserved slots
/// are for are the ones that stay connected for days and then need to reconnect.
#[derive(Default)]
pub(crate) struct KnownHosts(Mutex<KnownState>);
#[derive(Default)]
struct KnownState {
    /// Each host with the order in which it last authenticated.
    hosts: HashMap<HostKey, u64>,
    by_order: BTreeMap<u64, HostKey>,
    seq: u64,
}
impl KnownHosts {
    fn state(&self) -> std::sync::MutexGuard<'_, KnownState> {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Records that a session with this host completed BP authentication, as listener or as
    /// dialer.
    pub(crate) fn mark_authenticated(&self, ip: IpAddr) {
        let host = HostKey::new(ip);
        let mut guard = self.state();
        let state = &mut *guard;
        state.seq += 1;
        let seq = state.seq;
        if let Some(previous) = state.hosts.insert(host, seq) {
            state.by_order.remove(&previous);
        }
        state.by_order.insert(seq, host);
        while state.hosts.len() > MAX_KNOWN_HOSTS {
            let Some((_, oldest)) = state.by_order.pop_first() else {
                break;
            };
            state.hosts.remove(&oldest);
        }
    }

    #[cfg(test)]
    pub(crate) fn is_known(&self, ip: IpAddr) -> bool {
        self.state().hosts.contains_key(&HostKey::new(ip))
    }
}

/// One listener's admission for private handshakes that have not authenticated yet.
///
/// Slots, credits and the host table belong to the listener: what happens on a public
/// listener must not use up a dedicated one's. Only the record of hosts that authenticated
/// ([`KnownHosts`]) is shared. Those hosts alone may use the last [`RESERVED_FOR_KNOWN`]
/// pending slots, and they are never refused for want of room in the host table. The
/// per-host limits apply to them like to anybody else.
#[derive(Default)]
pub(crate) struct PreauthBudget {
    known: Arc<KnownHosts>,
    state: Mutex<AdmissionState>,
}
#[derive(Default)]
struct AdmissionState {
    active: usize,
    /// The part of `active` held by hosts that had not authenticated when they were admitted.
    active_unverified: usize,
    hosts: HashMap<HostKey, HostBudget>,
    // Only idle hosts appear here, ordered by the time their last permit was dropped.
    idle: BTreeSet<(Instant, HostKey)>,
}
struct HostBudget {
    active: usize,
    credits: u8,
    refill: Instant,
    idle_since: Option<Instant>,
}
pub(crate) struct Permit {
    budget: Arc<PreauthBudget>,
    host: HostKey,
    /// Whether this permit counts against the share open to hosts that never authenticated.
    unverified: bool,
    released: bool,
}
impl PreauthBudget {
    pub(crate) fn new(known: Arc<KnownHosts>) -> Self {
        Self {
            known,
            state: Mutex::default(),
        }
    }

    fn state(&self) -> std::sync::MutexGuard<'_, AdmissionState> {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    pub(crate) fn admit(self: &Arc<Self>, ip: IpAddr) -> Option<Permit> {
        self.admit_with(ip, None)
    }

    /// Admits at a given time, so a test does not depend on the wall clock.
    #[cfg(test)]
    fn admit_at(self: &Arc<Self>, ip: IpAddr, now: Instant) -> Option<Permit> {
        self.admit_with(ip, Some(now))
    }

    fn admit_with(self: &Arc<Self>, ip: IpAddr, at: Option<Instant>) -> Option<Permit> {
        let host = HostKey::new(ip);
        // Lock order: the known hosts, then this budget. A permit takes only the second.
        let known_hosts = self.known.state();
        let known = known_hosts.hosts.contains_key(&host);
        let mut guard = self.state();
        // The clock is read with the lock held, here and when a permit is released, so that
        // the times stored for a host are in the order the changes took effect. Read before
        // it, a release that waited for the lock would mark its host idle since a time
        // older than that host's latest activity.
        let now = at.unwrap_or_else(Instant::now);
        let state = &mut *guard;
        if state.active >= MAX_PENDING
            || (!known && state.active_unverified >= MAX_PENDING - RESERVED_FOR_KNOWN)
        {
            return None;
        }
        if state.hosts.len() >= MAX_TRACKED_HOSTS && !state.hosts.contains_key(&host) {
            let victim = if known {
                // A host that authenticated before is not refused for want of room: filling
                // the table with addresses must not be a way to shut it out. It takes the
                // place of the oldest idle host that never authenticated, whatever its age.
                // That host gets a fresh bucket if it returns, which the share open to
                // unverified hosts still bounds. A known host's bucket is never given up
                // this way, or a spent one would come back full. There are at most
                // `MAX_KNOWN_HOSTS` of those and `MAX_PENDING` busy entries, so a full table
                // always has such a victim.
                state
                    .idle
                    .iter()
                    .find(|(_, idle)| !known_hosts.hosts.contains_key(idle))
                    .copied()
            } else {
                state
                    .idle
                    .first()
                    .copied()
                    .filter(|(since, _)| now.duration_since(*since) >= IDLE_RETENTION)
            };
            let victim = victim?;
            state.idle.remove(&victim);
            state.hosts.remove(&victim.1);
        }
        drop(known_hosts);
        let entry = state.hosts.entry(host).or_insert(HostBudget {
            active: 0,
            credits: HOST_BURST,
            refill: now,
            idle_since: None,
        });
        let refill = now.duration_since(entry.refill).as_millis() / u128::from(HOST_REFILL_MS);
        if refill > 0 {
            entry.credits = entry
                .credits
                .saturating_add(refill.min(u128::from(HOST_BURST)) as u8)
                .min(HOST_BURST);
            entry.refill += Duration::from_millis(HOST_REFILL_MS * refill as u64);
        }
        if entry.active >= MAX_PENDING_PER_HOST || entry.credits == 0 {
            return None;
        }
        entry.active += 1;
        entry.credits -= 1;
        if let Some(since) = entry.idle_since.take() {
            state.idle.remove(&(since, host));
        }
        state.active += 1;
        if !known {
            state.active_unverified += 1;
        }
        Some(Permit {
            budget: self.clone(),
            host,
            unverified: !known,
            released: false,
        })
    }

    /// Records that a session on this listener completed BP authentication.
    pub(crate) fn mark_authenticated(&self, ip: IpAddr) {
        self.known.mark_authenticated(ip);
    }
}
impl Permit {
    fn release(&mut self, at: Option<Instant>) {
        if std::mem::replace(&mut self.released, true) {
            return;
        }
        let mut guard = self.budget.state();
        let now = at.unwrap_or_else(Instant::now);
        let state = &mut *guard;
        state.active -= 1;
        if self.unverified {
            state.active_unverified -= 1;
        }
        if let Some(entry) = state.hosts.get_mut(&self.host) {
            entry.active -= 1;
            if entry.active == 0 {
                entry.idle_since = Some(now);
                state.idle.insert((now, self.host));
            }
        }
    }

    /// Releases the permit at a given time, so a test does not depend on the wall clock.
    #[cfg(test)]
    fn drop_at(mut self, now: Instant) {
        self.release(Some(now));
    }
}
impl Drop for Permit {
    fn drop(&mut self) {
        self.release(None);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bp_peering::auth::{SentryIdentity, SentryPeeringCert};
    use crate::bp_peering::envelope::RecipientKey;
    use crate::p2p::{GoAwayReason, NetMessage, P2pClient};
    use crate::p2p_server::{InMemoryBlockProvider, P2pServer, P2pServerConfig, PeerRegistry};
    use antelope_crypto::PrivateKey;
    use antelope_primitives::{
        BlockSigningAuthority, BlockSigningAuthorityV0, KeyWeight, ProducerAuthority,
        ProducerAuthoritySchedule,
    };

    const CHAIN: Checksum256 = Checksum256([2; 32]);
    const T: Duration = Duration::from_secs(2);
    struct Fixture {
        identity: SentryIdentity,
        schedule: ProducerAuthoritySchedule,
        enabled: watch::Sender<bool>,
        received: Mutex<Vec<PrivatePacket>>,
        registered: AtomicU64,
        /// Sessions ever admitted. Unlike `registered`, a disconnect does not clear it.
        admitted: AtomicU64,
        held: std::sync::atomic::AtomicBool,
        stale: std::sync::atomic::AtomicBool,
        allow_stale: std::sync::atomic::AtomicBool,
        /// Makes signing fail while verification still works.
        cannot_prove: std::sync::atomic::AtomicBool,
        /// Makes registering a verified session fail.
        cannot_register: std::sync::atomic::AtomicBool,
    }

    impl Fixture {
        fn admits(&self, allow_stale: bool) -> bool {
            !self.held.load(Ordering::Acquire)
                && (allow_stale || !self.stale.load(Ordering::Acquire))
        }
        fn new(name: u8) -> Arc<Self> {
            let issuer = PrivateKey::from_k1_bytes([9; 32]).unwrap();
            let key = PrivateKey::from_r1_bytes([name; 32]).unwrap();
            let producer = Name(name.into());
            let now = now_ms();
            let mut cert = SentryPeeringCert {
                version: 1,
                chain_id_prefix: [2; 8],
                producer,
                sentry_peering_pubkey: key.public_key(),
                not_before_ms: now - 1000,
                not_after_ms: now + 60000,
                cert_seq: 1,
                revoked_before_seq: 0,
                issuer_kind: 0,
                signatures: vec![],
            };
            cert.signatures
                .push(issuer.sign_digest(&cert.digest(&CHAIN).unwrap()).unwrap());
            let dir = tempfile::tempdir().unwrap();
            let (cp, kp) = (dir.path().join("cert"), dir.path().join("key"));
            std::fs::write(&cp, cert.to_fc_bytes().unwrap()).unwrap();
            std::fs::write(&kp, key.to_pvt_string()).unwrap();
            let schedule = ProducerAuthoritySchedule {
                version: 1,
                producers: [1, 2]
                    .map(|name| ProducerAuthority {
                        producer_name: Name(name),
                        authority: BlockSigningAuthority::V0(BlockSigningAuthorityV0 {
                            threshold: 1,
                            keys: vec![KeyWeight {
                                key: issuer.public_key(),
                                weight: 1,
                            }],
                        }),
                    })
                    .to_vec(),
            };
            Arc::new(Self {
                identity: SentryIdentity::load(&cp, &kp).unwrap(),
                schedule,
                enabled: watch::channel(true).0,
                received: Mutex::new(Vec::new()),
                registered: AtomicU64::new(0),
                admitted: AtomicU64::new(0),
                held: false.into(),
                stale: false.into(),
                allow_stale: false.into(),
                cannot_prove: false.into(),
                cannot_register: false.into(),
            })
        }
        fn key_packet(&self) -> SignedBpPeeringKey {
            let now = now_ms();
            SignedBpPeeringKey::sign(
                &CHAIN,
                1,
                RecipientKey {
                    producer: self.identity.cert().producer,
                    key_epoch: 4,
                    peering_x25519_pk: [9; 32],
                },
                now,
                now + 30_000,
                |d| self.identity.sign(d),
            )
            .unwrap()
        }
    }
    impl BpTransport for Fixture {
        fn outbound_policy(&self, _: &str) -> (Mode, Option<Name>) {
            (Mode::Required, None)
        }
        fn timeout(&self) -> Duration {
            T
        }
        fn blocks_only(&self) -> bool {
            true
        }
        fn prove(&self, t: &AuthTranscript, now: u64, allow_stale: bool) -> Result<AuthProof> {
            ensure!(self.admits(allow_stale), "authority suspended");
            ensure!(!self.cannot_prove.load(Ordering::Acquire), "cannot sign");
            self.identity.prove(t, 4, [9; 32], now)
        }
        fn verify(
            &self,
            t: &AuthTranscript,
            proof: &AuthProof,
            now: u64,
            allow_stale: bool,
        ) -> Result<()> {
            ensure!(self.admits(allow_stale), "authority suspended");
            proof.verify(t, &self.schedule, now, 0)
        }
        fn verified(
            &self,
            id: u64,
            _: &AuthProof,
            tx: mpsc::Sender<Arc<PrivatePacket>>,
            _: Option<&str>,
            allow_stale: bool,
        ) -> Result<watch::Receiver<bool>> {
            ensure!(self.admits(allow_stale), "authority suspended");
            ensure!(
                !self.cannot_register.load(Ordering::Acquire),
                "no room for another session"
            );
            self.registered.store(id, Ordering::Release);
            self.admitted.fetch_add(1, Ordering::AcqRel);
            self.allow_stale.store(allow_stale, Ordering::Release);
            tx.try_send(Arc::new(PrivatePacket::Key(self.key_packet())))?;
            Ok(self.enabled.subscribe())
        }
        fn current(&self, id: u64) -> bool {
            self.registered.load(Ordering::Acquire) == id
                && *self.enabled.borrow()
                && self.admits(self.allow_stale.load(Ordering::Acquire))
        }
        fn private_current(&self, id: u64) -> bool {
            self.current(id) && !self.stale.load(Ordering::Acquire)
        }
        fn temporarily_suspended(&self, id: u64) -> bool {
            self.held.load(Ordering::Acquire)
                && self.registered.load(Ordering::Acquire) == id
                && *self.enabled.borrow()
        }
        fn received(&self, _: u64, p: PrivatePacket) {
            self.received.lock().unwrap().push(p);
        }
        fn set_healthy(&self, _: u64, _: bool) {}
        fn disconnected(&self, _: u64) {
            self.registered.store(0, Ordering::Release);
        }
    }
    async fn server(mode: Mode, fixture: Arc<Fixture>) -> crate::p2p_server::P2pServerHandle {
        server_with_node_id(mode, fixture, None).await
    }
    async fn server_with_node_id(
        mode: Mode,
        fixture: Arc<Fixture>,
        node_id: Option<Checksum256>,
    ) -> crate::p2p_server::P2pServerHandle {
        let mut cfg = P2pServerConfig::for_chain("127.0.0.1:0".parse().unwrap(), CHAIN);
        cfg.bp_auth_mode = mode;
        if let Some(node_id) = node_id {
            cfg.node_id = node_id;
        }
        let registry = Arc::new(PeerRegistry::new());
        registry.set_bp_transport(fixture).unwrap();
        P2pServer::bind_with_registry(cfg, Arc::new(InMemoryBlockProvider::new(CHAIN)), registry)
            .await
            .unwrap()
            .0
    }
    async fn client(addr: std::net::SocketAddr, id: Checksum256) -> P2pClient {
        P2pClient::connect_full_node_with_node_id(&addr.to_string(), id, T, 8 * 1024 * 1024)
            .await
            .unwrap()
    }

    /// The proof a listener that still proves before it verifies would send to a dialer.
    fn proof_from_a_listener_that_proves_first(
        listener: &Fixture,
        listener_node: Checksum256,
        dialer_node: Checksum256,
        dialer_nonce: [u8; 32],
        listener_nonce: [u8; 32],
    ) -> AuthProof {
        let transcript = AuthTranscript {
            signer_role: AuthRole::Listener,
            chain_id: CHAIN,
            signer_node_id: listener_node,
            verifier_node_id: dialer_node,
            verifier_challenge_nonce: dialer_nonce,
            signer_challenge_nonce: listener_nonce,
        };
        listener.prove(&transcript, now_ms(), false).unwrap()
    }

    /// Reads what a listener sends until it closes the connection or `wait` passes, and
    /// fails if any of it is a proof. Returns whether its authentication go-away was seen.
    async fn read_no_proof(reader: &mut crate::p2p::P2pReadHalf, wait: Duration) -> bool {
        let end = Instant::now() + wait;
        let mut refused = false;
        loop {
            let left = end.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return refused;
            }
            let Ok(frame) = reader.recv_frame_payload(left).await else {
                return refused;
            };
            assert!(
                !frame.starts_with(&[16, 1]),
                "the listener sent its proof to a peer it had not verified"
            );
            refused |= matches!(
                NetMessage::decode_payload(&frame),
                Ok(NetMessage::GoAway(go)) if go.reason == GoAwayReason::Authentication
            );
        }
    }

    /// A peer completes the handshake, answers the listener's challenge with one of its own
    /// and then proves nothing. The listener's proof names its producer and carries its
    /// certificate, so it must not be the answer: scanning for listeners would otherwise
    /// tell which producer each one belongs to. A `prefer` listener carries on as an
    /// ordinary session and still sends none.
    #[tokio::test]
    async fn a_listener_gives_no_proof_to_a_peer_that_has_not_proven() {
        for mode in [Mode::Required, Mode::Prefer] {
            let producer = Fixture::new(1);
            let server = server(mode, producer.clone()).await;
            let mut scanner = client(server.local_addr(), Checksum256([0xD4; 32])).await;
            scanner.enable_bp_auth();
            scanner
                .handshake(
                    CHAIN,
                    0,
                    Checksum256::default(),
                    0,
                    Checksum256::default(),
                    T,
                )
                .await
                .unwrap();
            let (mut from, mut to) = scanner.into_split();
            let challenge = from.recv_frame_payload(T).await.unwrap();
            assert!(challenge.starts_with(&[16, 0]), "{mode:?}");
            let ours = AuthChallenge::fresh(now_ms()).unwrap();
            to.send_raw_frame(&payload(0, &ours).unwrap(), T)
                .await
                .unwrap();
            // Past the listener's authentication deadline.
            let refused = read_no_proof(&mut from, T + Duration::from_millis(1500)).await;
            assert_eq!(refused, mode == Mode::Required, "{mode:?}");
            assert_eq!(producer.admitted.load(Ordering::Acquire), 0, "{mode:?}");
        }
    }

    /// A party with no credential dials two listeners, claims each one's node ID to the
    /// other, and passes challenges and a proof between them. A listener no longer proves
    /// to a peer that has not, but one that still proves first does, and its proof is
    /// genuine: only the signer's role tells the other listener that its peer did not make
    /// it. Listener B is such a peer here.
    #[tokio::test]
    async fn a_proof_relayed_from_a_listener_that_proves_first_is_refused() {
        let (producer_a, producer_b) = (Fixture::new(1), Fixture::new(2));
        let (node_a, node_b) = (Checksum256([0xA1; 32]), Checksum256([0xB2; 32]));
        let listener_a =
            server_with_node_id(Mode::Required, producer_a.clone(), Some(node_a)).await;
        let mut relay = client(listener_a.local_addr(), node_b).await;
        relay.enable_bp_auth();
        relay
            .handshake(
                CHAIN,
                0,
                Checksum256::default(),
                0,
                Checksum256::default(),
                T,
            )
            .await
            .unwrap();
        let (mut from_a, mut to_a) = relay.into_split();
        // Tag 0 is the challenge, tag 1 the proof.
        let challenge_a: AuthChallenge =
            decode(&from_a.recv_frame_payload(T).await.unwrap(), 0).unwrap();
        // B's half of the relayed exchange: its challenge, and its proof over A's challenge
        // for the node ID the relay claimed to it.
        let challenge_b = AuthChallenge::fresh(now_ms()).unwrap();
        to_a.send_raw_frame(&payload(0, &challenge_b).unwrap(), T)
            .await
            .unwrap();
        let proof_b = proof_from_a_listener_that_proves_first(
            &producer_b,
            node_b,
            node_a,
            challenge_a.challenge_nonce,
            challenge_b.challenge_nonce,
        );
        to_a.send_raw_frame(&payload(1, &proof_b).unwrap(), T)
            .await
            .unwrap();
        // The listener refuses and gives no proof of its own: its authentication go-away
        // arrives, or it has already closed the socket. A timeout is not a refusal.
        loop {
            match from_a.recv_frame_payload(T).await {
                Ok(frame) => {
                    assert!(
                        !frame.starts_with(&[16, 1]),
                        "the listener sent its proof to a peer it had not verified"
                    );
                    if matches!(
                        NetMessage::decode_payload(&frame),
                        Ok(NetMessage::GoAway(go)) if go.reason == GoAwayReason::Authentication
                    ) {
                        break;
                    }
                }
                Err(crate::p2p::P2pError::Closed) => break,
                Err(crate::p2p::P2pError::Io(e))
                    if matches!(
                        e.kind(),
                        std::io::ErrorKind::ConnectionReset | std::io::ErrorKind::ConnectionAborted
                    ) =>
                {
                    break;
                }
                Err(other) => panic!("the listener did not refuse the relayed proof: {other:?}"),
            }
        }
        assert_eq!(producer_a.admitted.load(Ordering::Acquire), 0);
        assert_eq!(producer_a.registered.load(Ordering::Acquire), 0);
        assert!(producer_a.received.lock().unwrap().is_empty());
        assert_eq!(listener_a.peer_count(), 0);
    }

    /// One end of an in-memory prelude: a frame written here is read at the other end.
    struct Pipe {
        rx: mpsc::Receiver<Vec<u8>>,
        tx: mpsc::Sender<Vec<u8>>,
    }
    fn pipe() -> (Pipe, Pipe) {
        let (a_tx, a_rx) = mpsc::channel(8);
        let (b_tx, b_rx) = mpsc::channel(8);
        (Pipe { rx: a_rx, tx: b_tx }, Pipe { rx: b_rx, tx: a_tx })
    }
    impl PreludeIo for Pipe {
        async fn read(&mut self, timeout: Duration) -> Result<Vec<u8>> {
            tokio::time::timeout(timeout, self.rx.recv())
                .await?
                .context("prelude peer went away")
        }
        async fn write(&mut self, frame: Vec<u8>, _: Duration) -> Result<()> {
            // Without the length prefix, as the socket reader hands a frame on.
            self.tx
                .send(frame[4..].to_vec())
                .await
                .ok()
                .context("prelude peer went away")
        }
    }
    fn bp_handshake(node_id: Checksum256) -> HandshakeMessage {
        let mut hs = HandshakeMessage::new_full_node(
            CHAIN,
            node_id,
            0,
            Checksum256::default(),
            0,
            Checksum256::default(),
            1,
        );
        hs.agent = "node (+bpauth2)".to_owned();
        hs
    }
    fn transcript(
        signer_role: AuthRole,
        signer: Checksum256,
        verifier: Checksum256,
        verifier_nonce: [u8; 32],
        signer_nonce: [u8; 32],
    ) -> AuthTranscript {
        AuthTranscript {
            signer_role,
            chain_id: CHAIN,
            signer_node_id: signer,
            verifier_node_id: verifier,
            verifier_challenge_nonce: verifier_nonce,
            signer_challenge_nonce: signer_nonce,
        }
    }

    /// The exchange as run by a peer that proves before it has read the other side's proof,
    /// in either role. Returns the producer it verified.
    async fn proves_first(
        io: &mut Pipe,
        me: &Fixture,
        role: AuthRole,
        local: Checksum256,
        peer: Checksum256,
    ) -> Result<Name> {
        let ours = AuthChallenge::fresh(now_ms())?;
        io.write(payload(0, &ours)?, T).await?;
        let theirs: AuthChallenge = decode(&io.read(T).await?, 0)?;
        let proving = transcript(
            role,
            local,
            peer,
            theirs.challenge_nonce,
            ours.challenge_nonce,
        );
        io.write(payload(1, &me.prove(&proving, now_ms(), false)?)?, T)
            .await?;
        let received: AuthProof = decode(&io.read(T).await?, 1)?;
        let verifying = transcript(
            role.opposite(),
            peer,
            local,
            ours.challenge_nonce,
            theirs.challenge_nonce,
        );
        me.verify(&verifying, &received, now_ms(), false)?;
        Ok(received.producer)
    }

    /// A node that proves in the new order and a peer that proves first authenticate each
    /// other, whichever of them dialed.
    #[tokio::test]
    async fn a_peer_that_proves_first_completes_the_exchange_in_either_role() {
        for role in [AuthRole::Listener, AuthRole::Dialer] {
            let (ours, theirs) = (Fixture::new(1), Fixture::new(2));
            let (node, peer_node) = (Checksum256([0x11; 32]), Checksum256([0x22; 32]));
            let (mut near, mut far) = pipe();
            let hs = bp_handshake(peer_node);
            let (mut link, _out) = Link::new(Some(ours.clone()));
            let (new, old) = tokio::join!(
                link.authenticate(
                    &mut near,
                    Mode::Required,
                    role,
                    CHAIN,
                    node,
                    &hs,
                    7,
                    None,
                    None,
                ),
                proves_first(&mut far, &theirs, role.opposite(), peer_node, node),
            );
            new.unwrap_or_else(|e| panic!("{role:?}: {e:#}"));
            assert_eq!(old.unwrap(), Name(1), "{role:?}");
            assert_eq!(link.producer(), Some(Name(2)), "{role:?}");
            assert_eq!(ours.admitted.load(Ordering::Acquire), 1, "{role:?}");
        }
    }

    /// A listener that verified the dialer and then cannot sign its own proof has registered
    /// nothing for the session. In `prefer` mode it carries on as an ordinary session, as it
    /// did when it proved first; in `required` mode it fails.
    #[tokio::test]
    async fn a_listener_that_cannot_prove_registers_nothing() {
        for mode in [Mode::Prefer, Mode::Required] {
            let (ours, theirs) = (Fixture::new(1), Fixture::new(2));
            ours.cannot_prove.store(true, Ordering::Release);
            let (node, dialer_node) = (Checksum256([0x11; 32]), Checksum256([0x22; 32]));
            let (mut near, mut far) = pipe();
            let hs = bp_handshake(dialer_node);
            let (mut link, _out) = Link::new(Some(ours.clone()));
            let dialer = async {
                let mine = AuthChallenge::fresh(now_ms()).unwrap();
                far.write(payload(0, &mine).unwrap(), T).await.unwrap();
                let listeners: AuthChallenge = decode(&far.read(T).await.unwrap(), 0).unwrap();
                let proving = transcript(
                    AuthRole::Dialer,
                    dialer_node,
                    node,
                    listeners.challenge_nonce,
                    mine.challenge_nonce,
                );
                let proof = theirs.prove(&proving, now_ms(), false).unwrap();
                far.write(payload(1, &proof).unwrap(), T).await.unwrap();
            };
            let (listener, ()) = tokio::join!(
                link.authenticate(
                    &mut near,
                    mode,
                    AuthRole::Listener,
                    CHAIN,
                    node,
                    &hs,
                    7,
                    None,
                    None,
                ),
                dialer,
            );
            match mode {
                Mode::Prefer => assert!(listener.unwrap().is_none()),
                _ => assert!(listener.is_err()),
            }
            assert_eq!(ours.admitted.load(Ordering::Acquire), 0, "{mode:?}");
            assert_eq!(link.producer(), None, "{mode:?}");
        }
    }

    /// Once both proofs are on the wire the peer may already count the session as
    /// authenticated and send private frames. If this node then cannot register the session
    /// it ends it, in `prefer` as in `required`: continued as an ordinary session it would
    /// take those frames for misbehaviour by a peer that did nothing wrong.
    #[tokio::test]
    async fn a_failure_after_both_proofs_ends_the_session_in_every_mode() {
        for role in [AuthRole::Listener, AuthRole::Dialer] {
            for mode in [Mode::Prefer, Mode::Required] {
                let listening = role == AuthRole::Listener;
                let (ours, theirs) = (Fixture::new(1), Fixture::new(2));
                ours.cannot_register.store(true, Ordering::Release);
                let (node, peer_node) = (Checksum256([0x11; 32]), Checksum256([0x22; 32]));
                let (mut near, mut far) = pipe();
                let hs = bp_handshake(peer_node);
                let (mut link, _out) = Link::new(Some(ours.clone()));
                let peer = async {
                    let mine = AuthChallenge::fresh(now_ms()).unwrap();
                    far.write(payload(0, &mine).unwrap(), T).await.unwrap();
                    let other: AuthChallenge = decode(&far.read(T).await.unwrap(), 0).unwrap();
                    let proving = transcript(
                        role.opposite(),
                        peer_node,
                        node,
                        other.challenge_nonce,
                        mine.challenge_nonce,
                    );
                    let proof = theirs.prove(&proving, now_ms(), false).unwrap();
                    far.write(payload(1, &proof).unwrap(), T).await.unwrap();
                    // This node's proof arrives too: the peer now holds both.
                    assert_eq!(far.read(T).await.unwrap().first(), Some(&16));
                };
                let (result, ()) = tokio::join!(
                    link.authenticate(&mut near, mode, role, CHAIN, node, &hs, 7, None, None),
                    peer,
                );
                assert!(result.is_err(), "listening={listening} {mode:?}");
                assert_eq!(ours.admitted.load(Ordering::Acquire), 0, "{mode:?}");
                assert_eq!(link.producer(), None, "{mode:?}");
            }
        }
    }

    /// The order itself, frame by frame: a listener writes its challenge and then nothing
    /// until it holds a proof that verifies.
    #[tokio::test]
    async fn a_listener_writes_its_proof_only_after_the_dialers_verified() {
        let (ours, theirs) = (Fixture::new(1), Fixture::new(2));
        let (node, dialer_node) = (Checksum256([0x11; 32]), Checksum256([0x22; 32]));
        let (mut near, mut far) = pipe();
        let hs = bp_handshake(dialer_node);
        let (mut link, _out) = Link::new(Some(ours.clone()));
        let dialer = async {
            let mine = AuthChallenge::fresh(now_ms()).unwrap();
            far.write(payload(0, &mine).unwrap(), T).await.unwrap();
            let listeners: AuthChallenge = decode(&far.read(T).await.unwrap(), 0).unwrap();
            // Both challenges are out. A listener that proved first would write now.
            assert!(
                far.read(Duration::from_millis(300)).await.is_err(),
                "the listener wrote before it had the dialer's proof"
            );
            assert_eq!(ours.admitted.load(Ordering::Acquire), 0);
            let proving = transcript(
                AuthRole::Dialer,
                dialer_node,
                node,
                listeners.challenge_nonce,
                mine.challenge_nonce,
            );
            let proof = theirs.prove(&proving, now_ms(), false).unwrap();
            far.write(payload(1, &proof).unwrap(), T).await.unwrap();
            let answer = far.read(T).await.unwrap();
            assert!(answer.starts_with(&[16, 1]));
        };
        let (listener, ()) = tokio::join!(
            link.authenticate(
                &mut near,
                Mode::Required,
                AuthRole::Listener,
                CHAIN,
                node,
                &hs,
                7,
                None,
                None,
            ),
            dialer,
        );
        listener.unwrap();
        assert_eq!(link.producer(), Some(Name(2)));
    }

    /// A listener is handed back the proof it would give if it proved first: genuine, and
    /// signed for the listener role, so it cannot verify as a dialer's. The dialer's host
    /// must then be refused at accept time: without that, each attempt costs the listener a
    /// verification and costs the dialer one reconnect. This holds in `prefer` mode too,
    /// where the connection must not carry on as an ordinary session.
    #[tokio::test]
    async fn a_proof_that_does_not_verify_starts_the_hosts_cooldown() {
        for mode in [Mode::Required, Mode::Prefer] {
            a_returned_proof_starts_the_hosts_cooldown(mode).await;
        }
    }

    async fn a_returned_proof_starts_the_hosts_cooldown(mode: Mode) {
        let producer = Fixture::new(1);
        let mut cfg = P2pServerConfig::for_chain("127.0.0.1:0".parse().unwrap(), CHAIN);
        cfg.bp_auth_mode = mode;
        cfg.inbound_admission = crate::p2p_admission::InboundAdmissionConfig {
            max_peers_per_host: 0,
            cooldown: Duration::from_secs(60),
            cooldown_max: Duration::from_secs(60),
            limit_loopback: true,
            ..Default::default()
        };
        let registry = Arc::new(PeerRegistry::new());
        registry.set_bp_transport(producer.clone()).unwrap();
        let listener = P2pServer::bind_with_registry(
            cfg,
            Arc::new(InMemoryBlockProvider::new(CHAIN)),
            registry,
        )
        .await
        .unwrap()
        .0;
        let addr = listener.local_addr();
        let refused = || async move {
            let Ok(mut raw) = tokio::net::TcpStream::connect(addr).await else {
                return true;
            };
            let mut byte = [0u8; 1];
            tokio::time::timeout(
                Duration::from_millis(300),
                tokio::io::AsyncReadExt::read(&mut raw, &mut byte),
            )
            .await
            .is_ok()
        };
        assert!(
            !refused().await,
            "{mode:?}: a host with no strike is admitted"
        );

        let dialer_node = Checksum256([0xC3; 32]);
        let mut dialer = client(addr, dialer_node).await;
        dialer.enable_bp_auth();
        let hs = dialer
            .handshake(
                CHAIN,
                0,
                Checksum256::default(),
                0,
                Checksum256::default(),
                T,
            )
            .await
            .unwrap();
        let (mut from, mut to) = dialer.into_split();
        // Answer the listener's challenge with a fresh one of our own.
        let theirs: AuthChallenge = decode(&from.recv_frame_payload(T).await.unwrap(), 0).unwrap();
        let ours = AuthChallenge::fresh(now_ms()).unwrap();
        to.send_raw_frame(&payload(0, &ours).unwrap(), T)
            .await
            .unwrap();
        let proof = proof_from_a_listener_that_proves_first(
            &producer,
            hs.node_id,
            dialer_node,
            ours.challenge_nonce,
            theirs.challenge_nonce,
        );
        to.send_raw_frame(&payload(1, &proof).unwrap(), T)
            .await
            .unwrap();
        // Wait for the listener to finish with the connection. It answers with no proof.
        read_no_proof(&mut from, T).await;
        while from.recv_frame_payload(T).await.is_ok() {}
        assert_eq!(producer.admitted.load(Ordering::Acquire), 0);
        assert!(
            refused().await,
            "{mode:?}: the host is refused after a failed proof"
        );
    }

    #[test]
    fn only_marked_authentication_failures_count_against_the_host() {
        let marked = anyhow::anyhow!("bad signature").context(AuthMisbehavior);
        assert!(is_auth_misbehavior(&marked));
        assert!(is_auth_misbehavior(&marked.context("outer context")));
        let oversized = anyhow::Error::from(crate::p2p::P2pError::FrameTooLarge { len: 9, max: 8 });
        assert!(is_auth_misbehavior(&oversized));
        // A genuine proof checked against another session's transcript is marked. The same
        // proof outside the allowed clock skew, or checked while the local authority is
        // suspended, is not: neither says anything about the peer.
        let (signer, verifier) = (Fixture::new(1), Fixture::new(2));
        let transcript = |signer_role| AuthTranscript {
            signer_role,
            chain_id: CHAIN,
            signer_node_id: Checksum256([3; 32]),
            verifier_node_id: Checksum256([7; 32]),
            verifier_challenge_nonce: [8; 32],
            signer_challenge_nonce: [9; 32],
        };
        let now = now_ms();
        let proof = signer
            .prove(&transcript(AuthRole::Dialer), now, false)
            .unwrap();
        let other_session = verifier
            .verify(&transcript(AuthRole::Listener), &proof, now, false)
            .unwrap_err();
        assert!(is_auth_misbehavior(&other_session), "{other_session:#}");
        let skewed = verifier
            .verify(
                &transcript(AuthRole::Dialer),
                &proof,
                now + 3_600_000,
                false,
            )
            .unwrap_err();
        assert!(!is_auth_misbehavior(&skewed), "{skewed:#}");
        verifier.stale.store(true, Ordering::Release);
        let suspended = verifier
            .verify(&transcript(AuthRole::Dialer), &proof, now, false)
            .unwrap_err();
        assert!(!is_auth_misbehavior(&suspended), "{suspended:#}");

        for honest in [
            anyhow::anyhow!("peer does not support required BP authentication"),
            anyhow::anyhow!("BP authentication deadline expired"),
            anyhow::Error::from(crate::p2p::P2pError::Closed),
        ] {
            assert!(!is_auth_misbehavior(&honest), "{honest:#}");
        }
    }

    #[test]
    fn proof_verifies_only_for_the_role_that_signed_it() {
        let (signer, verifier) = (Fixture::new(1), Fixture::new(2));
        let transcript = |signer_role| AuthTranscript {
            signer_role,
            chain_id: CHAIN,
            signer_node_id: Checksum256([3; 32]),
            verifier_node_id: Checksum256([7; 32]),
            verifier_challenge_nonce: [8; 32],
            signer_challenge_nonce: [9; 32],
        };
        for role in [AuthRole::Dialer, AuthRole::Listener] {
            let proof = signer.prove(&transcript(role), now_ms(), false).unwrap();
            verifier
                .verify(&transcript(role), &proof, now_ms(), false)
                .unwrap();
            assert!(
                verifier
                    .verify(&transcript(role.opposite()), &proof, now_ms(), false)
                    .is_err()
            );
        }
    }

    #[test]
    fn only_the_current_capability_token_negotiates_the_prelude() {
        let mut hs = HandshakeMessage::new_full_node(
            CHAIN,
            Checksum256([3; 32]),
            0,
            Checksum256::default(),
            0,
            Checksum256::default(),
            1,
        );
        for (agent, expected) in [
            ("node (+bpauth2)", true),
            ("node (+topo1,bpauth2)", true),
            // The retired prelude signed a transcript without the signer's role.
            ("node (+bpauth1)", false),
            ("node (+topo1,bpauth1)", false),
            ("node", false),
        ] {
            hs.agent = agent.to_owned();
            assert_eq!(supports(&hs), expected, "{agent}");
        }
    }

    #[tokio::test]
    async fn loopback_mutual_proofs_enable_private_frames_and_revocation_closes_session() {
        let remote = Fixture::new(1);
        let local = Fixture::new(2);
        let server = server(Mode::Required, remote.clone()).await;
        let node = Checksum256([3; 32]);
        let mut client = client(server.local_addr(), node).await;
        client.enable_bp_auth();
        let hs = client
            .handshake(
                CHAIN,
                0,
                Checksum256::default(),
                0,
                Checksum256::default(),
                T,
            )
            .await
            .unwrap();
        let (mut reader, mut writer) = client.into_split();
        let (mut link, mut out) = Link::new(Some(local.clone()));
        link.authenticate(
            &mut (&mut reader, &mut writer),
            Mode::Required,
            AuthRole::Dialer,
            CHAIN,
            node,
            &hs,
            99,
            Some(Name(1)),
            None,
        )
        .await
        .unwrap();
        assert_eq!(link.producer(), Some(Name(1)));
        let payload = reader.recv_frame_payload(T).await.unwrap();
        link.receive(&payload).unwrap();
        assert!(
            matches!(&local.received.lock().unwrap()[..],[PrivatePacket::Key(k)] if k.body.producer == Name(1))
        );
        writer
            .send_raw_frame(&tokio::time::timeout(T, out.next_frame()).await.unwrap(), T)
            .await
            .unwrap();
        tokio::time::timeout(T, async {
            while remote.received.lock().unwrap().is_empty() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        assert_eq!(server.peer_count(), 1);
        remote.enabled.send_replace(false);
        let bye = reader.recv_frame_payload(T).await.unwrap();
        assert!(
            matches!(NetMessage::decode_payload(&bye).unwrap(),NetMessage::GoAway(go) if go.reason==GoAwayReason::Authentication)
        );
        assert!(reader.recv_frame_payload(T).await.is_err());
        assert_eq!(server.peer_count(), 0);
    }

    #[tokio::test]
    async fn required_link_syncs_while_stale_and_survives_a_bounded_fork_hold() {
        let remote = Fixture::new(1);
        let local = Fixture::new(2);
        local.stale.store(true, Ordering::Release);
        let server = server(Mode::Required, remote).await;
        let node = Checksum256([3; 32]);
        let mut client = client(server.local_addr(), node).await;
        client.enable_bp_auth();
        let hs = client
            .handshake(
                CHAIN,
                0,
                Checksum256::default(),
                0,
                Checksum256::default(),
                T,
            )
            .await
            .unwrap();
        let (mut reader, mut writer) = client.into_split();
        let (mut link, mut out) = Link::new(Some(local.clone()));
        link.authenticate(
            &mut (&mut reader, &mut writer),
            Mode::Required,
            AuthRole::Dialer,
            CHAIN,
            node,
            &hs,
            99,
            None,
            Some("pinned"),
        )
        .await
        .unwrap();
        let key = reader.recv_frame_payload(T).await.unwrap();
        assert!(link.current());
        assert!(link.rehandshake(&hs));
        assert!(link.receive(&key).is_ok());
        for tag in [8, 9, 12, 13, 14, 15] {
            assert!(link.suppress_during_sync(Some(tag)));
            assert!(!out.allows_ordinary_frame(&[1, 0, 0, 0, tag as u8]));
        }
        assert!(!link.suppress_during_sync(Some(7)));
        assert!(out.allows_ordinary_frame(&[1, 0, 0, 0, 7]));
        assert!(
            tokio::time::timeout(Duration::from_millis(10), out.next_frame())
                .await
                .is_err()
        );
        local.held.store(true, Ordering::Release);
        assert!(!link.current());
        assert!(link.rehandshake(&hs));
        let mut changed = hs.clone();
        changed.node_id = node;
        assert!(!link.rehandshake(&changed));
        changed = hs.clone();
        changed.agent = "ordinary".into();
        assert!(!link.rehandshake(&changed));
        assert!(link.receive(&key).is_ok());
        assert!(link.receive(&[16, 0, 1]).is_err());
        let (mut unattached, _) = Link::new(Some(local.clone()));
        assert!(unattached.receive(&key).is_err());
        assert!(local.received.lock().unwrap().is_empty());

        local.stale.store(false, Ordering::Release);
        local.held.store(false, Ordering::Release);
        assert!(link.rehandshake(&hs));
        assert!(out.allows_ordinary_frame(&[1, 0, 0, 0, 8]));
        link.receive(&key).unwrap();
        assert_eq!(local.received.lock().unwrap().len(), 1);

        local.held.store(true, Ordering::Release);
        local.enabled.send_replace(false);
        assert!(!link.rehandshake(&hs));
        assert!(link.receive(&key).is_err());
    }

    #[tokio::test]
    async fn autopeering_candidate_cannot_authenticate_against_stale_authority() {
        let remote = Fixture::new(1);
        let local = Fixture::new(2);
        local.stale.store(true, Ordering::Release);
        let server = server(Mode::Required, remote).await;
        let node = Checksum256([4; 32]);
        let mut client = client(server.local_addr(), node).await;
        client.enable_bp_auth();
        let hs = client
            .handshake(
                CHAIN,
                0,
                Checksum256::default(),
                0,
                Checksum256::default(),
                T,
            )
            .await
            .unwrap();
        let (mut reader, mut writer) = client.into_split();
        let (mut link, _) = Link::new(Some(local.clone()));
        assert!(
            link.authenticate(
                &mut (&mut reader, &mut writer),
                Mode::Required,
                AuthRole::Dialer,
                CHAIN,
                node,
                &hs,
                99,
                Some(Name(1)),
                Some("managed")
            )
            .await
            .is_err()
        );
        assert!(link.producer().is_none());
        assert_eq!(local.registered.load(Ordering::Acquire), 0);
    }
    #[tokio::test]
    async fn ordinary_spring_peer_requires_no_extension_on_prefer_listener() {
        let server = server(Mode::Prefer, Fixture::new(1)).await;
        let mut client = client(server.local_addr(), Checksum256([4; 32])).await;
        client
            .handshake(
                CHAIN,
                0,
                Checksum256::default(),
                0,
                Checksum256::default(),
                T,
            )
            .await
            .unwrap();
        let ping = crate::p2p::TimeMessage {
            org: 0,
            rec: 0,
            xmt: 321,
            dst: 0,
        };
        client
            .send_message(&NetMessage::Time(ping), T)
            .await
            .unwrap();
        assert!(
            matches!(client.recv_message(T).await.unwrap(),NetMessage::Time(pong) if pong.org==321)
        );
    }

    #[tokio::test]
    async fn ordinary_spring_peer_cannot_join_required_listener() {
        let server = server(Mode::Required, Fixture::new(1)).await;
        let mut client = client(server.local_addr(), Checksum256([4; 32])).await;
        client
            .handshake(
                CHAIN,
                0,
                Checksum256::default(),
                0,
                Checksum256::default(),
                T,
            )
            .await
            .unwrap();
        assert!(
            matches!(client.recv_message(T).await.unwrap(),NetMessage::GoAway(go) if go.reason==GoAwayReason::Authentication)
        );
        assert_eq!(server.peer_count(), 0);
    }

    #[test]
    fn private_sender_keeps_a_burst_margin_and_matches_the_receivers_refill() {
        let start = Instant::now();
        let mut pace = SendPace::new(start);
        for _ in 0..SendPace::BURST {
            assert_eq!(pace.delay(start), Duration::ZERO);
            pace.credits -= 1;
        }
        assert_eq!(
            pace.delay(start + Duration::from_secs(4)),
            Duration::from_secs(1)
        );
        assert_eq!(pace.delay(start + Duration::from_secs(5)), Duration::ZERO);
        assert_eq!(pace.credits, 1);
        assert_eq!(pace.delay(start + Duration::from_secs(600)), Duration::ZERO);
        assert_eq!(pace.credits, SendPace::BURST);
    }

    #[test]
    fn preauth_slots_and_burst_credits_are_independent() {
        let b = Arc::new(PreauthBudget::default());
        let ip = IpAddr::from([127, 0, 0, 1]);
        let first: Vec<_> = (0..4).map(|_| b.admit(ip).unwrap()).collect();
        assert!(b.admit(ip).is_none());
        drop(first);
        drop(b.admit(ip).unwrap());
        drop(b.admit(ip).unwrap());
        assert!(b.admit(ip).is_none());
        // Hosts that never authenticated share what is not reserved.
        let open = MAX_PENDING - RESERVED_FOR_KNOWN;
        let active: Vec<_> = (0..open as u8)
            .map(|n| b.admit(IpAddr::from([127, 0, 0, n + 2])).unwrap())
            .collect();
        assert!(b.admit(IpAddr::from([127, 0, 1, 1])).is_none());
        drop(active);
        assert!(b.admit(IpAddr::from([127, 0, 1, 1])).is_some());
    }

    #[test]
    fn preauth_counts_an_ipv6_prefix_as_one_host() {
        use std::net::{Ipv4Addr, Ipv6Addr};
        let b = Arc::new(PreauthBudget::default());
        let in_prefix = |n: u16| IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 1, 2, n, n, n, n));
        let held: Vec<_> = (0..MAX_PENDING_PER_HOST as u16)
            .map(|n| b.admit(in_prefix(n)).expect("within the host's share"))
            .collect();
        assert!(
            b.admit(in_prefix(999)).is_none(),
            "a fresh address in the same /64 is the same host"
        );
        // The neighbouring /64 is another host.
        let neighbour = IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 1, 3, 0, 0, 0, 1));
        assert!(b.admit(neighbour).is_some());
        drop(held);

        // A v4-mapped address is its IPv4 host, however the socket reports it.
        let v4 = Ipv4Addr::new(198, 51, 100, 9);
        let held: Vec<_> = (0..MAX_PENDING_PER_HOST)
            .map(|_| b.admit(IpAddr::V4(v4)).unwrap())
            .collect();
        assert!(b.admit(IpAddr::V6(v4.to_ipv6_mapped())).is_none());
        drop(held);
    }

    /// Hosts that never authenticated each take every handshake their credits allow and hold
    /// each one for the whole authentication deadline, for twenty seconds. They fill their
    /// share and stay there; a host that authenticated before is admitted throughout.
    #[test]
    fn preauth_keeps_slots_for_known_hosts_through_a_sustained_squat() {
        let b = Arc::new(PreauthBudget::default());
        let t0 = Instant::now();
        let squatter = |n: u8| IpAddr::from([10, 9, n, 1]);
        let known = IpAddr::from([192, 0, 2, 7]);
        let newcomer = IpAddr::from([192, 0, 2, 8]);
        b.mark_authenticated(known);

        let open = MAX_PENDING - RESERVED_FOR_KNOWN;
        let mut held = std::collections::VecDeque::new();
        let mut filled = 0;
        for step in 0..200u64 {
            let now = t0 + Duration::from_millis(100 * step);
            while held
                .front()
                .is_some_and(|(since, _)| now.duration_since(*since) >= T)
            {
                held.pop_front();
            }
            for n in 0..64 {
                while let Some(permit) = b.admit_at(squatter(n), now) {
                    held.push_back((now, permit));
                }
            }
            assert!(held.len() <= open, "step {step}: {} held", held.len());
            filled += usize::from(held.len() == open);
            // Twice a second, which is what one host's refill sustains.
            if step % 5 == 0 {
                assert!(
                    b.admit_at(newcomer, now).is_none() || held.len() < open,
                    "step {step}: an unverified host took a reserved slot"
                );
                let permit = b.admit_at(known, now);
                assert!(permit.is_some(), "step {step}: the known host was shut out");
            }
        }
        assert!(filled >= 190, "the squat held its share for {filled} steps");

        // The reserved slots are a share of the same total, not extra ones, and the per-host
        // limit applies to a known host too.
        let now = t0 + Duration::from_secs(60);
        let other = IpAddr::from([192, 0, 2, 9]);
        b.mark_authenticated(other);
        let mine: Vec<_> = (0..MAX_PENDING_PER_HOST)
            .map(|_| b.admit_at(known, now).unwrap())
            .collect();
        assert!(b.admit_at(known, now).is_none());
        let theirs: Vec<_> = (0..MAX_PENDING_PER_HOST)
            .map(|_| b.admit_at(other, now).unwrap())
            .collect();
        assert_eq!(held.len() + mine.len() + theirs.len(), MAX_PENDING);
        let third = IpAddr::from([192, 0, 2, 10]);
        b.mark_authenticated(third);
        assert!(b.admit_at(third, now).is_none(), "the listener total holds");
    }

    #[test]
    fn preauth_forgets_the_least_recently_authenticated_host_first() {
        let b = KnownHosts::default();
        let host = |n: u32| IpAddr::from(std::net::Ipv4Addr::from(0x0a00_0000 + n));
        let max = MAX_KNOWN_HOSTS as u32;
        for n in 0..max {
            b.mark_authenticated(host(n));
        }
        // Authenticating again moves a host to the back of the queue.
        b.mark_authenticated(host(0));
        b.mark_authenticated(host(max));
        assert!(b.is_known(host(0)));
        assert!(!b.is_known(host(1)));
        assert!(b.is_known(host(max)));
        let known = b.state();
        assert_eq!(known.hosts.len(), MAX_KNOWN_HOSTS);
        assert_eq!(known.by_order.len(), MAX_KNOWN_HOSTS);
    }

    /// A host that authenticated on one listener has the reserved slots of another.
    #[test]
    fn preauth_reserved_slots_follow_a_host_across_listeners() {
        let known = Arc::new(KnownHosts::default());
        let first = Arc::new(PreauthBudget::new(Arc::clone(&known)));
        let second = Arc::new(PreauthBudget::new(known));
        let now = Instant::now();
        let host = |n: usize| IpAddr::from(std::net::Ipv4Addr::from(0x0a00_0000 + n as u32));
        let veteran = IpAddr::from([198, 18, 0, 1]);
        first.mark_authenticated(veteran);

        // Hosts nobody verified hold every slot open to them on the second listener.
        let open = MAX_PENDING - RESERVED_FOR_KNOWN;
        let held: Vec<_> = (0..open)
            .map(|n| second.admit_at(host(n), now).unwrap())
            .collect();
        assert!(second.admit_at(host(open), now).is_none());
        assert!(
            second.admit_at(veteran, now).is_some(),
            "a host that authenticated on another listener was not recognised"
        );
        drop(held);
    }

    /// A full host table refuses a stranger until some bucket has been idle long enough to
    /// be worth nothing, but makes room for a known host at once, and never by giving up
    /// another known host's bucket: that one may be spent, and would come back full.
    #[test]
    fn preauth_makes_room_for_a_known_host_without_refilling_another() {
        let b = Arc::new(PreauthBudget::default());
        let t0 = Instant::now();
        let host = |n: u32| IpAddr::from(std::net::Ipv4Addr::from(0x0a00_0000 + n));

        // A known host spends its burst and goes idle. Its bucket is the oldest idle one.
        let veteran = IpAddr::from([198, 18, 0, 1]);
        b.mark_authenticated(veteran);
        for _ in 0..HOST_BURST {
            b.admit_at(veteran, t0).unwrap().drop_at(t0);
        }
        assert!(b.admit_at(veteran, t0).is_none(), "the burst is spent");

        let filled = t0 + Duration::from_millis(1);
        for n in 1..MAX_TRACKED_HOSTS as u32 {
            b.admit_at(host(n), filled).unwrap().drop_at(filled);
        }
        assert_eq!(b.state().hosts.len(), MAX_TRACKED_HOSTS);

        let soon = t0 + Duration::from_millis(2);
        let stranger = IpAddr::from([192, 0, 2, 1]);
        assert!(b.admit_at(stranger, soon).is_none());

        let other = IpAddr::from([198, 18, 0, 2]);
        b.mark_authenticated(other);
        b.admit_at(other, soon)
            .expect("a known host is not refused for want of room")
            .drop_at(soon);
        assert_eq!(b.state().hosts.len(), MAX_TRACKED_HOSTS);
        assert!(
            b.admit_at(veteran, soon).is_none(),
            "the spent bucket of a known host was given up and came back full"
        );

        // Once the oldest bucket has been idle for the retention time, a stranger gets room.
        let later = t0 + IDLE_RETENTION;
        assert!(b.admit_at(stranger, later).is_some());
        assert_eq!(b.state().hosts.len(), MAX_TRACKED_HOSTS);
    }

    /// Two listeners of one node share the record of authenticated hosts and nothing else:
    /// handshakes pending on one do not use up the other's slots.
    #[tokio::test]
    async fn listeners_keep_separate_budgets_and_share_known_hosts() {
        use tokio::io::AsyncReadExt;
        let registry = Arc::new(PeerRegistry::new());
        registry.set_bp_transport(Fixture::new(1)).unwrap();
        let mut listeners = Vec::new();
        for _ in 0..2 {
            let mut cfg = P2pServerConfig::for_chain("127.0.0.1:0".parse().unwrap(), CHAIN);
            cfg.bp_auth_mode = Mode::Required;
            let (handle, _events) = P2pServer::bind_with_registry(
                cfg,
                Arc::new(InMemoryBlockProvider::new(CHAIN)),
                Arc::clone(&registry),
            )
            .await
            .unwrap();
            listeners.push(handle);
        }
        // Whether the listener dropped the connection at accept time.
        async fn refused(stream: &mut tokio::net::TcpStream) -> bool {
            let mut byte = [0u8; 1];
            tokio::time::timeout(Duration::from_millis(300), stream.read(&mut byte))
                .await
                .is_ok()
        }
        let (first, second) = (listeners[0].local_addr(), listeners[1].local_addr());

        // One host fills its share of the first listener with handshakes it never starts.
        let mut pending = Vec::new();
        for _ in 0..MAX_PENDING_PER_HOST {
            let mut stream = tokio::net::TcpStream::connect(first).await.unwrap();
            assert!(!refused(&mut stream).await);
            pending.push(stream);
        }
        let mut over = tokio::net::TcpStream::connect(first).await.unwrap();
        assert!(refused(&mut over).await, "the host's share is used up");
        assert_eq!(listeners[0].stats().bp_preauth_refused, 1);

        // The second listener has counted none of them.
        let mut elsewhere = tokio::net::TcpStream::connect(second).await.unwrap();
        assert!(
            !refused(&mut elsewhere).await,
            "handshakes pending on one listener used up the other's slots"
        );
        assert_eq!(listeners[1].stats().bp_preauth_refused, 1);
        drop(pending);
    }

    /// The listener remembers a host only once a session from it has authenticated: neither
    /// a peer that cannot authenticate nor one that stalls earns the reserved slots.
    #[tokio::test]
    async fn a_host_is_remembered_only_after_it_authenticates() {
        let remote = Fixture::new(1);
        let local = Fixture::new(2);
        let mut cfg = P2pServerConfig::for_chain("127.0.0.1:0".parse().unwrap(), CHAIN);
        cfg.bp_auth_mode = Mode::Required;
        let registry = Arc::new(PeerRegistry::new());
        registry.set_bp_transport(remote.clone()).unwrap();
        let (server, _events) = P2pServer::bind_with_registry(
            cfg,
            Arc::new(InMemoryBlockProvider::new(CHAIN)),
            Arc::clone(&registry),
        )
        .await
        .unwrap();
        let loopback = IpAddr::from([127, 0, 0, 1]);
        async fn handshake(client: &mut P2pClient) -> HandshakeMessage {
            client
                .handshake(
                    CHAIN,
                    0,
                    Checksum256::default(),
                    0,
                    Checksum256::default(),
                    T,
                )
                .await
                .unwrap()
        }

        // An ordinary peer is turned away and leaves no mark.
        let mut ordinary = client(server.local_addr(), Checksum256([4; 32])).await;
        handshake(&mut ordinary).await;
        assert!(matches!(
            ordinary.recv_message(T).await.unwrap(),
            NetMessage::GoAway(go) if go.reason == GoAwayReason::Authentication
        ));
        assert!(!registry.bp_known_hosts().is_known(loopback));

        // A peer that proves a scheduled producer's credential is remembered.
        let node = Checksum256([3; 32]);
        let mut dialer = client(server.local_addr(), node).await;
        dialer.enable_bp_auth();
        let hs = handshake(&mut dialer).await;
        let (mut reader, mut writer) = dialer.into_split();
        let (mut link, _out) = Link::new(Some(local.clone()));
        link.authenticate(
            &mut (&mut reader, &mut writer),
            Mode::Required,
            AuthRole::Dialer,
            CHAIN,
            node,
            &hs,
            99,
            Some(Name(1)),
            None,
        )
        .await
        .unwrap();
        let deadline = Instant::now() + T;
        while !registry.bp_known_hosts().is_known(loopback) {
            assert!(Instant::now() < deadline, "the host was never remembered");
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(server.stats().bp_preauth_refused, 0);
    }

    #[tokio::test]
    async fn draining_keeps_the_old_claim_until_its_last_charged_write_completes() {
        use crate::p2p_server::{InboundPeerControl, PeerGossipPolicy, PeerQueue};
        let reg = Arc::new(PeerRegistry::new());
        let node = Checksum256([3; 32]);
        let id = reg.allocate_session_id();
        let guard = reg
            .claim_outbound_session(id, node, Some(Name(1)), true)
            .unwrap();
        let (cons, mut reader) = PeerQueue::channel(4, 512);
        let (tx, _) = PeerQueue::channel(4, 512);
        let (control, _) = InboundPeerControl::with_close_receiver();
        guard.attach_queues(
            "127.0.0.1:41".parse().unwrap(),
            cons,
            tx,
            PeerGossipPolicy::full(),
            control,
            true,
        );
        assert_eq!(reg.broadcast_consensus_frame_except(vec![1], None, None), 1);
        let queue = reg.begin_bp_drain(id).unwrap();
        assert!(reg.contains_node_id(&node));
        assert_eq!(reg.broadcast_consensus_frame_except(vec![2], None, None), 0);
        let write = reader.recv().await.unwrap();
        assert_eq!(queue.queued_bytes(), 1);
        drop(write);
        tokio::time::timeout(T, queue.drained()).await.unwrap();
        drop(guard);
        assert!(!reg.contains_node_id(&node));
    }

    #[tokio::test]
    async fn a_required_candidate_must_prove_the_expected_account() {
        let server = server(Mode::Required, Fixture::new(1)).await;
        let local = Fixture::new(2);
        let node = Checksum256([4; 32]);
        let mut client = client(server.local_addr(), node).await;
        client.enable_bp_auth();
        let hs = client
            .handshake(
                CHAIN,
                0,
                Checksum256::default(),
                0,
                Checksum256::default(),
                T,
            )
            .await
            .unwrap();
        let (mut reader, mut writer) = client.into_split();
        let (mut link, _) = Link::new(Some(local.clone()));
        let res = link
            .authenticate(
                &mut (&mut reader, &mut writer),
                Mode::Required,
                AuthRole::Dialer,
                CHAIN,
                node,
                &hs,
                99,
                Some(Name(3)),
                None,
            )
            .await;
        assert!(res.unwrap_err().to_string().contains("expected peer"));
        assert_eq!(local.registered.load(Ordering::Acquire), 0);
        assert!(link.producer().is_none());
    }

    #[test]
    fn overlap_is_limited_to_one_same_producer_verified_candidate() {
        let reg = Arc::new(PeerRegistry::new());
        let node = Checksum256([3; 32]);
        let claim =
            |p, overlap| reg.claim_outbound_session(reg.allocate_session_id(), node, p, overlap);
        let first = claim(Some(Name(1)), false).unwrap();
        assert!(claim(Some(Name(2)), true).is_none());
        assert!(claim(None, true).is_none());
        assert!(claim(Some(Name(1)), false).is_none());
        let second = claim(Some(Name(1)), true).unwrap();
        assert!(claim(Some(Name(1)), true).is_none());
        drop(first);
        assert!(reg.contains_node_id(&node));
        drop(second);
        assert!(!reg.contains_node_id(&node));
    }
}
