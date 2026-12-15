//! Shared multi-process MPC node harness for networked E2E integration tests.
//!
//! Keeps every committee node's `(p2p, http)` loopback sockets bound simultaneously until
//! immediately before spawning that child process, captures child stderr for fast-fail
//! diagnostics, and retries boundedly on external TOCTOU `AddrInUse` races.

use std::fs::{self, File};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use antelope_crypto::MeshIdentitySecret;
use antelope_mpc::net_node::PeerEntry;

/// Maximum attempts to bind a fresh set of ephemeral loopback ports on a TOCTOU `AddrInUse` race.
pub const CLUSTER_START_ATTEMPTS: usize = 3;

pub struct ReservedPorts {
    pub p2p: TcpListener,
    pub http: TcpListener,
}

impl ReservedPorts {
    pub fn p2p_addr(&self) -> String {
        self.p2p.local_addr().unwrap().to_string()
    }

    pub fn http_addr(&self) -> String {
        self.http.local_addr().unwrap().to_string()
    }
}

/// Builds pinned `PeerEntry` records for `ports` starting at `first_participant_id`.
pub fn peer_entries_from(
    first_participant_id: u16,
    ports: &[ReservedPorts],
    secrets: &[MeshIdentitySecret],
) -> Vec<PeerEntry> {
    assert_eq!(
        ports.len(),
        secrets.len(),
        "reserved port count must match secret count"
    );
    ports
        .iter()
        .enumerate()
        .map(|(i, pair)| PeerEntry {
            participant_id: first_participant_id + i as u16,
            addr: pair.p2p_addr(),
            public_key: secrets[i].public_key().to_prefixed_hex(),
        })
        .collect()
}

/// Reserves `N` distinct `(p2p, http)` loopback listener pairs simultaneously starting at
/// `first_participant_id`. Keep the returned sockets alive until immediately before spawning each
/// respective child process so the OS cannot assign duplicate ephemeral ports within the cluster.
pub fn reserve_committee_from<const N: usize>(
    first_participant_id: u16,
    secrets: &[MeshIdentitySecret],
) -> ([ReservedPorts; N], Vec<PeerEntry>) {
    assert_eq!(
        secrets.len(),
        N,
        "committee secret count must match reserved port count"
    );
    let bind = || TcpListener::bind("127.0.0.1:0").expect("reserve committee port");
    let ports: [ReservedPorts; N] = std::array::from_fn(|_| ReservedPorts {
        p2p: bind(),
        http: bind(),
    });
    let peers = peer_entries_from(first_participant_id, &ports, secrets);
    (ports, peers)
}

/// Reserves `N` distinct `(p2p, http)` loopback listener pairs for participant IDs `1..=N`.
pub fn reserve_committee<const N: usize>(
    secrets: &[MeshIdentitySecret; N],
) -> ([ReservedPorts; N], Vec<PeerEntry>) {
    reserve_committee_from(1, secrets)
}

pub enum ReadyError {
    AddrInUse(String),
    Fatal(String),
}

fn is_addr_in_use_stderr(stderr: &str) -> bool {
    let lower = stderr.to_ascii_lowercase();
    (lower.contains("bind http_listen ") || lower.contains("bind p2p_listen "))
        && (lower.contains("address already in use")
            || lower.contains("only one usage of each socket address")
            || lower.contains("eaddrinuse")
            || lower.contains("addrinuse")
            || lower.contains("os error 98")
            || lower.contains("os error 48")
            || lower.contains("os error 10048")
            || lower.contains("os error 10013"))
}

pub struct ChildGuard {
    child: Option<Child>,
    stderr_path: PathBuf,
}

impl ChildGuard {
    pub fn stop(&mut self) {
        if let Some(mut c) = self.child.take() {
            let _ = c.kill();
            let _ = c.wait();
        }
        let _ = fs::remove_file(&self.stderr_path);
    }

    pub fn try_wait(&mut self) -> std::io::Result<Option<ExitStatus>> {
        let Some(c) = self.child.as_mut() else {
            return Ok(None);
        };
        let status = c.try_wait()?;
        if status.is_some() {
            self.child = None;
        }
        Ok(status)
    }

    pub fn stderr_contents(&self) -> String {
        fs::read_to_string(&self.stderr_path).unwrap_or_default()
    }
}

impl Drop for ChildGuard {
    fn drop(&mut self) {
        self.stop();
    }
}

pub fn spawn_node(cfg_path: &Path, stderr_path: PathBuf) -> ChildGuard {
    let bin = env!("CARGO_BIN_EXE_antelope-mpc");
    let stderr_file = File::create(&stderr_path).expect("create node stderr log");
    let child = Command::new(bin)
        .arg("node")
        .arg("--config")
        .arg(cfg_path)
        .stdout(Stdio::null())
        .stderr(Stdio::from(stderr_file))
        .spawn()
        .expect("spawn antelope-mpc node");
    ChildGuard {
        child: Some(child),
        stderr_path,
    }
}

pub fn wait_for_http(
    child: &mut ChildGuard,
    p2p_addr: &str,
    http_addr: &str,
) -> Result<(), ReadyError> {
    let ready_marker = format!("antelope-mpc node listening p2p={p2p_addr} http={http_addr}");
    let deadline = Instant::now() + Duration::from_secs(15);
    while Instant::now() < deadline {
        if let Some(status) = child.try_wait().expect("poll antelope-mpc child") {
            let stderr = child.stderr_contents();
            let detail = format!(
                "MPC node (p2p={p2p_addr}, http={http_addr}) exited early with {status}; stderr:\n{stderr}"
            );
            return if is_addr_in_use_stderr(&stderr) {
                Err(ReadyError::AddrInUse(detail))
            } else {
                Err(ReadyError::Fatal(detail))
            };
        }
        let stderr = child.stderr_contents();
        if stderr.contains(&ready_marker) && TcpStream::connect(http_addr).is_ok() {
            return Ok(());
        }
        thread::sleep(Duration::from_millis(50));
    }
    let exit_status = child.try_wait().expect("poll antelope-mpc child");
    let stderr = child.stderr_contents();
    if let Some(status) = exit_status {
        let detail = format!(
            "MPC node (p2p={p2p_addr}, http={http_addr}) exited with {status} before becoming ready; stderr:\n{stderr}"
        );
        return if is_addr_in_use_stderr(&stderr) {
            Err(ReadyError::AddrInUse(detail))
        } else {
            Err(ReadyError::Fatal(detail))
        };
    }
    Err(ReadyError::Fatal(format!(
        "MPC node HTTP {http_addr} (p2p={p2p_addr}) did not become ready in time (still running); stderr:\n{stderr}"
    )))
}

/// Releases each node's reserved sockets immediately before spawning it so all remaining
/// unspawned nodes keep their ports locked during startup.
pub fn spawn_reserved_nodes<const N: usize>(
    ports: [ReservedPorts; N],
    first_participant_id: u16,
    cfg_paths: &[PathBuf; N],
    dir: &Path,
    log_tag: &str,
) -> Result<[ChildGuard; N], ReadyError> {
    let mut started = Vec::with_capacity(N);
    for (idx, pair) in ports.into_iter().enumerate() {
        let id = first_participant_id + idx as u16;
        let p2p_addr = pair.p2p_addr();
        let http_addr = pair.http_addr();
        let stderr_path = dir.join(format!("node{id}-{log_tag}.stderr.log"));
        drop(pair);
        let mut child = spawn_node(&cfg_paths[idx], stderr_path);
        match wait_for_http(&mut child, &p2p_addr, &http_addr) {
            Ok(()) => started.push(child),
            Err(err) => {
                drop(child);
                drop(started);
                return Err(err);
            }
        }
    }
    Ok(started
        .try_into()
        .ok()
        .expect("exact number of started MPC nodes"))
}

#[allow(dead_code)]
pub fn restart_node(
    cfg_path: &Path,
    dir: &Path,
    id: u16,
    p2p_addr: &str,
    http_addr: &str,
) -> ChildGuard {
    let mut last_err = String::new();
    for attempt in 1..=CLUSTER_START_ATTEMPTS {
        let stderr_path = dir.join(format!("node{id}-restart{attempt}.stderr.log"));
        let mut child = spawn_node(cfg_path, stderr_path);
        match wait_for_http(&mut child, p2p_addr, http_addr) {
            Ok(()) => return child,
            Err(ReadyError::AddrInUse(detail)) => {
                last_err = detail;
                drop(child);
                thread::sleep(Duration::from_millis(100));
            }
            Err(ReadyError::Fatal(detail)) => panic!("{detail}"),
        }
    }
    panic!(
        "restarted MPC node {id} failed to bind after {CLUSTER_START_ATTEMPTS} attempts: {last_err}"
    );
}
