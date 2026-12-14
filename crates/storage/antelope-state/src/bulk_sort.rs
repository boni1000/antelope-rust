//! Compact flat-arena multi-threaded external merge sorter for ultra-fast sorted `MDBX_APPEND`
//! snapshot loading.
//!
//! Design highlights:
//! - **Zero per-row heap allocations:** Keys and values are stored contiguously in a flat `Vec<u8>`
//!   arena indexed by a compact 24-byte `RecordRef` table.
//! - **Pre-sorted fast path:** Tracks strict ascending order during ingestion; sections that fit
//!   in RAM and arrive already sorted bypass sorting completely.
//! - **Parallel in-RAM sort (`std::thread::scope`):** Sections fitting within the configured RAM
//!   budget sort across all CPU cores with zero temp disk I/O and exact last-write-wins dedup.
//! - **Double-buffered external k-way merge:** Giant sections (e.g. Vaulta `key_value_object`)
//!   swap full half-budget arenas to a background parallel-sort + zstd (`-3`) spill thread while
//!   the reader immediately fills the recycled second arena, overlapping decode, sort, and I/O.
//!   The final in-RAM arena merges directly with disk runs without spilling, and every temp run
//!   file is deleted immediately upon section completion (and via RAII `Drop` on error/panic).

use std::cmp::Ordering;
use std::collections::hash_map::RandomState;
use std::collections::{BinaryHeap, HashMap};
use std::fs::{self, DirBuilder, File};
use std::hash::{BuildHasher, Hasher};
use std::io::{self, BufReader, BufWriter, Read, Write};
use std::num::NonZeroUsize;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering as AtomicOrdering};
use std::sync::mpsc::{self, Receiver, SyncSender};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{SystemTime, UNIX_EPOCH};

use sha2::{Digest, Sha256};

use crate::backend::BulkLoadWriter;
use crate::keys::{
    Float64Key, Float128Key, Key256, encode_idx_double_secondary_key,
    encode_idx_long_double_secondary_key, encode_idx64_secondary_key, encode_idx128_secondary_key,
    encode_idx256_secondary_key, encode_primary_row_key, encode_primary_row_key_with_prefix,
    encode_table_key,
};
use crate::store::StateError;
use crate::tables::StorageSlot;

/// Minimum arena spill budget (`16 KiB` — allows forced multi-run external merge unit tests).
const MIN_RUN_BUDGET_BYTES: usize = 16 * 1024;

/// Minimum records before engaging multi-threaded parallel sort.
const PARALLEL_SORT_MIN_RECORDS: usize = 16_384;

/// Maximum worker threads used for parallel sorting of a single arena.
const MAX_SORT_THREADS: usize = 16;

/// Maximum worker threads used for sorting 256-way MSB radix secondary buckets.
const MAX_RADIX_SORT_THREADS: usize = 32;

/// Minimum rows in a single `tid_rank` group before engaging 256-way MSB radix secondary sort
/// (below this threshold, direct L2/L3-resident in-place sort on the `tid_rank` slice is faster).
const IDX_RADIX_SORT_MIN_ROWS: usize = 65_536;

/// Progress callback batch mask inside hot append loops (invoke `on_row` once every 4,096 rows).
const PROGRESS_BATCH_MASK: u64 = 4_095;

/// Maximum open run files merged in one k-way heap pass (multi-pass kicks in above this).
const MAX_MERGE_FANIN: usize = 128;

/// Fast negative zstd compression level for temporary spill run files (`--fast=3`: ~800+ MB/s
/// single-threaded compression, ~3× size reduction, >1.5 GB/s decompression).
const SPILL_ZSTD_LEVEL: i32 = -3;

/// Write buffer size for spilling a compressed run file (`256 KiB`).
const SPILL_WRITE_BUF_BYTES: usize = 256 * 1024;

/// Compressed-file read buffer per run during k-way merge (`128 KiB`).
const MERGE_FILE_BUF_BYTES: usize = 128 * 1024;

/// Decompressed read buffer per run during k-way merge (`256 KiB`).
const MERGE_DEC_BUF_BYTES: usize = 256 * 1024;

static NEXT_TEMP_DIR_ID: AtomicU64 = AtomicU64::new(1);

/// Compact 24-byte reference into a flat [`SortArena`] byte buffer.
#[derive(Clone, Copy)]
struct RecordRef {
    off: u64,
    key_len: u32,
    val_len: u32,
    seq: u64,
}

impl RecordRef {
    #[inline]
    fn key(self, data: &[u8]) -> &[u8] {
        let start = self.off as usize;
        let end = start + self.key_len as usize;
        &data[start..end]
    }

    #[inline]
    fn val(self, data: &[u8]) -> &[u8] {
        let start = self.off as usize + self.key_len as usize;
        let end = start + self.val_len as usize;
        &data[start..end]
    }
}

/// Contiguous byte arena + record index storing unsorted `(key, value)` pairs with zero per-row
/// heap allocations.
struct SortArena {
    data: Vec<u8>,
    records: Vec<RecordRef>,
}

impl SortArena {
    fn new() -> Self {
        Self {
            data: Vec::new(),
            records: Vec::new(),
        }
    }

    #[inline]
    fn approx_bytes(&self) -> usize {
        self.data.len().saturating_add(
            self.records
                .len()
                .saturating_mul(std::mem::size_of::<RecordRef>()),
        )
    }

    #[inline]
    fn is_empty(&self) -> bool {
        self.records.is_empty()
    }

    fn clear(&mut self) {
        self.data.clear();
        self.records.clear();
    }

    #[inline]
    fn push(&mut self, key: &[u8], val: &[u8], seq: u64) -> Result<(), StateError> {
        let key_len = u32::try_from(key.len())
            .map_err(|_| StateError::Snapshot("bulk sort key exceeds u32::MAX".to_owned()))?;
        let val_len = u32::try_from(val.len())
            .map_err(|_| StateError::Snapshot("bulk sort value exceeds u32::MAX".to_owned()))?;
        let off = u64::try_from(self.data.len())
            .map_err(|_| StateError::Snapshot("bulk sort arena offset overflow".to_owned()))?;
        self.data.extend_from_slice(key);
        self.data.extend_from_slice(val);
        self.records.push(RecordRef {
            off,
            key_len,
            val_len,
            seq,
        });
        Ok(())
    }
}

/// Orders records by `(key ASC, seq DESC)` so duplicate keys place the highest `seq`
/// (last-write-wins) first in sorted order.
#[inline]
fn cmp_record(data: &[u8], a: &RecordRef, b: &RecordRef) -> Ordering {
    a.key(data).cmp(b.key(data)).then_with(|| b.seq.cmp(&a.seq))
}

/// Parallel sort of `records` referencing `data` using `std::thread::scope` (chunk sort +
/// parallel binary merge tree), with zero external dependencies and zero `unsafe`.
fn parallel_sort_records(records: &mut Vec<RecordRef>, data: &[u8]) {
    let n = records.len();
    if n <= 1 {
        return;
    }
    let threads = thread::available_parallelism()
        .map(NonZeroUsize::get)
        .unwrap_or(1)
        .clamp(1, MAX_SORT_THREADS);

    if n < PARALLEL_SORT_MIN_RECORDS || threads <= 1 {
        records.sort_unstable_by(|a, b| cmp_record(data, a, b));
        return;
    }

    let chunks = threads.min(n / (PARALLEL_SORT_MIN_RECORDS / 2)).max(1);
    if chunks <= 1 {
        records.sort_unstable_by(|a, b| cmp_record(data, a, b));
        return;
    }

    let chunk_size = n.div_ceil(chunks);
    let mut bounds: Vec<usize> = Vec::with_capacity(chunks + 1);
    let mut pos = 0usize;
    while pos < n {
        bounds.push(pos);
        pos = pos.saturating_add(chunk_size).min(n);
    }
    bounds.push(n);

    // Stage 1: sort each disjoint slice in parallel.
    thread::scope(|s| {
        let mut rest = records.as_mut_slice();
        for win in bounds.windows(2) {
            let len = win[1] - win[0];
            let (head, tail) = rest.split_at_mut(len);
            rest = tail;
            s.spawn(move || {
                head.sort_unstable_by(|a, b| cmp_record(data, a, b));
            });
        }
    });

    // Stage 2: parallel pairwise merge tree until a single sorted run remains.
    let mut scratch: Vec<RecordRef> = vec![records[0]; n];
    let mut src_is_records = true;

    while bounds.len() > 2 {
        let (src, dst) = if src_is_records {
            (records.as_slice(), scratch.as_mut_slice())
        } else {
            (scratch.as_slice(), records.as_mut_slice())
        };

        let mut next_bounds = Vec::with_capacity(bounds.len().div_ceil(2) + 1);
        next_bounds.push(0);

        thread::scope(|s| {
            let mut dst_rest = dst;
            let mut i = 0usize;
            while i + 2 < bounds.len() {
                let start = bounds[i];
                let mid = bounds[i + 1];
                let end = bounds[i + 2];
                let left = &src[start..mid];
                let right = &src[mid..end];
                let (out, tail) = dst_rest.split_at_mut(end - start);
                dst_rest = tail;
                next_bounds.push(end);
                s.spawn(move || merge_two_sorted(left, right, out, data));
                i += 2;
            }
            if i + 1 < bounds.len() {
                let start = bounds[i];
                let end = bounds[i + 1];
                dst_rest.copy_from_slice(&src[start..end]);
                next_bounds.push(end);
            }
        });

        bounds = next_bounds;
        src_is_records = !src_is_records;
    }

    if !src_is_records {
        std::mem::swap(records, &mut scratch);
    }
}

fn merge_two_sorted(left: &[RecordRef], right: &[RecordRef], out: &mut [RecordRef], data: &[u8]) {
    let (mut i, mut j, mut k) = (0usize, 0usize, 0usize);
    while i < left.len() && j < right.len() {
        if cmp_record(data, &left[i], &right[j]) != Ordering::Greater {
            out[k] = left[i];
            i += 1;
        } else {
            out[k] = right[j];
            j += 1;
        }
        k += 1;
    }
    if i < left.len() {
        out[k..k + (left.len() - i)].copy_from_slice(&left[i..]);
    } else if j < right.len() {
        out[k..k + (right.len() - j)].copy_from_slice(&right[j..]);
    }
}

const TEMP_DIR_PREFIX: &str = "antelope-snap-sort-";
const TEMP_DIR_CREATE_RETRIES: usize = 32;

/// Generates a 128-bit unpredictable hex token from OS entropy (`/dev/urandom` on Unix, or
/// OS-seeded `RandomState` + high-resolution clock + PID + monotonic counter hashed via SHA-256).
fn random_temp_suffix_hex() -> String {
    let mut bytes = [0u8; 16];
    #[cfg(unix)]
    let filled_from_os = File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut bytes))
        .is_ok();
    #[cfg(not(unix))]
    let filled_from_os = false;

    if !filled_from_os {
        let mut hasher = Sha256::new();
        for _ in 0..4 {
            let state = RandomState::new();
            let mut h = state.build_hasher();
            h.write_u64(NEXT_TEMP_DIR_ID.fetch_add(1, AtomicOrdering::Relaxed));
            hasher.update(h.finish().to_le_bytes());
        }
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0u128, |d| d.as_nanos());
        hasher.update(nanos.to_le_bytes());
        hasher.update(std::process::id().to_le_bytes());
        let digest = hasher.finalize();
        bytes.copy_from_slice(&digest[..16]);
    }

    let mut hex = String::with_capacity(32);
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut hex, "{b:02x}");
    }
    hex
}

/// Returns `temp_base` or fails closed with an actionable error when external sorting needs to
/// spill to disk without an explicit operator-configured directory (never falls back to OS `/tmp`).
fn require_temp_base(temp_base: Option<&Path>) -> Result<&Path, StateError> {
    temp_base.ok_or_else(|| {
        StateError::Snapshot(
            "snapshot bulk import requires an explicit temp_dir (configure [node].snapshot_temp_dir or pass temp_dir)"
                .to_owned(),
        )
    })
}

/// Sweeps stale `antelope-snap-sort-*` subdirectories left behind by a prior `SIGKILL`/power loss
/// inside a dedicated node-owned `snapshot_temp_dir` (e.g. `<state_dir>/.snapshot-sort-tmp`).
///
/// Safety invariants:
/// - NEVER sweeps the OS shared temp directory (`std::env::temp_dir()`).
/// - NEVER follows symlinks (`symlink_metadata()` must report a real directory).
/// - Only removes direct child directories matching [`TEMP_DIR_PREFIX`].
pub(crate) fn sweep_stale_sort_dirs(temp_base: &Path) {
    if !temp_base.exists() {
        return;
    }
    let os_tmp = std::env::temp_dir();
    if temp_base == os_tmp {
        return;
    }
    if let (Ok(base_canon), Ok(tmp_canon)) =
        (fs::canonicalize(temp_base), fs::canonicalize(&os_tmp))
        && base_canon == tmp_canon
    {
        return;
    }
    let Ok(entries) = fs::read_dir(temp_base) else {
        return;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        if !name_str.starts_with(TEMP_DIR_PREFIX) {
            continue;
        }
        let path = entry.path();
        if let Ok(meta) = fs::symlink_metadata(&path)
            && !meta.file_type().is_symlink()
            && meta.is_dir()
        {
            let _ = fs::remove_dir_all(&path);
        }
    }
}

/// RAII temporary directory deleted unconditionally on drop.
///
/// Creates its leaf directory exclusively (`DirBuilder::new().recursive(false)`, mode `0o700` on
/// Unix) with an OS-entropy random suffix, retrying on `AlreadyExists` so a pre-existing directory
/// in shared temp storage is never silently reused.
struct TempRunDir {
    path: PathBuf,
}

impl TempRunDir {
    fn create_in(base: &Path) -> Result<Self, StateError> {
        Self::create_in_with_suffix_gen(base, random_temp_suffix_hex)
    }

    fn create_in_with_suffix_gen<F>(base: &Path, mut next_suffix: F) -> Result<Self, StateError>
    where
        F: FnMut() -> String,
    {
        fs::create_dir_all(base).map_err(|e| {
            StateError::Snapshot(format!(
                "create snapshot sort parent dir '{}': {e}",
                base.display()
            ))
        })?;
        let mut builder = DirBuilder::new();
        builder.recursive(false);
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(0o700);
        }
        let pid = std::process::id();
        for _ in 0..TEMP_DIR_CREATE_RETRIES {
            let suffix = next_suffix();
            let dir = base.join(format!("{TEMP_DIR_PREFIX}{pid}-{suffix}"));
            match builder.create(&dir) {
                Ok(()) => return Ok(Self { path: dir }),
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(e) => {
                    return Err(StateError::Snapshot(format!(
                        "create snapshot sort temp dir '{}': {e}",
                        dir.display()
                    )));
                }
            }
        }
        Err(StateError::Snapshot(format!(
            "failed to create unique snapshot sort temp dir inside '{}' after {TEMP_DIR_CREATE_RETRIES} attempts",
            base.display()
        )))
    }

    fn run_path(&self, name: &str) -> PathBuf {
        self.path.join(name)
    }
}

impl Drop for TempRunDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

struct SpilledRun {
    run_id: usize,
    path: PathBuf,
    deduped: u64,
}

struct SpillJob {
    run_id: usize,
    path: PathBuf,
    arena: SortArena,
}

struct SpillerHandle {
    tx: Option<SyncSender<SpillJob>>,
    rx: Receiver<Result<(SpilledRun, SortArena), StateError>>,
    handle: Option<JoinHandle<()>>,
    in_flight: bool,
}

impl SpillerHandle {
    fn spawn() -> Result<Self, StateError> {
        let (job_tx, job_rx) = mpsc::sync_channel::<SpillJob>(1);
        let (res_tx, res_rx) = mpsc::sync_channel::<Result<(SpilledRun, SortArena), StateError>>(1);
        let handle = thread::Builder::new()
            .name("antelope-snap-spill".to_owned())
            .spawn(move || {
                while let Ok(mut job) = job_rx.recv() {
                    let res = write_sorted_run_file(&job.path, &mut job.arena).map(|deduped| {
                        job.arena.clear();
                        (
                            SpilledRun {
                                run_id: job.run_id,
                                path: job.path,
                                deduped,
                            },
                            job.arena,
                        )
                    });
                    if res_tx.send(res).is_err() {
                        break;
                    }
                }
            })
            .map_err(|e| {
                StateError::Snapshot(format!("spawn snapshot spill worker thread: {e}"))
            })?;
        Ok(Self {
            tx: Some(job_tx),
            rx: res_rx,
            handle: Some(handle),
            in_flight: false,
        })
    }

    fn wait_in_flight(&mut self) -> Result<Option<(SpilledRun, SortArena)>, StateError> {
        if !self.in_flight {
            return Ok(None);
        }
        self.in_flight = false;
        match self.rx.recv() {
            Ok(res) => res.map(Some),
            Err(_) => Err(StateError::Snapshot(
                "snapshot spill worker terminated unexpectedly".to_owned(),
            )),
        }
    }

    fn submit(&mut self, job: SpillJob) -> Result<(), StateError> {
        self.tx
            .as_ref()
            .ok_or_else(|| StateError::Snapshot("snapshot spill channel closed".to_owned()))?
            .send(job)
            .map_err(|_| StateError::Snapshot("snapshot spill worker stopped".to_owned()))?;
        self.in_flight = true;
        Ok(())
    }

    fn shutdown_checked(mut self) -> Result<(), StateError> {
        // Close sender first so worker exits its recv loop promptly, then join before any temp
        // directory cleanup (required on Windows where open handles block directory deletion).
        self.tx = None;
        if let Some(handle) = self.handle.take()
            && handle.join().is_err()
        {
            return Err(StateError::Snapshot(
                "snapshot spill worker thread panicked".to_owned(),
            ));
        }
        Ok(())
    }

    fn shutdown_for_drop(mut self) {
        self.tx = None;
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

/// Sorts `arena` in parallel, deduplicates equal keys (keeping highest `seq`), writes a compressed
/// run file to `path`, and returns the exact count of duplicate rows dropped in this run.
fn write_sorted_run_file(path: &Path, arena: &mut SortArena) -> Result<u64, StateError> {
    parallel_sort_records(&mut arena.records, &arena.data);
    let file = File::create(path).map_err(|e| {
        StateError::Snapshot(format!("create sort run file '{}': {e}", path.display()))
    })?;
    let buf_w = BufWriter::with_capacity(SPILL_WRITE_BUF_BYTES, file);
    let mut enc = zstd::stream::write::Encoder::new(buf_w, SPILL_ZSTD_LEVEL).map_err(|e| {
        StateError::Snapshot(format!(
            "init zstd encoder for sort run '{}': {e}",
            path.display()
        ))
    })?;

    let data = &arena.data;
    let mut prev_key: Option<&[u8]> = None;
    let mut deduped = 0u64;
    for rec in &arena.records {
        let key = rec.key(data);
        if prev_key == Some(key) {
            // Equal key with lower `seq` (since `(key ASC, seq DESC)`) -> last-write-wins skip.
            deduped += 1;
            continue;
        }
        prev_key = Some(key);
        let val = rec.val(data);
        write_run_record(&mut enc, key, val).map_err(|e| {
            StateError::Snapshot(format!("write sort run '{}': {e}", path.display()))
        })?;
    }

    let mut buf_w = enc.finish().map_err(|e| {
        StateError::Snapshot(format!("finish zstd sort run '{}': {e}", path.display()))
    })?;
    buf_w
        .flush()
        .map_err(|e| StateError::Snapshot(format!("flush sort run '{}': {e}", path.display())))?;
    Ok(deduped)
}

#[inline]
fn write_run_record<W: Write>(w: &mut W, key: &[u8], val: &[u8]) -> io::Result<()> {
    let key_len = u32::try_from(key.len())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "sort run key exceeds u32::MAX"))?;
    let val_len = u32::try_from(val.len()).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "sort run value exceeds u32::MAX",
        )
    })?;
    let mut hdr = [0u8; 8];
    hdr[..4].copy_from_slice(&key_len.to_le_bytes());
    hdr[4..8].copy_from_slice(&val_len.to_le_bytes());
    w.write_all(&hdr)?;
    w.write_all(key)?;
    w.write_all(val)?;
    Ok(())
}

/// Streaming reader for one compressed sorted run file.
struct DiskRunReader {
    reader: BufReader<zstd::stream::read::Decoder<'static, BufReader<File>>>,
    path: PathBuf,
}

impl DiskRunReader {
    fn open(path: &Path) -> Result<Self, StateError> {
        let file = File::open(path).map_err(|e| {
            StateError::Snapshot(format!("open sort run '{}': {e}", path.display()))
        })?;
        let file_buf = BufReader::with_capacity(MERGE_FILE_BUF_BYTES, file);
        let dec = zstd::stream::read::Decoder::with_buffer(file_buf).map_err(|e| {
            StateError::Snapshot(format!(
                "init zstd decoder for sort run '{}': {e}",
                path.display()
            ))
        })?;
        Ok(Self {
            reader: BufReader::with_capacity(MERGE_DEC_BUF_BYTES, dec),
            path: path.to_path_buf(),
        })
    }

    /// Reads the next `(key, val)` into caller-owned reusable buffers. Returns `Ok(false)` at EOF.
    fn read_next(
        &mut self,
        key_buf: &mut Vec<u8>,
        val_buf: &mut Vec<u8>,
    ) -> Result<bool, StateError> {
        let mut hdr = [0u8; 8];
        let mut filled = 0usize;
        while filled < hdr.len() {
            let n = self.reader.read(&mut hdr[filled..]).map_err(|e| {
                StateError::Snapshot(format!("read sort run '{}': {e}", self.path.display()))
            })?;
            if n == 0 {
                if filled == 0 {
                    return Ok(false);
                }
                return Err(StateError::Snapshot(format!(
                    "truncated record header in sort run '{}'",
                    self.path.display()
                )));
            }
            filled += n;
        }
        let key_len = u32::from_le_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]) as usize;
        let val_len = u32::from_le_bytes([hdr[4], hdr[5], hdr[6], hdr[7]]) as usize;
        key_buf.resize(key_len, 0);
        val_buf.resize(val_len, 0);
        self.reader.read_exact(key_buf).map_err(|e| {
            StateError::Snapshot(format!("read sort run key '{}': {e}", self.path.display()))
        })?;
        self.reader.read_exact(val_buf).map_err(|e| {
            StateError::Snapshot(format!(
                "read sort run value '{}': {e}",
                self.path.display()
            ))
        })?;
        Ok(true)
    }
}

/// In-memory cursor over a sorted [`SortArena`] (eliminates spilling the final arena to disk).
struct MemRunReader<'a> {
    data: &'a [u8],
    records: &'a [RecordRef],
    pos: usize,
    deduped: u64,
}

impl<'a> MemRunReader<'a> {
    fn new(arena: &'a SortArena) -> Self {
        Self {
            data: &arena.data,
            records: &arena.records,
            pos: 0,
            deduped: 0,
        }
    }

    fn read_next(&mut self, key_buf: &mut Vec<u8>, val_buf: &mut Vec<u8>) -> bool {
        let mut last_emitted: Option<&[u8]> = None;
        if self.pos > 0 {
            last_emitted = Some(self.records[self.pos - 1].key(self.data));
        }
        while self.pos < self.records.len() {
            let rec = self.records[self.pos];
            self.pos += 1;
            let k = rec.key(self.data);
            if last_emitted == Some(k) {
                self.deduped += 1;
                continue;
            }
            let v = rec.val(self.data);
            key_buf.clear();
            key_buf.extend_from_slice(k);
            val_buf.clear();
            val_buf.extend_from_slice(v);
            return true;
        }
        false
    }
}

enum MergeSource<'a> {
    Disk(DiskRunReader),
    Mem(MemRunReader<'a>),
}

impl MergeSource<'_> {
    fn read_next(
        &mut self,
        key_buf: &mut Vec<u8>,
        val_buf: &mut Vec<u8>,
    ) -> Result<bool, StateError> {
        match self {
            Self::Disk(r) => r.read_next(key_buf, val_buf),
            Self::Mem(r) => Ok(r.read_next(key_buf, val_buf)),
        }
    }
}

/// Entry in the k-way min-heap.
///
/// Ordered so [`BinaryHeap::pop`] (which pops the maximum `Ord`) yields:
/// 1. The **smallest** `key` lexicographically.
/// 2. On equal `key`, the **largest** `run_id` (most recent record = exact last-write-wins).
struct MergeEntry {
    key: Vec<u8>,
    val: Vec<u8>,
    run_id: usize,
    source_idx: usize,
}

impl PartialEq for MergeEntry {
    fn eq(&self, other: &Self) -> bool {
        self.key == other.key && self.run_id == other.run_id
    }
}

impl Eq for MergeEntry {}

impl PartialOrd for MergeEntry {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for MergeEntry {
    fn cmp(&self, other: &Self) -> Ordering {
        // Reverse key ordering (min-heap on key), normal run_id ordering (max-heap on run_id).
        other
            .key
            .cmp(&self.key)
            .then_with(|| self.run_id.cmp(&other.run_id))
    }
}

/// Per-section bounded-RAM parallel external merge sorter.
///
/// Supports arbitrary out-of-order and duplicate keys with exact last-write-wins semantics,
/// streaming strictly ascending unique `(key, value)` pairs into a [`crate::BulkLoadWriter`].
pub(crate) struct SlotSorter {
    active: SortArena,
    /// Declared BEFORE `run_dir` AND explicitly joined in `Drop` so no background thread holds an
    /// open file handle when `TempRunDir::drop` deletes the directory (critical on Windows).
    spiller: Option<SpillerHandle>,
    run_dir: Option<TempRunDir>,
    runs: Vec<SpilledRun>,
    run_budget: usize,
    temp_base: Option<PathBuf>,
    next_run_id: usize,
    next_seq: u64,
    rows_pushed: u64,
    deduped_total: u64,
    is_strictly_ascending: bool,
    has_last: bool,
    last_key_off: u64,
    last_key_len: u32,
}

impl SlotSorter {
    /// Creates a new sorter with total RAM budget `sort_memory_bytes` (split in half for
    /// double-buffered asynchronous spilling) and optional spill directory parent `temp_base`.
    pub(crate) fn new(sort_memory_bytes: usize, temp_base: Option<PathBuf>) -> Self {
        let run_budget = (sort_memory_bytes / 2).max(MIN_RUN_BUDGET_BYTES);
        Self {
            active: SortArena::new(),
            spiller: None,
            run_dir: None,
            runs: Vec::new(),
            run_budget,
            temp_base,
            next_run_id: 0,
            next_seq: 0,
            rows_pushed: 0,
            deduped_total: 0,
            is_strictly_ascending: true,
            has_last: false,
            last_key_off: 0,
            last_key_len: 0,
        }
    }

    /// Returns `true` if no records have been pushed to this sorter.
    #[inline]
    pub(crate) fn is_empty(&self) -> bool {
        self.rows_pushed == 0
    }

    /// Pushes one `(key, value)` record into the active flat arena, triggering an asynchronous
    /// parallel sort + compressed spill when the half-budget is reached.
    #[inline]
    pub(crate) fn push(&mut self, key: &[u8], val: &[u8]) -> Result<(), StateError> {
        let key_len_u32 = u32::try_from(key.len())
            .map_err(|_| StateError::Snapshot("sort key exceeds u32::MAX".to_owned()))?;
        if self.is_strictly_ascending {
            if self.has_last {
                let start = self.last_key_off as usize;
                let end = start + self.last_key_len as usize;
                if &self.active.data[start..end] >= key {
                    self.is_strictly_ascending = false;
                }
            }
            if self.is_strictly_ascending {
                self.last_key_off = self.active.data.len() as u64;
                self.last_key_len = key_len_u32;
                self.has_last = true;
            }
        }

        let seq = self.next_seq;
        self.next_seq = self.next_seq.wrapping_add(1);
        self.active.push(key, val, seq)?;
        self.rows_pushed += 1;

        if self.active.approx_bytes() >= self.run_budget {
            self.spill_active()?;
        }
        Ok(())
    }

    fn ensure_run_dir(&mut self) -> Result<&TempRunDir, StateError> {
        if self.run_dir.is_none() {
            let base = require_temp_base(self.temp_base.as_deref())?;
            self.run_dir = Some(TempRunDir::create_in(base)?);
        }
        Ok(self.run_dir.as_ref().expect("run_dir initialized"))
    }

    fn spill_active(&mut self) -> Result<(), StateError> {
        if self.active.is_empty() {
            return Ok(());
        }
        self.is_strictly_ascending = false;
        self.has_last = false;

        let run_id = self.next_run_id;
        self.next_run_id += 1;
        let path = self
            .ensure_run_dir()?
            .run_path(&format!("run_{run_id:06}.bin.zst"));

        if self.spiller.is_none() {
            self.spiller = Some(SpillerHandle::spawn()?);
        }
        let spiller = self.spiller.as_mut().expect("spiller spawned");
        let recycled = if let Some((done_run, arena)) = spiller.wait_in_flight()? {
            self.deduped_total = self.deduped_total.saturating_add(done_run.deduped);
            self.runs.push(done_run);
            arena
        } else {
            SortArena::new()
        };

        let full_arena = std::mem::replace(&mut self.active, recycled);
        spiller.submit(SpillJob {
            run_id,
            path,
            arena: full_arena,
        })?;
        Ok(())
    }

    /// Consumes all buffered and spilled records, invoking `emit(key, value)` in strictly
    /// ascending unique key order (exact last-write-wins for duplicates), verifies exact
    /// row-count accounting (`emitted + deduped == rows_pushed`), and deletes all temp run files.
    ///
    /// Returns the number of unique `(key, value)` pairs emitted.
    pub(crate) fn drain_into<F>(self, emit: F) -> Result<u64, StateError>
    where
        F: FnMut(&[u8], &[u8]) -> Result<(), StateError>,
    {
        let (emitted, _deduped) = self.drain_into_counted(emit)?;
        Ok(emitted)
    }

    /// Like [`Self::drain_into`], returning `(emitted, deduped)` after verifying
    /// `emitted + deduped == rows_pushed`.
    pub(crate) fn drain_into_counted<F>(mut self, mut emit: F) -> Result<(u64, u64), StateError>
    where
        F: FnMut(&[u8], &[u8]) -> Result<(), StateError>,
    {
        if let Some(mut spiller) = self.spiller.take() {
            let wait_res = spiller.wait_in_flight();
            let join_res = spiller.shutdown_checked();
            if let Some((done_run, _recycled)) = wait_res? {
                self.deduped_total = self.deduped_total.saturating_add(done_run.deduped);
                self.runs.push(done_run);
            }
            join_res?;
        }

        // Fast path: everything fit in RAM (zero temp disk I/O).
        if self.runs.is_empty() {
            if self.active.is_empty() {
                if self.rows_pushed != 0 {
                    return Err(StateError::Snapshot(format!(
                        "SlotSorter row-count mismatch: pushed={} but active arena is empty",
                        self.rows_pushed
                    )));
                }
                return Ok((0, 0));
            }
            let (emitted, deduped) = if self.is_strictly_ascending {
                let data = &self.active.data;
                let mut count = 0u64;
                for rec in &self.active.records {
                    emit(rec.key(data), rec.val(data))?;
                    count += 1;
                }
                (count, 0u64)
            } else {
                parallel_sort_records(&mut self.active.records, &self.active.data);
                let data = &self.active.data;
                let mut prev_key: Option<&[u8]> = None;
                let mut count = 0u64;
                let mut dup = 0u64;
                for rec in &self.active.records {
                    let key = rec.key(data);
                    if prev_key == Some(key) {
                        dup += 1;
                        continue;
                    }
                    prev_key = Some(key);
                    emit(key, rec.val(data))?;
                    count += 1;
                }
                (count, dup)
            };
            self.active.clear();
            let total_deduped = self.deduped_total.saturating_add(deduped);
            if emitted.saturating_add(total_deduped) != self.rows_pushed {
                return Err(StateError::Snapshot(format!(
                    "SlotSorter in-RAM row-count accounting mismatch: pushed={} != emitted({emitted}) + deduped({total_deduped})",
                    self.rows_pushed
                )));
            }
            return Ok((emitted, total_deduped));
        }

        // External k-way merge path across spilled runs + optional in-RAM tail arena.
        self.runs.sort_unstable_by_key(|r| r.run_id);

        // Multi-pass reduction if run count exceeds MAX_MERGE_FANIN (e.g. tiny sort_memory_bytes
        // on a massive section). Each super-run replaces a contiguous range of runs, preserving
        // exact chronological run_id ordering for last-write-wins deduplication.
        let mut pass = 0usize;
        while self.runs.len() > MAX_MERGE_FANIN {
            let mut next_runs = Vec::with_capacity(self.runs.len().div_ceil(MAX_MERGE_FANIN));
            let old_runs = std::mem::take(&mut self.runs);
            let mut batch_iter = old_runs.into_iter();
            let mut super_idx = 0usize;
            loop {
                let batch: Vec<SpilledRun> = batch_iter.by_ref().take(MAX_MERGE_FANIN).collect();
                if batch.is_empty() {
                    break;
                }
                if batch.len() == 1 {
                    next_runs.push(batch.into_iter().next().expect("single run"));
                    continue;
                }
                let max_run_id = batch.last().expect("non-empty batch").run_id;
                let super_path = self
                    .ensure_run_dir()?
                    .run_path(&format!("merge_p{pass:02}_{super_idx:06}.bin.zst"));
                super_idx += 1;
                let merge_deduped = merge_disk_runs_to_file(&batch, &super_path)?;
                self.deduped_total = self.deduped_total.saturating_add(merge_deduped);
                for consumed in batch {
                    let _ = fs::remove_file(&consumed.path);
                }
                next_runs.push(SpilledRun {
                    run_id: max_run_id,
                    path: super_path,
                    deduped: 0,
                });
            }
            self.runs = next_runs;
            pass += 1;
        }

        // Sort optional final in-RAM arena directly in memory so we avoid writing it to disk.
        let has_mem_tail = !self.active.is_empty();
        if has_mem_tail {
            parallel_sort_records(&mut self.active.records, &self.active.data);
        }

        let mut sources: Vec<(usize, MergeSource<'_>)> =
            Vec::with_capacity(self.runs.len() + usize::from(has_mem_tail));
        for run in &self.runs {
            sources.push((
                run.run_id,
                MergeSource::Disk(DiskRunReader::open(&run.path)?),
            ));
        }
        if has_mem_tail {
            sources.push((
                usize::MAX,
                MergeSource::Mem(MemRunReader::new(&self.active)),
            ));
        }

        let (emitted, merge_deduped) = kway_merge_sources(&mut sources, &mut emit)?;
        let mem_tail_deduped: u64 = sources
            .iter()
            .map(|(_, s)| match s {
                MergeSource::Mem(m) => m.deduped,
                MergeSource::Disk(_) => 0,
            })
            .sum();

        // Drop open file readers before deleting the temporary run directory (Windows safety).
        drop(sources);
        self.runs.clear();
        self.active.clear();
        self.run_dir = None;

        let total_deduped = self
            .deduped_total
            .saturating_add(merge_deduped)
            .saturating_add(mem_tail_deduped);
        if emitted.saturating_add(total_deduped) != self.rows_pushed {
            return Err(StateError::Snapshot(format!(
                "SlotSorter external merge row-count accounting mismatch: pushed={} != emitted({emitted}) + deduped({total_deduped})",
                self.rows_pushed
            )));
        }
        Ok((emitted, total_deduped))
    }
}

impl Drop for SlotSorter {
    fn drop(&mut self) {
        if let Some(spiller) = self.spiller.take() {
            spiller.shutdown_for_drop();
        }
        self.run_dir = None;
    }
}

fn merge_disk_runs_to_file(runs: &[SpilledRun], out_path: &Path) -> Result<u64, StateError> {
    let mut sources: Vec<(usize, MergeSource<'_>)> = Vec::with_capacity(runs.len());
    for run in runs {
        sources.push((
            run.run_id,
            MergeSource::Disk(DiskRunReader::open(&run.path)?),
        ));
    }
    let file = File::create(out_path).map_err(|e| {
        StateError::Snapshot(format!(
            "create merged sort run '{}': {e}",
            out_path.display()
        ))
    })?;
    let buf_w = BufWriter::with_capacity(SPILL_WRITE_BUF_BYTES, file);
    let mut enc = zstd::stream::write::Encoder::new(buf_w, SPILL_ZSTD_LEVEL).map_err(|e| {
        StateError::Snapshot(format!(
            "init zstd encoder for merged run '{}': {e}",
            out_path.display()
        ))
    })?;

    let (_emitted, deduped) = kway_merge_sources(&mut sources, &mut |k, v| {
        write_run_record(&mut enc, k, v).map_err(|e| {
            StateError::Snapshot(format!(
                "write merged sort run '{}': {e}",
                out_path.display()
            ))
        })
    })?;

    let mut buf_w = enc.finish().map_err(|e| {
        StateError::Snapshot(format!(
            "finish zstd merged run '{}': {e}",
            out_path.display()
        ))
    })?;
    buf_w.flush().map_err(|e| {
        StateError::Snapshot(format!("flush merged run '{}': {e}", out_path.display()))
    })?;
    Ok(deduped)
}

fn kway_merge_sources<F>(
    sources: &mut [(usize, MergeSource<'_>)],
    emit: &mut F,
) -> Result<(u64, u64), StateError>
where
    F: FnMut(&[u8], &[u8]) -> Result<(), StateError>,
{
    let mut heap: BinaryHeap<MergeEntry> = BinaryHeap::with_capacity(sources.len());
    for (idx, (run_id, src)) in sources.iter_mut().enumerate() {
        let mut key = Vec::new();
        let mut val = Vec::new();
        if src.read_next(&mut key, &mut val)? {
            heap.push(MergeEntry {
                key,
                val,
                run_id: *run_id,
                source_idx: idx,
            });
        }
    }

    let mut last_key: Vec<u8> = Vec::new();
    let mut has_last = false;
    let mut emitted = 0u64;
    let mut deduped = 0u64;

    while let Some(mut entry) = heap.pop() {
        if !has_last || entry.key.as_slice() != last_key.as_slice() {
            emit(&entry.key, &entry.val)?;
            last_key.clear();
            last_key.extend_from_slice(&entry.key);
            has_last = true;
            emitted += 1;
        } else {
            deduped += 1;
        }
        let (_, src) = &mut sources[entry.source_idx];
        if src.read_next(&mut entry.key, &mut entry.val)? {
            heap.push(entry);
        }
    }

    Ok((emitted, deduped))
}

// ============================================================================
// Range-Partitioned Radix Bucketing + 2-for-1 Compact Index Sorter + Skew Guard
// ============================================================================

/// Write buffer per radix bucket file (`64 KiB` keeps 64 concurrent zstd `-3` buckets under ~40 MiB).
const RADIX_BUCKET_WRITE_BUF_BYTES: usize = 64 * 1024;

/// Maximum rows buffered per sub-chunk when streaming into a radix bucket file (bounds staging RAM
/// to O(1) even for Vaulta's 166M-row single-`tid` chunks while preserving chunk-order metadata).
const BUCKET_SUBCHUNK_MAX_ROWS: usize = 8_192;

/// Number of secondary top-byte radix sub-buckets used to shatter extreme single-`tid` skew
/// (e.g. Vaulta's two 166M-row `index256_object` tables -> 64 × ~100 MiB sub-buckets!).
const SEC_RADIX_SUBBUCKETS: usize = 64;

/// Picks an adaptive radix bucket count `P` based on configured RAM budget:
/// - `>= 128 MiB` -> `64` buckets (production / Vaulta scale)
/// - `>= 16 MiB` -> `32` buckets
/// - `< 16 MiB` -> `8` buckets (tiny forced-spill unit tests)
#[inline]
fn choose_radix_bucket_count(sort_memory_bytes: usize) -> usize {
    if sort_memory_bytes >= 128 * 1024 * 1024 {
        64
    } else if sort_memory_bytes >= 16 * 1024 * 1024 {
        32
    } else {
        8
    }
}

/// Computes compact `u32` lexicographical ranks for `table_id_map` (`Vec<(code, scope, table)>`)
/// using zero `HashMap` allocations (~79 MiB for Vaulta's 19.9M `table_id` rows).
///
/// Equal `(code, scope, table)` triples receive identical ranks; strictly ascending triples
/// receive strictly ascending ranks in `0..unique_tables`.
pub(crate) fn compute_tid_ranks(table_id_map: &[(u64, u64, u64)]) -> (Arc<Vec<u32>>, u32) {
    let n = table_id_map.len();
    if n == 0 {
        return (Arc::new(Vec::new()), 0);
    }
    let mut order: Vec<u32> = (0..n as u32).collect();
    parallel_sort_by(&mut order, |&a, &b| {
        table_id_map[a as usize].cmp(&table_id_map[b as usize])
    });
    let mut ranks = vec![0u32; n];
    let mut rank = 0u32;
    for (pos, &tid) in order.iter().enumerate() {
        if pos > 0 && table_id_map[order[pos - 1] as usize] != table_id_map[tid as usize] {
            rank += 1;
        }
        ranks[tid as usize] = rank;
    }
    (Arc::new(ranks), rank + 1)
}

#[inline]
fn rank_to_bucket(rank: u32, num_ranks: u32, num_buckets: usize) -> usize {
    if num_ranks == 0 || num_buckets <= 1 {
        return 0;
    }
    (((u64::from(rank)) * (num_buckets as u64)) / u64::from(num_ranks))
        .min((num_buckets - 1) as u64) as usize
}

/// Generic multi-threaded parallel sort (`std::thread::scope` chunk sort + parallel pairwise merge).
fn parallel_sort_by<T, F>(items: &mut Vec<T>, cmp: F)
where
    T: Copy + Send + Sync,
    F: Fn(&T, &T) -> Ordering + Sync,
{
    let n = items.len();
    if n <= 1 {
        return;
    }
    let threads = thread::available_parallelism()
        .map(NonZeroUsize::get)
        .unwrap_or(1)
        .clamp(1, MAX_SORT_THREADS);
    if n < PARALLEL_SORT_MIN_RECORDS || threads <= 1 {
        items.sort_unstable_by(&cmp);
        return;
    }
    let chunks = threads.min(n / (PARALLEL_SORT_MIN_RECORDS / 2)).max(1);
    if chunks <= 1 {
        items.sort_unstable_by(&cmp);
        return;
    }

    let chunk_size = n.div_ceil(chunks);
    let mut bounds: Vec<usize> = Vec::with_capacity(chunks + 1);
    let mut pos = 0usize;
    while pos < n {
        bounds.push(pos);
        pos = pos.saturating_add(chunk_size).min(n);
    }
    bounds.push(n);

    thread::scope(|s| {
        let mut rest = items.as_mut_slice();
        let cmp_ref = &cmp;
        for win in bounds.windows(2) {
            let len = win[1] - win[0];
            let (head, tail) = rest.split_at_mut(len);
            rest = tail;
            s.spawn(move || {
                head.sort_unstable_by(cmp_ref);
            });
        }
    });

    let mut scratch: Vec<T> = vec![items[0]; n];
    let mut src_is_items = true;
    while bounds.len() > 2 {
        let (src, dst) = if src_is_items {
            (items.as_slice(), scratch.as_mut_slice())
        } else {
            (scratch.as_slice(), items.as_mut_slice())
        };
        let mut next_bounds = Vec::with_capacity(bounds.len().div_ceil(2) + 1);
        next_bounds.push(0);
        let cmp_ref = &cmp;
        thread::scope(|s| {
            let mut dst_rest = dst;
            let mut i = 0usize;
            while i + 2 < bounds.len() {
                let start = bounds[i];
                let mid = bounds[i + 1];
                let end = bounds[i + 2];
                let left = &src[start..mid];
                let right = &src[mid..end];
                let (out, tail) = dst_rest.split_at_mut(end - start);
                dst_rest = tail;
                next_bounds.push(end);
                s.spawn(move || {
                    let (mut li, mut ri, mut oi) = (0usize, 0usize, 0usize);
                    while li < left.len() && ri < right.len() {
                        if cmp_ref(&left[li], &right[ri]) != Ordering::Greater {
                            out[oi] = left[li];
                            li += 1;
                        } else {
                            out[oi] = right[ri];
                            ri += 1;
                        }
                        oi += 1;
                    }
                    if li < left.len() {
                        out[oi..oi + (left.len() - li)].copy_from_slice(&left[li..]);
                    } else if ri < right.len() {
                        out[oi..oi + (right.len() - ri)].copy_from_slice(&right[ri..]);
                    }
                });
                i += 2;
            }
            if i + 1 < bounds.len() {
                let start = bounds[i];
                let end = bounds[i + 1];
                dst_rest.copy_from_slice(&src[start..end]);
                next_bounds.push(end);
            }
        });
        bounds = next_bounds;
        src_is_items = !src_is_items;
    }
    if !src_is_items {
        std::mem::swap(items, &mut scratch);
    }
}

struct ZstdBucketWriter {
    path: PathBuf,
    encoder: Option<zstd::stream::write::Encoder<'static, BufWriter<File>>>,
}

impl ZstdBucketWriter {
    fn create(path: PathBuf) -> Result<Self, StateError> {
        let file = File::create(&path).map_err(|e| {
            StateError::Snapshot(format!("create radix bucket '{}': {e}", path.display()))
        })?;
        let buf = BufWriter::with_capacity(RADIX_BUCKET_WRITE_BUF_BYTES, file);
        let enc = zstd::stream::write::Encoder::new(buf, SPILL_ZSTD_LEVEL).map_err(|e| {
            StateError::Snapshot(format!(
                "init zstd encoder for bucket '{}': {e}",
                path.display()
            ))
        })?;
        Ok(Self {
            path,
            encoder: Some(enc),
        })
    }

    #[inline]
    fn write_all(&mut self, bytes: &[u8]) -> Result<(), StateError> {
        self.encoder
            .as_mut()
            .expect("bucket writer open")
            .write_all(bytes)
            .map_err(|e| {
                StateError::Snapshot(format!("write radix bucket '{}': {e}", self.path.display()))
            })
    }

    fn finish(mut self) -> Result<PathBuf, StateError> {
        if let Some(enc) = self.encoder.take() {
            let mut buf = enc.finish().map_err(|e| {
                StateError::Snapshot(format!(
                    "finish zstd radix bucket '{}': {e}",
                    self.path.display()
                ))
            })?;
            buf.flush().map_err(|e| {
                StateError::Snapshot(format!("flush radix bucket '{}': {e}", self.path.display()))
            })?;
        }
        Ok(self.path)
    }
}

fn open_zstd_bucket_reader(
    path: &Path,
) -> Result<BufReader<zstd::stream::read::Decoder<'static, BufReader<File>>>, StateError> {
    let file = File::open(path).map_err(|e| {
        StateError::Snapshot(format!("open radix bucket '{}': {e}", path.display()))
    })?;
    let file_buf = BufReader::with_capacity(MERGE_FILE_BUF_BYTES, file);
    let dec = zstd::stream::read::Decoder::with_buffer(file_buf).map_err(|e| {
        StateError::Snapshot(format!(
            "init zstd decoder for radix bucket '{}': {e}",
            path.display()
        ))
    })?;
    Ok(BufReader::with_capacity(MERGE_DEC_BUF_BYTES, dec))
}

fn read_exact_or_eof<R: Read>(r: &mut R, dst: &mut [u8], path: &Path) -> Result<bool, StateError> {
    let mut filled = 0usize;
    while filled < dst.len() {
        let n = r.read(&mut dst[filled..]).map_err(|e| {
            StateError::Snapshot(format!("read radix bucket '{}': {e}", path.display()))
        })?;
        if n == 0 {
            if filled == 0 {
                return Ok(false);
            }
            return Err(StateError::Snapshot(format!(
                "truncated header in radix bucket '{}'",
                path.display()
            )));
        }
        filled += n;
    }
    Ok(true)
}

// ----------------------------------------------------------------------------
// 1. KvRadixBucketer (SEC_KEY_VALUE: compact per-tid chunks + chunk-order fast
//    path + tid_rank radix bucketing + pipelined drain + skew fallback)
// ----------------------------------------------------------------------------

#[derive(Clone, Copy)]
struct KvChunkDesc {
    tid: u32,
    tid_rank: u32,
    data_off: u64,
    row_count: u32,
    min_pk: u64,
    max_pk: u64,
    is_strictly_asc: bool,
}

#[derive(Clone, Copy)]
struct KvRowRef {
    tid_rank: u32,
    tid: u32,
    pk: u64,
    val_off: u64,
    val_len: u32,
    seq: u64,
}

enum PreparedKvBucket {
    /// All chunks are strictly ascending and non-overlapping: zero row-level sorting!
    ChunkOrdered {
        data: Vec<u8>,
        chunks: Vec<KvChunkDesc>,
        path: Option<PathBuf>,
    },
    /// At least one chunk was unsorted or overlapped: row-level parallel sorted + dedup ready.
    RowSorted {
        data: Vec<u8>,
        rows: Vec<KvRowRef>,
        path: Option<PathBuf>,
    },
    /// Extreme single-`tid` skew exceeding `sort_memory_bytes`: stream through external `SlotSorter`.
    Skewed { path: PathBuf },
}

struct KvBucketFiles {
    writers: Vec<Option<ZstdBucketWriter>>,
    paths: Vec<Option<PathBuf>>,
    bucket_bytes: Vec<u64>,
    num_buckets: usize,
}

/// Purpose-built range-partitioned radix bucketer for `SEC_KEY_VALUE` (Vaulta's 265M rows / 20.5 GiB).
///
/// Stores rows compactly without repeating 24-byte `(code, scope, table)` per row, keeps small
/// sections 100% in RAM, switches seamlessly to `tid_rank` zstd `-3` buckets when exceeding
/// `sort_memory_bytes`, uses a zero-row-sort chunk-order fast path when chunks are ascending and
/// non-overlapping, pipelines bucket preparation on a background thread while MDBX appends, and
/// falls back to external `SlotSorter` on any skewed bucket exceeding `sort_memory_bytes`.
pub(crate) struct KvRadixBucketer {
    tid_ranks: Arc<Vec<u32>>,
    num_ranks: u32,
    sort_memory_bytes: usize,
    temp_base: Option<PathBuf>,
    run_dir: Option<TempRunDir>,
    rows_pushed: u64,
    // In-RAM staging (used until total exceeds `sort_memory_bytes`) OR per-subchunk staging when bucketed.
    data: Vec<u8>,
    chunks: Vec<KvChunkDesc>,
    buckets: Option<KvBucketFiles>,
    // Active chunk tracking.
    cur_tid: u32,
    cur_tid_rank: u32,
    cur_data_off: u64,
    cur_row_count: u32,
    cur_min_pk: u64,
    cur_max_pk: u64,
    cur_last_pk: u64,
    cur_is_asc: bool,
}

impl KvRadixBucketer {
    pub(crate) fn new(
        tid_ranks: Arc<Vec<u32>>,
        num_ranks: u32,
        sort_memory_bytes: usize,
        temp_base: Option<PathBuf>,
    ) -> Self {
        Self {
            tid_ranks,
            num_ranks,
            sort_memory_bytes: sort_memory_bytes.max(MIN_RUN_BUDGET_BYTES * 2),
            temp_base,
            run_dir: None,
            rows_pushed: 0,
            data: Vec::new(),
            chunks: Vec::new(),
            buckets: None,
            cur_tid: 0,
            cur_tid_rank: 0,
            cur_data_off: 0,
            cur_row_count: 0,
            cur_min_pk: 0,
            cur_max_pk: 0,
            cur_last_pk: 0,
            cur_is_asc: true,
        }
    }

    #[inline]
    pub(crate) fn begin_chunk(&mut self, tid: u32) -> Result<(), StateError> {
        let rank = *self.tid_ranks.get(tid as usize).ok_or_else(|| {
            StateError::Snapshot(format!(
                "kv begin_chunk: tid {tid} out of bounds (tid_ranks len={})",
                self.tid_ranks.len()
            ))
        })?;
        self.cur_tid = tid;
        self.cur_tid_rank = rank;
        self.cur_data_off = self.data.len() as u64;
        self.cur_row_count = 0;
        self.cur_min_pk = u64::MAX;
        self.cur_max_pk = 0;
        self.cur_last_pk = 0;
        self.cur_is_asc = true;
        Ok(())
    }

    #[inline]
    pub(crate) fn push_row(&mut self, pk: u64, encoded_kv_val: &[u8]) -> Result<(), StateError> {
        let val_len = u32::try_from(encoded_kv_val.len())
            .map_err(|_| StateError::Snapshot("kv value exceeds u32::MAX".to_owned()))?;
        if self.cur_row_count == 0 {
            self.cur_min_pk = pk;
            self.cur_max_pk = pk;
            self.cur_last_pk = pk;
        } else {
            if pk <= self.cur_last_pk {
                self.cur_is_asc = false;
            }
            if pk < self.cur_min_pk {
                self.cur_min_pk = pk;
            }
            if pk > self.cur_max_pk {
                self.cur_max_pk = pk;
            }
            self.cur_last_pk = pk;
        }
        self.data.extend_from_slice(&pk.to_le_bytes());
        self.data.extend_from_slice(&val_len.to_le_bytes());
        self.data.extend_from_slice(encoded_kv_val);
        self.cur_row_count = self.cur_row_count.checked_add(1).ok_or_else(|| {
            StateError::Snapshot("kv chunk row_count exceeds u32::MAX".to_owned())
        })?;
        self.rows_pushed += 1;

        if self.buckets.is_some() {
            if self.cur_row_count as usize >= BUCKET_SUBCHUNK_MAX_ROWS
                || self.data.len() >= 1024 * 1024
            {
                self.flush_cur_subchunk_to_bucket()?;
            }
        } else {
            let approx = self.data.len().saturating_add(
                self.chunks
                    .len()
                    .saturating_mul(std::mem::size_of::<KvChunkDesc>()),
            );
            if approx >= self.sort_memory_bytes {
                self.commit_cur_in_ram_chunk();
                self.transition_to_buckets()?;
                // Continue current `tid` cleanly in bucketed mode.
                self.cur_data_off = 0;
                self.cur_row_count = 0;
                self.cur_min_pk = u64::MAX;
                self.cur_max_pk = 0;
                self.cur_last_pk = 0;
                self.cur_is_asc = true;
            }
        }
        Ok(())
    }

    #[inline]
    pub(crate) fn end_chunk(&mut self) -> Result<(), StateError> {
        if self.cur_row_count == 0 {
            return Ok(());
        }
        if self.buckets.is_some() {
            self.flush_cur_subchunk_to_bucket()?;
        } else {
            self.commit_cur_in_ram_chunk();
        }
        Ok(())
    }

    fn commit_cur_in_ram_chunk(&mut self) {
        if self.cur_row_count == 0 {
            return;
        }
        self.chunks.push(KvChunkDesc {
            tid: self.cur_tid,
            tid_rank: self.cur_tid_rank,
            data_off: self.cur_data_off,
            row_count: self.cur_row_count,
            min_pk: self.cur_min_pk,
            max_pk: self.cur_max_pk,
            is_strictly_asc: self.cur_is_asc,
        });
        self.cur_row_count = 0;
    }

    fn transition_to_buckets(&mut self) -> Result<(), StateError> {
        let num_buckets = choose_radix_bucket_count(self.sort_memory_bytes);
        if self.run_dir.is_none() {
            let base = require_temp_base(self.temp_base.as_deref())?;
            self.run_dir = Some(TempRunDir::create_in(base)?);
        }
        let mut files = KvBucketFiles {
            writers: (0..num_buckets).map(|_| None).collect(),
            paths: (0..num_buckets).map(|_| None).collect(),
            bucket_bytes: vec![0u64; num_buckets],
            num_buckets,
        };
        let old_data = std::mem::take(&mut self.data);
        let old_chunks = std::mem::take(&mut self.chunks);
        let dir_ref = self.run_dir.as_ref().expect("run_dir initialized");

        for (idx, chunk) in old_chunks.iter().enumerate() {
            let start = chunk.data_off as usize;
            let end = old_chunks
                .get(idx + 1)
                .map_or(old_data.len(), |next| next.data_off as usize);
            let payload = &old_data[start..end];
            write_kv_chunk_to_bucket(
                dir_ref,
                &mut files,
                chunk.tid,
                chunk.tid_rank,
                self.num_ranks,
                chunk.row_count,
                chunk.is_strictly_asc,
                chunk.min_pk,
                chunk.max_pk,
                payload,
            )?;
        }
        self.buckets = Some(files);
        Ok(())
    }

    fn flush_cur_subchunk_to_bucket(&mut self) -> Result<(), StateError> {
        if self.cur_row_count == 0 {
            return Ok(());
        }
        let dir_ref = self.run_dir.as_ref().expect("run_dir initialized");
        let files = self.buckets.as_mut().expect("buckets initialized");
        write_kv_chunk_to_bucket(
            dir_ref,
            files,
            self.cur_tid,
            self.cur_tid_rank,
            self.num_ranks,
            self.cur_row_count,
            self.cur_is_asc,
            self.cur_min_pk,
            self.cur_max_pk,
            &self.data,
        )?;
        self.data.clear();
        self.cur_data_off = 0;
        self.cur_row_count = 0;
        self.cur_min_pk = u64::MAX;
        self.cur_max_pk = 0;
        self.cur_last_pk = 0;
        self.cur_is_asc = true;
        Ok(())
    }

    /// Drains all KV rows in strictly ascending `(code, scope, table, pk)` order into `bulk`
    /// using zero-allocation stack keys, pipelined background bucket preparation, and automatic
    /// skew fallback.
    pub(crate) fn drain_into<F>(
        mut self,
        table_id_map: &[(u64, u64, u64)],
        bulk: &mut dyn BulkLoadWriter,
        mut on_row: F,
    ) -> Result<(), StateError>
    where
        F: FnMut(u64),
    {
        self.end_chunk()?;

        // Fast path: everything fit in RAM -> ZERO disk spill!
        let Some(files) = self.buckets.take() else {
            if self.chunks.is_empty() {
                if self.rows_pushed != 0 {
                    return Err(StateError::Snapshot(format!(
                        "KvRadixBucketer row-count mismatch: pushed={} but chunks empty",
                        self.rows_pushed
                    )));
                }
                return Ok(());
            }
            let data = std::mem::take(&mut self.data);
            let chunks = std::mem::take(&mut self.chunks);
            let prepared = prepare_kv_in_ram(data, chunks, None)?;
            let mut merged = 0u64;
            let mut deduped = 0u64;
            emit_prepared_kv_bucket(
                prepared,
                table_id_map,
                self.sort_memory_bytes,
                self.temp_base.as_deref(),
                bulk,
                &mut merged,
                &mut deduped,
                &mut on_row,
            )?;
            if merged.saturating_add(deduped) != self.rows_pushed {
                return Err(StateError::Snapshot(format!(
                    "KvRadixBucketer in-RAM row-count accounting mismatch: pushed={} != emitted({merged}) + deduped({deduped})",
                    self.rows_pushed
                )));
            }
            return Ok(());
        };

        // Close all bucket writers cleanly before reading.
        let mut bucket_jobs: Vec<(PathBuf, u64)> = Vec::new();
        for (b, w_opt) in files.writers.into_iter().enumerate() {
            if let Some(writer) = w_opt {
                let path = writer.finish()?;
                let raw_bytes = files.bucket_bytes[b];
                if raw_bytes > 0 {
                    bucket_jobs.push((path, raw_bytes));
                }
            }
        }

        let tid_ranks = Arc::clone(&self.tid_ranks);
        let sort_mem = self.sort_memory_bytes;
        // Rendezvous channel (capacity 0): at most 1 bucket draining + 1 preparing in flight
        // simultaneously (never 3 prepared buckets resident at once!).
        let (tx, rx) = mpsc::sync_channel::<Result<PreparedKvBucket, StateError>>(0);
        let prep_handle = thread::Builder::new()
            .name("antelope-kv-prep".to_owned())
            .spawn(move || {
                for (path, raw_bytes) in bucket_jobs {
                    let res = if raw_bytes as usize > sort_mem {
                        Ok(PreparedKvBucket::Skewed { path })
                    } else {
                        load_and_prepare_kv_bucket(path, &tid_ranks)
                    };
                    if tx.send(res).is_err() {
                        break;
                    }
                }
            })
            .map_err(|e| StateError::Snapshot(format!("spawn kv bucket prep thread: {e}")))?;

        let mut merged = 0u64;
        let mut deduped = 0u64;
        let mut drain_err: Option<StateError> = None;
        for item in &rx {
            match item {
                Ok(prepared) => {
                    if let Err(e) = emit_prepared_kv_bucket(
                        prepared,
                        table_id_map,
                        self.sort_memory_bytes,
                        self.temp_base.as_deref(),
                        bulk,
                        &mut merged,
                        &mut deduped,
                        &mut on_row,
                    ) {
                        drain_err = Some(e);
                        break;
                    }
                }
                Err(e) => {
                    drain_err = Some(e);
                    break;
                }
            }
        }
        // Drop `rx` explicitly so worker unblocks if we broke out early, then join BEFORE
        // `self.run_dir` drops (Windows safety) and propagate any worker panic!
        drop(rx);
        let join_res = prep_handle.join();
        self.run_dir = None;
        if let Some(e) = drain_err {
            return Err(e);
        }
        if join_res.is_err() {
            return Err(StateError::Snapshot(
                "kv bucket prep worker thread panicked".to_owned(),
            ));
        }
        if merged.saturating_add(deduped) != self.rows_pushed {
            return Err(StateError::Snapshot(format!(
                "KvRadixBucketer row-count accounting mismatch: pushed={} != emitted({merged}) + deduped({deduped})",
                self.rows_pushed
            )));
        }
        Ok(())
    }
}

#[allow(clippy::too_many_arguments)]
fn write_kv_chunk_to_bucket(
    dir: &TempRunDir,
    files: &mut KvBucketFiles,
    tid: u32,
    tid_rank: u32,
    num_ranks: u32,
    row_count: u32,
    is_asc: bool,
    min_pk: u64,
    max_pk: u64,
    payload: &[u8],
) -> Result<(), StateError> {
    let b = rank_to_bucket(tid_rank, num_ranks, files.num_buckets);
    if files.writers[b].is_none() {
        let path = dir.run_path(&format!("kv_b{b:03}.bin.zst"));
        files.paths[b] = Some(path.clone());
        files.writers[b] = Some(ZstdBucketWriter::create(path)?);
    }
    let w = files.writers[b].as_mut().expect("bucket writer created");
    let payload_len = u64::try_from(payload.len())
        .map_err(|_| StateError::Snapshot("kv bucket chunk payload exceeds u64::MAX".to_owned()))?;
    // 33-byte header: tid:4 | row_count:4 | payload_len:8 | is_asc:1 | min_pk:8 | max_pk:8
    let mut hdr = [0u8; 33];
    hdr[0..4].copy_from_slice(&tid.to_le_bytes());
    hdr[4..8].copy_from_slice(&row_count.to_le_bytes());
    hdr[8..16].copy_from_slice(&payload_len.to_le_bytes());
    hdr[16] = u8::from(is_asc);
    hdr[17..25].copy_from_slice(&min_pk.to_le_bytes());
    hdr[25..33].copy_from_slice(&max_pk.to_le_bytes());
    w.write_all(&hdr)?;
    w.write_all(payload)?;
    files.bucket_bytes[b] = files.bucket_bytes[b]
        .saturating_add(payload_len)
        .saturating_add(u64::from(row_count) * 40);
    Ok(())
}

fn load_and_prepare_kv_bucket(
    path: PathBuf,
    tid_ranks: &[u32],
) -> Result<PreparedKvBucket, StateError> {
    let mut reader = open_zstd_bucket_reader(&path)?;
    let mut data: Vec<u8> = Vec::new();
    let mut chunks: Vec<KvChunkDesc> = Vec::new();
    let mut hdr = [0u8; 33];

    while read_exact_or_eof(&mut reader, &mut hdr, &path)? {
        let tid = u32::from_le_bytes(hdr[0..4].try_into().expect("4 bytes"));
        let row_count = u32::from_le_bytes(hdr[4..8].try_into().expect("4 bytes"));
        let payload_len_u64 = u64::from_le_bytes(hdr[8..16].try_into().expect("8 bytes"));
        let payload_len = usize::try_from(payload_len_u64).map_err(|_| {
            StateError::Snapshot(format!(
                "kv bucket '{}' payload_len {payload_len_u64} overflows usize",
                path.display()
            ))
        })?;
        let is_strictly_asc = hdr[16] != 0;
        let min_pk = u64::from_le_bytes(hdr[17..25].try_into().expect("8 bytes"));
        let max_pk = u64::from_le_bytes(hdr[25..33].try_into().expect("8 bytes"));
        let tid_rank = *tid_ranks.get(tid as usize).ok_or_else(|| {
            StateError::Snapshot(format!(
                "corrupt kv bucket '{}': tid {tid} out of bounds (len={})",
                path.display(),
                tid_ranks.len()
            ))
        })?;
        let data_off = data.len() as u64;
        let new_len = data.len().checked_add(payload_len).ok_or_else(|| {
            StateError::Snapshot(format!(
                "kv bucket '{}' buffer size overflow",
                path.display()
            ))
        })?;
        data.resize(new_len, 0);
        reader
            .read_exact(&mut data[data_off as usize..])
            .map_err(|e| {
                StateError::Snapshot(format!("read kv bucket payload '{}': {e}", path.display()))
            })?;
        chunks.push(KvChunkDesc {
            tid,
            tid_rank,
            data_off,
            row_count,
            min_pk,
            max_pk,
            is_strictly_asc,
        });
    }
    drop(reader);
    prepare_kv_in_ram(data, chunks, Some(path))
}

fn prepare_kv_in_ram(
    data: Vec<u8>,
    mut chunks: Vec<KvChunkDesc>,
    path: Option<PathBuf>,
) -> Result<PreparedKvBucket, StateError> {
    // Chunk-order fast path: if every chunk has strictly ascending `pk`s AND sorting chunk
    // descriptors by `(tid_rank, min_pk)` yields strictly non-overlapping `pk` ranges within
    // every `tid_rank`, ZERO row-level sorting is needed!
    let all_asc = chunks.iter().all(|c| c.is_strictly_asc);
    if all_asc {
        let mut sorted_chunks = chunks.clone();
        sorted_chunks.sort_unstable_by(|a, b| {
            a.tid_rank
                .cmp(&b.tid_rank)
                .then_with(|| a.min_pk.cmp(&b.min_pk))
        });
        let non_overlapping = sorted_chunks
            .windows(2)
            .all(|w| w[0].tid_rank < w[1].tid_rank || w[0].max_pk < w[1].min_pk);
        if non_overlapping {
            return Ok(PreparedKvBucket::ChunkOrdered {
                data,
                chunks: sorted_chunks,
                path,
            });
        }
    }

    // Fallback: row-level parallel sort + last-write-wins dedup (preserves arrival `seq` from
    // original chunk order!).
    let total_rows: usize = chunks.iter().map(|c| c.row_count as usize).sum();
    let mut rows: Vec<KvRowRef> = Vec::with_capacity(total_rows);
    let mut seq = 0u64;
    for c in chunks.drain(..) {
        let mut off = usize::try_from(c.data_off)
            .map_err(|_| StateError::Snapshot("kv chunk offset overflow".to_owned()))?;
        for _ in 0..c.row_count {
            let hdr_slice = data.get(off..off + 12).ok_or_else(|| {
                StateError::Snapshot("corrupt kv bucket: truncated row header".to_owned())
            })?;
            let pk = u64::from_le_bytes(hdr_slice[0..8].try_into().expect("8 bytes"));
            let val_len = u32::from_le_bytes(hdr_slice[8..12].try_into().expect("4 bytes"));
            let val_start = off + 12;
            let val_end = val_start.checked_add(val_len as usize).ok_or_else(|| {
                StateError::Snapshot("corrupt kv bucket: row value length overflow".to_owned())
            })?;
            if val_end > data.len() {
                return Err(StateError::Snapshot(
                    "corrupt kv bucket: truncated row value payload".to_owned(),
                ));
            }
            rows.push(KvRowRef {
                tid_rank: c.tid_rank,
                tid: c.tid,
                pk,
                val_off: val_start as u64,
                val_len,
                seq,
            });
            seq += 1;
            off = val_end;
        }
    }
    parallel_sort_by(&mut rows, |a, b| {
        a.tid_rank
            .cmp(&b.tid_rank)
            .then_with(|| a.pk.cmp(&b.pk))
            .then_with(|| b.seq.cmp(&a.seq))
    });
    Ok(PreparedKvBucket::RowSorted { data, rows, path })
}

#[allow(clippy::too_many_arguments)]
fn emit_prepared_kv_bucket<F>(
    prepared: PreparedKvBucket,
    table_id_map: &[(u64, u64, u64)],
    sort_memory_bytes: usize,
    temp_base: Option<&Path>,
    bulk: &mut dyn BulkLoadWriter,
    merged: &mut u64,
    deduped: &mut u64,
    on_row: &mut F,
) -> Result<(), StateError>
where
    F: FnMut(u64),
{
    match prepared {
        PreparedKvBucket::ChunkOrdered { data, chunks, path } => {
            let mut key = [0u8; 32];
            for c in chunks {
                let &(code, scope, table) = table_id_map.get(c.tid as usize).ok_or_else(|| {
                    StateError::Snapshot(format!("corrupt kv bucket: tid {} out of bounds", c.tid))
                })?;
                key[..24].copy_from_slice(&encode_table_key(code, scope, table));
                let mut off = usize::try_from(c.data_off)
                    .map_err(|_| StateError::Snapshot("kv chunk offset overflow".to_owned()))?;
                for _ in 0..c.row_count {
                    let hdr_slice = data.get(off..off + 12).ok_or_else(|| {
                        StateError::Snapshot("corrupt kv bucket: truncated row header".to_owned())
                    })?;
                    let pk = u64::from_le_bytes(hdr_slice[0..8].try_into().expect("8 bytes"));
                    let val_len =
                        u32::from_le_bytes(hdr_slice[8..12].try_into().expect("4 bytes")) as usize;
                    let val_start = off + 12;
                    let val_end = val_start.checked_add(val_len).ok_or_else(|| {
                        StateError::Snapshot("corrupt kv bucket: value len overflow".to_owned())
                    })?;
                    let val_slice = data.get(val_start..val_end).ok_or_else(|| {
                        StateError::Snapshot("corrupt kv bucket: truncated row value".to_owned())
                    })?;
                    key[24..32].copy_from_slice(&pk.to_be_bytes());
                    bulk.append_sorted(StorageSlot::KeyValue, &key, val_slice)?;
                    off = val_end;
                    *merged += 1;
                    if (*merged & PROGRESS_BATCH_MASK) == 0 {
                        on_row(*merged);
                    }
                }
            }
            if let Some(p) = path {
                let _ = fs::remove_file(p);
            }
            Ok(())
        }
        PreparedKvBucket::RowSorted { data, rows, path } => {
            let mut prev: Option<(u32, u64)> = None;
            let mut cur_tid = u32::MAX;
            let mut key = [0u8; 32];
            for r in rows {
                if prev == Some((r.tid_rank, r.pk)) {
                    *deduped += 1;
                    continue;
                }
                prev = Some((r.tid_rank, r.pk));
                if r.tid != cur_tid {
                    let &(code, scope, table) =
                        table_id_map.get(r.tid as usize).ok_or_else(|| {
                            StateError::Snapshot(format!(
                                "corrupt kv row: tid {} out of bounds",
                                r.tid
                            ))
                        })?;
                    key[..24].copy_from_slice(&encode_table_key(code, scope, table));
                    cur_tid = r.tid;
                }
                key[24..32].copy_from_slice(&r.pk.to_be_bytes());
                let start = r.val_off as usize;
                let end = start + r.val_len as usize;
                let val_slice = data.get(start..end).ok_or_else(|| {
                    StateError::Snapshot("corrupt kv row: value slice out of bounds".to_owned())
                })?;
                bulk.append_sorted(StorageSlot::KeyValue, &key, val_slice)?;
                *merged += 1;
                if (*merged & PROGRESS_BATCH_MASK) == 0 {
                    on_row(*merged);
                }
            }
            if let Some(p) = path {
                let _ = fs::remove_file(p);
            }
            Ok(())
        }
        PreparedKvBucket::Skewed { path } => {
            // Extreme skew fallback: stream bucket file through bounded-RAM external `SlotSorter`
            // so peak RAM stays strictly <= `sort_memory_bytes` even if 1 single `tid` owns 100%!
            let base = require_temp_base(temp_base)?;
            let mut sorter = SlotSorter::new(sort_memory_bytes, Some(base.to_path_buf()));
            let mut reader = open_zstd_bucket_reader(&path)?;
            let mut hdr = [0u8; 33];
            let mut payload: Vec<u8> = Vec::new();
            let mut key = [0u8; 32];
            while read_exact_or_eof(&mut reader, &mut hdr, &path)? {
                let tid = u32::from_le_bytes(hdr[0..4].try_into().expect("4 bytes"));
                let row_count = u32::from_le_bytes(hdr[4..8].try_into().expect("4 bytes"));
                let payload_len_u64 = u64::from_le_bytes(hdr[8..16].try_into().expect("8 bytes"));
                let payload_len = usize::try_from(payload_len_u64).map_err(|_| {
                    StateError::Snapshot(format!(
                        "skewed kv bucket '{}' payload_len {payload_len_u64} overflows usize",
                        path.display()
                    ))
                })?;
                let &(code, scope, table) = table_id_map.get(tid as usize).ok_or_else(|| {
                    StateError::Snapshot(format!(
                        "corrupt skewed kv bucket '{}': tid {tid} out of bounds",
                        path.display()
                    ))
                })?;
                key[..24].copy_from_slice(&encode_table_key(code, scope, table));
                payload.resize(payload_len, 0);
                reader.read_exact(&mut payload).map_err(|e| {
                    StateError::Snapshot(format!("read skewed kv bucket '{}': {e}", path.display()))
                })?;
                let mut off = 0usize;
                for _ in 0..row_count {
                    let hdr_slice = payload.get(off..off + 12).ok_or_else(|| {
                        StateError::Snapshot(format!(
                            "corrupt skewed kv bucket '{}': truncated row header",
                            path.display()
                        ))
                    })?;
                    let pk = u64::from_le_bytes(hdr_slice[0..8].try_into().expect("8 bytes"));
                    let val_len =
                        u32::from_le_bytes(hdr_slice[8..12].try_into().expect("4 bytes")) as usize;
                    let val_start = off + 12;
                    let val_end = val_start.checked_add(val_len).ok_or_else(|| {
                        StateError::Snapshot(format!(
                            "corrupt skewed kv bucket '{}': value len overflow",
                            path.display()
                        ))
                    })?;
                    let val_slice = payload.get(val_start..val_end).ok_or_else(|| {
                        StateError::Snapshot(format!(
                            "corrupt skewed kv bucket '{}': truncated row value",
                            path.display()
                        ))
                    })?;
                    key[24..32].copy_from_slice(&pk.to_be_bytes());
                    sorter.push(&key, val_slice)?;
                    off = val_end;
                }
            }
            drop(reader);
            let _ = fs::remove_file(&path);
            let (_emitted, sub_deduped) = sorter.drain_into_counted(|k, v| {
                bulk.append_sorted(StorageSlot::KeyValue, k, v)?;
                *merged += 1;
                if (*merged & PROGRESS_BATCH_MASK) == 0 {
                    on_row(*merged);
                }
                Ok(())
            })?;
            *deduped = deduped.saturating_add(sub_deduped);
            Ok(())
        }
    }
}

// ----------------------------------------------------------------------------
// 2. CompactIndexEntry + IndexBucketer<E> (ALL 5 secondary index sections,
//    2-for-1 single-spill bucketing + giant single-tid skew sub-bucketing!)
// ----------------------------------------------------------------------------

pub(crate) trait CompactIndexEntry: Copy + Send + Sync + 'static {
    const PRIMARY_SLOT: StorageSlot;
    const SECONDARY_SLOT: StorageSlot;
    /// Fixed compact wire size per row inside a bucket chunk (excludes `tid`, stored once per chunk).
    const WIRE_BYTES: usize;
    /// Whether equal `(sec, pk)` secondary duplicates can carry distinct values (`IdxDouble` /
    /// `IdxLongDouble` `-0.0` vs `+0.0` raw bits) and thus require stable last-write-wins sorting.
    /// For `Idx64`/`Idx128`/`Idx256`, the secondary value is always `&[]`, so unstable sort is exact.
    const NEEDS_STABLE_SECONDARY_DEDUP: bool;
    /// Compact secondary-only representation (drops `tid` and `payer`, 8-byte aligned) used during
    /// per-`tid_rank` 256-way MSB radix secondary sorting.
    type SecItem: Copy + Send + Sync + 'static;

    fn write_wire(&self, out: &mut [u8]);
    fn read_wire(tid: u32, buf: &[u8]) -> Self;
    fn tid(&self) -> u32;
    fn pk(&self) -> u64;
    /// Top byte (`0..=255`) of the big-endian sortable secondary key, used for 256-way / 64-way
    /// MSB radix partitioning on large tables (e.g. Vaulta's 166M-row `index256_object` tids!).
    fn sec_top_byte(&self) -> u8;
    fn cmp_secondary(&self, other: &Self) -> Ordering;
    fn eq_secondary(&self, other: &Self) -> bool;
    fn to_sec_item(&self) -> Self::SecItem;
    fn sec_item_top_byte(item: &Self::SecItem) -> u8;
    fn cmp_sec_item(a: &Self::SecItem, b: &Self::SecItem) -> Ordering;
    fn eq_sec_item_key(a: &Self::SecItem, b: &Self::SecItem) -> bool;
    fn emit_primary_with_prefix(
        &self,
        prefix: &[u8; 24],
        bulk: &mut dyn BulkLoadWriter,
    ) -> Result<(), StateError>;
    fn emit_secondary_with_prefix(
        &self,
        prefix: &[u8; 24],
        bulk: &mut dyn BulkLoadWriter,
    ) -> Result<(), StateError>;
    fn emit_sec_item_with_prefix(
        item: &Self::SecItem,
        prefix: &[u8; 24],
        bulk: &mut dyn BulkLoadWriter,
    ) -> Result<(), StateError>;
    fn push_primary_to_sorter(
        &self,
        code: u64,
        scope: u64,
        table: u64,
        sorter: &mut SlotSorter,
    ) -> Result<(), StateError>;
    fn push_secondary_to_sorter(
        &self,
        code: u64,
        scope: u64,
        table: u64,
        sorter: &mut SlotSorter,
    ) -> Result<(), StateError>;
}

#[derive(Clone, Copy)]
pub(crate) struct Sec64Item {
    sec: u64,
    pk: u64,
}

#[derive(Clone, Copy)]
pub(crate) struct Idx64Entry {
    pub(crate) tid: u32,
    pub(crate) pk: u64,
    pub(crate) payer: u64,
    pub(crate) secondary: u64,
}

impl CompactIndexEntry for Idx64Entry {
    const PRIMARY_SLOT: StorageSlot = StorageSlot::Index64;
    const SECONDARY_SLOT: StorageSlot = StorageSlot::Index64BySecondary;
    const WIRE_BYTES: usize = 24;
    const NEEDS_STABLE_SECONDARY_DEDUP: bool = false;
    type SecItem = Sec64Item;

    #[inline]
    fn write_wire(&self, out: &mut [u8]) {
        out[0..8].copy_from_slice(&self.pk.to_le_bytes());
        out[8..16].copy_from_slice(&self.payer.to_le_bytes());
        out[16..24].copy_from_slice(&self.secondary.to_le_bytes());
    }
    #[inline]
    fn read_wire(tid: u32, buf: &[u8]) -> Self {
        Self {
            tid,
            pk: u64::from_le_bytes(buf[0..8].try_into().expect("8 bytes")),
            payer: u64::from_le_bytes(buf[8..16].try_into().expect("8 bytes")),
            secondary: u64::from_le_bytes(buf[16..24].try_into().expect("8 bytes")),
        }
    }
    #[inline]
    fn tid(&self) -> u32 {
        self.tid
    }
    #[inline]
    fn pk(&self) -> u64 {
        self.pk
    }
    #[inline]
    fn sec_top_byte(&self) -> u8 {
        (self.secondary >> 56) as u8
    }
    #[inline]
    fn cmp_secondary(&self, other: &Self) -> Ordering {
        self.secondary.cmp(&other.secondary)
    }
    #[inline]
    fn eq_secondary(&self, other: &Self) -> bool {
        self.secondary == other.secondary
    }
    #[inline]
    fn to_sec_item(&self) -> Self::SecItem {
        Sec64Item {
            sec: self.secondary,
            pk: self.pk,
        }
    }
    #[inline]
    fn sec_item_top_byte(item: &Self::SecItem) -> u8 {
        (item.sec >> 56) as u8
    }
    #[inline]
    fn cmp_sec_item(a: &Self::SecItem, b: &Self::SecItem) -> Ordering {
        a.sec.cmp(&b.sec).then_with(|| a.pk.cmp(&b.pk))
    }
    #[inline]
    fn eq_sec_item_key(a: &Self::SecItem, b: &Self::SecItem) -> bool {
        a.sec == b.sec && a.pk == b.pk
    }
    #[inline]
    fn emit_primary_with_prefix(
        &self,
        prefix: &[u8; 24],
        bulk: &mut dyn BulkLoadWriter,
    ) -> Result<(), StateError> {
        let key = encode_primary_row_key_with_prefix(prefix, self.pk);
        let mut val = [0u8; 16];
        val[..8].copy_from_slice(&self.payer.to_le_bytes());
        val[8..16].copy_from_slice(&self.secondary.to_le_bytes());
        bulk.append_sorted(Self::PRIMARY_SLOT, &key, &val)
    }
    #[inline]
    fn emit_secondary_with_prefix(
        &self,
        prefix: &[u8; 24],
        bulk: &mut dyn BulkLoadWriter,
    ) -> Result<(), StateError> {
        let mut key = [0u8; 40];
        key[..24].copy_from_slice(prefix);
        key[24..32].copy_from_slice(&self.secondary.to_be_bytes());
        key[32..40].copy_from_slice(&self.pk.to_be_bytes());
        bulk.append_sorted(Self::SECONDARY_SLOT, &key, &[])
    }
    #[inline]
    fn emit_sec_item_with_prefix(
        item: &Self::SecItem,
        prefix: &[u8; 24],
        bulk: &mut dyn BulkLoadWriter,
    ) -> Result<(), StateError> {
        let mut key = [0u8; 40];
        key[..24].copy_from_slice(prefix);
        key[24..32].copy_from_slice(&item.sec.to_be_bytes());
        key[32..40].copy_from_slice(&item.pk.to_be_bytes());
        bulk.append_sorted(Self::SECONDARY_SLOT, &key, &[])
    }
    fn push_primary_to_sorter(
        &self,
        code: u64,
        scope: u64,
        table: u64,
        sorter: &mut SlotSorter,
    ) -> Result<(), StateError> {
        let key = encode_primary_row_key(code, scope, table, self.pk);
        let mut val = [0u8; 16];
        val[..8].copy_from_slice(&self.payer.to_le_bytes());
        val[8..16].copy_from_slice(&self.secondary.to_le_bytes());
        sorter.push(&key, &val)
    }
    fn push_secondary_to_sorter(
        &self,
        code: u64,
        scope: u64,
        table: u64,
        sorter: &mut SlotSorter,
    ) -> Result<(), StateError> {
        let key = encode_idx64_secondary_key(code, scope, table, self.secondary, self.pk);
        sorter.push(&key, &[])
    }
}

#[derive(Clone, Copy)]
pub(crate) struct Sec128Item {
    sec_hi: u64,
    sec_lo: u64,
    pk: u64,
}

#[derive(Clone, Copy)]
pub(crate) struct Idx128Entry {
    pub(crate) tid: u32,
    pub(crate) pk: u64,
    pub(crate) payer: u64,
    pub(crate) secondary: u128,
}

impl CompactIndexEntry for Idx128Entry {
    const PRIMARY_SLOT: StorageSlot = StorageSlot::Index128;
    const SECONDARY_SLOT: StorageSlot = StorageSlot::Index128BySecondary;
    const WIRE_BYTES: usize = 32;
    const NEEDS_STABLE_SECONDARY_DEDUP: bool = false;
    type SecItem = Sec128Item;

    #[inline]
    fn write_wire(&self, out: &mut [u8]) {
        out[0..8].copy_from_slice(&self.pk.to_le_bytes());
        out[8..16].copy_from_slice(&self.payer.to_le_bytes());
        out[16..32].copy_from_slice(&self.secondary.to_le_bytes());
    }
    #[inline]
    fn read_wire(tid: u32, buf: &[u8]) -> Self {
        Self {
            tid,
            pk: u64::from_le_bytes(buf[0..8].try_into().expect("8 bytes")),
            payer: u64::from_le_bytes(buf[8..16].try_into().expect("8 bytes")),
            secondary: u128::from_le_bytes(buf[16..32].try_into().expect("16 bytes")),
        }
    }
    #[inline]
    fn tid(&self) -> u32 {
        self.tid
    }
    #[inline]
    fn pk(&self) -> u64 {
        self.pk
    }
    #[inline]
    fn sec_top_byte(&self) -> u8 {
        (self.secondary >> 120) as u8
    }
    #[inline]
    fn cmp_secondary(&self, other: &Self) -> Ordering {
        self.secondary.cmp(&other.secondary)
    }
    #[inline]
    fn eq_secondary(&self, other: &Self) -> bool {
        self.secondary == other.secondary
    }
    #[inline]
    fn to_sec_item(&self) -> Self::SecItem {
        Sec128Item {
            sec_hi: (self.secondary >> 64) as u64,
            sec_lo: self.secondary as u64,
            pk: self.pk,
        }
    }
    #[inline]
    fn sec_item_top_byte(item: &Self::SecItem) -> u8 {
        (item.sec_hi >> 56) as u8
    }
    #[inline]
    fn cmp_sec_item(a: &Self::SecItem, b: &Self::SecItem) -> Ordering {
        a.sec_hi
            .cmp(&b.sec_hi)
            .then_with(|| a.sec_lo.cmp(&b.sec_lo))
            .then_with(|| a.pk.cmp(&b.pk))
    }
    #[inline]
    fn eq_sec_item_key(a: &Self::SecItem, b: &Self::SecItem) -> bool {
        a.sec_hi == b.sec_hi && a.sec_lo == b.sec_lo && a.pk == b.pk
    }
    #[inline]
    fn emit_primary_with_prefix(
        &self,
        prefix: &[u8; 24],
        bulk: &mut dyn BulkLoadWriter,
    ) -> Result<(), StateError> {
        let key = encode_primary_row_key_with_prefix(prefix, self.pk);
        let mut val = [0u8; 24];
        val[..8].copy_from_slice(&self.payer.to_le_bytes());
        val[8..24].copy_from_slice(&self.secondary.to_le_bytes());
        bulk.append_sorted(Self::PRIMARY_SLOT, &key, &val)
    }
    #[inline]
    fn emit_secondary_with_prefix(
        &self,
        prefix: &[u8; 24],
        bulk: &mut dyn BulkLoadWriter,
    ) -> Result<(), StateError> {
        let mut key = [0u8; 48];
        key[..24].copy_from_slice(prefix);
        key[24..40].copy_from_slice(&self.secondary.to_be_bytes());
        key[40..48].copy_from_slice(&self.pk.to_be_bytes());
        bulk.append_sorted(Self::SECONDARY_SLOT, &key, &[])
    }
    #[inline]
    fn emit_sec_item_with_prefix(
        item: &Self::SecItem,
        prefix: &[u8; 24],
        bulk: &mut dyn BulkLoadWriter,
    ) -> Result<(), StateError> {
        let mut key = [0u8; 48];
        key[..24].copy_from_slice(prefix);
        key[24..32].copy_from_slice(&item.sec_hi.to_be_bytes());
        key[32..40].copy_from_slice(&item.sec_lo.to_be_bytes());
        key[40..48].copy_from_slice(&item.pk.to_be_bytes());
        bulk.append_sorted(Self::SECONDARY_SLOT, &key, &[])
    }
    fn push_primary_to_sorter(
        &self,
        code: u64,
        scope: u64,
        table: u64,
        sorter: &mut SlotSorter,
    ) -> Result<(), StateError> {
        let key = encode_primary_row_key(code, scope, table, self.pk);
        let mut val = [0u8; 24];
        val[..8].copy_from_slice(&self.payer.to_le_bytes());
        val[8..24].copy_from_slice(&self.secondary.to_le_bytes());
        sorter.push(&key, &val)
    }
    fn push_secondary_to_sorter(
        &self,
        code: u64,
        scope: u64,
        table: u64,
        sorter: &mut SlotSorter,
    ) -> Result<(), StateError> {
        let key = encode_idx128_secondary_key(code, scope, table, self.secondary, self.pk);
        sorter.push(&key, &[])
    }
}

/// Compact 40-byte secondary-only `index256` item (8-byte aligned, dropping `tid` & `payer`).
#[derive(Clone, Copy)]
pub(crate) struct Sec256Item {
    lo_hi: u64,
    lo_lo: u64,
    hi_hi: u64,
    hi_lo: u64,
    pk: u64,
}

#[derive(Clone, Copy)]
pub(crate) struct Idx256Entry {
    pub(crate) tid: u32,
    pub(crate) pk: u64,
    pub(crate) payer: u64,
    pub(crate) lo: u128,
    pub(crate) hi: u128,
}

impl CompactIndexEntry for Idx256Entry {
    const PRIMARY_SLOT: StorageSlot = StorageSlot::Index256;
    const SECONDARY_SLOT: StorageSlot = StorageSlot::Index256BySecondary;
    const WIRE_BYTES: usize = 48;
    const NEEDS_STABLE_SECONDARY_DEDUP: bool = false;
    type SecItem = Sec256Item;

    #[inline]
    fn write_wire(&self, out: &mut [u8]) {
        out[0..8].copy_from_slice(&self.pk.to_le_bytes());
        out[8..16].copy_from_slice(&self.payer.to_le_bytes());
        out[16..32].copy_from_slice(&self.lo.to_le_bytes());
        out[32..48].copy_from_slice(&self.hi.to_le_bytes());
    }
    #[inline]
    fn read_wire(tid: u32, buf: &[u8]) -> Self {
        Self {
            tid,
            pk: u64::from_le_bytes(buf[0..8].try_into().expect("8 bytes")),
            payer: u64::from_le_bytes(buf[8..16].try_into().expect("8 bytes")),
            lo: u128::from_le_bytes(buf[16..32].try_into().expect("16 bytes")),
            hi: u128::from_le_bytes(buf[32..48].try_into().expect("16 bytes")),
        }
    }
    #[inline]
    fn tid(&self) -> u32 {
        self.tid
    }
    #[inline]
    fn pk(&self) -> u64 {
        self.pk
    }
    #[inline]
    fn sec_top_byte(&self) -> u8 {
        // `Key256::to_sortable_bytes` puts `lo.to_be_bytes()` first, then `hi.to_be_bytes()`.
        (self.lo >> 120) as u8
    }
    #[inline]
    fn cmp_secondary(&self, other: &Self) -> Ordering {
        self.lo.cmp(&other.lo).then_with(|| self.hi.cmp(&other.hi))
    }
    #[inline]
    fn eq_secondary(&self, other: &Self) -> bool {
        self.lo == other.lo && self.hi == other.hi
    }
    #[inline]
    fn to_sec_item(&self) -> Self::SecItem {
        Sec256Item {
            lo_hi: (self.lo >> 64) as u64,
            lo_lo: self.lo as u64,
            hi_hi: (self.hi >> 64) as u64,
            hi_lo: self.hi as u64,
            pk: self.pk,
        }
    }
    #[inline]
    fn sec_item_top_byte(item: &Self::SecItem) -> u8 {
        (item.lo_hi >> 56) as u8
    }
    #[inline]
    fn cmp_sec_item(a: &Self::SecItem, b: &Self::SecItem) -> Ordering {
        a.lo_hi
            .cmp(&b.lo_hi)
            .then_with(|| a.lo_lo.cmp(&b.lo_lo))
            .then_with(|| a.hi_hi.cmp(&b.hi_hi))
            .then_with(|| a.hi_lo.cmp(&b.hi_lo))
            .then_with(|| a.pk.cmp(&b.pk))
    }
    #[inline]
    fn eq_sec_item_key(a: &Self::SecItem, b: &Self::SecItem) -> bool {
        a.lo_hi == b.lo_hi
            && a.lo_lo == b.lo_lo
            && a.hi_hi == b.hi_hi
            && a.hi_lo == b.hi_lo
            && a.pk == b.pk
    }
    #[inline]
    fn emit_primary_with_prefix(
        &self,
        prefix: &[u8; 24],
        bulk: &mut dyn BulkLoadWriter,
    ) -> Result<(), StateError> {
        let key = encode_primary_row_key_with_prefix(prefix, self.pk);
        let mut val = [0u8; 40];
        val[..8].copy_from_slice(&self.payer.to_le_bytes());
        val[8..24].copy_from_slice(&self.lo.to_le_bytes());
        val[24..40].copy_from_slice(&self.hi.to_le_bytes());
        bulk.append_sorted(Self::PRIMARY_SLOT, &key, &val)
    }
    #[inline]
    fn emit_secondary_with_prefix(
        &self,
        prefix: &[u8; 24],
        bulk: &mut dyn BulkLoadWriter,
    ) -> Result<(), StateError> {
        let mut key = [0u8; 64];
        key[..24].copy_from_slice(prefix);
        key[24..40].copy_from_slice(&self.lo.to_be_bytes());
        key[40..56].copy_from_slice(&self.hi.to_be_bytes());
        key[56..64].copy_from_slice(&self.pk.to_be_bytes());
        bulk.append_sorted(Self::SECONDARY_SLOT, &key, &[])
    }
    #[inline]
    fn emit_sec_item_with_prefix(
        item: &Self::SecItem,
        prefix: &[u8; 24],
        bulk: &mut dyn BulkLoadWriter,
    ) -> Result<(), StateError> {
        let mut key = [0u8; 64];
        key[..24].copy_from_slice(prefix);
        key[24..32].copy_from_slice(&item.lo_hi.to_be_bytes());
        key[32..40].copy_from_slice(&item.lo_lo.to_be_bytes());
        key[40..48].copy_from_slice(&item.hi_hi.to_be_bytes());
        key[48..56].copy_from_slice(&item.hi_lo.to_be_bytes());
        key[56..64].copy_from_slice(&item.pk.to_be_bytes());
        bulk.append_sorted(Self::SECONDARY_SLOT, &key, &[])
    }
    fn push_primary_to_sorter(
        &self,
        code: u64,
        scope: u64,
        table: u64,
        sorter: &mut SlotSorter,
    ) -> Result<(), StateError> {
        let key = encode_primary_row_key(code, scope, table, self.pk);
        let secondary = Key256([self.lo, self.hi]);
        let mut val = [0u8; 40];
        val[..8].copy_from_slice(&self.payer.to_le_bytes());
        val[8..40].copy_from_slice(&secondary.to_le_bytes());
        sorter.push(&key, &val)
    }
    fn push_secondary_to_sorter(
        &self,
        code: u64,
        scope: u64,
        table: u64,
        sorter: &mut SlotSorter,
    ) -> Result<(), StateError> {
        let secondary = Key256([self.lo, self.hi]);
        let key = encode_idx256_secondary_key(code, scope, table, secondary, self.pk);
        sorter.push(&key, &[])
    }
}

#[derive(Clone, Copy)]
pub(crate) struct SecDoubleItem {
    sortable: u64,
    pk: u64,
    bits: u64,
}

#[derive(Clone, Copy)]
pub(crate) struct IdxDoubleEntry {
    pub(crate) tid: u32,
    pub(crate) pk: u64,
    pub(crate) payer: u64,
    pub(crate) bits: u64,
    pub(crate) sortable: u64,
}

impl IdxDoubleEntry {
    #[inline]
    pub(crate) fn new(tid: u32, pk: u64, payer: u64, bits: u64) -> Result<Self, StateError> {
        let sec_key = Float64Key::from_bits(bits)?;
        let sortable = u64::from_be_bytes(sec_key.to_sortable_bytes());
        Ok(Self {
            tid,
            pk,
            payer,
            bits,
            sortable,
        })
    }
}

impl CompactIndexEntry for IdxDoubleEntry {
    const PRIMARY_SLOT: StorageSlot = StorageSlot::IndexDouble;
    const SECONDARY_SLOT: StorageSlot = StorageSlot::IndexDoubleBySecondary;
    const WIRE_BYTES: usize = 32;
    const NEEDS_STABLE_SECONDARY_DEDUP: bool = true;
    type SecItem = SecDoubleItem;

    #[inline]
    fn write_wire(&self, out: &mut [u8]) {
        out[0..8].copy_from_slice(&self.pk.to_le_bytes());
        out[8..16].copy_from_slice(&self.payer.to_le_bytes());
        out[16..24].copy_from_slice(&self.bits.to_le_bytes());
        out[24..32].copy_from_slice(&self.sortable.to_le_bytes());
    }
    #[inline]
    fn read_wire(tid: u32, buf: &[u8]) -> Self {
        Self {
            tid,
            pk: u64::from_le_bytes(buf[0..8].try_into().expect("8 bytes")),
            payer: u64::from_le_bytes(buf[8..16].try_into().expect("8 bytes")),
            bits: u64::from_le_bytes(buf[16..24].try_into().expect("8 bytes")),
            sortable: u64::from_le_bytes(buf[24..32].try_into().expect("8 bytes")),
        }
    }
    #[inline]
    fn tid(&self) -> u32 {
        self.tid
    }
    #[inline]
    fn pk(&self) -> u64 {
        self.pk
    }
    #[inline]
    fn sec_top_byte(&self) -> u8 {
        (self.sortable >> 56) as u8
    }
    #[inline]
    fn cmp_secondary(&self, other: &Self) -> Ordering {
        self.sortable.cmp(&other.sortable)
    }
    #[inline]
    fn eq_secondary(&self, other: &Self) -> bool {
        self.sortable == other.sortable
    }
    #[inline]
    fn to_sec_item(&self) -> Self::SecItem {
        SecDoubleItem {
            sortable: self.sortable,
            pk: self.pk,
            bits: self.bits,
        }
    }
    #[inline]
    fn sec_item_top_byte(item: &Self::SecItem) -> u8 {
        (item.sortable >> 56) as u8
    }
    #[inline]
    fn cmp_sec_item(a: &Self::SecItem, b: &Self::SecItem) -> Ordering {
        a.sortable.cmp(&b.sortable).then_with(|| a.pk.cmp(&b.pk))
    }
    #[inline]
    fn eq_sec_item_key(a: &Self::SecItem, b: &Self::SecItem) -> bool {
        a.sortable == b.sortable && a.pk == b.pk
    }
    #[inline]
    fn emit_primary_with_prefix(
        &self,
        prefix: &[u8; 24],
        bulk: &mut dyn BulkLoadWriter,
    ) -> Result<(), StateError> {
        let key = encode_primary_row_key_with_prefix(prefix, self.pk);
        let mut val = [0u8; 16];
        val[..8].copy_from_slice(&self.payer.to_le_bytes());
        val[8..16].copy_from_slice(&self.bits.to_le_bytes());
        bulk.append_sorted(Self::PRIMARY_SLOT, &key, &val)
    }
    #[inline]
    fn emit_secondary_with_prefix(
        &self,
        prefix: &[u8; 24],
        bulk: &mut dyn BulkLoadWriter,
    ) -> Result<(), StateError> {
        let mut key = [0u8; 40];
        key[..24].copy_from_slice(prefix);
        key[24..32].copy_from_slice(&self.sortable.to_be_bytes());
        key[32..40].copy_from_slice(&self.pk.to_be_bytes());
        bulk.append_sorted(Self::SECONDARY_SLOT, &key, &self.bits.to_le_bytes())
    }
    #[inline]
    fn emit_sec_item_with_prefix(
        item: &Self::SecItem,
        prefix: &[u8; 24],
        bulk: &mut dyn BulkLoadWriter,
    ) -> Result<(), StateError> {
        let mut key = [0u8; 40];
        key[..24].copy_from_slice(prefix);
        key[24..32].copy_from_slice(&item.sortable.to_be_bytes());
        key[32..40].copy_from_slice(&item.pk.to_be_bytes());
        bulk.append_sorted(Self::SECONDARY_SLOT, &key, &item.bits.to_le_bytes())
    }
    fn push_primary_to_sorter(
        &self,
        code: u64,
        scope: u64,
        table: u64,
        sorter: &mut SlotSorter,
    ) -> Result<(), StateError> {
        let key = encode_primary_row_key(code, scope, table, self.pk);
        let mut val = [0u8; 16];
        val[..8].copy_from_slice(&self.payer.to_le_bytes());
        val[8..16].copy_from_slice(&self.bits.to_le_bytes());
        sorter.push(&key, &val)
    }
    fn push_secondary_to_sorter(
        &self,
        code: u64,
        scope: u64,
        table: u64,
        sorter: &mut SlotSorter,
    ) -> Result<(), StateError> {
        let sec_key = Float64Key::from_bits(self.bits)?;
        let key = encode_idx_double_secondary_key(code, scope, table, sec_key, self.pk);
        sorter.push(&key, &self.bits.to_le_bytes())
    }
}

#[derive(Clone, Copy)]
pub(crate) struct SecLongDoubleItem {
    sortable: [u8; 16],
    pk: u64,
    bits: [u8; 16],
}

#[derive(Clone, Copy)]
pub(crate) struct IdxLongDoubleEntry {
    pub(crate) tid: u32,
    pub(crate) pk: u64,
    pub(crate) payer: u64,
    pub(crate) bits: [u8; 16],
    pub(crate) sortable: [u8; 16],
}

impl IdxLongDoubleEntry {
    #[inline]
    pub(crate) fn new(tid: u32, pk: u64, payer: u64, bits: [u8; 16]) -> Result<Self, StateError> {
        let sec_key = Float128Key::from_bytes(bits)?;
        Ok(Self {
            tid,
            pk,
            payer,
            bits,
            sortable: sec_key.to_sortable_bytes(),
        })
    }
}

impl CompactIndexEntry for IdxLongDoubleEntry {
    const PRIMARY_SLOT: StorageSlot = StorageSlot::IndexLongDouble;
    const SECONDARY_SLOT: StorageSlot = StorageSlot::IndexLongDoubleBySecondary;
    const WIRE_BYTES: usize = 48;
    const NEEDS_STABLE_SECONDARY_DEDUP: bool = true;
    type SecItem = SecLongDoubleItem;

    #[inline]
    fn write_wire(&self, out: &mut [u8]) {
        out[0..8].copy_from_slice(&self.pk.to_le_bytes());
        out[8..16].copy_from_slice(&self.payer.to_le_bytes());
        out[16..32].copy_from_slice(&self.bits);
        out[32..48].copy_from_slice(&self.sortable);
    }
    #[inline]
    fn read_wire(tid: u32, buf: &[u8]) -> Self {
        Self {
            tid,
            pk: u64::from_le_bytes(buf[0..8].try_into().expect("8 bytes")),
            payer: u64::from_le_bytes(buf[8..16].try_into().expect("8 bytes")),
            bits: buf[16..32].try_into().expect("16 bytes"),
            sortable: buf[32..48].try_into().expect("16 bytes"),
        }
    }
    #[inline]
    fn tid(&self) -> u32 {
        self.tid
    }
    #[inline]
    fn pk(&self) -> u64 {
        self.pk
    }
    #[inline]
    fn sec_top_byte(&self) -> u8 {
        self.sortable[0]
    }
    #[inline]
    fn cmp_secondary(&self, other: &Self) -> Ordering {
        self.sortable.cmp(&other.sortable)
    }
    #[inline]
    fn eq_secondary(&self, other: &Self) -> bool {
        self.sortable == other.sortable
    }
    #[inline]
    fn to_sec_item(&self) -> Self::SecItem {
        SecLongDoubleItem {
            sortable: self.sortable,
            pk: self.pk,
            bits: self.bits,
        }
    }
    #[inline]
    fn sec_item_top_byte(item: &Self::SecItem) -> u8 {
        item.sortable[0]
    }
    #[inline]
    fn cmp_sec_item(a: &Self::SecItem, b: &Self::SecItem) -> Ordering {
        a.sortable.cmp(&b.sortable).then_with(|| a.pk.cmp(&b.pk))
    }
    #[inline]
    fn eq_sec_item_key(a: &Self::SecItem, b: &Self::SecItem) -> bool {
        a.sortable == b.sortable && a.pk == b.pk
    }
    #[inline]
    fn emit_primary_with_prefix(
        &self,
        prefix: &[u8; 24],
        bulk: &mut dyn BulkLoadWriter,
    ) -> Result<(), StateError> {
        let key = encode_primary_row_key_with_prefix(prefix, self.pk);
        let mut val = [0u8; 24];
        val[..8].copy_from_slice(&self.payer.to_le_bytes());
        val[8..24].copy_from_slice(&self.bits);
        bulk.append_sorted(Self::PRIMARY_SLOT, &key, &val)
    }
    #[inline]
    fn emit_secondary_with_prefix(
        &self,
        prefix: &[u8; 24],
        bulk: &mut dyn BulkLoadWriter,
    ) -> Result<(), StateError> {
        let mut key = [0u8; 48];
        key[..24].copy_from_slice(prefix);
        key[24..40].copy_from_slice(&self.sortable);
        key[40..48].copy_from_slice(&self.pk.to_be_bytes());
        bulk.append_sorted(Self::SECONDARY_SLOT, &key, &self.bits)
    }
    #[inline]
    fn emit_sec_item_with_prefix(
        item: &Self::SecItem,
        prefix: &[u8; 24],
        bulk: &mut dyn BulkLoadWriter,
    ) -> Result<(), StateError> {
        let mut key = [0u8; 48];
        key[..24].copy_from_slice(prefix);
        key[24..40].copy_from_slice(&item.sortable);
        key[40..48].copy_from_slice(&item.pk.to_be_bytes());
        bulk.append_sorted(Self::SECONDARY_SLOT, &key, &item.bits)
    }
    fn push_primary_to_sorter(
        &self,
        code: u64,
        scope: u64,
        table: u64,
        sorter: &mut SlotSorter,
    ) -> Result<(), StateError> {
        let key = encode_primary_row_key(code, scope, table, self.pk);
        let mut val = [0u8; 24];
        val[..8].copy_from_slice(&self.payer.to_le_bytes());
        val[8..24].copy_from_slice(&self.bits);
        sorter.push(&key, &val)
    }
    fn push_secondary_to_sorter(
        &self,
        code: u64,
        scope: u64,
        table: u64,
        sorter: &mut SlotSorter,
    ) -> Result<(), StateError> {
        let sec_key = Float128Key::from_bytes(self.bits)?;
        let key = encode_idx_long_double_secondary_key(code, scope, table, sec_key, self.pk);
        sorter.push(&key, &self.bits)
    }
}

#[derive(Clone, Copy)]
struct IdxChunkDesc {
    tid_rank: u32,
    start_idx: usize,
    row_count: usize,
    min_pk: u64,
    max_pk: u64,
    is_strictly_asc: bool,
}

enum PrimaryPlan {
    Chunks(Vec<IdxChunkDesc>),
    Indices {
        order: Vec<u32>,
        chunks: Vec<IdxChunkDesc>,
    },
}

enum PreparedIdxBucket<E> {
    InRam {
        entries: Vec<E>,
        primary: PrimaryPlan,
        path: Option<PathBuf>,
    },
    Skewed {
        path: PathBuf,
        tid_counts: HashMap<u32, u64>,
    },
}

struct IdxBucketFiles {
    writers: Vec<Option<ZstdBucketWriter>>,
    bucket_rows: Vec<u64>,
    bucket_tid_counts: Vec<HashMap<u32, u64>>,
    num_buckets: usize,
}

/// Range-partitioned 2-for-1 compact secondary index bucketer.
///
/// Spills EACH index section AT MOST ONCE (cutting index spill I/O in half!), drains normal
/// buckets via a pipelined background thread with zero-row-sort primary fast path and parallel
/// in-RAM secondary sort, and shatters extreme single-`tid` skew (like Vaulta's two 166M-row
/// `index256_object` tables!) by streaming primary rows straight to `MDBX_APPEND` while
/// sub-bucketing secondary keys into 64 top-byte radix sub-buckets!
/// Tracks exact primary & secondary row-count accounting across `IndexBucketer` drains so any
/// dropped row, truncated spill file, or worker panic fails closed before committing a snapshot.
#[derive(Default)]
struct IdxRowAccounting {
    pri_emitted: u64,
    pri_deduped: u64,
    sec_emitted: u64,
    sec_deduped: u64,
}

pub(crate) struct IndexBucketer<E: CompactIndexEntry> {
    tid_ranks: Arc<Vec<u32>>,
    num_ranks: u32,
    sort_memory_bytes: usize,
    max_in_ram_rows: usize,
    temp_base: Option<PathBuf>,
    run_dir: Option<TempRunDir>,
    rows_pushed: u64,
    entries: Vec<E>,
    chunks: Vec<IdxChunkDesc>,
    buckets: Option<IdxBucketFiles>,
    // Active chunk tracking.
    cur_tid: u32,
    cur_tid_rank: u32,
    cur_start_idx: usize,
    cur_row_count: usize,
    cur_min_pk: u64,
    cur_max_pk: u64,
    cur_last_pk: u64,
    cur_is_asc: bool,
}

impl<E: CompactIndexEntry> IndexBucketer<E> {
    pub(crate) fn new(
        tid_ranks: Arc<Vec<u32>>,
        num_ranks: u32,
        sort_memory_bytes: usize,
        temp_base: Option<PathBuf>,
    ) -> Self {
        let sort_mem = sort_memory_bytes.max(MIN_RUN_BUDGET_BYTES * 2);
        // Account for `Vec<E>` + two `Vec<u32>` permutation arrays + merge scratch (~12 B/row).
        let bytes_per_row = std::mem::size_of::<E>().saturating_add(16);
        let max_in_ram_rows = (sort_mem / bytes_per_row).max(256);
        Self {
            tid_ranks,
            num_ranks,
            sort_memory_bytes: sort_mem,
            max_in_ram_rows,
            temp_base,
            run_dir: None,
            rows_pushed: 0,
            entries: Vec::new(),
            chunks: Vec::new(),
            buckets: None,
            cur_tid: 0,
            cur_tid_rank: 0,
            cur_start_idx: 0,
            cur_row_count: 0,
            cur_min_pk: u64::MAX,
            cur_max_pk: 0,
            cur_last_pk: 0,
            cur_is_asc: true,
        }
    }

    #[inline]
    pub(crate) fn begin_chunk(&mut self, tid: u32) -> Result<(), StateError> {
        let rank = *self.tid_ranks.get(tid as usize).ok_or_else(|| {
            StateError::Snapshot(format!(
                "index begin_chunk: tid {tid} out of bounds (tid_ranks len={})",
                self.tid_ranks.len()
            ))
        })?;
        self.cur_tid = tid;
        self.cur_tid_rank = rank;
        self.cur_start_idx = self.entries.len();
        self.cur_row_count = 0;
        self.cur_min_pk = u64::MAX;
        self.cur_max_pk = 0;
        self.cur_last_pk = 0;
        self.cur_is_asc = true;
        Ok(())
    }

    #[inline]
    pub(crate) fn push_entry(&mut self, entry: E) -> Result<(), StateError> {
        let pk = entry.pk();
        if self.cur_row_count == 0 {
            self.cur_min_pk = pk;
            self.cur_max_pk = pk;
            self.cur_last_pk = pk;
        } else {
            if pk <= self.cur_last_pk {
                self.cur_is_asc = false;
            }
            if pk < self.cur_min_pk {
                self.cur_min_pk = pk;
            }
            if pk > self.cur_max_pk {
                self.cur_max_pk = pk;
            }
            self.cur_last_pk = pk;
        }
        self.entries.push(entry);
        self.cur_row_count += 1;
        self.rows_pushed += 1;

        if self.buckets.is_some() {
            if self.cur_row_count >= BUCKET_SUBCHUNK_MAX_ROWS {
                self.flush_cur_subchunk_to_bucket()?;
            }
        } else if self.entries.len() >= self.max_in_ram_rows {
            self.commit_cur_in_ram_chunk();
            self.transition_to_buckets()?;
            self.cur_start_idx = 0;
            self.cur_row_count = 0;
            self.cur_min_pk = u64::MAX;
            self.cur_max_pk = 0;
            self.cur_last_pk = 0;
            self.cur_is_asc = true;
        }
        Ok(())
    }

    #[inline]
    pub(crate) fn end_chunk(&mut self) -> Result<(), StateError> {
        if self.cur_row_count == 0 {
            return Ok(());
        }
        if self.buckets.is_some() {
            self.flush_cur_subchunk_to_bucket()?;
        } else {
            self.commit_cur_in_ram_chunk();
        }
        Ok(())
    }

    fn commit_cur_in_ram_chunk(&mut self) {
        if self.cur_row_count == 0 {
            return;
        }
        self.chunks.push(IdxChunkDesc {
            tid_rank: self.cur_tid_rank,
            start_idx: self.cur_start_idx,
            row_count: self.cur_row_count,
            min_pk: self.cur_min_pk,
            max_pk: self.cur_max_pk,
            is_strictly_asc: self.cur_is_asc,
        });
        self.cur_row_count = 0;
    }

    fn transition_to_buckets(&mut self) -> Result<(), StateError> {
        let num_buckets = choose_radix_bucket_count(self.sort_memory_bytes);
        if self.run_dir.is_none() {
            let base = require_temp_base(self.temp_base.as_deref())?;
            self.run_dir = Some(TempRunDir::create_in(base)?);
        }
        let mut files = IdxBucketFiles {
            writers: (0..num_buckets).map(|_| None).collect(),
            bucket_rows: vec![0u64; num_buckets],
            bucket_tid_counts: (0..num_buckets).map(|_| HashMap::new()).collect(),
            num_buckets,
        };
        let old_entries = std::mem::take(&mut self.entries);
        let old_chunks = std::mem::take(&mut self.chunks);
        let dir_ref = self.run_dir.as_ref().expect("run_dir initialized");
        let mut wire_buf = Vec::new();
        for c in old_chunks {
            let slice = &old_entries[c.start_idx..c.start_idx + c.row_count];
            if slice.is_empty() {
                continue;
            }
            write_idx_chunk_to_bucket(
                dir_ref,
                &mut files,
                slice[0].tid(),
                c.tid_rank,
                self.num_ranks,
                c.is_strictly_asc,
                c.min_pk,
                c.max_pk,
                slice,
                &mut wire_buf,
            )?;
        }
        self.buckets = Some(files);
        Ok(())
    }

    fn flush_cur_subchunk_to_bucket(&mut self) -> Result<(), StateError> {
        if self.cur_row_count == 0 {
            return Ok(());
        }
        let dir_ref = self.run_dir.as_ref().expect("run_dir initialized");
        let files = self.buckets.as_mut().expect("buckets initialized");
        let mut wire_buf = Vec::with_capacity(self.entries.len() * E::WIRE_BYTES);
        write_idx_chunk_to_bucket(
            dir_ref,
            files,
            self.cur_tid,
            self.cur_tid_rank,
            self.num_ranks,
            self.cur_is_asc,
            self.cur_min_pk,
            self.cur_max_pk,
            &self.entries,
            &mut wire_buf,
        )?;
        self.entries.clear();
        self.cur_start_idx = 0;
        self.cur_row_count = 0;
        self.cur_min_pk = u64::MAX;
        self.cur_max_pk = 0;
        self.cur_last_pk = 0;
        self.cur_is_asc = true;
        Ok(())
    }

    pub(crate) fn drain_into<F>(
        mut self,
        table_id_map: &[(u64, u64, u64)],
        bulk: &mut dyn BulkLoadWriter,
        mut on_row: F,
    ) -> Result<(), StateError>
    where
        F: FnMut(u64),
    {
        self.end_chunk()?;

        // Fast path: entire index section fit in RAM -> ZERO disk spill!
        let mut acct = IdxRowAccounting::default();
        let Some(files) = self.buckets.take() else {
            if self.entries.is_empty() {
                if self.rows_pushed != 0 {
                    return Err(StateError::Snapshot(format!(
                        "IndexBucketer row-count mismatch: pushed={} but entries empty",
                        self.rows_pushed
                    )));
                }
                return Ok(());
            }
            let entries = std::mem::take(&mut self.entries);
            let chunks = std::mem::take(&mut self.chunks);
            let prepared = prepare_idx_in_ram(entries, chunks, &self.tid_ranks, None)?;
            emit_prepared_idx_in_ram(
                prepared,
                table_id_map,
                &self.tid_ranks,
                bulk,
                &mut acct,
                &mut on_row,
            )?;
            verify_idx_accounting(self.rows_pushed, &acct)?;
            return Ok(());
        };

        // Close all bucket writers cleanly before reading.
        let mut bucket_jobs: Vec<(PathBuf, u64, HashMap<u32, u64>)> = Vec::new();
        for ((b, w_opt), tid_counts) in files
            .writers
            .into_iter()
            .enumerate()
            .zip(files.bucket_tid_counts)
        {
            if let Some(writer) = w_opt {
                let path = writer.finish()?;
                let rows = files.bucket_rows[b];
                if rows > 0 {
                    bucket_jobs.push((path, rows, tid_counts));
                }
            }
        }

        let tid_ranks = Arc::clone(&self.tid_ranks);
        let max_in_ram_rows = self.max_in_ram_rows;
        // Rendezvous channel (capacity 0): at most 1 bucket draining + 1 preparing in flight!
        let (tx, rx) = mpsc::sync_channel::<Result<PreparedIdxBucket<E>, StateError>>(0);
        let prep_handle = thread::Builder::new()
            .name("antelope-idx-prep".to_owned())
            .spawn(move || {
                for (path, rows, tid_counts) in bucket_jobs {
                    let res = if rows as usize > max_in_ram_rows {
                        Ok(PreparedIdxBucket::Skewed { path, tid_counts })
                    } else {
                        load_and_prepare_idx_bucket(path, &tid_ranks)
                    };
                    if tx.send(res).is_err() {
                        break;
                    }
                }
            })
            .map_err(|e| StateError::Snapshot(format!("spawn index bucket prep thread: {e}")))?;

        let mut drain_err: Option<StateError> = None;
        for item in &rx {
            match item {
                Ok(PreparedIdxBucket::InRam {
                    entries,
                    primary,
                    path,
                }) => {
                    let res = emit_prepared_idx_in_ram(
                        PreparedIdxBucket::InRam {
                            entries,
                            primary,
                            path,
                        },
                        table_id_map,
                        &self.tid_ranks,
                        bulk,
                        &mut acct,
                        &mut on_row,
                    );
                    if let Err(e) = res {
                        drain_err = Some(e);
                        break;
                    }
                }
                Ok(PreparedIdxBucket::Skewed { path, tid_counts }) => {
                    let res = require_temp_base(self.temp_base.as_deref()).and_then(|base| {
                        drain_skewed_idx_bucket::<E, _>(
                            path,
                            tid_counts,
                            table_id_map,
                            &self.tid_ranks,
                            self.sort_memory_bytes,
                            self.max_in_ram_rows,
                            base,
                            bulk,
                            &mut acct,
                            &mut on_row,
                        )
                    });
                    if let Err(e) = res {
                        drain_err = Some(e);
                        break;
                    }
                }
                Err(e) => {
                    drain_err = Some(e);
                    break;
                }
            }
        }
        drop(rx);
        let join_res = prep_handle.join();
        self.run_dir = None;
        if let Some(e) = drain_err {
            return Err(e);
        }
        if join_res.is_err() {
            return Err(StateError::Snapshot(
                "index bucket prep worker thread panicked".to_owned(),
            ));
        }
        verify_idx_accounting(self.rows_pushed, &acct)?;
        Ok(())
    }
}

fn verify_idx_accounting(rows_pushed: u64, acct: &IdxRowAccounting) -> Result<(), StateError> {
    let pri_total = acct.pri_emitted.saturating_add(acct.pri_deduped);
    if pri_total != rows_pushed {
        return Err(StateError::Snapshot(format!(
            "IndexBucketer primary row-count accounting mismatch: pushed={rows_pushed} != emitted({}) + deduped({})",
            acct.pri_emitted, acct.pri_deduped
        )));
    }
    let sec_total = acct.sec_emitted.saturating_add(acct.sec_deduped);
    if sec_total != rows_pushed {
        return Err(StateError::Snapshot(format!(
            "IndexBucketer secondary row-count accounting mismatch: pushed={rows_pushed} != emitted({}) + deduped({})",
            acct.sec_emitted, acct.sec_deduped
        )));
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn write_idx_chunk_to_bucket<E: CompactIndexEntry>(
    dir: &TempRunDir,
    files: &mut IdxBucketFiles,
    tid: u32,
    tid_rank: u32,
    num_ranks: u32,
    is_asc: bool,
    min_pk: u64,
    max_pk: u64,
    entries: &[E],
    wire_buf: &mut Vec<u8>,
) -> Result<(), StateError> {
    let b = rank_to_bucket(tid_rank, num_ranks, files.num_buckets);
    if files.writers[b].is_none() {
        let path = dir.run_path(&format!("idx_b{b:03}.bin.zst"));
        files.writers[b] = Some(ZstdBucketWriter::create(path)?);
    }
    let w = files.writers[b]
        .as_mut()
        .expect("idx bucket writer created");
    write_idx_chunk_raw(w, tid, is_asc, min_pk, max_pk, entries, wire_buf)?;
    let n = entries.len() as u64;
    files.bucket_rows[b] = files.bucket_rows[b].saturating_add(n);
    *files.bucket_tid_counts[b].entry(tid).or_insert(0) += n;
    Ok(())
}

fn write_idx_chunk_raw<E: CompactIndexEntry>(
    w: &mut ZstdBucketWriter,
    tid: u32,
    is_asc: bool,
    min_pk: u64,
    max_pk: u64,
    entries: &[E],
    wire_buf: &mut Vec<u8>,
) -> Result<(), StateError> {
    let row_count = u32::try_from(entries.len()).map_err(|_| {
        StateError::Snapshot("idx bucket chunk row_count exceeds u32::MAX".to_owned())
    })?;
    let wire_len = entries
        .len()
        .checked_mul(E::WIRE_BYTES)
        .ok_or_else(|| StateError::Snapshot("idx bucket chunk byte length overflow".to_owned()))?;
    // 25-byte header: tid:4 | row_count:4 | is_asc:1 | min_pk:8 | max_pk:8
    let mut hdr = [0u8; 25];
    hdr[0..4].copy_from_slice(&tid.to_le_bytes());
    hdr[4..8].copy_from_slice(&row_count.to_le_bytes());
    hdr[8] = u8::from(is_asc);
    hdr[9..17].copy_from_slice(&min_pk.to_le_bytes());
    hdr[17..25].copy_from_slice(&max_pk.to_le_bytes());
    wire_buf.resize(wire_len, 0);
    for (i, e) in entries.iter().enumerate() {
        let off = i * E::WIRE_BYTES;
        e.write_wire(&mut wire_buf[off..off + E::WIRE_BYTES]);
    }
    w.write_all(&hdr)?;
    w.write_all(wire_buf)?;
    Ok(())
}

fn load_and_prepare_idx_bucket<E: CompactIndexEntry>(
    path: PathBuf,
    tid_ranks: &[u32],
) -> Result<PreparedIdxBucket<E>, StateError> {
    let mut reader = open_zstd_bucket_reader(&path)?;
    let mut entries: Vec<E> = Vec::new();
    let mut chunks: Vec<IdxChunkDesc> = Vec::new();
    let mut hdr = [0u8; 25];
    let mut raw_buf: Vec<u8> = Vec::new();

    while read_exact_or_eof(&mut reader, &mut hdr, &path)? {
        let tid = u32::from_le_bytes(hdr[0..4].try_into().expect("4 bytes"));
        let row_count = u32::from_le_bytes(hdr[4..8].try_into().expect("4 bytes")) as usize;
        let is_strictly_asc = hdr[8] != 0;
        let min_pk = u64::from_le_bytes(hdr[9..17].try_into().expect("8 bytes"));
        let max_pk = u64::from_le_bytes(hdr[17..25].try_into().expect("8 bytes"));
        let tid_rank = *tid_ranks.get(tid as usize).ok_or_else(|| {
            StateError::Snapshot(format!(
                "corrupt idx bucket '{}': tid {tid} out of bounds (len={})",
                path.display(),
                tid_ranks.len()
            ))
        })?;
        let raw_len = row_count.checked_mul(E::WIRE_BYTES).ok_or_else(|| {
            StateError::Snapshot(format!(
                "corrupt idx bucket '{}': row_count {row_count} byte length overflow",
                path.display()
            ))
        })?;
        let start_idx = entries.len();
        raw_buf.resize(raw_len, 0);
        reader.read_exact(&mut raw_buf).map_err(|e| {
            StateError::Snapshot(format!("read idx bucket '{}': {e}", path.display()))
        })?;
        entries.reserve(row_count);
        for i in 0..row_count {
            let off = i * E::WIRE_BYTES;
            entries.push(E::read_wire(tid, &raw_buf[off..off + E::WIRE_BYTES]));
        }
        chunks.push(IdxChunkDesc {
            tid_rank,
            start_idx,
            row_count,
            min_pk,
            max_pk,
            is_strictly_asc,
        });
    }
    drop(reader);
    prepare_idx_in_ram(entries, chunks, tid_ranks, Some(path))
}

fn prepare_idx_in_ram<E: CompactIndexEntry>(
    entries: Vec<E>,
    chunks: Vec<IdxChunkDesc>,
    tid_ranks: &[u32],
    path: Option<PathBuf>,
) -> Result<PreparedIdxBucket<E>, StateError> {
    // Primary plan: zero-row-sort chunk fast path when all chunks are strictly ascending & disjoint.
    // Secondary sorting is intentionally deferred to `emit_prepared_idx_in_ram` AFTER Primary is
    // emitted, where each `tid_rank` group is sorted in-place (small) or via L3-resident 256-way
    // MSB parallel radix sort (large, e.g. Vaulta's 166M-row `index256_object` tables) with zero
    // indirect `Vec<u32>` DRAM thrashing!
    let all_asc = chunks.iter().all(|c| c.is_strictly_asc);
    let primary = if all_asc && !chunks.is_empty() {
        let mut sorted_chunks = chunks;
        sorted_chunks.sort_unstable_by(|a, b| {
            a.tid_rank
                .cmp(&b.tid_rank)
                .then_with(|| a.min_pk.cmp(&b.min_pk))
        });
        let non_overlapping = sorted_chunks
            .windows(2)
            .all(|w| w[0].tid_rank < w[1].tid_rank || w[0].max_pk < w[1].min_pk);
        if non_overlapping {
            PrimaryPlan::Chunks(sorted_chunks)
        } else {
            let n = u32::try_from(entries.len()).map_err(|_| {
                StateError::Snapshot("idx in-RAM entry count exceeds u32::MAX".to_owned())
            })?;
            let mut order: Vec<u32> = (0..n).collect();
            parallel_sort_by(&mut order, |&ia, &ib| {
                let a = &entries[ia as usize];
                let b = &entries[ib as usize];
                tid_ranks[a.tid() as usize]
                    .cmp(&tid_ranks[b.tid() as usize])
                    .then_with(|| a.pk().cmp(&b.pk()))
                    .then_with(|| ib.cmp(&ia))
            });
            PrimaryPlan::Indices {
                order,
                chunks: sorted_chunks,
            }
        }
    } else {
        let n = u32::try_from(entries.len()).map_err(|_| {
            StateError::Snapshot("idx in-RAM entry count exceeds u32::MAX".to_owned())
        })?;
        let mut order: Vec<u32> = (0..n).collect();
        parallel_sort_by(&mut order, |&ia, &ib| {
            let a = &entries[ia as usize];
            let b = &entries[ib as usize];
            tid_ranks[a.tid() as usize]
                .cmp(&tid_ranks[b.tid() as usize])
                .then_with(|| a.pk().cmp(&b.pk()))
                .then_with(|| ib.cmp(&ia))
        });
        PrimaryPlan::Indices { order, chunks }
    };

    Ok(PreparedIdxBucket::InRam {
        entries,
        primary,
        path,
    })
}

fn emit_prepared_idx_in_ram<E: CompactIndexEntry, F: FnMut(u64)>(
    prepared: PreparedIdxBucket<E>,
    table_id_map: &[(u64, u64, u64)],
    tid_ranks: &[u32],
    bulk: &mut dyn BulkLoadWriter,
    acct: &mut IdxRowAccounting,
    on_row: &mut F,
) -> Result<(), StateError> {
    let PreparedIdxBucket::InRam {
        mut entries,
        primary,
        path,
    } = prepared
    else {
        unreachable!("emit_prepared_idx_in_ram called on Skewed bucket");
    };

    // Step A: Emit Primary slot strictly ascending (zero sort when chunks are ascending & disjoint;
    // hoist the 24-byte `(code, scope, table)` prefix ONCE per chunk!).
    let mut chunks = match primary {
        PrimaryPlan::Chunks(chunks) => {
            for c in &chunks {
                if c.row_count == 0 {
                    continue;
                }
                let end = c
                    .start_idx
                    .checked_add(c.row_count)
                    .ok_or_else(|| StateError::Snapshot("idx chunk range overflow".to_owned()))?;
                let slice = entries.get(c.start_idx..end).ok_or_else(|| {
                    StateError::Snapshot("idx chunk slice out of bounds".to_owned())
                })?;
                let &(code, scope, table) =
                    table_id_map.get(slice[0].tid() as usize).ok_or_else(|| {
                        StateError::Snapshot(format!(
                            "idx chunk tid {} out of bounds",
                            slice[0].tid()
                        ))
                    })?;
                let prefix = encode_table_key(code, scope, table);
                for e in slice {
                    e.emit_primary_with_prefix(&prefix, bulk)?;
                    acct.pri_emitted += 1;
                    if (acct.pri_emitted & PROGRESS_BATCH_MASK) == 0 {
                        on_row(acct.pri_emitted);
                    }
                }
            }
            chunks
        }
        PrimaryPlan::Indices { order, chunks } => {
            let mut prev: Option<(u32, u64)> = None;
            let mut cur_tid = u32::MAX;
            let mut prefix = [0u8; 24];
            for idx in order {
                let e = &entries[idx as usize];
                let r = *tid_ranks.get(e.tid() as usize).ok_or_else(|| {
                    StateError::Snapshot(format!("idx entry tid {} out of bounds", e.tid()))
                })?;
                if prev == Some((r, e.pk())) {
                    acct.pri_deduped += 1;
                    continue;
                }
                prev = Some((r, e.pk()));
                let tid = e.tid();
                if tid != cur_tid {
                    let &(code, scope, table) =
                        table_id_map.get(tid as usize).ok_or_else(|| {
                            StateError::Snapshot(format!("idx entry tid {tid} out of bounds"))
                        })?;
                    prefix = encode_table_key(code, scope, table);
                    cur_tid = tid;
                }
                e.emit_primary_with_prefix(&prefix, bulk)?;
                acct.pri_emitted += 1;
                if (acct.pri_emitted & PROGRESS_BATCH_MASK) == 0 {
                    on_row(acct.pri_emitted);
                }
            }
            chunks
        }
    };

    // Step B & C: Emit Secondary slot per `tid_rank` group in strictly ascending `tid_rank` order.
    // Every chunk in `chunks` belongs to exactly one `tid_rank`, and ordering chunks by
    // `(tid_rank, start_idx)` preserves exact arrival order across multi-chunk / duplicate-triple
    // tables in <1ms without any `Vec<u32>` indirection or `tid_ranks` lookup during sorting!
    chunks.sort_unstable_by(|a, b| {
        a.tid_rank
            .cmp(&b.tid_rank)
            .then_with(|| a.start_idx.cmp(&b.start_idx))
    });

    let mut g_start = 0usize;
    while g_start < chunks.len() {
        let rank = chunks[g_start].tid_rank;
        let mut g_end = g_start + 1;
        let mut group_rows = chunks[g_start].row_count;
        while g_end < chunks.len() && chunks[g_end].tid_rank == rank {
            group_rows = group_rows.saturating_add(chunks[g_end].row_count);
            g_end += 1;
        }
        let group = &chunks[g_start..g_end];
        g_start = g_end;

        if group_rows == 0 {
            continue;
        }
        let first_tid = entries
            .get(group[0].start_idx)
            .ok_or_else(|| StateError::Snapshot("idx group start_idx out of bounds".to_owned()))?
            .tid();
        let &(code, scope, table) = table_id_map.get(first_tid as usize).ok_or_else(|| {
            StateError::Snapshot(format!("idx group tid {first_tid} out of bounds"))
        })?;
        let prefix = encode_table_key(code, scope, table);

        if group_rows < IDX_RADIX_SORT_MIN_ROWS {
            if group.len() == 1 {
                // Single-chunk small/medium table: sort directly IN-PLACE in L2/L3 cache with
                // ZERO extra allocation!
                let c = group[0];
                let slice = &mut entries[c.start_idx..c.start_idx + c.row_count];
                if E::NEEDS_STABLE_SECONDARY_DEDUP {
                    slice.sort_by(|a, b| a.cmp_secondary(b).then_with(|| a.pk().cmp(&b.pk())));
                } else {
                    slice.sort_unstable_by(|a, b| {
                        a.cmp_secondary(b).then_with(|| a.pk().cmp(&b.pk()))
                    });
                }
                let len = slice.len();
                for i in 0..len {
                    // Keep the LAST entry of any equal `(sec, pk)` run (exact last-write-wins).
                    if i + 1 < len
                        && slice[i].pk() == slice[i + 1].pk()
                        && slice[i].eq_secondary(&slice[i + 1])
                    {
                        acct.sec_deduped += 1;
                        continue;
                    }
                    slice[i].emit_secondary_with_prefix(&prefix, bulk)?;
                    acct.sec_emitted += 1;
                    if (acct.sec_emitted & PROGRESS_BATCH_MASK) == 0 {
                        on_row(acct.pri_emitted);
                    }
                }
            } else {
                // Multi-chunk small/medium table: gather compact `SecItem`s, sort in-place, emit.
                let mut items: Vec<E::SecItem> = Vec::with_capacity(group_rows);
                for c in group {
                    for e in &entries[c.start_idx..c.start_idx + c.row_count] {
                        items.push(e.to_sec_item());
                    }
                }
                if E::NEEDS_STABLE_SECONDARY_DEDUP {
                    items.sort_by(E::cmp_sec_item);
                } else {
                    items.sort_unstable_by(E::cmp_sec_item);
                }
                emit_sorted_sec_items::<E, _>(&items, &prefix, bulk, acct, on_row)?;
            }
        } else {
            // Large table (>= 65,536 rows, e.g. Vaulta's two 166M-row `index256_object` tables!):
            // 256-way MSB radix partition into compact `E::SecItem` buckets (~25 MiB each = 100%
            // L3-resident!), sort all 256 buckets in parallel across CPU cores, and stream
            // buckets `0..256` sequentially straight into `MDBX_APPEND`!
            emit_large_tid_secondary_radix::<E, _>(
                &entries, group, group_rows, &prefix, bulk, acct, on_row,
            )?;
        }
    }

    if let Some(p) = path {
        let _ = fs::remove_file(p);
    }
    Ok(())
}

#[inline]
fn emit_sorted_sec_items<E: CompactIndexEntry, F: FnMut(u64)>(
    items: &[E::SecItem],
    prefix: &[u8; 24],
    bulk: &mut dyn BulkLoadWriter,
    acct: &mut IdxRowAccounting,
    on_row: &mut F,
) -> Result<(), StateError> {
    let len = items.len();
    for i in 0..len {
        if i + 1 < len && E::eq_sec_item_key(&items[i], &items[i + 1]) {
            acct.sec_deduped += 1;
            continue;
        }
        E::emit_sec_item_with_prefix(&items[i], prefix, bulk)?;
        acct.sec_emitted += 1;
        if (acct.sec_emitted & PROGRESS_BATCH_MASK) == 0 {
            on_row(acct.pri_emitted);
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn emit_large_tid_secondary_radix<E: CompactIndexEntry, F: FnMut(u64)>(
    entries: &[E],
    group: &[IdxChunkDesc],
    group_rows: usize,
    prefix: &[u8; 24],
    bulk: &mut dyn BulkLoadWriter,
    acct: &mut IdxRowAccounting,
    on_row: &mut F,
) -> Result<(), StateError> {
    let num_threads = thread::available_parallelism()
        .map(NonZeroUsize::get)
        .unwrap_or(4)
        .clamp(1, MAX_RADIX_SORT_THREADS);

    // Pass 1: 256-bin histogram of `sec_top_byte` (parallelized when `group_rows >= 1_000_000`).
    let mut counts = [0usize; 256];
    if group_rows >= 1_000_000 && num_threads > 1 {
        if group.len() == 1 {
            let slice = &entries[group[0].start_idx..group[0].start_idx + group[0].row_count];
            let chunk_size = slice.len().div_ceil(num_threads).max(1);
            let partials: Result<Vec<[usize; 256]>, StateError> = thread::scope(|s| {
                let handles: Vec<_> = slice
                    .chunks(chunk_size)
                    .map(|sub| {
                        s.spawn(move || {
                            let mut local = [0usize; 256];
                            for e in sub {
                                local[e.sec_top_byte() as usize] += 1;
                            }
                            local
                        })
                    })
                    .collect();
                handles
                    .into_iter()
                    .map(|h| {
                        h.join().map_err(|_| {
                            StateError::Snapshot("radix count worker thread panicked".to_owned())
                        })
                    })
                    .collect()
            });
            for local in partials? {
                for b in 0..256 {
                    counts[b] += local[b];
                }
            }
        } else {
            let chunk_step = group.len().div_ceil(num_threads).max(1);
            let partials: Result<Vec<[usize; 256]>, StateError> = thread::scope(|s| {
                let handles: Vec<_> = group
                    .chunks(chunk_step)
                    .map(|sub_chunks| {
                        s.spawn(move || {
                            let mut local = [0usize; 256];
                            for c in sub_chunks {
                                for e in &entries[c.start_idx..c.start_idx + c.row_count] {
                                    local[e.sec_top_byte() as usize] += 1;
                                }
                            }
                            local
                        })
                    })
                    .collect();
                handles
                    .into_iter()
                    .map(|h| {
                        h.join().map_err(|_| {
                            StateError::Snapshot("radix count worker thread panicked".to_owned())
                        })
                    })
                    .collect()
            });
            for local in partials? {
                for b in 0..256 {
                    counts[b] += local[b];
                }
            }
        }
    } else {
        for c in group {
            for e in &entries[c.start_idx..c.start_idx + c.row_count] {
                counts[e.sec_top_byte() as usize] += 1;
            }
        }
    }

    // Pass 2: Sequential scatter in exact arrival order into 256 exact-capacity compact `SecItem`
    // buckets (256 write cursors = 16 KiB frontier = L1-cache-resident; preserves arrival order
    // for exact last-write-wins stability).
    let mut buckets: Vec<Vec<E::SecItem>> = counts.iter().map(|&n| Vec::with_capacity(n)).collect();
    for c in group {
        for e in &entries[c.start_idx..c.start_idx + c.row_count] {
            let item = e.to_sec_item();
            let b = E::sec_item_top_byte(&item) as usize;
            buckets[b].push(item);
        }
    }

    // Pass 3: Sort all 256 buckets in parallel across CPU cores!
    // Any single bucket >= 2M items (extreme top-byte skew) uses multi-core `parallel_sort_by`
    // directly when `!NEEDS_STABLE_SECONDARY_DEDUP`, while all normal buckets are scheduled
    // largest-first (LPT) across worker threads in `std::thread::scope`.
    let mut sorted_slots: Vec<Option<Vec<E::SecItem>>> = (0..256).map(|_| None).collect();
    let mut work: Vec<(usize, Vec<E::SecItem>)> = Vec::with_capacity(256);
    for (b, mut bucket) in buckets.into_iter().enumerate() {
        if bucket.is_empty() {
            continue;
        }
        if bucket.len() >= 2_000_000 && !E::NEEDS_STABLE_SECONDARY_DEDUP {
            parallel_sort_by(&mut bucket, E::cmp_sec_item);
            sorted_slots[b] = Some(bucket);
        } else {
            work.push((b, bucket));
        }
    }

    if !work.is_empty() {
        if num_threads <= 1 || work.len() == 1 {
            for (b, mut bucket) in work {
                if E::NEEDS_STABLE_SECONDARY_DEDUP {
                    bucket.sort_by(E::cmp_sec_item);
                } else {
                    bucket.sort_unstable_by(E::cmp_sec_item);
                }
                sorted_slots[b] = Some(bucket);
            }
        } else {
            // Sort ascending by len so `.pop()` dispatches the LARGEST buckets first (LPT).
            work.sort_unstable_by_key(|(_, v)| v.len());
            let worker_count = num_threads.min(work.len());
            let queue = Mutex::new(work);
            let done = Mutex::new(sorted_slots);
            let scope_res: Result<(), StateError> = thread::scope(|s| {
                let handles: Vec<_> = (0..worker_count)
                    .map(|_| {
                        s.spawn(|| {
                            loop {
                                let next = queue.lock().expect("radix work queue poisoned").pop();
                                let Some((b, mut bucket)) = next else {
                                    break;
                                };
                                if E::NEEDS_STABLE_SECONDARY_DEDUP {
                                    bucket.sort_by(E::cmp_sec_item);
                                } else {
                                    bucket.sort_unstable_by(E::cmp_sec_item);
                                }
                                done.lock().expect("radix done slots poisoned")[b] = Some(bucket);
                            }
                        })
                    })
                    .collect();
                for h in handles {
                    if h.join().is_err() {
                        return Err(StateError::Snapshot(
                            "radix sort worker thread panicked".to_owned(),
                        ));
                    }
                }
                Ok(())
            });
            scope_res?;
            sorted_slots = done
                .into_inner()
                .map_err(|_| StateError::Snapshot("radix done slots mutex poisoned".to_owned()))?;
        }
    }

    // Pass 4: Emit buckets `0..256` sequentially straight into `MDBX_APPEND`, freeing each
    // bucket immediately after emitting!
    for bucket in sorted_slots.into_iter().flatten() {
        emit_sorted_sec_items::<E, _>(&bucket, prefix, bulk, acct, on_row)?;
    }
    Ok(())
}

/// Handles an extreme-skew index bucket (e.g. Vaulta's two 166M-row `index256_object` tables!)
/// by partitioning its distinct `tid`s into contiguous `tid_rank` sub-ranges where every giant
/// `tid` gets its own singleton sub-range:
/// - Small sub-ranges load in RAM directly.
/// - Giant singleton `tid` sub-ranges stream primary rows straight to `MDBX_APPEND` with ZERO
///   primary sorting when chunks are ascending & non-overlapping, while sub-bucketing secondary
///   keys into 64 top-byte radix sub-buckets (~100 MiB each on Vaulta!) drained via parallel sort
///   (with `SlotSorter` fallback if any single top-byte sub-bucket is itself skewed!).
#[allow(clippy::too_many_arguments)]
fn drain_skewed_idx_bucket<E: CompactIndexEntry, F: FnMut(u64)>(
    bucket_path: PathBuf,
    tid_counts: HashMap<u32, u64>,
    table_id_map: &[(u64, u64, u64)],
    tid_ranks: &[u32],
    sort_memory_bytes: usize,
    max_in_ram_rows: usize,
    temp_base: &Path,
    bulk: &mut dyn BulkLoadWriter,
    acct: &mut IdxRowAccounting,
    on_row: &mut F,
) -> Result<(), StateError> {
    let sub_dir = TempRunDir::create_in(temp_base)?;

    // Group distinct `tid`s in this bucket by `tid_rank` ascending (merging duplicate-triple tids).
    let mut rank_rows: Vec<(u32, u64)> = Vec::new();
    {
        let mut by_rank: HashMap<u32, u64> = HashMap::with_capacity(tid_counts.len());
        for (tid, cnt) in tid_counts {
            let r = *tid_ranks.get(tid as usize).ok_or_else(|| {
                StateError::Snapshot(format!(
                    "corrupt skewed idx bucket '{}': tid {tid} out of bounds",
                    bucket_path.display()
                ))
            })?;
            *by_rank.entry(r).or_insert(0) += cnt;
        }
        rank_rows.extend(by_rank);
        rank_rows.sort_unstable_by_key(|&(r, _)| r);
    }

    // Partition sorted `tid_rank`s into contiguous sub-ranges `[min_rank..=max_rank]`.
    // Any single rank with `rows > sub_cap` becomes a dedicated singleton sub-range!
    let sub_cap = (max_in_ram_rows / 2).max(128) as u64;
    struct SubRange {
        max_rank: u32,
        total_rows: u64,
        is_singleton_giant: bool,
        all_chunks_asc: bool,
        last_max_pk: Option<u64>,
        writer: Option<ZstdBucketWriter>,
    }
    let mut ranges: Vec<SubRange> = Vec::new();
    let mut cur_rows = 0u64;
    let mut cur_max_rank = 0u32;
    let mut has_open_small = false;

    for (r, cnt) in rank_rows {
        if cnt > sub_cap {
            if has_open_small {
                ranges.push(SubRange {
                    max_rank: cur_max_rank,
                    total_rows: cur_rows,
                    is_singleton_giant: false,
                    all_chunks_asc: true,
                    last_max_pk: None,
                    writer: None,
                });
                has_open_small = false;
                cur_rows = 0;
            }
            ranges.push(SubRange {
                max_rank: r,
                total_rows: cnt,
                is_singleton_giant: true,
                all_chunks_asc: true,
                last_max_pk: None,
                writer: None,
            });
        } else {
            if has_open_small && cur_rows.saturating_add(cnt) > sub_cap {
                ranges.push(SubRange {
                    max_rank: cur_max_rank,
                    total_rows: cur_rows,
                    is_singleton_giant: false,
                    all_chunks_asc: true,
                    last_max_pk: None,
                    writer: None,
                });
                cur_rows = 0;
            }
            cur_max_rank = r;
            cur_rows = cur_rows.saturating_add(cnt);
            has_open_small = true;
        }
    }
    if has_open_small {
        ranges.push(SubRange {
            max_rank: cur_max_rank,
            total_rows: cur_rows,
            is_singleton_giant: false,
            all_chunks_asc: true,
            last_max_pk: None,
            writer: None,
        });
    }

    // Split `bucket_path` in ONE streaming pass into sub-range files.
    let mut reader = open_zstd_bucket_reader(&bucket_path)?;
    let mut hdr = [0u8; 25];
    let mut raw_buf: Vec<u8> = Vec::new();
    while read_exact_or_eof(&mut reader, &mut hdr, &bucket_path)? {
        let tid = u32::from_le_bytes(hdr[0..4].try_into().expect("4 bytes"));
        let row_count = u32::from_le_bytes(hdr[4..8].try_into().expect("4 bytes")) as usize;
        let is_asc = hdr[8] != 0;
        let min_pk = u64::from_le_bytes(hdr[9..17].try_into().expect("8 bytes"));
        let max_pk = u64::from_le_bytes(hdr[17..25].try_into().expect("8 bytes"));
        let raw_len = row_count.checked_mul(E::WIRE_BYTES).ok_or_else(|| {
            StateError::Snapshot(format!(
                "corrupt skewed idx bucket '{}': row_count {row_count} byte overflow",
                bucket_path.display()
            ))
        })?;
        raw_buf.resize(raw_len, 0);
        reader.read_exact(&mut raw_buf).map_err(|e| {
            StateError::Snapshot(format!(
                "read skewed idx bucket '{}': {e}",
                bucket_path.display()
            ))
        })?;
        let r = *tid_ranks.get(tid as usize).ok_or_else(|| {
            StateError::Snapshot(format!(
                "corrupt skewed idx bucket '{}': tid {tid} out of bounds",
                bucket_path.display()
            ))
        })?;
        let sub_idx = ranges.partition_point(|sr| sr.max_rank < r);
        let sr = ranges.get_mut(sub_idx).ok_or_else(|| {
            StateError::Snapshot(format!(
                "corrupt skewed idx bucket '{}': rank {r} outside planned sub-ranges",
                bucket_path.display()
            ))
        })?;
        if sr.is_singleton_giant {
            if !is_asc {
                sr.all_chunks_asc = false;
            }
            if let Some(prev_max) = sr.last_max_pk
                && min_pk <= prev_max
            {
                sr.all_chunks_asc = false;
            }
            sr.last_max_pk = Some(max_pk);
        }
        if sr.writer.is_none() {
            let p = sub_dir.run_path(&format!("sub_{sub_idx:04}.bin.zst"));
            sr.writer = Some(ZstdBucketWriter::create(p)?);
        }
        let w = sr.writer.as_mut().expect("sub writer open");
        w.write_all(&hdr)?;
        w.write_all(&raw_buf)?;
    }
    drop(reader);
    let _ = fs::remove_file(&bucket_path);

    // Drain each sub-range strictly in ascending `tid_rank` order.
    for sr in ranges {
        let Some(writer) = sr.writer else {
            continue;
        };
        let sub_path = writer.finish()?;
        if !sr.is_singleton_giant || sr.total_rows as usize <= max_in_ram_rows {
            let prepared = load_and_prepare_idx_bucket::<E>(sub_path, tid_ranks)?;
            emit_prepared_idx_in_ram(prepared, table_id_map, tid_ranks, bulk, acct, on_row)?;
        } else {
            drain_giant_singleton_tid_index::<E, _>(
                sub_path,
                sr.all_chunks_asc,
                table_id_map,
                sort_memory_bytes,
                max_in_ram_rows,
                temp_base,
                bulk,
                acct,
                on_row,
            )?;
        }
    }
    Ok(())
}

/// Drains a single giant `tid` index file (e.g. Vaulta's 166M-row `index256_object` tables!):
/// - When `primary_already_ascending` is true (100% of real Vaulta!), streams ALL primary rows
///   directly to `MDBX_APPEND` in the SAME pass that partitions secondary keys into 64
///   `sec_top_byte` radix sub-buckets (zero primary sort!).
/// - Otherwise feeds primary rows to a bounded-RAM `SlotSorter` alongside the 64 secondary
///   radix sub-buckets.
/// - Drains the 64 secondary sub-buckets via parallel in-RAM sort straight into `MDBX_APPEND`
///   (with `SlotSorter` fallback if any single top-byte sub-bucket is itself skewed!).
#[allow(clippy::too_many_arguments)]
fn drain_giant_singleton_tid_index<E: CompactIndexEntry, F: FnMut(u64)>(
    sub_path: PathBuf,
    primary_already_ascending: bool,
    table_id_map: &[(u64, u64, u64)],
    sort_memory_bytes: usize,
    max_in_ram_rows: usize,
    temp_base: &Path,
    bulk: &mut dyn BulkLoadWriter,
    acct: &mut IdxRowAccounting,
    on_row: &mut F,
) -> Result<(), StateError> {
    let sec_dir = TempRunDir::create_in(temp_base)?;
    let mut sec_writers: Vec<Option<ZstdBucketWriter>> =
        (0..SEC_RADIX_SUBBUCKETS).map(|_| None).collect();
    let mut sec_counts = [0u64; SEC_RADIX_SUBBUCKETS];
    let mut sec_stage: Vec<Vec<u8>> = (0..SEC_RADIX_SUBBUCKETS).map(|_| Vec::new()).collect();
    let mut primary_fallback = if primary_already_ascending {
        None
    } else {
        Some(SlotSorter::new(
            (sort_memory_bytes / 2).max(MIN_RUN_BUDGET_BYTES * 2),
            Some(temp_base.to_path_buf()),
        ))
    };

    let mut reader = open_zstd_bucket_reader(&sub_path)?;
    let mut hdr = [0u8; 25];
    let mut raw_buf: Vec<u8> = Vec::new();
    let mut giant_tid: Option<u32> = None;

    while read_exact_or_eof(&mut reader, &mut hdr, &sub_path)? {
        let tid = u32::from_le_bytes(hdr[0..4].try_into().expect("4 bytes"));
        let row_count = u32::from_le_bytes(hdr[4..8].try_into().expect("4 bytes")) as usize;
        giant_tid = Some(tid);
        let &(code, scope, table) = table_id_map.get(tid as usize).ok_or_else(|| {
            StateError::Snapshot(format!(
                "corrupt giant tid idx '{}': tid {tid} out of bounds",
                sub_path.display()
            ))
        })?;
        let prefix = encode_table_key(code, scope, table);
        let raw_len = row_count.checked_mul(E::WIRE_BYTES).ok_or_else(|| {
            StateError::Snapshot(format!(
                "corrupt giant tid idx '{}': row_count {row_count} byte overflow",
                sub_path.display()
            ))
        })?;
        raw_buf.resize(raw_len, 0);
        reader.read_exact(&mut raw_buf).map_err(|e| {
            StateError::Snapshot(format!("read giant tid idx '{}': {e}", sub_path.display()))
        })?;
        for i in 0..row_count {
            let off = i * E::WIRE_BYTES;
            let slice = &raw_buf[off..off + E::WIRE_BYTES];
            let entry = E::read_wire(tid, slice);
            if let Some(ref mut ps) = primary_fallback {
                entry.push_primary_to_sorter(code, scope, table, ps)?;
            } else {
                // Fast path: primary keys are ALREADY strictly ascending -> stream straight to MDBX_APPEND!
                entry.emit_primary_with_prefix(&prefix, bulk)?;
                acct.pri_emitted += 1;
                if (acct.pri_emitted & PROGRESS_BATCH_MASK) == 0 {
                    on_row(acct.pri_emitted);
                }
            }
            let sb = ((entry.sec_top_byte() as usize) * SEC_RADIX_SUBBUCKETS) / 256;
            sec_stage[sb].extend_from_slice(slice);
            sec_counts[sb] += 1;
            if sec_stage[sb].len() >= 32 * 1024 {
                if sec_writers[sb].is_none() {
                    let p = sec_dir.run_path(&format!("sec_sb{sb:02}.bin.zst"));
                    sec_writers[sb] = Some(ZstdBucketWriter::create(p)?);
                }
                sec_writers[sb]
                    .as_mut()
                    .expect("sec writer")
                    .write_all(&sec_stage[sb])?;
                sec_stage[sb].clear();
            }
        }
    }
    drop(reader);
    let _ = fs::remove_file(&sub_path);

    if let Some(ps) = primary_fallback {
        let (_emitted, pri_deduped) = ps.drain_into_counted(|k, v| {
            bulk.append_sorted(E::PRIMARY_SLOT, k, v)?;
            acct.pri_emitted += 1;
            if (acct.pri_emitted & PROGRESS_BATCH_MASK) == 0 {
                on_row(acct.pri_emitted);
            }
            Ok(())
        })?;
        acct.pri_deduped = acct.pri_deduped.saturating_add(pri_deduped);
    }

    let Some(tid) = giant_tid else {
        return Ok(());
    };
    let &(code, scope, table) = table_id_map.get(tid as usize).ok_or_else(|| {
        StateError::Snapshot(format!("giant tid {tid} out of bounds in table_id_map"))
    })?;
    let prefix = encode_table_key(code, scope, table);

    // Flush remaining staged bytes and close all secondary sub-bucket writers.
    let mut sub_jobs: Vec<(PathBuf, u64)> = Vec::new();
    for sb in 0..SEC_RADIX_SUBBUCKETS {
        if !sec_stage[sb].is_empty() {
            if sec_writers[sb].is_none() {
                let p = sec_dir.run_path(&format!("sec_sb{sb:02}.bin.zst"));
                sec_writers[sb] = Some(ZstdBucketWriter::create(p)?);
            }
            sec_writers[sb]
                .as_mut()
                .expect("sec writer")
                .write_all(&sec_stage[sb])?;
            sec_stage[sb].clear();
        }
        if let Some(w) = sec_writers[sb].take() {
            let p = w.finish()?;
            if sec_counts[sb] > 0 {
                sub_jobs.push((p, sec_counts[sb]));
            }
        }
    }

    // Pipelined drain of the 64 secondary sub-buckets in ascending `sec_top_byte` order using
    // compact `E::SecItem`s sorted directly IN-PLACE (zero `Vec<u32>` indirection!).
    enum PreparedSecSub<S> {
        InRam { items: Vec<S>, path: PathBuf },
        Skewed { path: PathBuf, count: u64 },
    }

    // Rendezvous channel (capacity 0): at most 1 sub-bucket draining + 1 preparing in flight!
    let (tx, rx) = mpsc::sync_channel::<Result<PreparedSecSub<E::SecItem>, StateError>>(0);
    let prep_handle = thread::Builder::new()
        .name("antelope-sec-sub-prep".to_owned())
        .spawn(move || {
            for (path, count) in sub_jobs {
                let res = if count as usize > max_in_ram_rows {
                    Ok(PreparedSecSub::Skewed { path, count })
                } else {
                    (|| -> Result<PreparedSecSub<E::SecItem>, StateError> {
                        let mut r = open_zstd_bucket_reader(&path)?;
                        let count_usize = usize::try_from(count).map_err(|_| {
                            StateError::Snapshot(format!(
                                "sec sub-bucket '{}' count {count} overflows usize",
                                path.display()
                            ))
                        })?;
                        let total_bytes =
                            count_usize.checked_mul(E::WIRE_BYTES).ok_or_else(|| {
                                StateError::Snapshot(format!(
                                    "sec sub-bucket '{}' byte size overflow",
                                    path.display()
                                ))
                            })?;
                        let mut buf = vec![0u8; total_bytes];
                        r.read_exact(&mut buf).map_err(|e| {
                            StateError::Snapshot(format!(
                                "read sec sub-bucket '{}': {e}",
                                path.display()
                            ))
                        })?;
                        drop(r);
                        let mut items = Vec::with_capacity(count_usize);
                        for i in 0..count_usize {
                            let off = i * E::WIRE_BYTES;
                            items.push(
                                E::read_wire(tid, &buf[off..off + E::WIRE_BYTES]).to_sec_item(),
                            );
                        }
                        drop(buf);
                        if E::NEEDS_STABLE_SECONDARY_DEDUP {
                            items.sort_by(E::cmp_sec_item);
                        } else {
                            parallel_sort_by(&mut items, E::cmp_sec_item);
                        }
                        Ok(PreparedSecSub::InRam { items, path })
                    })()
                };
                if tx.send(res).is_err() {
                    break;
                }
            }
        })
        .map_err(|e| StateError::Snapshot(format!("spawn sec sub-bucket prep thread: {e}")))?;

    let mut drain_err: Option<StateError> = None;
    for item in &rx {
        match item {
            Ok(PreparedSecSub::InRam { items, path }) => {
                if let Err(err) = emit_sorted_sec_items::<E, _>(&items, &prefix, bulk, acct, on_row)
                {
                    drain_err = Some(err);
                }
                let _ = fs::remove_file(path);
                if drain_err.is_some() {
                    break;
                }
            }
            Ok(PreparedSecSub::Skewed { path, count }) => {
                // Adversarial 100% identical top-byte skew fallback -> external `SlotSorter`.
                let res = (|| -> Result<(), StateError> {
                    let mut sorter =
                        SlotSorter::new(sort_memory_bytes, Some(temp_base.to_path_buf()));
                    let mut r = open_zstd_bucket_reader(&path)?;
                    let mut row_bytes = vec![0u8; E::WIRE_BYTES];
                    for _ in 0..count {
                        r.read_exact(&mut row_bytes).map_err(|e| {
                            StateError::Snapshot(format!(
                                "read skewed sec sub-bucket '{}': {e}",
                                path.display()
                            ))
                        })?;
                        let entry = E::read_wire(tid, &row_bytes);
                        entry.push_secondary_to_sorter(code, scope, table, &mut sorter)?;
                    }
                    drop(r);
                    let _ = fs::remove_file(&path);
                    let (emitted, deduped) = sorter
                        .drain_into_counted(|k, v| bulk.append_sorted(E::SECONDARY_SLOT, k, v))?;
                    acct.sec_emitted = acct.sec_emitted.saturating_add(emitted);
                    acct.sec_deduped = acct.sec_deduped.saturating_add(deduped);
                    Ok(())
                })();
                if let Err(err) = res {
                    drain_err = Some(err);
                    break;
                }
            }
            Err(err) => {
                drain_err = Some(err);
                break;
            }
        }
    }
    drop(rx);
    let join_res = prep_handle.join();
    drop(sec_dir);
    if let Some(err) = drain_err {
        return Err(err);
    }
    if join_res.is_err() {
        return Err(StateError::Snapshot(
            "secondary index sub-bucket prep worker thread panicked".to_owned(),
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use tempfile::TempDir;

    use super::*;

    #[test]
    fn slot_sorter_presorted_in_ram_and_forced_external_merge_preserve_last_write_wins() {
        let tmp = TempDir::new().unwrap();

        // 1. Pre-sorted fast path (in RAM, zero spills).
        let mut presorted = SlotSorter::new(4 * 1024 * 1024, Some(tmp.path().to_path_buf()));
        for i in 0..500u32 {
            presorted
                .push(&i.to_be_bytes(), format!("v{i}").as_bytes())
                .unwrap();
        }
        assert!(presorted.is_strictly_ascending);
        let mut out_pre = Vec::new();
        let cnt = presorted
            .drain_into(|k, v| {
                out_pre.push((k.to_vec(), v.to_vec()));
                Ok(())
            })
            .unwrap();
        assert_eq!(cnt, 500);
        assert_eq!(out_pre.len(), 500);
        assert!(out_pre.windows(2).all(|w| w[0].0 < w[1].0));

        // 2. Unsorted + duplicate keys across many forced external runs (32 KiB total -> 16 KiB/run)
        //    AND multi-pass merge (>128 runs when needed).
        let mut expected: BTreeMap<Vec<u8>, Vec<u8>> = BTreeMap::new();
        let mut external = SlotSorter::new(32 * 1024, Some(tmp.path().to_path_buf()));
        let mut rng: u64 = 0xdead_beef_cafe_babe;
        for seq in 0..25_000u64 {
            rng = rng
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            // Force heavy duplicate collisions across runs by restricting keyspace to 8,000 keys.
            let key_id = (rng >> 16) % 8_000;
            let key = key_id.to_be_bytes();
            let val = format!("seq_{seq:06}_payload_{:08x}", rng as u32).into_bytes();
            expected.insert(key.to_vec(), val.clone());
            external.push(&key, &val).unwrap();
        }
        assert!(
            !external.runs.is_empty(),
            "32 KiB sort budget must trigger external spill runs"
        );
        let mut actual = Vec::new();
        let emitted = external
            .drain_into(|k, v| {
                actual.push((k.to_vec(), v.to_vec()));
                Ok(())
            })
            .unwrap();
        assert_eq!(emitted as usize, expected.len());
        assert!(actual.windows(2).all(|w| w[0].0 < w[1].0));
        let expected_vec: Vec<(Vec<u8>, Vec<u8>)> = expected.into_iter().collect();
        assert_eq!(actual, expected_vec);

        // Verify zero leaked temp subdirectories remain after drain_into!
        let remaining_entries: Vec<_> = fs::read_dir(tmp.path())
            .unwrap()
            .filter_map(Result::ok)
            .collect();
        assert!(
            remaining_entries.is_empty(),
            "temp dir must be empty after drain_into, found: {remaining_entries:?}"
        );
    }

    #[test]
    fn slot_sorter_parallel_in_ram_sort_matches_btreemap_with_duplicates() {
        let tmp = TempDir::new().unwrap();
        let mut expected: BTreeMap<Vec<u8>, Vec<u8>> = BTreeMap::new();
        let mut sorter = SlotSorter::new(64 * 1024 * 1024, Some(tmp.path().to_path_buf()));
        let mut rng: u64 = 0x1234_5678_9abc_def0;
        for seq in 0..40_000u64 {
            rng = rng.wrapping_mul(6364136223846793005).wrapping_add(1);
            let k = ((rng >> 20) % 25_000).to_be_bytes();
            let v = seq.to_le_bytes();
            expected.insert(k.to_vec(), v.to_vec());
            sorter.push(&k, &v).unwrap();
        }
        assert!(sorter.runs.is_empty());
        let mut actual = Vec::new();
        sorter
            .drain_into(|k, v| {
                actual.push((k.to_vec(), v.to_vec()));
                Ok(())
            })
            .unwrap();
        assert_eq!(actual, expected.into_iter().collect::<Vec<_>>());
    }

    #[test]
    fn slot_sorter_drop_cleans_up_temp_dir_on_early_abort() {
        let tmp = TempDir::new().unwrap();
        {
            let mut sorter = SlotSorter::new(32 * 1024, Some(tmp.path().to_path_buf()));
            for i in 0..5_000u64 {
                sorter.push(&i.to_le_bytes(), &[0xAB; 64]).unwrap();
            }
            assert!(sorter.run_dir.is_some());
            // Drop without calling drain_into (simulates mid-section error / unwind).
        }
        let remaining: Vec<_> = fs::read_dir(tmp.path())
            .unwrap()
            .filter_map(Result::ok)
            .collect();
        assert!(
            remaining.is_empty(),
            "temp dir leaked after early SlotSorter drop: {remaining:?}"
        );
    }

    #[test]
    fn index_bucketer_256_way_msb_radix_secondary_sort_handles_duplicates_and_matches_mem() {
        use crate::DurabilityMode;
        use crate::backend::{FinalizedBackend, MemBackend, StorageWriteOp};
        use crate::mdbx_backend::MdbxBackend;

        let tmp = TempDir::new().unwrap();
        let mdbx_dir = tmp.path().join("mdbx_radix");
        let sort_tmp = tmp.path().join("sort_tmp");
        let mdbx = MdbxBackend::open_or_create(&mdbx_dir, DurabilityMode::NoMetaSync).unwrap();
        let mem = MemBackend::new();

        // 3 tables: tid 0 (out-of-order natural key), tid 1 (giant > 65,536 rows -> 256-way MSB
        // radix sort!), tid 2 (small single-chunk table -> in-place L2/L3 sort).
        let table_id_map: Vec<(u64, u64, u64)> = vec![
            (300, 10, 1), // rank 2
            (100, 20, 2), // rank 0 (giant table!)
            (200, 30, 3), // rank 1 (small table)
        ];
        let (tid_ranks_vec, num_ranks) = compute_tid_ranks(&table_id_map);
        let tid_ranks = Arc::new(tid_ranks_vec);

        // --- Part 1: Index256 (70,000 rows in giant tid 1 split across 2 chunks + duplicates!) ---
        let mut idx256_bucketer = IndexBucketer::<Idx256Entry>::new(
            Arc::clone(&tid_ranks),
            num_ranks,
            512 * 1024 * 1024, // stays in RAM -> exercises 256-way MSB radix secondary path!
            Some(sort_tmp.clone()),
        );
        let mut mem_ops: Vec<StorageWriteOp> = Vec::new();
        let mut rng: u64 = 0x517c_c1b7_2722_0a95;
        let next_u64 = |s: &mut u64| -> u64 {
            *s = s
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            *s
        };

        let push_256 = |bucketer: &mut IndexBucketer<Idx256Entry>,
                        ops: &mut Vec<StorageWriteOp>,
                        tid: u32,
                        pk: u64,
                        payer: u64,
                        lo: u128,
                        hi: u128| {
            let entry = Idx256Entry {
                tid,
                pk,
                payer,
                lo,
                hi,
            };
            bucketer.push_entry(entry).unwrap();
            let (code, scope, table) = table_id_map[tid as usize];
            let pkey = encode_primary_row_key(code, scope, table, pk).to_vec();
            let mut pval = [0u8; 40];
            pval[..8].copy_from_slice(&payer.to_le_bytes());
            pval[8..24].copy_from_slice(&lo.to_le_bytes());
            pval[24..40].copy_from_slice(&hi.to_le_bytes());
            ops.push(StorageWriteOp::Put {
                slot: StorageSlot::Index256,
                key: pkey,
                value: pval.to_vec(),
            });
            let skey =
                encode_idx256_secondary_key(code, scope, table, Key256([lo, hi]), pk).to_vec();
            ops.push(StorageWriteOp::Put {
                slot: StorageSlot::Index256BySecondary,
                key: skey,
                value: Vec::new(),
            });
        };

        // Giant tid 1: Chunk A (35,000 rows, ascending pk 0..35,000, covering all 256 top bytes).
        idx256_bucketer.begin_chunk(1).unwrap();
        for i in 0..35_000u64 {
            let top = (i % 256) as u128;
            let lo = (top << 120) | (u128::from(next_u64(&mut rng)) << 56) | u128::from(i);
            let hi = (u128::from(next_u64(&mut rng)) << 64) | u128::from(next_u64(&mut rng));
            push_256(&mut idx256_bucketer, &mut mem_ops, 1, i, 1000 + i, lo, hi);
        }
        idx256_bucketer.end_chunk().unwrap();

        // Interleaved small tid 2 (single chunk, 200 rows with unsorted secondary keys).
        idx256_bucketer.begin_chunk(2).unwrap();
        for i in 0..200u64 {
            let lo = u128::from(next_u64(&mut rng));
            let hi = u128::from(next_u64(&mut rng));
            push_256(
                &mut idx256_bucketer,
                &mut mem_ops,
                2,
                i * 3,
                2000 + i,
                lo,
                hi,
            );
        }
        idx256_bucketer.end_chunk().unwrap();

        // Giant tid 1: Chunk B (35,000 rows, ascending pk 35,000..70,000 + explicit duplicates
        // overlapping Chunk A's pk=42 and identical secondary keys!).
        idx256_bucketer.begin_chunk(1).unwrap();
        // Overlapping duplicate of pk=42 with a NEW payer to test last-write-wins!
        push_256(
            &mut idx256_bucketer,
            &mut mem_ops,
            1,
            42,
            999_999,
            0xABu128 << 120,
            0x1234,
        );
        // Exact duplicate `(sec, pk)` pushed twice in same chunk!
        push_256(
            &mut idx256_bucketer,
            &mut mem_ops,
            1,
            42,
            888_888,
            0xABu128 << 120,
            0x1234,
        );
        for i in 35_000..70_000u64 {
            let top = (i % 256) as u128;
            let lo = (top << 120) | (u128::from(next_u64(&mut rng)) << 56) | u128::from(i);
            let hi = (u128::from(next_u64(&mut rng)) << 64) | u128::from(next_u64(&mut rng));
            push_256(&mut idx256_bucketer, &mut mem_ops, 1, i, 3000 + i, lo, hi);
        }
        idx256_bucketer.end_chunk().unwrap();

        // --- Part 2: IndexDouble (66,000 rows in tid 1 crossing 65,536 threshold, including
        //     `-0.0` followed by `+0.0` and `+0.0` followed by `-0.0` at same `(sortable, pk)`
        //     to prove exact stable last-write-wins raw float bit preservation!) ---
        let mut idx_dbl_bucketer = IndexBucketer::<IdxDoubleEntry>::new(
            Arc::clone(&tid_ranks),
            num_ranks,
            512 * 1024 * 1024,
            Some(sort_tmp),
        );
        let push_dbl = |bucketer: &mut IndexBucketer<IdxDoubleEntry>,
                        ops: &mut Vec<StorageWriteOp>,
                        tid: u32,
                        pk: u64,
                        payer: u64,
                        bits: u64| {
            let entry = IdxDoubleEntry::new(tid, pk, payer, bits).unwrap();
            bucketer.push_entry(entry).unwrap();
            let (code, scope, table) = table_id_map[tid as usize];
            let pkey = encode_primary_row_key(code, scope, table, pk).to_vec();
            let mut pval = [0u8; 16];
            pval[..8].copy_from_slice(&payer.to_le_bytes());
            pval[8..16].copy_from_slice(&bits.to_le_bytes());
            ops.push(StorageWriteOp::Put {
                slot: StorageSlot::IndexDouble,
                key: pkey,
                value: pval.to_vec(),
            });
            let skey = encode_idx_double_secondary_key(
                code,
                scope,
                table,
                Float64Key::from_bits(bits).unwrap(),
                pk,
            )
            .to_vec();
            ops.push(StorageWriteOp::Put {
                slot: StorageSlot::IndexDoubleBySecondary,
                key: skey,
                value: bits.to_le_bytes().to_vec(),
            });
        };

        idx_dbl_bucketer.begin_chunk(1).unwrap();
        // pk=1: `-0.0` first, then `+0.0` later -> `+0.0` MUST win!
        push_dbl(
            &mut idx_dbl_bucketer,
            &mut mem_ops,
            1,
            1,
            10,
            Float64Key::NEG_ZERO_BITS,
        );
        push_dbl(
            &mut idx_dbl_bucketer,
            &mut mem_ops,
            1,
            1,
            11,
            Float64Key::POS_ZERO_BITS,
        );
        // pk=2: `+0.0` first, then `-0.0` later -> `-0.0` MUST win!
        push_dbl(
            &mut idx_dbl_bucketer,
            &mut mem_ops,
            1,
            2,
            20,
            Float64Key::POS_ZERO_BITS,
        );
        push_dbl(
            &mut idx_dbl_bucketer,
            &mut mem_ops,
            1,
            2,
            21,
            Float64Key::NEG_ZERO_BITS,
        );
        for i in 3..66_003u64 {
            let val = ((i as f64) - 33_000.0) * 0.125;
            push_dbl(
                &mut idx_dbl_bucketer,
                &mut mem_ops,
                1,
                i,
                500 + i,
                val.to_bits(),
            );
        }
        idx_dbl_bucketer.end_chunk().unwrap();

        // Drain both bucketers through native MDBX_APPEND bulk loader!
        assert!(idx256_bucketer.buckets.is_none());
        assert!(idx_dbl_bucketer.buckets.is_none());
        {
            let mut bulk = mdbx.begin_bulk_load().unwrap();
            idx256_bucketer
                .drain_into(&table_id_map, &mut *bulk, |_| {})
                .unwrap();
            idx_dbl_bucketer
                .drain_into(&table_id_map, &mut *bulk, |_| {})
                .unwrap();
            bulk.finish().unwrap();
        }
        mem.apply_batch(&mem_ops, None).unwrap();

        // Assert exact bit-for-bit parity across all 4 slots!
        for slot in [
            StorageSlot::Index256,
            StorageSlot::Index256BySecondary,
            StorageSlot::IndexDouble,
            StorageSlot::IndexDoubleBySecondary,
        ] {
            let mut mdbx_rows = Vec::new();
            let mut mem_rows = Vec::new();
            mdbx.for_each_in_slot(slot, &mut |k, v| {
                mdbx_rows.push((k.to_vec(), v.to_vec()));
                Ok(())
            })
            .unwrap();
            mem.for_each_in_slot(slot, &mut |k, v| {
                mem_rows.push((k.to_vec(), v.to_vec()));
                Ok(())
            })
            .unwrap();
            assert_eq!(
                mdbx_rows.len(),
                mem_rows.len(),
                "row count mismatch in slot {slot:?}"
            );
            assert_eq!(mdbx_rows, mem_rows, "bit-for-bit mismatch in slot {slot:?}");
        }

        // Explicitly verify `-0.0` vs `+0.0` last-write-wins raw bits on pk=1 and pk=2!
        let (code, scope, table) = table_id_map[1];
        let k1 = encode_idx_double_secondary_key(
            code,
            scope,
            table,
            Float64Key::from_bits(Float64Key::POS_ZERO_BITS).unwrap(),
            1,
        );
        let k2 = encode_idx_double_secondary_key(
            code,
            scope,
            table,
            Float64Key::from_bits(Float64Key::NEG_ZERO_BITS).unwrap(),
            2,
        );
        assert_eq!(
            mdbx.get(StorageSlot::IndexDoubleBySecondary, &k1).unwrap(),
            Some(Float64Key::POS_ZERO_BITS.to_le_bytes().to_vec())
        );
        assert_eq!(
            mdbx.get(StorageSlot::IndexDoubleBySecondary, &k2).unwrap(),
            Some(Float64Key::NEG_ZERO_BITS.to_le_bytes().to_vec())
        );
    }

    #[test]
    fn spill_row_accounting_and_corrupt_bucket_tid_fail_closed() {
        let tmp = TempDir::new().unwrap();

        // 1. Corrupting a spilled SlotSorter run to drop rows (valid empty zstd frame) MUST fail
        //    closed via row-count accounting instead of silently completing with missing rows!
        let mut sorter = SlotSorter::new(32 * 1024, Some(tmp.path().to_path_buf()));
        for i in (0..4_000u64).rev() {
            sorter.push(&i.to_be_bytes(), &[0x5Au8; 32]).unwrap();
        }
        if let Some(spiller) = sorter.spiller.as_mut()
            && let Some((done, _)) = spiller.wait_in_flight().unwrap()
        {
            sorter.deduped_total = sorter.deduped_total.saturating_add(done.deduped);
            sorter.runs.push(done);
        }
        assert!(
            !sorter.runs.is_empty(),
            "expected at least one spilled run file"
        );
        // Overwrite run 0 with a valid empty zstd stream -> simulates dropped rows without EOF error.
        let run0 = sorter.runs[0].path.clone();
        {
            let f = File::create(&run0).unwrap();
            let enc = zstd::stream::write::Encoder::new(f, SPILL_ZSTD_LEVEL).unwrap();
            enc.finish().unwrap();
        }
        let err = sorter
            .drain_into(|_, _| Ok(()))
            .expect_err("dropped rows in spilled run must fail row-count accounting");
        assert!(
            err.to_string().contains("row-count accounting mismatch"),
            "unexpected error: {err}"
        );

        // 2. Out-of-bounds `tid` inside a KV bucket file fails cleanly with `Err` (no panic!).
        let bad_bucket = tmp.path().join("bad_tid.bin.zst");
        {
            let mut w = ZstdBucketWriter::create(bad_bucket.clone()).unwrap();
            let mut hdr = [0u8; 33];
            hdr[0..4].copy_from_slice(&999u32.to_le_bytes()); // out-of-bounds tid
            hdr[4..8].copy_from_slice(&1u32.to_le_bytes());
            hdr[8..16].copy_from_slice(&12u64.to_le_bytes());
            w.write_all(&hdr).unwrap();
            w.write_all(&[0u8; 12]).unwrap();
            let _ = w.finish().unwrap();
        }
        let err = load_and_prepare_kv_bucket(bad_bucket, &[0, 1])
            .err()
            .expect("out-of-bounds tid in bucket must fail cleanly");
        assert!(
            err.to_string().contains("out of bounds"),
            "unexpected bucket error: {err}"
        );
    }

    #[test]
    fn temp_run_dir_avoids_preexisting_dirs_and_sweeps_stale_dirs_safely() {
        let tmp = TempDir::new().unwrap();
        let dedicated = tmp.path().join(".snapshot-sort-tmp");
        fs::create_dir_all(&dedicated).unwrap();

        // 1. Pre-create a colliding directory; `TempRunDir` MUST retry and never reuse it!
        let colliding_name = format!("{TEMP_DIR_PREFIX}{}-collide", std::process::id());
        let colliding_path = dedicated.join(&colliding_name);
        fs::create_dir(&colliding_path).unwrap();
        let sentinel_file = colliding_path.join("do_not_touch.txt");
        fs::write(&sentinel_file, b"keep").unwrap();

        let mut attempts = 0usize;
        let created_path = {
            let dir = TempRunDir::create_in_with_suffix_gen(&dedicated, || {
                attempts += 1;
                if attempts <= 2 {
                    "collide".to_owned()
                } else {
                    "fresh_unique".to_owned()
                }
            })
            .expect("should retry past AlreadyExists and create unique dir");
            assert_eq!(attempts, 3);
            assert_ne!(dir.path, colliding_path);
            assert!(dir.path.exists());
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let mode = fs::metadata(&dir.path).unwrap().permissions().mode() & 0o777;
                assert_eq!(
                    mode, 0o700,
                    "TempRunDir must have 0o700 permissions on Unix"
                );
            }
            dir.path.clone()
        };
        assert!(!created_path.exists(), "TempRunDir must clean up on Drop");
        assert!(
            sentinel_file.exists(),
            "pre-existing colliding dir must never be reused or deleted by TempRunDir"
        );

        // 2. `sweep_stale_sort_dirs` removes stale `antelope-snap-sort-*` dirs inside our
        //    dedicated temp dir while preserving unrelated dirs and files!
        let stale2 = dedicated.join(format!("{TEMP_DIR_PREFIX}99999-deadbeef"));
        fs::create_dir(&stale2).unwrap();
        let unrelated_dir = dedicated.join("keep-dir");
        fs::create_dir(&unrelated_dir).unwrap();
        let unrelated_file = dedicated.join("keep.txt");
        fs::write(&unrelated_file, b"ok").unwrap();

        sweep_stale_sort_dirs(&dedicated);
        assert!(
            !colliding_path.exists(),
            "stale antelope-snap-sort-* dir should be swept"
        );
        assert!(
            !stale2.exists(),
            "second stale antelope-snap-sort-* dir should be swept"
        );
        assert!(unrelated_dir.exists(), "unrelated dir must remain intact");
        assert!(unrelated_file.exists(), "unrelated file must remain intact");
    }
}
