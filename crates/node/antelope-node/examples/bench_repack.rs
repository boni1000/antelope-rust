//! Reproducible offline repack throughput and compression-ratio benchmark.
//!
//! Generates a deterministic realistic Spring `state-history/` archive (traces, deltas, finality)
//! and Spring `blocks.log` archive in a temporary directory, then benchmarks `repack_ship` and
//! `repack_blocks` across `--jobs` and `--verify` modes.
//!
//! Usage:
//! ```text
//! cargo run --release -p antelope-node --example bench_repack
//! cargo run --release -p antelope-node --example bench_repack -- --blocks 40000
//! ```

use std::time::Instant;

use antelope_node::block_log_spring::{SpringBlockLog, SpringBlockLogConfig};
use antelope_node::disk_guard::DiskGuardConfig;
use antelope_node::progress::ProgressReporter;
use antelope_node::repack::{
    RepackBlocksOptions, RepackFormat, RepackShipOptions, RepackVerifyMode,
    repack_blocks_with_progress_and_jobs, repack_ship_with_progress_and_jobs,
};
use antelope_node::ship_server::{BlockPosition, ShipBlockRecord};
use antelope_node::ship_store_spring::{
    SpringShipCatalogConfig, SpringShipStore, SpringShipStoreConfig,
};
use antelope_primitives::{
    Action, BlockHeader, BlockSlot, Checksum256, CompressionType, FcEncode, FcWriter, Name,
    PackedTransaction, PermissionLevel, SignedBlock, SignedBlockHeader, Transaction,
    TransactionHeader, TransactionReceipt, TransactionReceiptHeader, TransactionReceiptTrx,
    TransactionStatus, VarUint32, WireSignature,
};
use tempfile::TempDir;

fn det_id(block_num: u32, salt: u8) -> Checksum256 {
    let mut b = [0u8; 32];
    b[0..4].copy_from_slice(&block_num.to_be_bytes());
    let mut x = (u64::from(block_num) << 8) ^ u64::from(salt) ^ 0x9E37_79B9_7F4A_7C15;
    for chunk in b[4..].chunks_mut(4) {
        x = x
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        chunk.copy_from_slice(&((x >> 32) as u32).to_le_bytes());
    }
    Checksum256::from_bytes(b)
}

/// Builds a realistic Antelope-like FC-binary action trace payload (~2.5 KiB/block).
fn realistic_traces(block_num: u32) -> Vec<u8> {
    let mut out = Vec::with_capacity(2800);
    // 6 realistic eosio.token transfer / contract action trace-like records per block
    out.push(6); // varuint32 count
    let accounts: [&[u8; 8]; 8] = [
        b"eosio.tk",
        b"alcordex",
        b"atomicmk",
        b"binance1",
        b"upbitusr",
        b"defibox1",
        b"waxdaoop",
        b"telosbp1",
    ];
    for tx_idx in 0u32..6 {
        out.push(0); // transaction_trace_v0
        out.extend_from_slice(det_id(block_num, tx_idx as u8).as_bytes()); // tx id (high entropy)
        out.push(0); // executed
        out.extend_from_slice(&(120u32 + (tx_idx * 17)).to_le_bytes()); // cpu_usage_us
        out.extend_from_slice(&16u32.to_le_bytes()); // net_usage_words
        out.extend_from_slice(&2u32.to_le_bytes()); // 2 action traces
        for act_idx in 0u32..2 {
            out.push(1); // action_trace_v1
            out.extend_from_slice(
                &((u64::from(block_num) * 12) + u64::from(tx_idx * 2 + act_idx)).to_le_bytes(),
            );
            out.extend_from_slice(accounts[((block_num + tx_idx) as usize) % accounts.len()]);
            out.extend_from_slice(b"transfer");
            out.extend_from_slice(accounts[((block_num + act_idx + 1) as usize) % accounts.len()]);
            out.extend_from_slice(b"active\0\0");
            // realistic transfer data: from(8) + to(8) + asset(16) + memo(~48B)
            out.extend_from_slice(accounts[((block_num + tx_idx) as usize) % accounts.len()]);
            out.extend_from_slice(accounts[((block_num + tx_idx + 3) as usize) % accounts.len()]);
            let amount = 10_000i64 + i64::from((block_num * 31 + tx_idx * 7) % 1_000_000);
            out.extend_from_slice(&amount.to_le_bytes());
            out.extend_from_slice(b"\x04EOS\0\0\0\0");
            let memo = format!(
                "swap#{} pool:EOS/USDT slip:0.05 user:trader{}",
                block_num % 1000,
                (block_num + tx_idx) % 250
            );
            out.push(memo.len() as u8);
            out.extend_from_slice(memo.as_bytes());
            // console + auth_sequence + digest
            out.extend_from_slice(&[0u8; 32]);
            out.extend_from_slice(&(u64::from(block_num) * 6 + u64::from(tx_idx)).to_le_bytes());
        }
    }
    out
}

/// Builds a realistic Antelope-like SHiP `chain_state` table-delta payload (~3.2 KiB/block).
fn realistic_deltas(block_num: u32) -> Vec<u8> {
    let mut out = Vec::with_capacity(3400);
    // 4 table_delta_v0 sections (contract_row, account_metadata, resource_usage, global_property)
    out.push(4);
    for (tbl_idx, tbl_name) in [
        "contract_row",
        "account_metadata",
        "resource_usage",
        "global_property",
    ]
    .iter()
    .enumerate()
    {
        out.push(0); // table_delta_v0
        out.push(tbl_name.len() as u8);
        out.extend_from_slice(tbl_name.as_bytes());
        let rows = if tbl_idx == 0 { 16u32 } else { 4u32 };
        out.push(rows as u8);
        for r in 0..rows {
            out.push(1); // present = true
            out.extend_from_slice(b"eosio.tk");
            out.extend_from_slice(b"accounts");
            out.extend_from_slice(&u64::from((block_num + r) % 4096).to_le_bytes());
            out.extend_from_slice(b"eosio.ram\0\0\0\0\0\0\0");
            let bal = 500_000_000i64 + i64::from((block_num * 13 + r * 97) % 10_000_000);
            out.extend_from_slice(&bal.to_le_bytes());
            out.extend_from_slice(b"\x04EOS\0\0\0\0");
            out.extend_from_slice(&block_num.to_le_bytes());
            out.extend_from_slice(&[0x00, 0x01, 0x00, 0x00, 0xFF, 0x00, 0x00, 0x00]);
            // Extra structured state fields
            out.extend_from_slice(&((u64::from(block_num) * 100) + u64::from(r)).to_le_bytes());
            out.extend_from_slice(b"contract_state_v1_payload_slot_data_0000");
        }
    }
    out
}

/// Builds a realistic Savanna `finality_data_v0` payload (~320 B/block).
fn realistic_finality(block_num: u32) -> Vec<u8> {
    let mut out = Vec::with_capacity(320);
    out.extend_from_slice(&block_num.to_le_bytes());
    out.extend_from_slice(det_id(block_num, 0xF1).as_bytes()); // action_mroot
    out.extend_from_slice(det_id(block_num, 0xF2).as_bytes()); // finality_digest
    out.extend_from_slice(&1u32.to_le_bytes()); // active_policy_generation
    out.extend_from_slice(&1u32.to_le_bytes()); // pending_policy_generation
    // BLS aggregate signature + finality bitset + timestamps
    out.extend_from_slice(&[0xA4, 0x19, 0x7B, 0x01]);
    out.extend_from_slice(det_id(block_num, 0xF3).as_bytes());
    out.extend_from_slice(det_id(block_num, 0xF4).as_bytes());
    out.extend_from_slice(det_id(block_num, 0xF5).as_bytes());
    out.extend_from_slice(&[0xFF; 16]); // 21 finalizer bitset
    out.extend_from_slice(&((1_700_000_000u64 + u64::from(block_num)) * 500_000).to_le_bytes());
    out.extend_from_slice(&[0u8; 96]);
    out
}

/// Builds a realistic signed block (~2.2 KiB/block).
fn realistic_signed_block(block_num: u32, prev_id: Checksum256) -> (Checksum256, Vec<u8>) {
    let mut transactions = Vec::with_capacity(6);
    for tx_idx in 0u32..6 {
        let mut data = Vec::with_capacity(96);
        data.extend_from_slice(b"eosio.tk");
        data.extend_from_slice(b"alcordex");
        let amt = 100_000i64 + i64::from((block_num * 19 + tx_idx * 5) % 500_000);
        data.extend_from_slice(&amt.to_le_bytes());
        data.extend_from_slice(b"\x04EOS\0\0\0\0");
        let memo = format!("tx:{block_num}:{tx_idx}:dex-fill");
        data.push(memo.len() as u8);
        data.extend_from_slice(memo.as_bytes());

        let trx = Transaction {
            header: TransactionHeader {
                expiration: 1_700_000_000 + block_num / 2 + 30,
                ref_block_num: (block_num.saturating_sub(1) & 0xFFFF) as u16,
                ref_block_prefix: block_num.wrapping_mul(2654435761),
                max_net_usage_words: VarUint32(0),
                max_cpu_usage_ms: 0,
                delay_sec: VarUint32(0),
            },
            context_free_actions: Vec::new(),
            actions: vec![Action {
                account: Name::from_raw(0x5530_EA03_3482_A600), // eosio.token
                name: Name::from_raw(0xCDCD_3C2D_5700_0000),    // transfer
                authorization: vec![PermissionLevel {
                    actor: Name::from_raw(0x3444_C4A2_6D20_0000 + u64::from(tx_idx)),
                    permission: Name::from_raw(0x3232_EDA8_0000_0000),
                }],
                data,
            }],
            transaction_extensions: Vec::new(),
        };
        let mut tw = FcWriter::new();
        trx.fc_encode(&mut tw).expect("encode trx");
        let packed = PackedTransaction {
            signatures: vec![WireSignature::K1([0x1F; 65])],
            compression: CompressionType::None,
            packed_context_free_data: Vec::new(),
            packed_trx: tw.into_bytes(),
        };
        transactions.push(TransactionReceipt {
            header: TransactionReceiptHeader {
                status: TransactionStatus::Executed,
                cpu_usage_us: 150 + tx_idx * 10,
                net_usage_words: VarUint32(20),
            },
            trx: TransactionReceiptTrx::Packed(Box::new(packed)),
        });
    }
    let block = SignedBlock {
        signed_header: SignedBlockHeader {
            header: BlockHeader {
                timestamp: BlockSlot(300_000_000 + block_num),
                producer: Name::from_raw(0x5530_EA00_0000_0000 + u64::from(block_num % 21)),
                confirmed: 0,
                previous: prev_id,
                transaction_mroot: det_id(block_num, 0x11),
                action_mroot: det_id(block_num, 0x22),
                schedule_version: 1,
                new_producers: None,
                header_extensions: Vec::new(),
            },
            producer_signature: WireSignature::K1([0x1F; 65]),
        },
        transactions,
        block_extensions: Vec::new(),
    };
    let bid = block.signed_header.header.block_id().expect("block_id");
    let mut w = FcWriter::new();
    block.fc_encode(&mut w).expect("encode signed block");
    (bid, w.into_bytes())
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let mut num_blocks: u32 = 20_000;
    let mut stride: u32 = 10_000;
    let mut i = 1;
    while i < args.len() {
        if args[i] == "--blocks" && i + 1 < args.len() {
            num_blocks = args[i + 1].parse().expect("valid --blocks");
            i += 2;
        } else if args[i] == "--stride" && i + 1 < args.len() {
            stride = args[i + 1].parse().expect("valid --stride");
            i += 2;
        } else {
            i += 1;
        }
    }

    let tmp = TempDir::new().expect("tempdir");
    let spring_ship_dir = tmp.path().join("spring_ship");
    let spring_blocks_dir = tmp.path().join("spring_blocks");

    println!("Generating {num_blocks} realistic Spring SHiP + Blocks fixtures...");
    let gen_start = Instant::now();
    let mut raw_ship_bytes: u64 = 0;
    {
        let cfg = SpringShipStoreConfig {
            catalog: SpringShipCatalogConfig {
                stride,
                compression_level: 1,
                ..SpringShipCatalogConfig::default()
            },
            store_traces: true,
            store_deltas: true,
            store_finality_data: true,
        };
        let mut store = SpringShipStore::open_rw(&spring_ship_dir, cfg).expect("open spring ship");
        let mut prev_id = None;
        for bn in 1..=num_blocks {
            let bid = det_id(bn, 0xAA);
            let traces = realistic_traces(bn);
            let deltas = realistic_deltas(bn);
            let finality = realistic_finality(bn);
            raw_ship_bytes += (traces.len() + deltas.len() + finality.len()) as u64;
            let rec = ShipBlockRecord {
                block_num: bn,
                block_id: bid,
                prev_block_id: prev_id,
                raw_block: None,
                traces: Some(traces),
                deltas: Some(deltas),
                finality_data: Some(finality),
            };
            store
                .append_with_sync(
                    &rec,
                    BlockPosition {
                        block_num: bn,
                        block_id: bid,
                    },
                    false,
                )
                .expect("append ship");
            prev_id = Some(bid);
        }
        store.sync_all().expect("sync spring ship");
    }

    let mut raw_blocks_bytes: u64 = 0;
    {
        let mut cfg =
            SpringBlockLogConfig::new(&spring_blocks_dir).with_chain_id(Checksum256([0x11; 32]));
        cfg.stride = stride;
        let mut log = SpringBlockLog::open_rw(cfg).expect("open spring blocks");
        let mut prev_id = det_id(1, 0xBB);
        for bn in 2..=(num_blocks + 1) {
            let (bid, raw) = realistic_signed_block(bn, prev_id);
            raw_blocks_bytes += raw.len() as u64;
            log.append_raw(bn, bid, &raw).expect("append block");
            prev_id = bid;
        }
        log.sync_all().expect("sync spring blocks");
    }
    println!(
        "Fixtures generated in {:.2}s (uncompressed SHiP: {:.1} MiB, uncompressed Blocks: {:.1} MiB)\n",
        gen_start.elapsed().as_secs_f64(),
        raw_ship_bytes as f64 / (1024.0 * 1024.0),
        raw_blocks_bytes as f64 / (1024.0 * 1024.0),
    );

    println!("=== SHIP REPACK (Spring -> NativeV2) ===");
    for &(jobs, verify) in &[
        (1u32, RepackVerifyMode::Off),
        (4, RepackVerifyMode::Off),
        (8, RepackVerifyMode::Off),
        (16, RepackVerifyMode::Off),
        (8, RepackVerifyMode::Digest),
    ] {
        let dst_dir = tmp.path().join(format!("ship_v2_j{jobs}_{verify:?}"));
        let opts = RepackShipOptions {
            src_dir: spring_ship_dir.clone(),
            dst_dir,
            src_format: RepackFormat::Spring,
            dst_format: RepackFormat::NativeV2,
            from_block: None,
            to_block: None,
            stride,
            max_retained_files: None,
            archive_dir: None,
            zlib_level: 1,
            include_raw_block: false,
            zstd_level: 3,
            frame_blocks: 64,
            verify,
            resume: false,
            disk_guard: DiskGuardConfig::disabled(),
        };
        let t0 = Instant::now();
        let rep = repack_ship_with_progress_and_jobs(&opts, ProgressReporter::disabled(), jobs)
            .expect("repack ship");
        let secs = t0.elapsed().as_secs_f64();
        let bps = rep.blocks_processed as f64 / secs;
        let raw_mbps = (raw_ship_bytes as f64 / (1024.0 * 1024.0)) / secs;
        println!(
            "  jobs={jobs:2} verify={verify:<6?} | {:7.0} blk/s | {:6.1} raw MiB/s | wall={:6.2}s | src={:.1} MiB -> dst={:.1} MiB ({:.2}x)",
            bps,
            raw_mbps,
            secs,
            rep.src_bytes as f64 / (1024.0 * 1024.0),
            rep.dst_bytes as f64 / (1024.0 * 1024.0),
            rep.compression_ratio,
        );
    }

    println!("\n=== SHIP SIZE/SPEED SWEEP (jobs=8, verify=Off) ===");
    for &(zstd_level, frame_blocks) in &[
        (1u8, 64u32),
        (3, 64),
        (6, 64),
        (9, 64),
        (3, 256),
        (6, 256),
        (9, 512),
    ] {
        let dst_dir = tmp
            .path()
            .join(format!("ship_v2_l{zstd_level}_f{frame_blocks}"));
        let opts = RepackShipOptions {
            src_dir: spring_ship_dir.clone(),
            dst_dir,
            src_format: RepackFormat::Spring,
            dst_format: RepackFormat::NativeV2,
            from_block: None,
            to_block: None,
            stride,
            max_retained_files: None,
            archive_dir: None,
            zlib_level: 1,
            include_raw_block: false,
            zstd_level,
            frame_blocks,
            verify: RepackVerifyMode::Off,
            resume: false,
            disk_guard: DiskGuardConfig::disabled(),
        };
        let t0 = Instant::now();
        let rep = repack_ship_with_progress_and_jobs(&opts, ProgressReporter::disabled(), 8)
            .expect("repack ship sweep");
        let secs = t0.elapsed().as_secs_f64();
        let bps = rep.blocks_processed as f64 / secs;
        let raw_mbps = (raw_ship_bytes as f64 / (1024.0 * 1024.0)) / secs;
        println!(
            "  zstd={zstd_level:2} frame={frame_blocks:3} | {:7.0} blk/s | {:6.1} raw MiB/s | wall={:6.2}s | src={:.1} MiB -> dst={:.1} MiB ({:.2}x)",
            bps,
            raw_mbps,
            secs,
            rep.src_bytes as f64 / (1024.0 * 1024.0),
            rep.dst_bytes as f64 / (1024.0 * 1024.0),
            rep.compression_ratio,
        );
    }

    println!("\n=== BLOCKS REPACK (Spring -> NativeV2) ===");
    for &(jobs, verify) in &[
        (1u32, RepackVerifyMode::Off),
        (8, RepackVerifyMode::Off),
        (8, RepackVerifyMode::Digest),
    ] {
        let dst_dir = tmp.path().join(format!("blocks_v2_j{jobs}_{verify:?}"));
        let opts = RepackBlocksOptions {
            src_dir: spring_blocks_dir.clone(),
            dst_dir,
            src_format: RepackFormat::Spring,
            dst_format: RepackFormat::NativeV2,
            from_block: None,
            to_block: None,
            stride,
            max_retained_files: None,
            archive_dir: None,
            chain_id: None,
            zstd_level: 3,
            frame_blocks: 64,
            verify,
            resume: false,
            disk_guard: DiskGuardConfig::disabled(),
        };
        let t0 = Instant::now();
        let rep = repack_blocks_with_progress_and_jobs(&opts, ProgressReporter::disabled(), jobs)
            .expect("repack blocks");
        let secs = t0.elapsed().as_secs_f64();
        let bps = rep.blocks_processed as f64 / secs;
        let raw_mbps = (raw_blocks_bytes as f64 / (1024.0 * 1024.0)) / secs;
        println!(
            "  jobs={jobs:2} verify={verify:<6?} | {:7.0} blk/s | {:6.1} raw MiB/s | wall={:6.2}s | src={:.1} MiB -> dst={:.1} MiB ({:.2}x)",
            bps,
            raw_mbps,
            secs,
            rep.src_bytes as f64 / (1024.0 * 1024.0),
            rep.dst_bytes as f64 / (1024.0 * 1024.0),
            rep.compression_ratio,
        );
    }
}
