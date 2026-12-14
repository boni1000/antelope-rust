//! Exercise the actual replay binary with Alcor's signed DPoS and transition blocks.

use std::{fs, path::Path, process::Command};

use antelope_chain::TxAccessRecord;
use antelope_node::{
    genesis::{resolve_legacy_spring_genesis, seed_legacy_genesis_checkpoint_state},
    replay::{ReplayReport, read_ship_deltas_file, write_binary_blocks_file},
};
use antelope_primitives::{ChainSpec, FcDecode, FcEncode, FcReader, SignedBlock};
use antelope_state::{ChainState, ReversibleLimits};
use anyhow::{Result, ensure};

const GENESIS: &str = r#"{
    "initial_timestamp": "2026-11-23T22:23:51.000",
    "initial_key": "EOS7o4Tp2bgYndjcqSU4TYjrv7AoCvMrJJ38QGPCrWiy6SDwaeH54",
    "initial_configuration": {"max_block_cpu_usage": 140000, "max_transaction_cpu_usage": 105000}
}"#;

fn fixture(bytes: &[u8]) -> Result<Vec<Vec<u8>>> {
    let mut reader = FcReader::new(bytes);
    let mut blocks = Vec::new();
    while reader.remaining() != 0 {
        let start = reader.position();
        SignedBlock::fc_decode(&mut reader)?;
        blocks.push(bytes[start..reader.position()].to_vec());
    }
    Ok(blocks)
}

fn run(cmd: &mut Command, report: &Path) -> Result<ReplayReport> {
    let output = cmd.arg("--json-report").arg(report).output()?;
    ensure!(
        output.status.success(),
        "replay failed: {}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    Ok(serde_json::from_slice(&fs::read(report)?)?)
}

// Reframe the same legacy genesis as Leap v6. No contract tables exist at block 1.
fn leap_genesis(v8: &[u8]) -> Result<Vec<u8>> {
    use antelope_snapshot::{SnapshotSection as S, SnapshotSource, stream::SnapshotFrameReader};
    let mut reader = SnapshotFrameReader::open(SnapshotSource::Bytes(v8), false)?;
    let mut out = v8[..reader.bytes_read() as usize - 4].to_vec();
    out.extend_from_slice(&6u32.to_le_bytes());
    while let Some(frame) = reader.next_section()? {
        let mut raw = reader.section_stream(&frame).read_all_bounded(4 << 20)?;
        let mut name = frame.name.as_str();
        match frame.kind.unwrap() {
            S::BlockState => {
                assert_eq!(raw.remove(0), 1);
                assert_eq!(raw.pop(), Some(0));
            }
            S::GlobalProperty => {
                let wasm = raw.len() - 44;
                raw.splice(wasm..wasm, [0; 12]);
            }
            S::KeyValue => {
                assert!(raw.is_empty());
                name = "contract_tables";
            }
            S::TableId
            | S::Index64
            | S::Index128
            | S::Index256
            | S::IndexDouble
            | S::IndexLongDouble => {
                assert!(raw.is_empty());
                continue;
            }
            _ => {}
        }
        out.extend_from_slice(&((9 + name.len() + raw.len()) as u64).to_le_bytes());
        out.extend_from_slice(&frame.rows.to_le_bytes());
        out.extend_from_slice(name.as_bytes());
        out.push(0);
        out.extend_from_slice(&raw);
    }
    out.extend_from_slice(&u64::MAX.to_le_bytes());
    Ok(out)
}

#[test]
fn replay_cli_validates_legacy_snapshot_exports_and_hands_off_to_savanna() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let root = dir.path();
    let spec_path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../specs/alcor-testnet.toml");
    let spec = ChainSpec::from_toml_file(&spec_path)?;
    let genesis = resolve_legacy_spring_genesis(GENESIS, &spec, None)?;
    let initial = root.join("genesis.bin");
    let mut db = ChainState::new_in_memory(ReversibleLimits::default());
    seed_legacy_genesis_checkpoint_state(&mut db, &spec, &genesis)?;
    db.export_to_v8_snapshot_file(&initial)?;

    let blocks = root.join("blocks.bin");
    let scratch = root.join("scratch");
    let replay = |snapshot: &Path| {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_antelope-node"));
        cmd.arg("replay")
            .arg("--spec")
            .arg(&spec_path)
            .arg("--temp-dir")
            .arg(&scratch)
            .arg("--snapshot")
            .arg(snapshot)
            .arg("--blocks-file")
            .arg(&blocks);
        cmd
    };
    let legacy = fixture(include_bytes!(
        "../../../core/antelope-chain/tests/fixtures/alcor_legacy_blocks_1_to_33.fc"
    ))?;
    // A forged producer signature leaves the header ID unchanged. It must fail before export.
    let mut forged = SignedBlock::from_fc_bytes(&legacy[1])?;
    forged.signed_header.producer_signature = SignedBlock::from_fc_bytes(&legacy[0])?
        .signed_header
        .producer_signature;
    write_binary_blocks_file(&blocks, &[forged.to_fc_bytes()?])?;
    let rejected = replay(&initial).output()?;
    assert!(!rejected.status.success());
    assert!(String::from_utf8_lossy(&rejected.stderr).contains("consensus validation failed"));

    write_binary_blocks_file(&blocks, &legacy[1..])?;
    let checkpoint = root.join("legacy-33.bin");
    let deltas = root.join("legacy.ndjson");
    let access_log = root.join("nested").join("legacy-access.ndjson");
    let report = run(
        replay(&initial)
            .arg("--contracts-console")
            .arg("--export-snapshot")
            .arg(&checkpoint)
            .arg("--deltas-out")
            .arg(&deltas)
            .arg("--tx-access-log")
            .arg(&access_log),
        &root.join("legacy.json"),
    )?;
    assert_eq!(report.snapshot_block_num, 1);
    assert_eq!(report.blocks_replayed, 32);
    assert_eq!(report.head_block_num, 33);
    assert_eq!(report.lib_final, 32);
    assert_eq!(report.txs_applied, 6);
    assert!(report.actions_executed >= report.txs_applied);
    assert_eq!(report.qcs_verified, 0);
    assert_eq!(
        report.head_block_id,
        "00000021316290fa0b1ae8fed9939748186eb2d7e089628ecb41585c2fa7b2c5"
    );
    let legacy_access_text = fs::read_to_string(&access_log)?;
    let legacy_access_records: Vec<TxAccessRecord> = legacy_access_text
        .lines()
        .map(serde_json::from_str)
        .collect::<std::result::Result<_, _>>()?;
    let expected_legacy_txs: Vec<(u32, u32, String, String)> = legacy[1..]
        .iter()
        .flat_map(|raw| {
            let blk = SignedBlock::from_fc_bytes(raw).expect("decode legacy fixture block");
            let bn = blk.block_num();
            blk.transactions
                .into_iter()
                .enumerate()
                .map(move |(idx, r)| {
                    let trx_id = match r.trx {
                        antelope_primitives::TransactionReceiptTrx::Packed(p) => {
                            p.unpack_transaction().unwrap().id().unwrap().to_string()
                        }
                        antelope_primitives::TransactionReceiptTrx::Id(id) => id.to_string(),
                    };
                    let status = antelope_chain::transaction_status_str(r.header.status).to_owned();
                    (bn, idx as u32, trx_id, status)
                })
                .collect::<Vec<_>>()
        })
        .collect();
    assert_eq!(legacy_access_records.len(), report.txs_applied as usize);
    assert_eq!(legacy_access_records.len(), expected_legacy_txs.len());
    for (rec, (bn, tx_idx, trx_id, status)) in
        legacy_access_records.iter().zip(expected_legacy_txs.iter())
    {
        assert_eq!(rec.block_num, *bn);
        assert_eq!(rec.tx_index, *tx_idx);
        assert_eq!(rec.trx_id, *trx_id);
        assert_eq!(rec.status, *status);
        assert!(!rec.contracts.is_empty());
    }
    let history = read_ship_deltas_file(&deltas)?;
    assert_eq!(history.len(), 32);
    assert_eq!(history[31].block_id, report.head_block_id);
    assert!(history.iter().all(|block| block.ship_bytes_hex.is_some()));
    assert!(history.iter().any(|block| !block.deltas.is_empty()));
    // Re-running with the same existing `--tx-access-log` path must fail closed without truncating it.
    let overwrite_rejected = replay(&initial)
        .arg("--tx-access-log")
        .arg(&access_log)
        .output()?;
    assert!(!overwrite_rejected.status.success());
    assert!(String::from_utf8_lossy(&overwrite_rejected.stderr).contains("refusing to overwrite"));
    assert_eq!(fs::read_to_string(&access_log)?, legacy_access_text);
    // A v6 start must reproduce both the v8 state and each SHiP delta.
    let leap = root.join("genesis-v6.bin");
    fs::write(&leap, leap_genesis(&fs::read(&initial)?)?)?;
    run(
        replay(&leap)
            .arg("--compare-snapshot")
            .arg(&checkpoint)
            .arg("--verify-ship-deltas")
            .arg(&deltas),
        &root.join("compare.json"),
    )?;

    let transition = fixture(include_bytes!(
        "../../../core/antelope-chain/tests/fixtures/alcor_transition_blocks_34_to_86.fc"
    ))?;
    write_binary_blocks_file(&blocks, &transition)?;
    // The critical block has no restorable legacy-only or proper Savanna image.
    let output = root.join("savanna.bin");
    let premature = replay(&checkpoint)
        .args(["--end-block", "84", "--export-snapshot"])
        .arg(&output)
        .output()?;
    assert!(!premature.status.success());
    assert!(String::from_utf8_lossy(&premature.stderr).contains("first proper Savanna block"));
    assert!(!output.exists());

    let transition_access_log = root.join("transition-access.ndjson");
    let report = run(
        replay(&checkpoint)
            .arg("--export-snapshot")
            .arg(&output)
            .arg("--tx-access-log")
            .arg(&transition_access_log),
        &root.join("savanna.json"),
    )?;
    assert_eq!(report.snapshot_block_num, 33);
    assert_eq!(report.blocks_replayed, 53);
    assert_eq!(report.head_block_num, 86);
    assert_eq!(report.qcs_verified, 1);
    assert_eq!(
        report.head_block_id,
        "000000567be185fa3659a7eb779d17b92158a1bc71b7e40b14c227033e0a625c"
    );
    let transition_access_text = fs::read_to_string(&transition_access_log)?;
    let transition_access_records: Vec<TxAccessRecord> = transition_access_text
        .lines()
        .map(serde_json::from_str)
        .collect::<std::result::Result<_, _>>()?;
    assert_eq!(transition_access_records.len(), report.txs_applied as usize);
    for rec in &transition_access_records {
        assert!(rec.block_num >= 34 && rec.block_num <= 86);
        assert!(!rec.trx_id.is_empty());
        assert_eq!(rec.status, "executed");
    }
    Ok(())
}
