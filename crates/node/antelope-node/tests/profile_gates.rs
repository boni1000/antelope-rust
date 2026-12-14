//! Profile selection must precede Spring bootstrap, network access and state writes.

use std::path::PathBuf;
use std::process::Command;
use std::time::Duration;

use antelope_chain::ExecutionTier;
use antelope_node::genesis::{load_and_resolve_genesis, resolve_legacy_spring_genesis};
use antelope_node::light_client::{self, LightClientConfig};
use antelope_node::replay::{ReplayBackendKind, ReplayConfig, run_replay};
use antelope_node::shadow::{ShadowConfig, run_shadow};
use antelope_primitives::{ChainSpec, SpecError};

fn wire_path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../../specs/wire-testnet.toml")
}

fn assert_spring_only<T>(result: anyhow::Result<T>) {
    let Err(err) = result else {
        panic!("Spring operation accepted Wire");
    };
    assert!(
        matches!(
            err.downcast_ref::<SpecError>(),
            Some(SpecError::SpringRequired)
        ),
        "{err:#}"
    );
}

#[test]
fn scaffold_allows_wire_spec_validation_but_not_stateful_requests() {
    let tmp = tempfile::tempdir().unwrap();
    let data = tmp.path().join("state");
    for args in [
        &[][..],
        &["--mode", "replay"],
        &["--mode", "light-client"],
        &["--validate-only", "--snapshot", "missing.bin"],
    ] {
        let out = Command::new(env!("CARGO_BIN_EXE_antelope-node"))
            .arg("--chain-spec")
            .arg(wire_path())
            .arg("--data-dir")
            .arg(&data)
            .args(args)
            .output()
            .unwrap();
        assert!(!out.status.success(), "{args:?}");
        assert!(String::from_utf8_lossy(&out.stderr).contains("Wire supports only"));
    }
    for file in ["wire-testnet.toml", "vaulta.toml"] {
        let out = Command::new(env!("CARGO_BIN_EXE_antelope-node"))
            .arg("--chain-spec")
            .arg(wire_path().with_file_name(file))
            .arg("--data-dir")
            .arg(&data)
            .arg("--validate-only")
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
    assert!(!data.exists());
}

#[test]
fn incompatible_commands_reject_before_opening_state_or_connecting() {
    let tmp = tempfile::tempdir().unwrap();
    let output = tmp.path().join("must-not-exist");
    let binary = env!("CARGO_BIN_EXE_antelope-node");
    let mut run = Command::new(binary);
    run.args(["run", "--spec"])
        .arg(wire_path())
        .args(["--snapshot", "missing.bin", "--data-dir"])
        .arg(&output);
    let mut ship = Command::new(binary);
    ship.args(["ship", "backfill", "--chain-spec"])
        .arg(wire_path())
        .args([
            "--genesis-json",
            "missing.json",
            "--blocks-dir",
            "missing-blocks",
            "--stop-block",
            "1",
            "--ship-dir",
        ])
        .arg(&output);
    for mut command in [run, ship] {
        let result = command.output().unwrap();
        let error = String::from_utf8_lossy(&result.stderr);
        assert!(
            !result.status.success() && error.contains("requires the Spring profile"),
            "{error}"
        );
    }
    for (spec, mode, endpoint, expected) in [
        (
            "vaulta.toml",
            "--peer",
            "127.0.0.1:1",
            "requires the wire_sysio_v1 profile",
        ),
        ("wire-testnet.toml", "--listen", "192.0.2.1:0", "--peer-key"),
    ] {
        let result = Command::new(binary)
            .args(["blocks", "sync", "--chain-spec"])
            .arg(wire_path().with_file_name(spec))
            .args([mode, endpoint, "--from-id", &"0".repeat(64), "--output-dir"])
            .arg(&output)
            .output()
            .unwrap();
        let error = String::from_utf8_lossy(&result.stderr);
        assert!(
            !result.status.success() && error.contains(expected),
            "{error}"
        );
    }
    assert!(!output.exists());
}

#[test]
fn inspect_distinguishes_commitment_checks_from_consensus_verification() {
    let tmp = tempfile::tempdir().unwrap();
    let block = tmp.path().join("block.fc");
    let fixture =
        include_str!("../../../foundations/antelope-primitives/tests/fixtures/sysio/testnet-1.hex");
    std::fs::write(&block, hex::decode(fixture.trim()).unwrap()).unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_antelope-node"))
        .args(["blocks", "inspect", "--chain-spec"])
        .arg(wire_path())
        .arg(block)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let report: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(report["block_num"], 1);
    assert_eq!(
        report["validation_scope"],
        "decode_and_transaction_mroot_only"
    );
    assert_eq!(report["producer_signature_verified"], false);
    assert_eq!(report["qc_verified"], false);
}

#[test]
fn bootstrap_rejects_wire_before_reading_or_parsing_genesis() {
    let tmp = tempfile::tempdir().unwrap();
    let spec = ChainSpec::from_toml_file(wire_path()).unwrap();
    let path = tmp.path().join("missing.json");
    assert_spring_only(load_and_resolve_genesis(&path, &spec, &[]));
    assert_spring_only(resolve_legacy_spring_genesis("{}", &spec, None));
    let spring = ChainSpec::from_toml_file(wire_path().with_file_name("vaulta.toml")).unwrap();
    let err = load_and_resolve_genesis(&path, &spring, &[]).err().unwrap();
    assert_eq!(
        err.downcast_ref::<std::io::Error>().unwrap().kind(),
        std::io::ErrorKind::NotFound
    );
}

#[tokio::test]
async fn wire_cannot_start_spring_replay_shadow_or_light_client() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    let spec = ChainSpec::from_toml_file(wire_path()).unwrap();
    let chain_id = spec.network.chain_id;
    let snapshot = dir.join("missing.bin");
    let timeout = Duration::from_secs(1);
    assert_spring_only(
        run_replay(ReplayConfig {
            spec: spec.clone(),
            chain_id,
            allow_chain_id_override: true,
            snapshot: snapshot.display().to_string(),
            snapshot_sha256: None,
            allow_insecure_http: false,
            backend: ReplayBackendKind::Redb,
            redb_path: Some(dir.join("replay.redb")),
            mdbx_path: None,
            temp_dir: None,
            snapshot_sort_memory_mb: None,
            engine: ExecutionTier::Wasmi,
            source: None,
            max_blocks: Some(0),
            end_block: None,
            export_snapshot: Some(dir.join("replay.bin")),
            compare_snapshot: None,
            strict_code_meta: false,
            deltas_out: Some(dir.join("deltas.json")),
            verify_ship_deltas: None,
            json_report: Some(dir.join("replay.json")),
            timeout,
            max_frame_bytes: 1024,
            sync_batch_size: 1,
            max_rpc_response_bytes: None,
            contracts_console: false,
        })
        .await,
    );
    assert_spring_only(
        run_shadow(ShadowConfig {
            spec: spec.clone(),
            chain_id,
            allow_chain_id_override: true,
            snapshot: snapshot.display().to_string(),
            snapshot_sha256: None,
            allow_insecure_http: false,
            backend: ReplayBackendKind::Redb,
            redb_path: Some(dir.join("shadow.redb")),
            mdbx_path: None,
            temp_dir: None,
            engine: ExecutionTier::Wasmi,
            p2p_peer: String::new(),
            reference_rpc: String::new(),
            max_blocks: Some(1),
            end_block: None,
            check_every_n_blocks: 1,
            check_accounts: vec![],
            check_currency_code: String::new(),
            check_currency_symbol: None,
            check_tables: vec![],
            require_tip_state_match: false,
            export_snapshot: Some(dir.join("shadow.bin")),
            json_report: Some(dir.join("shadow.json")),
            timeout,
            max_frame_bytes: 1024,
            sync_batch_size: 1,
            max_rpc_response_bytes: None,
            contracts_console: false,
        })
        .await,
    );
    assert_spring_only(
        light_client::run(LightClientConfig {
            spec,
            chain_id,
            snapshot_path: Some(snapshot),
            snapshot_url: None,
            peer: None,
            rpc_url: None,
            max_blocks: Some(1),
            safety_file: Some(dir.join("safety.dat")),
            json_report: Some(dir.join("light.json")),
            timeout,
            max_frame_bytes: 1024,
            sync_batch_size: 1,
        })
        .await,
    );
    assert!(dir.read_dir().unwrap().next().is_none());
}
