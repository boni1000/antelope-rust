//! Only the built-in Spring profile is compiled into the stock `antelope-node` binary.
//! A chain spec naming any other profile (including dev-only `test_v0`) must be refused
//! through the startup `ProfileRegistry` by every subcommand before it reads genesis, opens
//! state, writes files, or binds any network socket.

use std::path::{Path, PathBuf};
use std::process::Command;

use antelope_node::{ProfileRegistry, ProfileRegistryError};
use antelope_primitives::{
    ChainSpec, Checksum256, FcDecode, FcEncode, FcReader, FcWriter, SignedBlock, SpecError,
};

fn specs_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../../specs")
}

/// Writes a copy of the Vaulta spec that names `profile` under `[extensions]`.
fn spec_with_profile(dir: &Path, filename: &str, profile: &str) -> PathBuf {
    let vaulta = std::fs::read_to_string(specs_dir().join("vaulta.toml")).unwrap();
    assert!(
        vaulta.contains("[extensions]"),
        "vaulta.toml layout changed"
    );
    let patched = vaulta.replacen(
        "[extensions]",
        &format!("[extensions]\nprofile = \"{profile}\""),
        1,
    );
    let path = dir.join(filename);
    std::fs::write(&path, patched).unwrap();
    path
}

#[test]
fn non_spring_profiles_parse_valid_grammar_and_are_refused_by_stock_registry() {
    let tmp = tempfile::tempdir().unwrap();
    let stock_registry = ProfileRegistry::new(&[]).expect("stock registry");

    for profile in ["test_v0", "unknown_profile_v1"] {
        let path = spec_with_profile(tmp.path(), &format!("{profile}.toml"), profile);
        let spec = ChainSpec::from_toml_file(&path).expect("valid profile ID grammar parses");
        assert_eq!(spec.extensions.profile.as_str(), profile);
        let err = stock_registry
            .resolve_spec(&spec)
            .expect_err("stock registry must refuse non-Spring profile");
        assert!(
            matches!(
                err,
                ProfileRegistryError::UnknownProfile {
                    ref requested,
                    ref available
                } if requested == profile && available == "spring (spring v1)"
            ),
            "{profile}: unexpected error: {err:?}"
        );
        let msg = err.to_string();
        assert!(msg.contains(profile), "{profile}: {msg}");
        assert!(msg.contains("spring (spring v1)"), "{profile}: {msg}");
    }

    for malformed in ["", " Spring", "SPRING", "1abc", "a-b"] {
        let path = spec_with_profile(tmp.path(), "malformed.toml", malformed);
        let err = ChainSpec::from_toml_file(&path).expect_err(malformed);
        assert!(
            matches!(err, SpecError::InvalidProfileId(_)),
            "{malformed:?}: expected InvalidProfileId, got {err:?}"
        );
    }

    let spring = spec_with_profile(tmp.path(), "spring.toml", "spring");
    let (spec, resolved) = stock_registry
        .load_and_resolve_spec(&spring)
        .expect("explicit spring resolves");
    assert!(spec.extensions.profile.is_spring());
    assert!(resolved.is_spring());
}

#[test]
fn every_command_refuses_a_non_spring_spec_before_touching_disk() {
    let tmp = tempfile::tempdir().unwrap();
    let binary = env!("CARGO_BIN_EXE_antelope-node");
    let output = tmp.path().join("must-not-exist");
    let log_file = tmp.path().join("must-not-exist-logs").join("node.log");
    let block = tmp.path().join("block.fc");
    std::fs::write(&block, alcor_block_one()).unwrap();

    for profile in ["test_v0", "unknown_profile_v1"] {
        let spec = spec_with_profile(tmp.path(), &format!("{profile}.toml"), profile);

        let mut scaffold = Command::new(binary);
        scaffold
            .arg("--chain-spec")
            .arg(&spec)
            .arg("--data-dir")
            .arg(&output)
            .arg("--validate-only");

        let mut run = Command::new(binary);
        run.args(["run", "--spec"])
            .arg(&spec)
            .args(["--snapshot", "missing.bin", "--data-dir"])
            .arg(&output)
            .arg("--log-file")
            .arg(&log_file);

        let mut replay = Command::new(binary);
        replay
            .args(["replay", "--spec"])
            .arg(&spec)
            .args([
                "--snapshot",
                "missing.bin",
                "--backend",
                "redb",
                "--redb-path",
            ])
            .arg(output.join("state.redb"));

        let mut shadow = Command::new(binary);
        shadow
            .args(["shadow", "--spec"])
            .arg(&spec)
            .args([
                "--snapshot",
                "missing.bin",
                "--p2p-peer",
                "127.0.0.1:1",
                "--reference-rpc",
                "http://127.0.0.1:1",
                "--backend",
                "redb",
                "--redb-path",
            ])
            .arg(output.join("shadow.redb"));

        let mut light_client = Command::new(binary);
        light_client
            .args(["light-client", "--chain-spec"])
            .arg(&spec)
            .args(["--snapshot", "missing.bin", "--safety-file"])
            .arg(output.join("safety.dat"));

        let mut init_genesis = Command::new(binary);
        init_genesis
            .args(["init-genesis", "--spec"])
            .arg(&spec)
            .args(["--genesis-json", "missing.json", "--out"])
            .arg(output.join("genesis.bin"));

        let mut ship = Command::new(binary);
        ship.args(["ship", "backfill", "--chain-spec"])
            .arg(&spec)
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

        let mut inspect = Command::new(binary);
        inspect
            .args(["blocks", "inspect", "--chain-spec"])
            .arg(&spec)
            .arg(&block);

        let mut repair = Command::new(binary);
        repair
            .args(["blocks", "repair", "--data-dir"])
            .arg(&output)
            .arg("--backup-dir")
            .arg(output.join("backup"))
            .arg("--spec")
            .arg(&spec);

        for mut command in [
            scaffold,
            run,
            replay,
            shadow,
            light_client,
            init_genesis,
            ship,
            inspect,
            repair,
        ] {
            let result = command.output().unwrap();
            let error = String::from_utf8_lossy(&result.stderr);
            assert!(
                !result.status.success()
                    && error.contains(profile)
                    && error.contains("spring (spring v1)"),
                "{profile}: {command:?}: {error}"
            );
        }
    }
    assert!(
        !output.exists(),
        "refused commands must not create output dir"
    );
    assert!(
        !log_file.exists(),
        "refused commands must not create log file"
    );
}

/// Block #1 of the Alcor testnet, re-encoded from the chain crate's legacy block fixture.
fn alcor_block_one() -> Vec<u8> {
    const BLOCKS: &[u8] = include_bytes!(
        "../../../core/antelope-chain/tests/fixtures/alcor_legacy_blocks_1_to_33.fc"
    );
    encode(&SignedBlock::fc_decode(&mut FcReader::new(BLOCKS)).unwrap())
}

fn encode(block: &SignedBlock) -> Vec<u8> {
    let mut writer = FcWriter::new();
    block.fc_encode(&mut writer).unwrap();
    writer.into_bytes()
}

#[test]
fn inspect_distinguishes_commitment_checks_from_consensus_verification() {
    let tmp = tempfile::tempdir().unwrap();
    let block = tmp.path().join("block.fc");
    std::fs::write(&block, alcor_block_one()).unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_antelope-node"))
        .args(["blocks", "inspect", "--chain-spec"])
        .arg(specs_dir().join("alcor-testnet.toml"))
        .arg(&block)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let report: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(report["block_num"], 1);
    assert_eq!(report["profile"], "spring");
    assert_eq!(
        report["validation_scope"],
        "decode_and_transaction_mroot_only"
    );
    assert_eq!(report["producer_signature_verified"], false);
    assert_eq!(report["qc_verified"], false);

    // A block whose header no longer commits to its transactions is refused.
    let mut tampered = SignedBlock::fc_decode(&mut FcReader::new(&alcor_block_one())).unwrap();
    tampered.signed_header.header.transaction_mroot = Checksum256([0xab; 32]);
    std::fs::write(&block, encode(&tampered)).unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_antelope-node"))
        .args(["blocks", "inspect", "--chain-spec"])
        .arg(specs_dir().join("alcor-testnet.toml"))
        .arg(&block)
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("transaction root does not match"),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
}
