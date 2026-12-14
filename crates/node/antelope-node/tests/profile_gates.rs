//! Only the Spring profile is built in. A chain spec naming any other profile must be refused
//! by every command before it reads genesis, opens state, writes files or connects anywhere.

use std::path::{Path, PathBuf};
use std::process::Command;

use antelope_primitives::{
    ChainSpec, Checksum256, FcDecode, FcEncode, FcReader, FcWriter, SignedBlock,
};

fn specs_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../../specs")
}

/// Writes a copy of the Vaulta spec that names `profile` under `[extensions]`.
fn spec_with_profile(dir: &Path, profile: &str) -> PathBuf {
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
    let path = dir.join(format!("{profile}.toml"));
    std::fs::write(&path, patched).unwrap();
    path
}

#[test]
fn non_spring_profiles_fail_to_parse_instead_of_running_under_spring_rules() {
    let tmp = tempfile::tempdir().unwrap();
    for profile in ["wire_sysio_v1", "ultra_v1"] {
        let path = spec_with_profile(tmp.path(), profile);
        let err = ChainSpec::from_toml_file(&path).expect_err(profile);
        assert!(format!("{err:#}").contains(profile), "{profile}: {err:#}");
    }
    let spring = spec_with_profile(tmp.path(), "spring");
    assert!(
        ChainSpec::from_toml_file(&spring)
            .unwrap()
            .extensions
            .profile
            .is_spring()
    );
}

#[test]
fn every_command_refuses_a_non_spring_spec_before_touching_disk() {
    let tmp = tempfile::tempdir().unwrap();
    let binary = env!("CARGO_BIN_EXE_antelope-node");
    let output = tmp.path().join("must-not-exist");
    let block = tmp.path().join("block.fc");
    std::fs::write(&block, alcor_block_one()).unwrap();
    for profile in ["wire_sysio_v1", "ultra_v1"] {
        let spec = spec_with_profile(tmp.path(), profile);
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
            .arg(&output);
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
        for mut command in [scaffold, run, ship, inspect] {
            let result = command.output().unwrap();
            let error = String::from_utf8_lossy(&result.stderr);
            assert!(
                !result.status.success() && error.contains(profile),
                "{profile}: {command:?}: {error}"
            );
        }
    }
    assert!(!output.exists());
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
