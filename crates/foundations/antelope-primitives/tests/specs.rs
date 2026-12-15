//! Integration test validating all public `specs/*.toml` consensus specifications.

use std::path::PathBuf;

use antelope_primitives::{
    BlockSlot, ChainSpec, MAX_PROFILE_ID_LEN, PersistedIdentity, ProfileIdError, ProtocolProfile,
    SpecError,
};

fn specs_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("..")
        .join("specs")
}

#[test]
fn parses_all_public_chain_specs() {
    let dir = specs_dir();

    let expected = [
        (
            "vaulta.toml",
            "aca376f206b8fc25a6ed44dbdc66547c36c6c33e3a119ffbeaef943642f0e906",
            500u64,
            12u32,
        ),
        (
            "telos.toml",
            "4667b205c6838ef70ff7988f6e8257e8be0e1284a2f59699054a018f743b1d11",
            500u64,
            12u32,
        ),
        (
            "telos-testnet.toml",
            "1eaa0824707c8c16bd25145493bf062aecddfeb56c736f6ba6397f3195f33c9f",
            500u64,
            12u32,
        ),
        (
            "jungle4.toml",
            "73e4385a2708e6d7048834fbc1079f2fabb17b3c125b146af438971e90716c4d",
            500u64,
            12u32,
        ),
        (
            "alcor-testnet.toml",
            "a23b0ec475262075fa3b99a38614e243c00275f777fce93e2d70a4f8d367e3fb",
            200u64,
            30u32,
        ),
        (
            "wax.toml",
            "1064487b3cd1a897ce03ae5b6a865651747e2e152090f99c1d19d44e01aea5a4",
            500u64,
            12u32,
        ),
        (
            "wax-testnet.toml",
            "f16b1833c747c43682f4386fca9cbb327929334a762755ebec17f6f23c9b8a12",
            500u64,
            12u32,
        ),
        (
            "pq-devnet.toml",
            "0000000000000000000000000000000000000000000000000000000000000001",
            500u64,
            12u32,
        ),
    ];

    // Also verify every `*.toml` file under `specs/` is covered and parses cleanly with zero
    // unclaimed extension keys.
    let mut disk_specs: Vec<String> = std::fs::read_dir(&dir)
        .expect("read specs dir")
        .filter_map(|e| e.ok())
        .filter_map(|e| {
            let name = e.file_name().to_string_lossy().into_owned();
            name.ends_with(".toml").then_some(name)
        })
        .collect();
    disk_specs.sort();
    let mut expected_names: Vec<String> = expected
        .iter()
        .map(|(f, _, _, _)| (*f).to_owned())
        .collect();
    expected_names.sort();
    assert_eq!(
        disk_specs, expected_names,
        "all shipped specs/*.toml must be tested"
    );

    for (filename, chain_id, interval_ms, blocks_per_round) in expected {
        let path = dir.join(filename);
        let spec = ChainSpec::from_toml_file(&path)
            .unwrap_or_else(|err| panic!("failed to parse {}: {err}", path.display()));
        assert_eq!(spec.network.chain_id.to_string(), chain_id, "{filename}");
        assert_eq!(spec.timing.block_interval_ms, interval_ms, "{filename}");
        assert!(spec.extensions.profile.is_spring(), "{filename}");
        assert_eq!(spec.extensions.profile.as_str(), "spring", "{filename}");
        assert!(
            spec.extensions.profile_extensions.is_empty(),
            "{filename} must have zero unclaimed [extensions] keys"
        );
        assert_eq!(spec.timing.blocks_per_round, blocks_per_round, "{filename}");

        // Sanity-check slot round-trip under each chain's timing spec.
        let slot = BlockSlot(12_345);
        let ts_ms = spec.timing.slot_to_timestamp_ms(slot).expect("slot -> ms");
        assert_eq!(
            spec.timing.timestamp_ms_to_slot(ts_ms).expect("ms -> slot"),
            slot
        );
    }

    let alcor = ChainSpec::from_toml_file(dir.join("alcor-testnet.toml")).expect("alcor spec");
    assert!(
        !alcor.extensions.custom_features.is_empty(),
        "alcor-testnet should declare fork extensions"
    );

    // Confirm pre-PR-2 Vaulta/Telos persisted identity bytes remain byte-identical.
    let vaulta = ChainSpec::from_toml_file(dir.join("vaulta.toml")).expect("vaulta spec");
    assert_eq!(
        hex::encode(
            PersistedIdentity::spring(vaulta.network.chain_id)
                .encode()
                .unwrap()
        ),
        "414e544944454e5401000600737072696e670600737072696e670100310100000001000000aca376f206b8fc25a6ed44dbdc66547c36c6c33e3a119ffbeaef943642f0e906d386ea50"
    );
    let telos = ChainSpec::from_toml_file(dir.join("telos.toml")).expect("telos spec");
    assert_eq!(
        hex::encode(
            PersistedIdentity::spring(telos.network.chain_id)
                .encode()
                .unwrap()
        ),
        "414e544944454e5401000600737072696e670600737072696e6701003101000000010000004667b205c6838ef70ff7988f6e8257e8be0e1284a2f59699054a018f743b1d1179a36de3"
    );
}

#[test]
fn enforces_strict_profile_id_grammar_and_unclaimed_extensions() {
    let base = include_str!("../../../../specs/vaulta.toml");

    // Explicit `"spring"` and syntactically valid non-Spring IDs like `"test_v0"` parse cleanly.
    let spring = base.replace("[extensions]", "[extensions]\nprofile = \"spring\"");
    assert!(
        ChainSpec::from_toml_str(&spring)
            .expect("explicit spring profile")
            .extensions
            .profile
            .is_spring()
    );

    let test_v0 = base.replace(
        "[extensions]",
        "[extensions]\nprofile = \"test_v0\"\ntest_v0_tag = \"alpha\"",
    );
    let parsed_test_v0 = ChainSpec::from_toml_str(&test_v0).expect("syntactically valid test_v0");
    assert_eq!(parsed_test_v0.extensions.profile.as_str(), "test_v0");
    assert!(!parsed_test_v0.extensions.profile.is_spring());
    assert_eq!(
        parsed_test_v0
            .extensions
            .profile_extensions
            .get("test_v0_tag"),
        Some(&toml::Value::String("alpha".to_owned()))
    );

    // Exact 64-byte boundary is accepted; 65 bytes is rejected.
    let max_id = "a".repeat(MAX_PROFILE_ID_LEN);
    let over_max_id = "a".repeat(MAX_PROFILE_ID_LEN + 1);
    assert_eq!(
        ProtocolProfile::parse(&max_id)
            .expect("64-byte profile id")
            .as_str(),
        max_id
    );
    assert_eq!(
        ProtocolProfile::parse(&over_max_id),
        Err(ProfileIdError::TooLong {
            len: MAX_PROFILE_ID_LEN + 1
        })
    );

    // Strict grammar: exact bytes, NO trimming, NO case folding; must return our own
    // `SpecError::InvalidProfileId` (NOT a serde enum unknown-variant error).
    for invalid_id in [
        "",
        " Spring",
        "spring ",
        "SPRING",
        "Spring",
        "1abc",
        "_abc",
        "a-b",
        "a.b",
        over_max_id.as_str(),
    ] {
        let named = base.replace(
            "[extensions]",
            &format!("[extensions]\nprofile = \"{invalid_id}\""),
        );
        let err = ChainSpec::from_toml_str(&named).expect_err(invalid_id);
        assert!(
            matches!(err, SpecError::InvalidProfileId(_)),
            "expected SpecError::InvalidProfileId for {invalid_id:?}, got: {err:?}"
        );
    }

    // Misspelled `profiel = "spring"` leaves default `"spring"` and lands in `profile_extensions`,
    // which built-in Spring MUST refuse via `SpecError::UnclaimedExtensions`.
    let misspelled = spring.replace("profile =", "profiel =");
    let err = ChainSpec::from_toml_str(&misspelled).expect_err("misspelled extension key");
    assert!(
        matches!(err, SpecError::UnclaimedExtensions { ref profile, ref keys } if profile == "spring" && keys == &vec!["profiel".to_owned()]),
        "expected SpecError::UnclaimedExtensions, got: {err:?}"
    );

    // Misplaced `profile = "spring"` in any other table still fails closed.
    let profile = r#"profile = "spring""#;
    for invalid in [
        spring.replace("[extensions]", "[extension]"),
        format!("{profile}\n{base}"),
        base.replace("[network]", &format!("[network]\n{profile}")),
        base.replace("[timing]", &format!("[timing]\n{profile}")),
        base.replace("[identity]", &format!("[identity]\n{profile}")),
    ] {
        assert!(ChainSpec::from_toml_str(&invalid).is_err(), "{invalid}");
    }
}
