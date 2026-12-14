//! Offline SHiP backfill and read-only Spring archive validation for legacy genesis replay.

pub(crate) mod archive;
mod engine;
mod history;

use crate::{
    block_log::{BlockLog, BlockLogConfig},
    config::NodeStorageConfig,
    genesis::{LegacySpringGenesisState, legacy_genesis_signed_block},
    ship_server::BlockPosition,
    ship_store::ShipStreamMask,
};
use antelope_primitives::{Checksum256, FcDecode, FcEncode, SignedBlock};
use anyhow::{Context, Result, ensure};
use archive::GenesisReplayArchive;

/// Inputs for regenerating a single native-v2 SHiP stride from a finalized block log.
pub struct ShipBackfillOptions {
    pub spec: antelope_primitives::ChainSpec,
    pub genesis: LegacySpringGenesisState,
    pub blocks_dir: std::path::PathBuf,
    pub blocks_retained_dir: Option<std::path::PathBuf>,
    pub ship_dir: std::path::PathBuf,
    pub stop_block: u32,
    pub engine: antelope_chain::exec::ExecutionTier,
    pub streams: ShipStreamMask,
    pub trace_debug_mode: bool,
}

/// Verify and execute blocks #1 through the inclusive stop block, with no network or node state.
/// The input must be a finalized block log. The fresh output contains a sealed native-v2 pair.
pub fn backfill_ship(options: ShipBackfillOptions) -> Result<()> {
    options.spec.require_spring_profile()?;
    std::thread::Builder::new()
        .name("ship-backfill".into())
        .stack_size(crate::exec_stack::execution_thread_stack_bytes_for(None))
        .spawn(move || run_ship_backfill(options))
        .context("starting SHiP backfill execution thread")?
        .join()
        .map_err(|_| anyhow::anyhow!("SHiP backfill execution thread panicked"))?
}

fn run_ship_backfill(options: ShipBackfillOptions) -> Result<()> {
    use crate::ship_store::{ShipDiskStore, ShipDiskStoreOptions, ShipStorageFormat};

    let ShipBackfillOptions {
        spec,
        genesis,
        blocks_dir,
        blocks_retained_dir,
        ship_dir,
        stop_block,
        engine,
        streams,
        trace_debug_mode,
    } = options;
    ensure!(
        stop_block > 0,
        "SHiP backfill stop block must be at least #1"
    );
    archive::ensure_archive_separate(&blocks_dir, blocks_retained_dir.as_deref(), &ship_dir)?;
    let blocks = BlockLog::open_with_config(
        &blocks_dir,
        BlockLogConfig::default()
            .with_retained_dir(blocks_retained_dir)
            .with_read_only(true),
    )
    .with_context(|| format!("opening finalized block log at {}", blocks_dir.display()))?;
    ensure!(
        blocks.first_block_num() == Some(1)
            && blocks.last_block_num().is_some_and(|n| n >= stop_block),
        "finalized block log must cover #1 through #{stop_block}"
    );
    let raw = legacy_genesis_signed_block(&genesis).to_fc_bytes()?;
    ensure!(
        blocks.get_raw_block_by_num(1)?.as_deref() == Some(raw.as_slice()),
        "archive block #1 differs from the specified genesis"
    );

    let mut engine = engine::Engine::new(&spec, &genesis, engine)?;
    std::fs::create_dir(&ship_dir).with_context(|| {
        format!(
            "creating fresh SHiP output directory {}",
            ship_dir.display()
        )
    })?;
    let store = ShipDiskStore::open_with_options(
        &ship_dir,
        ShipDiskStoreOptions {
            format: ShipStorageFormat::NativeV2,
            stride: stop_block,
            sync_on_append: false,
            chain_id: Some(genesis.chain_id),
            streams,
            ..Default::default()
        },
    )?;
    let mut ship = history::ReplayShipWriter::for_backfill(store, streams, trace_debug_mode);
    let mut parent = genesis.genesis_block_id;
    ship.write_genesis(&engine, &raw, parent)?;
    for height in 2..=stop_block {
        let raw = blocks
            .get_raw_block_by_num(height)?
            .with_context(|| format!("finalized block log is missing block #{height}"))?;
        let (id, block, effects) = verify(&mut engine, &raw, height, parent, ship.emit_deltas)
            .with_context(|| format!("executing finalized block #{height} for SHiP backfill"))?;
        ship.stage(&spec, &raw, &block, id, effects)?;
        // Every source record comes from the finalized block log, including the last
        // requested block. This seals the stride without executing a block beyond it.
        ship.flush_through(BlockPosition {
            block_num: height,
            block_id: id,
        })?;
        parent = id;
        if height.is_multiple_of(1000) {
            tracing::info!(height, stop_block, "backfilling SHiP");
        }
    }
    ship.finish(stop_block)?;
    for ext in ["zseg", "zidx"] {
        let segment = ship_dir
            .join("retained")
            .join(format!("ship-1-{stop_block}.{ext}"));
        ensure!(
            segment.is_file(),
            "backfill did not produce {}",
            segment.display()
        );
    }
    Ok(())
}

pub(crate) fn open_archive(
    storage: &NodeStorageConfig,
    genesis: &LegacySpringGenesisState,
) -> Result<Option<GenesisReplayArchive>> {
    storage
        .genesis_archive_source()?
        .map(|p| {
            GenesisReplayArchive::open(p, storage.blocks_spring_retained_dir.as_deref(), genesis)
        })
        .transpose()
}

fn verify(
    engine: &mut engine::Engine,
    bytes: &[u8],
    height: u32,
    parent: Checksum256,
    emit_deltas: bool,
) -> Result<(Checksum256, SignedBlock, engine::BlockHistory)> {
    let block = SignedBlock::from_fc_bytes_exact(bytes, "genesis replay block")?;
    ensure!(
        block.block_num() == height && block.signed_header.header.previous == parent,
        "unlinked block at #{height}"
    );
    let id = block.block_id()?;
    let effects = engine.apply(&block, emit_deltas)?;
    Ok((id, block, effects))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

    fn backfill_fixture(
        root: &Path,
        stop_block: u32,
        streams: ShipStreamMask,
    ) -> Result<std::path::PathBuf> {
        use crate::genesis::{ALCOR_TESTNET_LEGACY_GENESIS_JSON, resolve_legacy_spring_genesis};
        let spec = antelope_primitives::ChainSpec::from_toml_str(include_str!(
            "../../../../../specs/alcor-testnet.toml"
        ))?;
        let genesis =
            resolve_legacy_spring_genesis(ALCOR_TESTNET_LEGACY_GENESIS_JSON, &spec, None)?;
        let spring = root.join("spring");
        std::fs::create_dir(&spring)?;
        archive::write_alcor_fixture_archive(&spring, &genesis, 100)?;
        let source = GenesisReplayArchive::open(&spring, None, &genesis)?;
        let native = root.join("blocks");
        {
            let mut log =
                BlockLog::open_with_config(&native, BlockLogConfig::native_v2().with_stride(90))?;
            for height in source.range() {
                let raw = source.read_raw(height)?;
                let id = SignedBlock::from_fc_bytes_exact(&raw, "Alcor fixture")?.block_id()?;
                log.append_raw_with_sync(height, id, &raw, false)?;
            }
            log.sync_all()?;
        }
        let ship_dir = root.join("ship");
        backfill_ship(ShipBackfillOptions {
            spec,
            genesis,
            blocks_dir: native,
            blocks_retained_dir: None,
            ship_dir: ship_dir.clone(),
            stop_block,
            engine: antelope_chain::exec::ExecutionTier::Wasmi,
            streams,
            trace_debug_mode: false,
        })?;
        Ok(ship_dir)
    }

    #[test]
    fn ship_backfill_respects_disabled_streams() -> Result<()> {
        use crate::ship_store::ShipDiskStore;
        for streams in [
            ShipStreamMask::from_flags(true, false, false, true),
            ShipStreamMask::from_flags(true, true, true, false),
        ] {
            let root = tempfile::tempdir()?;
            let dir = backfill_fixture(root.path(), 100, streams)?;
            let store = ShipDiskStore::open(dir)?;
            for n in [1, 85, 100] {
                let record = store.get_block(n)?.unwrap();
                assert!(record.raw_block.is_some());
                assert_eq!(record.traces.is_some(), streams.traces);
                assert_eq!(record.deltas.is_some(), streams.deltas);
                assert_eq!(
                    record.finality_data.is_some(),
                    streams.finality_data && n >= 85
                );
            }
        }
        Ok(())
    }

    fn alcor_full_state_at_85(
        spec: &antelope_primitives::ChainSpec,
        genesis: &LegacySpringGenesisState,
        expected: &crate::ship_store::ShipDiskStore,
    ) -> Result<Vec<u8>> {
        use antelope_state::{ChainState, ReversibleLimits, SnapshotInput};

        let mut engine =
            engine::Engine::new(spec, genesis, antelope_chain::exec::ExecutionTier::Wasmi)?;
        let mut parent = genesis.genesis_block_id;
        for height in 2..=100 {
            let raw = expected.get_block(height)?.unwrap().raw_block.unwrap();
            (parent, _, _) = verify(&mut engine, &raw, height, parent, false)?;
            if let Some((height, id, snapshot)) = engine.checkpoint(1)? {
                assert_eq!(height, 85);
                assert_eq!(Some(id), expected.get_block_id(height)?);
                let mut state = ChainState::new_in_memory(ReversibleLimits::default());
                state.load_from_v8_snapshot(SnapshotInput::Bytes(&snapshot))?;
                let mut full = Vec::new();
                antelope_chain::write_ship_full_state_deltas(
                    &state,
                    height,
                    &mut full,
                    &mut |_, _| {},
                )?;
                return Ok(full);
            }
        }
        anyhow::bail!("Alcor fixture did not reach the Savanna checkpoint")
    }

    #[test]
    fn ship_backfill_replaces_first_native_v2_segment() -> Result<()> {
        use crate::{
            genesis::{ALCOR_TESTNET_LEGACY_GENESIS_JSON, resolve_legacy_spring_genesis},
            ship_initial_state::SHIP_INITIAL_STATE_MANIFEST_FILENAME,
            ship_store::{ShipDiskStore, ShipDiskStoreOptions, ShipStorageFormat},
        };
        let spec = antelope_primitives::ChainSpec::from_toml_str(include_str!(
            "../../../../../specs/alcor-testnet.toml"
        ))?;
        let genesis =
            resolve_legacy_spring_genesis(ALCOR_TESTNET_LEGACY_GENESIS_JSON, &spec, None)?;
        let root = tempfile::tempdir()?;
        let first = backfill_fixture(root.path(), 90, ShipStreamMask::ALL)?;
        let all_root = tempfile::tempdir()?;
        let all = backfill_fixture(all_root.path(), 100, ShipStreamMask::ALL)?;
        let expected = ShipDiskStore::open(&all)?;
        let live = root.path().join("live");
        let options = ShipDiskStoreOptions {
            format: ShipStorageFormat::NativeV2,
            stride: 10,
            chain_id: Some(genesis.chain_id),
            streams: ShipStreamMask::ALL,
            ..Default::default()
        };
        let manifest = live.join(SHIP_INITIAL_STATE_MANIFEST_FILENAME);
        let sidecar;
        {
            let mut ship = ShipDiskStore::open_with_options(&live, options.clone())?;
            let checkpoint = expected.get_block(85)?.unwrap();
            let full = alcor_full_state_at_85(&spec, &genesis, &expected)?;
            let state = ship.write_initial_state(
                85,
                checkpoint.block_id,
                checkpoint.prev_block_id.unwrap(),
                &mut |out| out.write_all(&full),
            )?;
            sidecar = state.sidecar_path.unwrap();
            assert!(manifest.is_file() && sidecar.is_file());
            assert_eq!(ship.get_block(85)?.unwrap().deltas, Some(full));
            for n in 86..=100 {
                let record = expected.get_block(n)?.unwrap();
                ship.replace_or_append_with_lib(
                    &record,
                    BlockPosition {
                        block_num: n,
                        block_id: record.block_id,
                    },
                )?;
            }
            ship.sync_all()?;
            assert_eq!(ship.trace_block_range(), (86, 101));
            assert_eq!(ship.delta_block_range(), (85, 101));
        }
        let live_segments = live.join("retained");
        for ext in ["zseg", "zidx"] {
            assert!(live_segments.join(format!("ship-91-100.{ext}")).is_file());
            std::fs::rename(
                live_segments.join(format!("ship-86-90.{ext}")),
                root.path().join(format!("ship-86-90.{ext}")),
            )?;
            std::fs::rename(
                first.join("retained").join(format!("ship-1-90.{ext}")),
                live_segments.join(format!("ship-1-90.{ext}")),
            )?;
        }
        let ship = ShipDiskStore::open_with_options(&live, options.clone())?;
        assert!(ship.initial_state().is_none());
        assert!(manifest.is_file() && sidecar.is_file());
        assert_eq!(ship.trace_block_range(), (1, 101));
        assert_eq!(ship.delta_block_range(), (1, 101));
        assert_eq!((ship.begin_block(), ship.end_block()), (1, 101));
        assert_eq!(ship.block_count(), 100);
        for n in 1..=100 {
            let actual = ship
                .get_block(n)?
                .with_context(|| format!("missing swapped SHiP block #{n}"))?;
            let want = expected.get_block(n)?.unwrap();
            assert_eq!(actual.block_id, want.block_id);
            assert_eq!(actual.prev_block_id, want.prev_block_id);
            assert_eq!(actual.raw_block, want.raw_block);
            assert!(actual.traces.is_some());
            assert_eq!(actual.traces, want.traces);
            assert_eq!(actual.deltas, want.deltas);
            assert_eq!(actual.finality_data, want.finality_data);
        }
        drop(ship);

        // The window starts inside the swapped segment, before the old checkpoint.
        let ship = ShipDiskStore::open_with_options(
            &live,
            ShipDiskStoreOptions {
                retain_blocks: Some(60),
                ..options
            },
        )?;
        assert_eq!(ship.first_block_num(), Some(1));
        assert_eq!(ship.begin_block(), 41);
        assert_eq!(ship.delta_block_range(), (41, 101));
        assert!(ship.initial_state().is_none());
        assert!(manifest.is_file() && sidecar.is_file());
        assert_eq!(ship.get_block(85)?, expected.get_block(85)?);
        Ok(())
    }
}
