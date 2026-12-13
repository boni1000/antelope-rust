//! Profile-specific FC parameter selection. Wire's `chain_config_v0` (sysio
//! 6508c9e8, chain_config.hpp) omits two Spring fields before the KV limits.

use antelope_host::HostError;
use antelope_primitives::{CodecError, FcDecode, FcReader, FcWriter, ProtocolProfile};
use antelope_state::backend::FinalizedBackend;
use antelope_state::kv::KvLimits;
use antelope_state::state::ChainState;
use antelope_state::types::ChainConfig;

use super::{FeatureSet, state_err};

const WIRE_PARAMS_COUNT: u32 = 19;

// Bind the field and its width together, for both reads and writes. These are
// references into the local configuration, never into live consensus state.
enum Field<'a> {
    U16(&'a mut u16),
    U32(&'a mut u32),
    U64(&'a mut u64),
}

impl Field<'_> {
    fn encode(self, writer: &mut FcWriter) {
        match self {
            Self::U16(v) => writer.write_u16(*v),
            Self::U32(v) => writer.write_u32(*v),
            Self::U64(v) => writer.write_u64(*v),
        }
    }

    fn decode(self, reader: &mut FcReader<'_>) -> Result<(), CodecError> {
        match self {
            Self::U16(v) => *v = u16::fc_decode(reader)?,
            Self::U32(v) => *v = u32::fc_decode(reader)?,
            Self::U64(v) => *v = u64::fc_decode(reader)?,
        }
        Ok(())
    }
}

struct Selection<'a, B: FinalizedBackend> {
    state: &'a ChainState<B>,
    features: &'a FeatureSet,
    cfg: &'a mut ChainConfig,
    kv: Option<KvLimits>,
    seen: [bool; WIRE_PARAMS_COUNT as usize],
}

impl<'a, B: FinalizedBackend> Selection<'a, B> {
    fn new(state: &'a ChainState<B>, features: &'a FeatureSet, cfg: &'a mut ChainConfig) -> Self {
        Self {
            state,
            features,
            cfg,
            kv: None,
            seen: [false; WIRE_PARAMS_COUNT as usize],
        }
    }

    fn select(&mut self, id: u32) -> Result<Field<'_>, HostError> {
        use Field::{U16, U32, U64};
        use ProtocolProfile::{Spring, WireSysioV1 as Wire};

        let unknown = || HostError::Execution {
            reason: format!("unknown chain_config parameter id {id}"),
        };
        let seen = self.seen.get_mut(id as usize).ok_or_else(unknown)?;
        if *seen {
            return Err(HostError::Execution {
                reason: format!("duplicate chain_config parameter id {id}"),
            });
        }
        *seen = true;
        let cfg = &mut self.cfg;
        Ok(match (self.features.profile(), id) {
            (_, 0) => U64(&mut cfg.max_block_net_usage),
            (_, 1) => U32(&mut cfg.target_block_net_usage_pct),
            (_, 2) => U32(&mut cfg.max_transaction_net_usage),
            (Spring, 3) => U32(&mut cfg.base_per_transaction_net_usage),
            (Spring, 4) | (Wire, 3) => U32(&mut cfg.net_usage_leeway),
            (Spring, 5) | (Wire, 4) => U32(&mut cfg.context_free_discount_net_usage_num),
            (Spring, 6) | (Wire, 5) => U32(&mut cfg.context_free_discount_net_usage_den),
            (Spring, 7) | (Wire, 6) => U32(&mut cfg.max_block_cpu_usage),
            (Spring, 8) | (Wire, 7) => U32(&mut cfg.target_block_cpu_usage_pct),
            (Spring, 9) | (Wire, 8) => U32(&mut cfg.max_transaction_cpu_usage),
            (Spring, 10) | (Wire, 9) => U32(&mut cfg.min_transaction_cpu_usage),
            (Spring, 11) | (Wire, 10) => U32(&mut cfg.max_transaction_lifetime),
            (Spring, 12) => U32(&mut cfg.deferred_trx_expiration_window),
            (Spring, 13) | (Wire, 11) => U32(&mut cfg.max_transaction_delay),
            (Spring, 14) | (Wire, 12) => U32(&mut cfg.max_inline_action_size),
            (Spring, 15) | (Wire, 13) => U16(&mut cfg.max_inline_action_depth),
            (Spring, 16) | (Wire, 14) => U16(&mut cfg.max_authority_depth),
            (Spring, 17) if !self.features.action_return_value_enabled() => {
                return Err(HostError::Execution {
                    reason: "config id 17 requires ACTION_RETURN_VALUE protocol feature".into(),
                });
            }
            (Spring, 17) | (Wire, 15) => U32(&mut cfg.max_action_return_value_size),
            (Wire, 16..=18) => {
                let kv = match &mut self.kv {
                    Some(kv) => kv,
                    slot @ None => slot.insert(self.state.get_wire_kv_limits().map_err(state_err)?),
                };
                U32(match id {
                    16 => &mut kv.max_key_size,
                    17 => &mut kv.max_value_size,
                    _ => &mut kv.max_secondary_key_size,
                })
            }
            _ => return Err(unknown()),
        })
    }
}

// sysio privileged.cpp:199-223: FC_REFLECT order is ID order, with no count or IDs.
pub(super) fn get_wire_v0<B: FinalizedBackend>(
    state: &ChainState<B>,
    features: &FeatureSet,
    cfg: &mut ChainConfig,
) -> Result<Vec<u8>, HostError> {
    let mut selection = Selection::new(state, features, cfg);
    let mut writer = FcWriter::new();
    for id in 0..WIRE_PARAMS_COUNT {
        selection.select(id)?.encode(&mut writer);
    }
    Ok(writer.into_bytes())
}

pub(super) fn get<B: FinalizedBackend>(
    state: &ChainState<B>,
    features: &FeatureSet,
    cfg: &mut ChainConfig,
    ids: &[u8],
) -> Result<Vec<u8>, HostError> {
    let err = |e: CodecError| HostError::Execution {
        reason: format!("unpack parameter ids: {e}"),
    };
    let mut selection = Selection::new(state, features, cfg);
    let mut reader = FcReader::new(ids);
    let count = reader.read_varuint32().map_err(err)?;
    let mut writer = FcWriter::new();
    writer.write_varuint32(count);
    for _ in 0..count {
        let id = reader.read_varuint32().map_err(err)?;
        let field = selection.select(id)?;
        writer.write_varuint32(id);
        field.encode(&mut writer);
    }
    Ok(writer.into_bytes())
}

pub(super) enum Layout {
    Selected,
    WireV0,
}

pub(super) fn apply<B: FinalizedBackend>(
    state: &ChainState<B>,
    features: &FeatureSet,
    cfg: &mut ChainConfig,
    packed: &[u8],
    layout: Layout,
) -> Result<Option<KvLimits>, HostError> {
    let err = |e: CodecError| HostError::Execution {
        reason: format!("unpack chain_config parameter: {e}"),
    };
    let mut selection = Selection::new(state, features, cfg);
    let mut reader = FcReader::new(packed);
    let count = match layout {
        Layout::Selected => reader.read_varuint32().map_err(err)?,
        Layout::WireV0 => WIRE_PARAMS_COUNT,
    };
    for index in 0..count {
        let id = match layout {
            Layout::Selected => reader.read_varuint32().map_err(err)?,
            Layout::WireV0 => index,
        };
        selection.select(id)?.decode(&mut reader).map_err(err)?;
    }
    Ok(selection.kv)
}
