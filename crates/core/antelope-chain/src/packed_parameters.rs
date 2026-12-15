//! Spring `chain_config` parameter selection by numeric id for `get_parameters_packed` and
//! `set_parameters_packed` (`webassembly/privileged.cpp`).

use antelope_host::HostError;
use antelope_primitives::{CodecError, FcDecode, FcReader, FcWriter};
use antelope_state::types::ChainConfig;

use super::RuleFlags;

/// Number of Spring `chain_config` parameter ids (`0..=17`).
const SPRING_PARAMS_COUNT: u32 = 18;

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

struct Selection<'a> {
    rule_flags: RuleFlags,
    cfg: &'a mut ChainConfig,
    seen: [bool; SPRING_PARAMS_COUNT as usize],
}

impl<'a> Selection<'a> {
    fn new(rule_flags: RuleFlags, cfg: &'a mut ChainConfig) -> Self {
        Self {
            rule_flags,
            cfg,
            seen: [false; SPRING_PARAMS_COUNT as usize],
        }
    }

    fn select(&mut self, id: u32) -> Result<Field<'_>, HostError> {
        use Field::{U16, U32, U64};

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
        Ok(match id {
            0 => U64(&mut cfg.max_block_net_usage),
            1 => U32(&mut cfg.target_block_net_usage_pct),
            2 => U32(&mut cfg.max_transaction_net_usage),
            3 => U32(&mut cfg.base_per_transaction_net_usage),
            4 => U32(&mut cfg.net_usage_leeway),
            5 => U32(&mut cfg.context_free_discount_net_usage_num),
            6 => U32(&mut cfg.context_free_discount_net_usage_den),
            7 => U32(&mut cfg.max_block_cpu_usage),
            8 => U32(&mut cfg.target_block_cpu_usage_pct),
            9 => U32(&mut cfg.max_transaction_cpu_usage),
            10 => U32(&mut cfg.min_transaction_cpu_usage),
            11 => U32(&mut cfg.max_transaction_lifetime),
            12 => U32(&mut cfg.deferred_trx_expiration_window),
            13 => U32(&mut cfg.max_transaction_delay),
            14 => U32(&mut cfg.max_inline_action_size),
            15 => U16(&mut cfg.max_inline_action_depth),
            16 => U16(&mut cfg.max_authority_depth),
            17 if !self.rule_flags.action_return_value_enabled() => {
                return Err(HostError::Execution {
                    reason: "config id 17 requires ACTION_RETURN_VALUE protocol feature".into(),
                });
            }
            17 => U32(&mut cfg.max_action_return_value_size),
            _ => return Err(unknown()),
        })
    }
}

pub(super) fn get(
    rule_flags: RuleFlags,
    cfg: &mut ChainConfig,
    ids: &[u8],
) -> Result<Vec<u8>, HostError> {
    let err = |e: CodecError| HostError::Execution {
        reason: format!("unpack parameter ids: {e}"),
    };
    let mut selection = Selection::new(rule_flags, cfg);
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

pub(super) fn apply(
    rule_flags: RuleFlags,
    cfg: &mut ChainConfig,
    packed: &[u8],
) -> Result<(), HostError> {
    let err = |e: CodecError| HostError::Execution {
        reason: format!("unpack chain_config parameter: {e}"),
    };
    let mut selection = Selection::new(rule_flags, cfg);
    let mut reader = FcReader::new(packed);
    let count = reader.read_varuint32().map_err(err)?;
    for _ in 0..count {
        let id = reader.read_varuint32().map_err(err)?;
        selection.select(id)?.decode(&mut reader).map_err(err)?;
    }
    Ok(())
}
