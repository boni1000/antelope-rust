//! Native Savanna schedules. A schedule entry is not necessarily an eligible signer.

use std::collections::BTreeSet;

use super::invalid;
use crate::{
    BlockSlot, CodecError, FcDecode, FcEncode, FcRawString, FcReader, FcWriter, Name, OrderedDiff,
    WireBlsPublicKey, WirePublicKey,
};

/// Protocol limit on the keys of one producer, not a local resource setting.
pub const MAX_AUTHORITY_KEYS: usize = 5;
/// Native proposer schedules and finalizer policies have different bounds.
pub const MAX_PRODUCERS: usize = 125;

/// FC strings commit to bytes, not Unicode. Do not normalize or repair them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SysioFinalizerAuthority {
    pub description: FcRawString,
    pub weight: u64,
    pub public_key: WireBlsPublicKey,
}

impl FcDecode for SysioFinalizerAuthority {
    fn fc_decode(r: &mut FcReader<'_>) -> Result<Self, CodecError> {
        let bytes = r.read_bytes()?;
        if bytes.len() > 256 {
            return Err(invalid("sysio finalizer description too long"));
        }
        Ok(Self {
            description: FcRawString(bytes.to_vec()),
            weight: u64::fc_decode(r)?,
            public_key: WireBlsPublicKey::fc_decode(r)?,
        })
    }
}

impl FcEncode for SysioFinalizerAuthority {
    fn fc_encode(&self, w: &mut FcWriter) -> Result<(), CodecError> {
        self.description.fc_encode(w)?;
        w.write_u64(self.weight);
        self.public_key.fc_encode(w)
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SysioFinalizerPolicyDiff {
    pub generation: u32,
    pub threshold: u64,
    pub finalizers_diff: OrderedDiff<SysioFinalizerAuthority>,
}

impl FcEncode for SysioFinalizerPolicyDiff {
    fn fc_encode(&self, w: &mut FcWriter) -> Result<(), CodecError> {
        w.write_u32(self.generation);
        w.write_u64(self.threshold);
        self.finalizers_diff.fc_encode(w)
    }
}

/// Direct finalizer keys, unlike Spring's raw FC curve decoder, must be in G1's
/// prime-order subgroup and must not represent the identity.
pub fn validate_finalizer_key(key: &WireBlsPublicKey) -> Result<(), CodecError> {
    let point = crate::bls_wire::decode_g1_le(&key.0).map_err(invalid)?;
    if bool::from(point.is_identity()) || !bool::from(point.is_torsion_free()) {
        return Err(invalid("invalid sysio finalizer subgroup or identity"));
    }
    Ok(())
}

/// Generic key tag 5 in sysio is a non-null, fixed-size BLS shim, not the
/// length-prefixed finalizer key and not Spring/PQ's MLDSA variant.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum SysioPublicKey {
    Standard(WirePublicKey),
    Bls(WireBlsPublicKey),
}

impl FcDecode for SysioPublicKey {
    fn fc_decode(r: &mut FcReader<'_>) -> Result<Self, CodecError> {
        let mut prefix = r.clone();
        match prefix.read_varuint32()? {
            0..=4 => Ok(Self::Standard(WirePublicKey::fc_decode(r)?)),
            5 => {
                *r = prefix;
                if !r.read_bool()? {
                    return Err(invalid("null sysio BLS key"));
                }
                Ok(Self::Bls(WireBlsPublicKey(r.read_exact_array()?)))
            }
            tag => Err(CodecError::InvalidVariantTag {
                kind: "sysio public key",
                tag,
            }),
        }
    }
}

impl FcEncode for SysioPublicKey {
    fn fc_encode(&self, w: &mut FcWriter) -> Result<(), CodecError> {
        match self {
            Self::Standard(k) if k.key_type_tag() <= 4 => k.fc_encode(w),
            Self::Standard(_) => Err(invalid("non-sysio public key")),
            Self::Bls(k) => {
                w.write_varuint32(5);
                w.write_bool(true);
                w.write_raw(&k.0);
                Ok(())
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SysioProducerAuthority {
    pub producer_name: Name,
    pub threshold: u32,
    pub keys: Vec<(SysioPublicKey, u16)>,
}

impl SysioProducerAuthority {
    pub fn validate(&self) -> Result<(), CodecError> {
        if self.keys.len() > MAX_AUTHORITY_KEYS || self.threshold == 0 {
            return Err(invalid("invalid sysio authority size or threshold"));
        }
        let mut sum = 0u32;
        for (i, (key, weight)) in self.keys.iter().enumerate() {
            if matches!(key, SysioPublicKey::Standard(k) if k.key_type_tag()>4)
                || self.keys[..i].iter().any(|(prev, _)| prev == key)
            {
                return Err(invalid("invalid or duplicate sysio authority key"));
            }
            sum += u32::from(*weight);
        }
        if sum < self.threshold {
            return Err(invalid("unsatisfiable sysio producer authority"));
        }
        Ok(())
    }
}

impl FcEncode for SysioProducerAuthority {
    fn fc_encode(&self, w: &mut FcWriter) -> Result<(), CodecError> {
        self.validate()?;
        self.producer_name.fc_encode(w)?;
        w.write_varuint32(0); // block_signing_authority_v0
        w.write_u32(self.threshold);
        self.keys.fc_encode(w)
    }
}
impl FcDecode for SysioProducerAuthority {
    fn fc_decode(r: &mut FcReader<'_>) -> Result<Self, CodecError> {
        let producer_name = Name::fc_decode(r)?;
        let tag = r.read_varuint32()?;
        if tag != 0 {
            return Err(CodecError::InvalidVariantTag {
                kind: "sysio authority",
                tag,
            });
        }
        let value = Self {
            producer_name,
            threshold: u32::fc_decode(r)?,
            keys: r.read_vec_bounded(MAX_AUTHORITY_KEYS)?,
        };
        value.validate()?;
        Ok(value)
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SysioProposerPolicy {
    pub proposal_time: BlockSlot,
    pub version: u32,
    pub producers: Vec<SysioProducerAuthority>,
}

impl SysioProposerPolicy {
    #[must_use]
    pub fn genesis(proposal_time: BlockSlot, producer_name: Name, key: WirePublicKey) -> Self {
        Self {
            proposal_time,
            version: 0,
            producers: vec![SysioProducerAuthority {
                producer_name,
                threshold: 1,
                keys: vec![(SysioPublicKey::Standard(key), 1)],
            }],
        }
    }

    pub fn validate(&self) -> Result<(), CodecError> {
        if self.producers.is_empty() || self.producers.len() > MAX_PRODUCERS {
            return Err(invalid("invalid sysio schedule size"));
        }
        let mut names = BTreeSet::new();
        for p in &self.producers {
            if !names.insert(p.producer_name) {
                return Err(invalid("duplicate sysio producer"));
            }
            p.validate()?;
        }
        Ok(())
    }
}
impl FcEncode for SysioProposerPolicy {
    fn fc_encode(&self, w: &mut FcWriter) -> Result<(), CodecError> {
        self.validate()?;
        self.proposal_time.fc_encode(w)?;
        w.write_u32(self.version);
        self.producers.fc_encode(w)
    }
}
impl FcDecode for SysioProposerPolicy {
    fn fc_decode(r: &mut FcReader<'_>) -> Result<Self, CodecError> {
        let policy = Self {
            proposal_time: BlockSlot::fc_decode(r)?,
            version: u32::fc_decode(r)?,
            producers: r.read_vec_bounded(MAX_PRODUCERS)?,
        };
        policy.validate()?;
        Ok(policy)
    }
}

/// The diff puts version *before* proposal time, unlike the complete policy.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SysioProposerPolicyDiff {
    pub version: u32,
    pub proposal_time: BlockSlot,
    pub producer_auth_diff: OrderedDiff<SysioProducerAuthority>,
}

pub(super) fn decode_diff<T: FcDecode>(
    r: &mut FcReader<'_>,
    limit: usize,
) -> Result<OrderedDiff<T>, CodecError> {
    let diff = OrderedDiff {
        remove_indexes: r.read_vec_bounded(limit)?,
        insert_indexes: r.read_vec_bounded(limit)?,
    };
    validate_diff(&diff, limit)?;
    Ok(diff)
}

pub(super) fn validate_diff<T>(diff: &OrderedDiff<T>, limit: usize) -> Result<(), CodecError> {
    if diff
        .remove_indexes
        .last()
        .is_some_and(|&i| usize::from(i) >= limit)
        || diff
            .insert_indexes
            .last()
            .is_some_and(|(i, _)| usize::from(*i) >= limit)
    {
        return Err(CodecError::InvalidDiff {
            reason: "sysio policy diff index outside schedule",
        });
    }
    if diff.remove_indexes.windows(2).any(|x| x[0] >= x[1])
        || diff.insert_indexes.windows(2).any(|x| x[0].0 >= x[1].0)
    {
        return Err(CodecError::InvalidDiff {
            reason: "sysio diff indices must strictly increase",
        });
    }
    Ok(())
}

impl FcEncode for SysioProposerPolicyDiff {
    fn fc_encode(&self, w: &mut FcWriter) -> Result<(), CodecError> {
        validate_diff(&self.producer_auth_diff, MAX_PRODUCERS)?;
        w.write_u32(self.version);
        self.proposal_time.fc_encode(w)?;
        self.producer_auth_diff.fc_encode(w)
    }
}
impl FcDecode for SysioProposerPolicyDiff {
    fn fc_decode(r: &mut FcReader<'_>) -> Result<Self, CodecError> {
        Ok(Self {
            version: u32::fc_decode(r)?,
            proposal_time: BlockSlot::fc_decode(r)?,
            producer_auth_diff: decode_diff(r, MAX_PRODUCERS)?,
        })
    }
}
