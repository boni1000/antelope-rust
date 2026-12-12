//! nodeop normalizes the two zlib streams before checking an input transaction.
//! Keep the transport bytes for forwarding, not for hashing.

use flate2::{Decompress, FlushDecompress, Status};

use super::{decode_signatures, invalid};
use crate::{
    Checksum256, CodecError, CompressionType, FIXED_NET_OVERHEAD_OF_PACKED_TRX, FcDecode, FcEncode,
    FcReader, FcSha256Writer, FcWriter, MAX_NUM_ARRAY_ELEMENTS, MAX_SIZE_OF_BYTE_ARRAYS,
    PackedTransaction, Transaction, VarUint32, WireSignature, varuint32_encoded_len,
};

// transaction.cpp:242-257 applies the limit independently to trx and CFD.
// Locally bound aggregate expansion to one maximally compressed pair per block;
// this is an admission budget, not a chain-configured NET limit.
const MAX_STREAM: usize = 10 * 1024 * 1024;
const MAX_BLOCK_INFLATED: usize = 2 * MAX_STREAM;
const MIN_ACTION_BYTES: usize = 18; // account, name, empty authorization and data

struct Decoder {
    remaining: usize,
    scratch: Vec<u8>,
}

impl Decoder {
    fn new() -> Self {
        Self {
            remaining: MAX_BLOCK_INFLATED,
            scratch: Vec::new(),
        }
    }

    fn payload<'a>(
        &'a mut self,
        compression: CompressionType,
        bytes: &'a [u8],
    ) -> Result<&'a [u8], CodecError> {
        check_bytes(bytes)?;
        if compression == CompressionType::None || bytes.is_empty() {
            return Ok(bytes);
        }

        // Keep miniz in non-wrapping mode: a back-reference before byte
        // zero must not read implicit zeros. Retry Finish with geometrically
        // larger slices only when the output actually fills the window.
        let limit = self.remaining.min(MAX_STREAM);
        let mut window = bytes.len().clamp(256, 64 * 1024).min(limit + 1);
        let mut z = Decompress::new(true);
        loop {
            if self.scratch.len() < window {
                self.scratch.reserve_exact(window - self.scratch.len());
                self.scratch.resize(window, 0);
            }
            let status = z
                .decompress(bytes, &mut self.scratch[..window], FlushDecompress::Finish)
                .map_err(|_| invalid("invalid sysio zlib stream"))?;
            let written = z.total_out() as usize;
            if written > limit {
                return Err(invalid("sysio decompression budget exceeded"));
            }
            if status == Status::StreamEnd && z.total_in() == bytes.len() as u64 {
                self.remaining -= written;
                return Ok(&self.scratch[..written]);
            }
            if status == Status::StreamEnd || written < window {
                return Err(invalid("incomplete or trailing sysio zlib data"));
            }
            window = (2 * window).min(limit + 1);
            z.reset(true);
        }
    }

    fn inspect<'a>(&'a mut self, trx: &'a PackedTransaction) -> Result<Inspected<'a>, CodecError> {
        let sig_bytes = signature_size(&trx.signatures)?;
        let raw = self.payload(trx.compression, &trx.packed_trx)?;
        let trx_bytes = raw.len();
        let tx = Transaction::from_fc_bytes_exact(raw, "sysio transaction")?;
        tx.header.validate()?;
        if tx.header.delay_sec.0 != 0 || !tx.transaction_extensions.is_empty() {
            return Err(invalid("delayed or extended sysio transaction"));
        }
        if tx.actions.is_empty() {
            return Err(invalid("sysio transaction requires a regular action"));
        }
        let cfa = tx.context_free_actions.len();
        let actions = cfa + tx.actions.len();
        let cfd = self.payload(trx.compression, &trx.packed_context_free_data)?;
        let data_bytes = check_cfd(cfd, cfa)?;

        // packed_transaction::init counts the canonical header and empty
        // extension vector separately from the two normalized byte arrays.
        let header_bytes = 12 + varuint32_encoded_len(tx.header.max_net_usage_words.0);
        let overhead =
            u64::from(FIXED_NET_OVERHEAD_OF_PACKED_TRX) + sig_bytes + header_bytes as u64 + 1;
        if overhead + trx_bytes as u64 + cfd.len() as u64 > u64::from(u32::MAX) {
            return Err(invalid("sysio transaction too large"));
        }
        if tx.header.max_net_usage_words.0 != 0 {
            let per_action = overhead / actions as u64 + 1;
            let mut billed = per_action * actions as u64 + data_bytes as u64;
            for a in tx.context_free_actions.iter().chain(&tx.actions) {
                let auth = a.authorization.len();
                billed += (16
                    + varuint32_encoded_len(auth as u32)
                    + auth * 16
                    + varuint32_encoded_len(a.data.len() as u32)
                    + a.data.len()) as u64;
            }
            if billed > u64::from(tx.header.max_net_usage_words.0) * 8 {
                return Err(invalid("sysio transaction exceeds declared NET limit"));
            }
        }
        Ok(Inspected {
            id: tx.id()?, // canonical FC, not a hash of possibly overlong varints
            cfd,
            actions,
            max_cpu_ms: tx.header.max_cpu_usage_ms,
        })
    }

    fn receipt(
        &mut self,
        cpu_usage_us: Vec<VarUint32>,
        trx: PackedTransaction,
    ) -> Result<SysioReceipt, CodecError> {
        let before = self.remaining;
        let info = self.inspect(&trx)?;
        let mut w = FcSha256Writer::new();
        w.write_varuint32(trx.signatures.len() as u32);
        for sig in &trx.signatures {
            sig.write_to_sha256(&mut w)?;
        }
        w.write_bytes(info.cfd)?;
        w.write_checksum(&info.id);
        let receipt = SysioReceipt {
            cpu_usage_us,
            actions: info.actions,
            max_cpu_ms: info.max_cpu_ms,
            packed_digest: w.finalize(),
            inflated: before - self.remaining,
            trx,
        };
        receipt.check_cpu()?;
        Ok(receipt)
    }

    fn read_receipt(&mut self, r: &mut FcReader<'_>) -> Result<SysioReceipt, CodecError> {
        // Even the smallest action consumes two names and two vector counts.
        // A raw transaction fits in the frame; an inflated one in one stream.
        let max_actions = r.remaining().max(self.remaining.min(MAX_STREAM)) / MIN_ACTION_BYTES;
        let cpu = r.read_vec_bounded(max_actions.min(r.remaining()))?;
        if cpu.is_empty() {
            return Err(invalid("empty sysio action CPU vector"));
        }
        self.receipt(cpu, read_envelope(r)?)
    }
}

struct Inspected<'a> {
    id: Checksum256,
    cfd: &'a [u8],
    actions: usize,
    max_cpu_ms: u8,
}

fn check_bytes(bytes: &[u8]) -> Result<(), CodecError> {
    if bytes.len() > MAX_SIZE_OF_BYTE_ARRAYS {
        return Err(CodecError::ByteArrayTooLarge { len: bytes.len() });
    }
    Ok(())
}

fn signature_size(signatures: &[WireSignature]) -> Result<u64, CodecError> {
    let len = signatures.len();
    if len > MAX_NUM_ARRAY_ELEMENTS {
        return Err(CodecError::ArrayTooLarge { len });
    }
    let mut size = varuint32_encoded_len(len as u32) as u64;
    for sig in signatures {
        if sig.key_type_tag() > 4 {
            return Err(invalid("non-recoverable sysio transaction signature"));
        }
        if let WireSignature::WebAuthn(wa) = sig {
            check_bytes(&wa.auth_data)?;
            check_bytes(&wa.client_json)?;
        }
        size += sig.fc_encoded_len() as u64;
    }
    Ok(size)
}

// CFD is packed bytes, not a second transaction. Validate the vector without
// allocating its members; nodeop commits to these exact decompressed bytes.
fn check_cfd(bytes: &[u8], actions: usize) -> Result<usize, CodecError> {
    if bytes.is_empty() {
        return Ok(0);
    }
    let mut r = FcReader::new(bytes);
    let count = r.read_varuint32()? as usize;
    if count != 0 && count != actions {
        return Err(invalid("sysio context-free data/action count mismatch"));
    }
    let mut size = 0;
    for _ in 0..count {
        size += r.read_bytes()?.len();
    }
    // Unlike unpack_transaction, nodeop's unpack_context_free_data uses
    // fc::raw::unpack(vector<char>) without checking remaining(). The packed
    // digest still commits to all decompressed bytes, including this suffix.
    Ok(size)
}

fn read_envelope(r: &mut FcReader<'_>) -> Result<PackedTransaction, CodecError> {
    Ok(PackedTransaction {
        signatures: decode_signatures(r, false)?,
        compression: CompressionType::fc_decode(r)?,
        packed_context_free_data: r.read_bytes()?.to_vec(),
        packed_trx: r.read_bytes()?.to_vec(),
    })
}

/// Decode the packed part of a nodeop transaction message. Return its canonical
/// ID alongside the original envelope, including any compression on the wire.
pub fn decode_packed_transaction(
    r: &mut FcReader<'_>,
) -> Result<(Checksum256, PackedTransaction), CodecError> {
    let trx = read_envelope(r)?;
    Ok((transaction_id(&trx)?, trx))
}

/// Validate the nodeop envelope and compute the canonical unsigned transaction ID.
/// Does not authenticate signatures, check TaPoS or evaluate chain-state limits.
pub fn transaction_id(trx: &PackedTransaction) -> Result<Checksum256, CodecError> {
    Ok(Decoder::new().inspect(trx)?.id)
}

/// A native input receipt. The envelope is immutable so its normalized digest
/// and bounds stay valid without retaining inflated bytes or inflating again.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SysioReceipt {
    pub cpu_usage_us: Vec<VarUint32>,
    trx: PackedTransaction,
    packed_digest: Checksum256,
    inflated: usize,
    actions: usize,
    max_cpu_ms: u8,
}

impl SysioReceipt {
    pub fn new(cpu_usage_us: Vec<VarUint32>, trx: PackedTransaction) -> Result<Self, CodecError> {
        Decoder::new().receipt(cpu_usage_us, trx)
    }

    /// Original transport envelope, not the normalized digest input.
    pub const fn trx(&self) -> &PackedTransaction {
        &self.trx
    }

    fn check_cpu(&self) -> Result<(), CodecError> {
        if self.cpu_usage_us.len() != self.actions || self.actions > MAX_NUM_ARRAY_ELEMENTS {
            return Err(invalid("sysio action CPU count mismatch"));
        }
        let sum = self
            .cpu_usage_us
            .iter()
            .try_fold(0u32, |sum, usage| sum.checked_add(usage.0))
            .ok_or(invalid("sysio transaction CPU overflow"))?;
        if self.max_cpu_ms != 0 && sum > u32::from(self.max_cpu_ms) * 1000 {
            return Err(invalid("sysio transaction exceeds declared CPU limit"));
        }
        Ok(())
    }

    /// Hash of FC (signatures, normalized packed CFD, canonical transaction ID).
    pub fn packed_digest(&self) -> Result<Checksum256, CodecError> {
        Ok(self.packed_digest)
    }

    pub fn digest(&self) -> Result<Checksum256, CodecError> {
        self.check_cpu()?;
        let mut w = FcSha256Writer::new();
        w.write_varuint32(self.cpu_usage_us.len() as u32);
        for usage in &self.cpu_usage_us {
            w.write_varuint32(usage.0);
        }
        w.write_checksum(&self.packed_digest);
        Ok(w.finalize())
    }
}

impl FcEncode for SysioReceipt {
    fn fc_encode(&self, w: &mut FcWriter) -> Result<(), CodecError> {
        self.check_cpu()?;
        self.cpu_usage_us.fc_encode(w)?;
        self.trx.fc_encode(w)
    }
}

impl FcDecode for SysioReceipt {
    fn fc_decode(r: &mut FcReader<'_>) -> Result<Self, CodecError> {
        Decoder::new().read_receipt(r)
    }
}

pub(super) fn decode_receipts(r: &mut FcReader<'_>) -> Result<Vec<SysioReceipt>, CodecError> {
    let len = r.read_varuint32()? as usize;
    // Six envelope/CPU bytes and at least a minimal zlib stream (8 bytes).
    if len > MAX_NUM_ARRAY_ELEMENTS || len > r.remaining() / 14 {
        return Err(invalid("invalid sysio receipt count"));
    }
    let mut decoder = Decoder::new();
    let mut receipts = Vec::with_capacity(len.min(16));
    for _ in 0..len {
        receipts.push(decoder.read_receipt(r)?);
    }
    Ok(receipts)
}

// A caller can assemble a block from receipts decoded separately.
pub(super) fn check_block_budget(receipts: &[SysioReceipt]) -> Result<(), CodecError> {
    if receipts.len() > MAX_NUM_ARRAY_ELEMENTS {
        return Err(CodecError::ArrayTooLarge {
            len: receipts.len(),
        });
    }
    let mut remaining = MAX_BLOCK_INFLATED;
    for receipt in receipts {
        remaining = remaining
            .checked_sub(receipt.inflated)
            .ok_or(invalid("sysio decompression budget exceeded"))?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::io::{Read, Write};

    use flate2::{Compression, write::ZlibEncoder};

    use super::*;
    use crate::sysio::SysioSignedBlock;
    use crate::{Action, Extension, SignedTransaction};

    // Wire-Network/wire-sysio 6508c9e8, unittests/snapshots/blocks.log
    // SHA256 b5d80334c01610eafcc1f875f38286213a97424c0625e1fd5587bdb07ee2845a
    // Block 28: offset 106303, 889 bytes excluding its trailer. The following
    // block's previous field supplies the ID. This is not a Testnet capture.
    const BLOCK_28: &str = concat!(
        "1b0000000000000000eab0c70000001b4605288d830290432f9d0d204dbec5efd55eb3ab43b3c582",
        "9144dfb1650574e855cc5232082e6327b8c6d222abcb7df231bf3d1e676e07a2b5e51c9b374c9f3d",
        "b9504078263f0a8238a5b74256f2276bdf5d81f5b7ed0e7c0a9029d91b000000010000000100208a",
        "83b64f825a429968724e8663a2743a4ceb5be48ce0b57468b2bef2594aa73a44c3dc0958e1ea801e",
        "ff702511f3e11965372ab3372947ff2bd7f0acef8db91e01039a059a059a0502001ffb16db9fc86a",
        "489f6f0cf82ca8add5cb754ecbc22966dcc28587fb24c4accf041f78d1f19db554f8bc6dcae795dc",
        "3e7ce6ca1148f1243d061cdb96695c8b82570020bf76b9331250dbf88816bdbc12f3537cded4f029",
        "6530e968688b8fc4af27d2ce3b6e9fcee7078da9c00111c058516378d267b8fd3ee5192cec9b9e35",
        "db5617580000e402938574671b008302904300000000030000000000eab0c700409e9a2264b89a01",
        "0000000000eab0c700000000a8ed323288010000000000eab0c700000099365ccdc4010000000100",
        "036a035ada12f1e9901b891e3b024bd0568b8b6d4a0954364d102dafe4334087fe01000100000099",
        "365ccdc400804a1401eab0c7010001000000010003d881bb1e386882520b0b4483c27d9e84c21f87",
        "6f9fa9ec9b47be22e59c9098b001000100000099365ccdc400804a1401eab0c701000000000000ea",
        "b0c70000ce4eba68b2c2010000000000eab0c700000000a8ed32322000000099365ccdc478040000",
        "00000000ffffffffffffffffffffffffffffffff000030f402eab0c70000f0c8455a5332010000f0",
        "2999a4129d00000000a8ed32324500000099365ccdc40000f02999a4129d0a000000000000000453",
        "5953000000000a000000000000000453595300000000a08601000000000004535953000000000000",
        "00000000011b00000001010100c0011416dc91abcf27ad63b9a4b7011626cdbd9fc2f66874799aab",
        "a59385e80189c788036faef76b7ee6d5cda54bc270ae06e143a36cbef094b4178df6288ab789a528",
        "16a96d9937b0dbbd3f9c735bf4e612d254809dca694f0ee72301fb554876040306d1749833bbc827",
        "2f5f9079189d65aa6bc28621ebda504b84a35b446953d549d27fc3f9a7ef35bebc3233bdb632016d",
        "32994d063afff1119a10755f8e0357eef25f48bd33a8018780a1bb15e51abd003bab4a68123f5fc8",
        "130394d24a60110000",
    );

    fn block(hex: &str) -> SysioSignedBlock {
        let bytes = hex::decode(hex.trim()).unwrap();
        SysioSignedBlock::from_fc_bytes_exact(&bytes, "native block").unwrap()
    }

    #[test]
    fn nodeop_multi_action_billing_and_odd_receipt_root() {
        let mut b = block(BLOCK_28);
        assert_eq!(b.to_fc_bytes().unwrap(), hex::decode(BLOCK_28).unwrap());
        assert_eq!(
            b.block_id().unwrap().to_string(),
            "0000001c9b80e6f0afbbae02b01bb84a09acfcee398fd771120b80124991f7bd"
        );
        let [receipt] = b.transactions.as_slice() else {
            panic!("expected one multi-action receipt");
        };
        assert_eq!(receipt.cpu_usage_us, [VarUint32(666); 3]);
        assert_eq!(receipt.trx().signatures.len(), 2);
        assert_eq!(
            receipt.packed_digest().unwrap().to_string(),
            "917b535bcd0f071e9eecebd459bb260dc7666403cff60c25fa0303a3130206b9"
        );
        assert_eq!(
            b.compute_transaction_mroot().unwrap(),
            b.header.transaction_mroot
        );

        // Synthetic combination of three real singleton blocks. Independently
        // computed with hashlib: H(H(root4 || root28) || root13), using bytes
        // [44..76] of each original header, not Rust-generated receipt hashes.
        let four = block(include_str!("../../tests/fixtures/sysio/block-4.hex"));
        let thirteen = block(include_str!("../../tests/fixtures/sysio/block-13.hex"));
        b.transactions.splice(..0, four.transactions);
        b.transactions.extend(thirteen.transactions);
        assert_eq!(
            b.compute_transaction_mroot().unwrap().to_string(),
            "58d0a5113ac65fa3bc87bc5cff5b14180e1261bf0b1babffc667f16c34fb2d41"
        );
    }

    fn sample() -> SignedTransaction {
        SignedTransaction {
            transaction: Transaction {
                context_free_actions: vec![Action::default()],
                actions: vec![Action::default()],
                ..Default::default()
            },
            context_free_data: vec![b"abc".to_vec()],
            ..Default::default()
        }
    }

    fn plain() -> PackedTransaction {
        PackedTransaction::from_signed_transaction(&sample(), CompressionType::None).unwrap()
    }

    fn compressed() -> PackedTransaction {
        // Python zlib.compress of a zero header, one empty CFA and one empty
        // regular action, then independently of FC vector [b"abc"].
        PackedTransaction {
            compression: CompressionType::Zlib,
            packed_trx: hex::decode("789c636040028cc81c9c420c00006f0003").unwrap(),
            packed_context_free_data: hex::decode("789c63644e4c4a06000260012b").unwrap(),
            ..Default::default()
        }
    }

    fn cpu() -> Vec<VarUint32> {
        vec![VarUint32(127), VarUint32(128)]
    }

    #[test]
    fn zlib_and_plain_share_canonical_commitments_but_keep_distinct_wire_bytes() {
        let mut overlong = plain();
        overlong.packed_trx.splice(10..11, [0x80, 0]); // nonminimal max_net_usage_words
        for trx in [plain(), compressed(), overlong] {
            let envelope = trx.to_fc_bytes().unwrap();
            let mut reader = FcReader::new(&envelope);
            let (id, decoded) = decode_packed_transaction(&mut reader).unwrap();
            assert_eq!(reader.remaining(), 0);
            assert_eq!(trx, decoded);
            assert_eq!(
                id.to_string(),
                "ef3818ab38da664526a374ca525a159a492eda9a96f81d07a30c3df2f55b819c"
            );
            let wire = (cpu(), trx).to_fc_bytes().unwrap();
            let receipt = SysioReceipt::from_fc_bytes_exact(&wire, "receipt").unwrap();
            assert_eq!(receipt.to_fc_bytes().unwrap(), wire);
            // hashlib over 00 || 050103616263 || id, then 027f8001 || packed.
            assert_eq!(
                receipt.packed_digest().unwrap().to_string(),
                "e6cfa61f7b96e3492c853aaea191852d694834bf10f053ce8007f8bc176d9eeb"
            );
            assert_eq!(
                receipt.digest().unwrap().to_string(),
                "79024222daffeee9055556299c2d65494e671e202344d16e9255e4ad0bfac9b0"
            );
        }
        let mut empty = compressed();
        empty.packed_context_free_data.clear();
        let receipt = SysioReceipt::new(cpu(), empty).unwrap();
        assert_eq!(
            receipt.packed_digest().unwrap().to_string(),
            "1b2c55fec16361c91ef093623687abf78185d14e92bf7a7dd66f18a1d9d03104"
        );
    }

    fn reject(trx: PackedTransaction) {
        assert!(transaction_id(&trx).is_err());
        let bytes = trx.to_fc_bytes().unwrap();
        assert!(decode_packed_transaction(&mut FcReader::new(&bytes)).is_err());
        let wire = (cpu(), trx).to_fc_bytes().unwrap();
        assert!(SysioReceipt::from_fc_bytes_exact(&wire, "receipt").is_err());
    }

    #[test]
    fn rejects_damaged_truncated_concatenated_or_padded_streams() {
        for cfd in [false, true] {
            for damage in 0..4 {
                let mut trx = compressed();
                let data = if cfd {
                    &mut trx.packed_context_free_data
                } else {
                    &mut trx.packed_trx
                };
                match damage {
                    0 => *data.last_mut().unwrap() ^= 1,
                    1 => data.truncate(data.len() - 1),
                    2 => data.extend_from_within(..),
                    _ => data.push(0),
                }
                reject(trx);
            }
        }
    }

    #[test]
    fn rejects_invalid_inner_transactions_and_cfd() {
        let mut trx = plain();
        trx.packed_trx.push(0);
        reject(trx);
        for data in [vec![1, 2, 9], vec![2, 0, 0]] {
            reject(PackedTransaction {
                packed_context_free_data: data,
                ..plain()
            });
        }
        let mut no_regular = sample();
        no_regular.transaction.actions.clear();
        let mut delayed = sample();
        delayed.transaction.header.delay_sec = VarUint32(1);
        let mut extended = sample();
        extended.transaction.transaction_extensions.push(Extension {
            kind: 1,
            data: Vec::new(),
        });
        let mut overflow = sample();
        overflow.transaction.header.max_net_usage_words = VarUint32(u32::MAX / 8);
        let mut small_net = sample();
        small_net.transaction.header.max_net_usage_words = VarUint32(8);
        for bad in [no_regular, delayed, extended, overflow, small_net] {
            reject(
                PackedTransaction::from_signed_transaction(&bad, CompressionType::Zlib).unwrap(),
            );
        }
    }

    #[test]
    fn transaction_tags_do_not_fall_through_to_spring() {
        let mut trx = plain();
        trx.signatures.push(WireSignature::K1([0; 65]));
        let mut wire = trx.to_fc_bytes().unwrap();
        wire[1] = 5;
        assert!(matches!(
            decode_packed_transaction(&mut FcReader::new(&wire)),
            Err(CodecError::InvalidVariantTag { tag: 5, .. })
        ));
        trx.signatures[0] = WireSignature::Lms {
            key_hint: [0; 32],
            sig: vec![1],
        };
        reject(trx);
        assert!(matches!(
            decode_packed_transaction(&mut FcReader::new(&[0, 2])),
            Err(CodecError::InvalidVariantTag { tag: 2, .. })
        ));
    }

    #[test]
    fn cpu_counts_include_context_free_actions_and_total_is_checked() {
        for bad in [vec![], vec![1], vec![1, 2, 3], vec![u32::MAX, 1]] {
            let usage: Vec<_> = bad.into_iter().map(VarUint32).collect();
            let wire = (usage, compressed()).to_fc_bytes().unwrap();
            assert!(SysioReceipt::from_fc_bytes_exact(&wire, "receipt").is_err());
        }
        let mut trx = plain();
        trx.packed_trx[11] = 1; // max_cpu_usage_ms
        let mut receipt = SysioReceipt::new(vec![VarUint32(500); 2], trx).unwrap();
        receipt.cpu_usage_us[0].0 += 1;
        assert!(receipt.digest().is_err());
        assert!(receipt.to_fc_bytes().is_err());
        assert!(matches!(
            SysioReceipt::from_fc_bytes(&[0xff, 0xff, 0xff, 0xff, 0x0f]),
            Err(CodecError::ArrayTooLarge { .. })
        ));
    }

    #[test]
    fn cfd_suffix_is_preserved_in_digest_but_not_action_count() {
        let original = SysioReceipt::new(cpu(), plain()).unwrap();
        let mut tx = plain();
        tx.packed_context_free_data.push(9);
        let extended = SysioReceipt::new(cpu(), tx).unwrap();
        assert_ne!(
            original.packed_digest().unwrap(),
            extended.packed_digest().unwrap()
        );
        assert_eq!(
            SysioReceipt::from_fc_bytes_exact(&extended.to_fc_bytes().unwrap(), "receipt").unwrap(),
            extended
        );
        assert_eq!(check_cfd(&[0, 9], 0).unwrap(), 0);
        assert_eq!(check_cfd(&[1, 0, 9], 1).unwrap(), 0);
    }

    #[test]
    fn small_compressed_receipts_do_not_allocate_the_stream_limit() {
        let mut decoder = Decoder::new();
        let tx = compressed();
        for _ in 0..32 {
            assert_eq!(decoder.inspect(&tx).unwrap().cfd, &[1, 3, b'a', b'b', b'c']);
            assert!(decoder.scratch.capacity() <= 1024);
        }
    }

    #[test]
    fn expansion_budget_covers_both_streams_and_all_receipts() {
        let mut decoder = Decoder::new();
        decoder.remaining = 2 * (52 + 5) - 1;
        let wire = (cpu(), compressed()).to_fc_bytes().unwrap();
        let mut r = FcReader::new(&wire);
        let first = decoder.read_receipt(&mut r).unwrap();
        assert_eq!(first.inflated, 57);
        assert_eq!(
            decoder.read_receipt(&mut FcReader::new(&wire)),
            Err(invalid("sysio decompression budget exceeded"))
        );

        // The transaction itself is exactly 10 MiB. Repeating its small wire
        // envelope can exhaust the block budget even with no CFD.
        let mut z = ZlibEncoder::new(Vec::new(), Compression::fast());
        let mut prefix = FcWriter::new();
        prefix.write_raw(&[0; 14]);
        prefix.write_varuint32(1);
        prefix.write_raw(&[0; 17]);
        prefix.write_varuint32((MAX_STREAM - 37) as u32);
        z.write_all(&prefix.into_bytes()).unwrap();
        z.write_all(&vec![0; MAX_STREAM - 36]).unwrap();
        let trx = PackedTransaction {
            compression: CompressionType::Zlib,
            packed_trx: z.finish().unwrap(),
            ..Default::default()
        };
        let receipt = SysioReceipt::new(vec![VarUint32(1)], trx).unwrap();
        let mut b = block(BLOCK_28);
        b.transactions = vec![receipt; 2];
        assert!(b.compute_transaction_mroot().is_ok());
        b.transactions.push(first);
        let bytes = b.transactions.to_fc_bytes().unwrap();
        assert_eq!(
            decode_receipts(&mut FcReader::new(&bytes)),
            Err(invalid("sysio decompression budget exceeded"))
        );
        assert!(b.compute_transaction_mroot().is_err());
        assert!(b.to_fc_bytes().is_err());
    }

    #[test]
    fn oversized_cfd_hits_the_stream_limit_before_vector_parsing() {
        let mut z = ZlibEncoder::new(Vec::new(), Compression::fast());
        let mut zeros = std::io::repeat(0).take(MAX_STREAM as u64 + 1);
        std::io::copy(&mut zeros, &mut z).unwrap();
        let mut trx = compressed();
        trx.packed_context_free_data = z.finish().unwrap();
        assert_eq!(
            transaction_id(&trx),
            Err(invalid("sysio decompression budget exceeded"))
        );
    }
}
