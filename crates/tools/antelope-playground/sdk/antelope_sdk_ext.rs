// ============================================================================
// Heap-backed SDK extension
// ============================================================================
//
// Everything below this line may allocate. It is appended to the zero-allocation core above, so
// both halves live in the same `antelope_sdk` module. Contracts that never allocate pay nothing
// for it: link-time optimisation removes the unused code, including the allocator.

pub extern crate alloc;

pub use alloc::borrow::ToOwned;
pub use alloc::boxed::Box;
pub use alloc::collections::{BTreeMap, BTreeSet};
pub use alloc::format;
pub use alloc::string::{String, ToString};
pub use alloc::vec;
pub use alloc::vec::Vec;

use core::marker::PhantomData;

/// Additional Spring `env.*` host intrinsics used by the heap-backed half of the SDK.
pub mod raw_ext {
    #[link(wasm_import_module = "env")]
    extern "C" {
        // Secondary index: 64-bit keys
        pub fn db_idx64_store(
            scope: u64,
            table: u64,
            payer: u64,
            id: u64,
            secondary: *const u64,
        ) -> i32;
        pub fn db_idx64_update(itr: i32, payer: u64, secondary: *const u64);
        pub fn db_idx64_remove(itr: i32);
        pub fn db_idx64_find_secondary(
            code: u64,
            scope: u64,
            table: u64,
            secondary: *const u64,
            primary: *mut u64,
        ) -> i32;
        pub fn db_idx64_find_primary(
            code: u64,
            scope: u64,
            table: u64,
            secondary: *mut u64,
            primary: u64,
        ) -> i32;
        pub fn db_idx64_lowerbound(
            code: u64,
            scope: u64,
            table: u64,
            secondary: *mut u64,
            primary: *mut u64,
        ) -> i32;
        pub fn db_idx64_upperbound(
            code: u64,
            scope: u64,
            table: u64,
            secondary: *mut u64,
            primary: *mut u64,
        ) -> i32;
        pub fn db_idx64_end(code: u64, scope: u64, table: u64) -> i32;
        pub fn db_idx64_next(itr: i32, primary: *mut u64) -> i32;
        pub fn db_idx64_previous(itr: i32, primary: *mut u64) -> i32;

        // Secondary index: 128-bit keys
        pub fn db_idx128_store(
            scope: u64,
            table: u64,
            payer: u64,
            id: u64,
            secondary: *const u128,
        ) -> i32;
        pub fn db_idx128_update(itr: i32, payer: u64, secondary: *const u128);
        pub fn db_idx128_remove(itr: i32);
        pub fn db_idx128_find_secondary(
            code: u64,
            scope: u64,
            table: u64,
            secondary: *const u128,
            primary: *mut u64,
        ) -> i32;
        pub fn db_idx128_find_primary(
            code: u64,
            scope: u64,
            table: u64,
            secondary: *mut u128,
            primary: u64,
        ) -> i32;
        pub fn db_idx128_lowerbound(
            code: u64,
            scope: u64,
            table: u64,
            secondary: *mut u128,
            primary: *mut u64,
        ) -> i32;
        pub fn db_idx128_upperbound(
            code: u64,
            scope: u64,
            table: u64,
            secondary: *mut u128,
            primary: *mut u64,
        ) -> i32;
        pub fn db_idx128_end(code: u64, scope: u64, table: u64) -> i32;
        pub fn db_idx128_next(itr: i32, primary: *mut u64) -> i32;
        pub fn db_idx128_previous(itr: i32, primary: *mut u64) -> i32;

        // Secondary index: 256-bit keys, passed as two 128-bit words (most significant first)
        pub fn db_idx256_store(
            scope: u64,
            table: u64,
            payer: u64,
            id: u64,
            data: *const u128,
            words: u32,
        ) -> i32;
        pub fn db_idx256_update(itr: i32, payer: u64, data: *const u128, words: u32);
        pub fn db_idx256_remove(itr: i32);
        pub fn db_idx256_find_secondary(
            code: u64,
            scope: u64,
            table: u64,
            data: *const u128,
            words: u32,
            primary: *mut u64,
        ) -> i32;
        pub fn db_idx256_find_primary(
            code: u64,
            scope: u64,
            table: u64,
            data: *mut u128,
            words: u32,
            primary: u64,
        ) -> i32;
        pub fn db_idx256_lowerbound(
            code: u64,
            scope: u64,
            table: u64,
            data: *mut u128,
            words: u32,
            primary: *mut u64,
        ) -> i32;
        pub fn db_idx256_upperbound(
            code: u64,
            scope: u64,
            table: u64,
            data: *mut u128,
            words: u32,
            primary: *mut u64,
        ) -> i32;
        pub fn db_idx256_end(code: u64, scope: u64, table: u64) -> i32;
        pub fn db_idx256_next(itr: i32, primary: *mut u64) -> i32;
        pub fn db_idx256_previous(itr: i32, primary: *mut u64) -> i32;

        // System
        pub fn get_block_num() -> u32;

        // Hashes and key recovery
        pub fn sha1(data: *const u8, len: u32, hash: *mut u8);
        pub fn sha512(data: *const u8, len: u32, hash: *mut u8);
        pub fn ripemd160(data: *const u8, len: u32, hash: *mut u8);
        pub fn sha3(data: *const u8, len: u32, hash: *mut u8, hash_len: u32, keccak: i32);
        pub fn k1_recover(
            sig: *const u8,
            sig_len: u32,
            digest: *const u8,
            digest_len: u32,
            public_key: *mut u8,
            public_key_len: u32,
        ) -> i32;
        pub fn recover_key(
            digest: *const u8,
            sig: *const u8,
            sig_len: u32,
            public_key: *mut u8,
            public_key_len: u32,
        ) -> i32;
        pub fn assert_recover_key(
            digest: *const u8,
            sig: *const u8,
            sig_len: u32,
            public_key: *const u8,
            public_key_len: u32,
        );
    }
}

// ============================================================================
// Names
// ============================================================================

const NAME_CHARMAP: &[u8; 32] = b".12345abcdefghijklmnopqrstuvwxyz";

impl Name {
    /// Parses an account, action or table name, rejecting anything the chain would not accept:
    /// more than 13 characters, a character outside `.12345a-z`, or a 13th character past `j`.
    pub fn parse(s: &str) -> Option<Self> {
        let bytes = s.as_bytes();
        if bytes.len() > 13 {
            return None;
        }
        let mut value = 0u64;
        let mut i = 0usize;
        while i < bytes.len() {
            let c = bytes[i];
            let sym = if c == b'.' {
                0
            } else if c >= b'1' && c <= b'5' {
                (c - b'1') as u64 + 1
            } else if c >= b'a' && c <= b'z' {
                (c - b'a') as u64 + 6
            } else {
                return None;
            };
            if i < 12 {
                value |= sym << (64 - 5 * (i + 1));
            } else {
                if sym > 0x0f {
                    return None;
                }
                value |= sym;
            }
            i += 1;
        }
        Some(Self(value))
    }

    /// Writes the name into `out` and returns how many bytes it used (0 to 13).
    pub fn write_to(self, out: &mut [u8; 13]) -> usize {
        let mut tmp = self.0;
        let mut i = 0usize;
        while i <= 12 {
            let (mask, shift) = if i == 0 { (0x0f, 4) } else { (0x1f, 5) };
            out[12 - i] = NAME_CHARMAP[(tmp & mask) as usize];
            tmp >>= shift;
            i += 1;
        }
        let mut len = 13usize;
        while len > 0 && out[len - 1] == b'.' {
            len -= 1;
        }
        len
    }

    /// The part of the name before its last dot (`eosio.token` gives `eosio`). A name without a
    /// dot is returned unchanged.
    pub const fn prefix(self) -> Self {
        let value = self.0;
        let mut result = value;
        let mut seen_non_dot = false;
        let mut mask = 0x0fu64;
        let mut offset = 0u32;
        while offset <= 59 {
            let c = (value >> offset) & mask;
            if c == 0 {
                if seen_non_dot {
                    result = (value >> offset) << offset;
                    break;
                }
            } else {
                seen_non_dot = true;
            }
            if offset == 0 {
                offset += 4;
                mask = 0x1f;
            } else {
                offset += 5;
            }
        }
        Self(result)
    }
}

impl core::fmt::Display for Name {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let mut buf = [0u8; 13];
        let len = self.write_to(&mut buf);
        // The charmap is ASCII, so the bytes are valid UTF-8.
        f.write_str(core::str::from_utf8(&buf[..len]).unwrap_or(""))
    }
}

// ============================================================================
// Symbols and assets
// ============================================================================

/// Token ticker: one to seven upper-case letters.
#[derive(Copy, Clone, PartialEq, Eq, PartialOrd, Ord, Default)]
#[repr(transparent)]
pub struct SymbolCode(pub u64);

impl SymbolCode {
    /// Builds a ticker from text. Panics (at compile time when used in a `const`) on anything but
    /// one to seven upper-case letters.
    pub const fn new(s: &str) -> Self {
        let bytes = s.as_bytes();
        if bytes.is_empty() || bytes.len() > 7 {
            panic!("symbol code must have 1 to 7 characters");
        }
        let mut value = 0u64;
        let mut i = 0usize;
        while i < bytes.len() {
            let c = bytes[i];
            if c < b'A' || c > b'Z' {
                panic!("symbol code may only contain upper-case letters");
            }
            value |= (c as u64) << (8 * i);
            i += 1;
        }
        Self(value)
    }

    /// Parses a ticker, returning `None` on anything but one to seven upper-case letters.
    pub fn parse(s: &str) -> Option<Self> {
        let bytes = s.as_bytes();
        if bytes.is_empty() || bytes.len() > 7 {
            return None;
        }
        let mut value = 0u64;
        let mut i = 0usize;
        while i < bytes.len() {
            let c = bytes[i];
            if c < b'A' || c > b'Z' {
                return None;
            }
            value |= (c as u64) << (8 * i);
            i += 1;
        }
        Some(Self(value))
    }

    #[inline]
    pub const fn raw(self) -> u64 {
        self.0
    }

    /// `true` when the low seven bytes are one to seven upper-case letters with nothing after
    /// them. The eighth byte is not part of a ticker and is ignored, as the C++ toolchain does.
    pub const fn is_valid(self) -> bool {
        let mut sym = self.0 & 0x00ff_ffff_ffff_ffff;
        let mut letters = 0u32;
        while sym & 0xff != 0 {
            let c = (sym & 0xff) as u8;
            if c < b'A' || c > b'Z' {
                return false;
            }
            sym >>= 8;
            letters += 1;
        }
        letters > 0 && sym == 0
    }

    /// Number of letters in the ticker.
    pub const fn len(self) -> u32 {
        let mut sym = self.0;
        let mut n = 0u32;
        while sym & 0xff != 0 {
            n += 1;
            sym >>= 8;
        }
        n
    }
}

impl core::fmt::Display for SymbolCode {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let mut buf = [0u8; 7];
        let mut sym = self.0;
        let mut n = 0usize;
        while n < 7 && sym & 0xff != 0 {
            buf[n] = (sym & 0xff) as u8;
            sym >>= 8;
            n += 1;
        }
        f.write_str(core::str::from_utf8(&buf[..n]).unwrap_or("?"))
    }
}

/// Token symbol: a ticker plus the number of decimal places.
#[derive(Copy, Clone, PartialEq, Eq, PartialOrd, Ord, Default)]
#[repr(transparent)]
pub struct Symbol(pub u64);

impl Symbol {
    /// Builds a symbol such as `Symbol::new("EOS", 4)`.
    pub const fn new(code: &str, precision: u8) -> Self {
        Self((SymbolCode::new(code).0 << 8) | precision as u64)
    }

    #[inline]
    pub const fn from_code(code: SymbolCode, precision: u8) -> Self {
        Self((code.0 << 8) | precision as u64)
    }

    #[inline]
    pub const fn raw(self) -> u64 {
        self.0
    }

    #[inline]
    pub const fn code(self) -> SymbolCode {
        SymbolCode(self.0 >> 8)
    }

    #[inline]
    pub const fn precision(self) -> u8 {
        (self.0 & 0xff) as u8
    }

    #[inline]
    pub const fn is_valid(self) -> bool {
        self.code().is_valid()
    }
}

impl core::fmt::Display for Symbol {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "{},{}", self.precision(), self.code())
    }
}

/// Largest amount an [`Asset`] may hold (`2^62 - 1`), as enforced by the standard token contract.
pub const ASSET_MAX_AMOUNT: i64 = (1i64 << 62) - 1;

/// A token amount in the symbol's smallest unit.
#[derive(Copy, Clone, PartialEq, Eq, Default)]
pub struct Asset {
    pub amount: i64,
    pub symbol: Symbol,
}

impl Asset {
    #[inline]
    pub const fn new(amount: i64, symbol: Symbol) -> Self {
        Self { amount, symbol }
    }

    #[inline]
    pub const fn is_amount_within_range(&self) -> bool {
        -ASSET_MAX_AMOUNT <= self.amount && self.amount <= ASSET_MAX_AMOUNT
    }

    /// `true` when the amount is in range and the symbol is well formed.
    #[inline]
    pub const fn is_valid(&self) -> bool {
        self.is_amount_within_range() && self.symbol.is_valid()
    }

    /// Adds two amounts of the same symbol, aborting on a symbol mismatch or an out-of-range sum.
    pub fn plus(self, other: Asset) -> Asset {
        check(
            self.symbol.0 == other.symbol.0,
            "attempt to add asset with different symbol",
        );
        let sum = match self.amount.checked_add(other.amount) {
            Some(v) => v,
            None => assert_fail("addition overflow"),
        };
        check(-ASSET_MAX_AMOUNT <= sum, "addition underflow");
        check(sum <= ASSET_MAX_AMOUNT, "addition overflow");
        Asset::new(sum, self.symbol)
    }

    /// Subtracts an amount of the same symbol, aborting on a symbol mismatch or an out-of-range
    /// result.
    pub fn minus(self, other: Asset) -> Asset {
        check(
            self.symbol.0 == other.symbol.0,
            "attempt to subtract asset with different symbol",
        );
        let diff = match self.amount.checked_sub(other.amount) {
            Some(v) => v,
            None => assert_fail("subtraction underflow"),
        };
        check(-ASSET_MAX_AMOUNT <= diff, "subtraction underflow");
        check(diff <= ASSET_MAX_AMOUNT, "subtraction overflow");
        Asset::new(diff, self.symbol)
    }
}

impl core::fmt::Display for Asset {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let precision = self.symbol.precision() as u32;
        let negative = self.amount < 0;
        let abs = self.amount.unsigned_abs();
        let mut scale = 1u64;
        let mut i = 0u32;
        while i < precision && i < 19 {
            scale *= 10;
            i += 1;
        }
        if negative {
            f.write_str("-")?;
        }
        write!(f, "{}", abs / scale)?;
        if precision > 0 {
            write!(f, ".{:0width$}", abs % scale, width = precision as usize)?;
        }
        write!(f, " {}", self.symbol.code())
    }
}

/// A token amount together with the contract that issues the token.
#[derive(Copy, Clone, PartialEq, Eq, Default)]
pub struct ExtendedAsset {
    pub quantity: Asset,
    pub contract: Name,
}

/// 256-bit digest as produced by `sha256`.
pub type Checksum256 = [u8; 32];

// ============================================================================
// Binary codec
// ============================================================================

impl<'a> Reader<'a> {
    #[inline]
    pub fn read_u128(&mut self) -> Option<u128> {
        let b = self.read_fixed(16)?;
        let mut raw = [0u8; 16];
        copy_bytes(&mut raw, b);
        Some(u128::from_le_bytes(raw))
    }

    #[inline]
    pub fn read_i128(&mut self) -> Option<i128> {
        self.read_u128().map(|v| v as i128)
    }

    /// `true` once every byte has been consumed.
    #[inline]
    pub fn is_at_end(&self) -> bool {
        self.remaining() == 0
    }
}

/// Serialises a value into the chain's binary format.
pub trait Pack {
    fn pack(&self, out: &mut Vec<u8>);
}

/// Reads a value back from the chain's binary format. Returns `None` when the input is too short
/// or malformed.
pub trait Unpack: Sized {
    fn unpack(input: &mut Reader<'_>) -> Option<Self>;
}

/// Packs `value` into a fresh buffer.
pub fn pack<T: Pack>(value: &T) -> Vec<u8> {
    let mut out = Vec::new();
    value.pack(&mut out);
    out
}

/// Unpacks a value from the start of `bytes`. Trailing bytes are ignored.
pub fn unpack<T: Unpack>(bytes: &[u8]) -> Option<T> {
    T::unpack(&mut Reader::new(bytes))
}

/// Appends a variable-length unsigned 32-bit integer.
pub fn pack_varuint32(mut v: u32, out: &mut Vec<u8>) {
    loop {
        let mut b = (v & 0x7f) as u8;
        v >>= 7;
        if v != 0 {
            b |= 0x80;
        }
        out.push(b);
        if v == 0 {
            break;
        }
    }
}

impl Pack for bool {
    fn pack(&self, out: &mut Vec<u8>) {
        out.push(*self as u8);
    }
}
impl Unpack for bool {
    fn unpack(input: &mut Reader<'_>) -> Option<Self> {
        input.read_u8().map(|v| v != 0)
    }
}

impl Pack for u8 {
    fn pack(&self, out: &mut Vec<u8>) {
        out.push(*self);
    }
}
impl Unpack for u8 {
    fn unpack(input: &mut Reader<'_>) -> Option<Self> {
        input.read_u8()
    }
}

impl Pack for i8 {
    fn pack(&self, out: &mut Vec<u8>) {
        out.push(*self as u8);
    }
}
impl Unpack for i8 {
    fn unpack(input: &mut Reader<'_>) -> Option<Self> {
        input.read_u8().map(|v| v as i8)
    }
}

impl Pack for u16 {
    fn pack(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.to_le_bytes());
    }
}
impl Unpack for u16 {
    fn unpack(input: &mut Reader<'_>) -> Option<Self> {
        input.read_u16()
    }
}

impl Pack for i16 {
    fn pack(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.to_le_bytes());
    }
}
impl Unpack for i16 {
    fn unpack(input: &mut Reader<'_>) -> Option<Self> {
        input.read_u16().map(|v| v as i16)
    }
}

impl Pack for u32 {
    fn pack(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.to_le_bytes());
    }
}
impl Unpack for u32 {
    fn unpack(input: &mut Reader<'_>) -> Option<Self> {
        input.read_u32()
    }
}

impl Pack for i32 {
    fn pack(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.to_le_bytes());
    }
}
impl Unpack for i32 {
    fn unpack(input: &mut Reader<'_>) -> Option<Self> {
        input.read_i32()
    }
}

impl Pack for u64 {
    fn pack(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.to_le_bytes());
    }
}
impl Unpack for u64 {
    fn unpack(input: &mut Reader<'_>) -> Option<Self> {
        input.read_u64()
    }
}

impl Pack for i64 {
    fn pack(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.to_le_bytes());
    }
}
impl Unpack for i64 {
    fn unpack(input: &mut Reader<'_>) -> Option<Self> {
        input.read_i64()
    }
}

impl Pack for u128 {
    fn pack(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.to_le_bytes());
    }
}
impl Unpack for u128 {
    fn unpack(input: &mut Reader<'_>) -> Option<Self> {
        input.read_u128()
    }
}

impl Pack for i128 {
    fn pack(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.to_le_bytes());
    }
}
impl Unpack for i128 {
    fn unpack(input: &mut Reader<'_>) -> Option<Self> {
        input.read_i128()
    }
}

impl Pack for Name {
    fn pack(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.0.to_le_bytes());
    }
}
impl Unpack for Name {
    fn unpack(input: &mut Reader<'_>) -> Option<Self> {
        input.read_u64().map(Name)
    }
}

impl Pack for SymbolCode {
    fn pack(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.0.to_le_bytes());
    }
}
impl Unpack for SymbolCode {
    fn unpack(input: &mut Reader<'_>) -> Option<Self> {
        input.read_u64().map(SymbolCode)
    }
}

impl Pack for Symbol {
    fn pack(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.0.to_le_bytes());
    }
}
impl Unpack for Symbol {
    fn unpack(input: &mut Reader<'_>) -> Option<Self> {
        input.read_u64().map(Symbol)
    }
}

impl Pack for Asset {
    fn pack(&self, out: &mut Vec<u8>) {
        self.amount.pack(out);
        self.symbol.pack(out);
    }
}
impl Unpack for Asset {
    fn unpack(input: &mut Reader<'_>) -> Option<Self> {
        Some(Self {
            amount: input.read_i64()?,
            symbol: Symbol(input.read_u64()?),
        })
    }
}

impl Pack for ExtendedAsset {
    fn pack(&self, out: &mut Vec<u8>) {
        self.quantity.pack(out);
        self.contract.pack(out);
    }
}
impl Unpack for ExtendedAsset {
    fn unpack(input: &mut Reader<'_>) -> Option<Self> {
        Some(Self {
            quantity: Asset::unpack(input)?,
            contract: Name::unpack(input)?,
        })
    }
}

impl Pack for str {
    fn pack(&self, out: &mut Vec<u8>) {
        pack_varuint32(self.len() as u32, out);
        out.extend_from_slice(self.as_bytes());
    }
}

impl Pack for String {
    fn pack(&self, out: &mut Vec<u8>) {
        self.as_str().pack(out);
    }
}
impl Unpack for String {
    fn unpack(input: &mut Reader<'_>) -> Option<Self> {
        input.read_str().map(String::from)
    }
}

impl<T: Pack> Pack for [T] {
    fn pack(&self, out: &mut Vec<u8>) {
        pack_varuint32(self.len() as u32, out);
        for item in self {
            item.pack(out);
        }
    }
}

impl<T: Pack> Pack for Vec<T> {
    fn pack(&self, out: &mut Vec<u8>) {
        self.as_slice().pack(out);
    }
}
impl<T: Unpack> Unpack for Vec<T> {
    fn unpack(input: &mut Reader<'_>) -> Option<Self> {
        let len = input.read_varuint32()? as usize;
        // Every element takes at least one byte, so a length past the remaining input is
        // malformed. Checking first keeps a hostile length from reserving memory.
        if len > input.remaining() {
            return None;
        }
        let mut items = Vec::with_capacity(len);
        let mut i = 0usize;
        while i < len {
            items.push(T::unpack(input)?);
            i += 1;
        }
        Some(items)
    }
}

impl<T: Pack> Pack for Option<T> {
    fn pack(&self, out: &mut Vec<u8>) {
        match self {
            Some(value) => {
                out.push(1);
                value.pack(out);
            }
            None => out.push(0),
        }
    }
}
impl<T: Unpack> Unpack for Option<T> {
    fn unpack(input: &mut Reader<'_>) -> Option<Self> {
        match input.read_u8()? {
            0 => Some(None),
            _ => Some(Some(T::unpack(input)?)),
        }
    }
}

impl<const N: usize> Pack for [u8; N] {
    fn pack(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(self);
    }
}
impl<const N: usize> Unpack for [u8; N] {
    fn unpack(input: &mut Reader<'_>) -> Option<Self> {
        let bytes = input.read_fixed(N)?;
        let mut out = [0u8; N];
        copy_bytes(&mut out, bytes);
        Some(out)
    }
}

impl<A: Pack, B: Pack> Pack for (A, B) {
    fn pack(&self, out: &mut Vec<u8>) {
        self.0.pack(out);
        self.1.pack(out);
    }
}
impl<A: Unpack, B: Unpack> Unpack for (A, B) {
    fn unpack(input: &mut Reader<'_>) -> Option<Self> {
        Some((A::unpack(input)?, B::unpack(input)?))
    }
}

impl<A: Pack, B: Pack, C: Pack> Pack for (A, B, C) {
    fn pack(&self, out: &mut Vec<u8>) {
        self.0.pack(out);
        self.1.pack(out);
        self.2.pack(out);
    }
}
impl<A: Unpack, B: Unpack, C: Unpack> Unpack for (A, B, C) {
    fn unpack(input: &mut Reader<'_>) -> Option<Self> {
        Some((A::unpack(input)?, B::unpack(input)?, C::unpack(input)?))
    }
}

impl<A: Pack, B: Pack, C: Pack, D: Pack> Pack for (A, B, C, D) {
    fn pack(&self, out: &mut Vec<u8>) {
        self.0.pack(out);
        self.1.pack(out);
        self.2.pack(out);
        self.3.pack(out);
    }
}
impl<A: Unpack, B: Unpack, C: Unpack, D: Unpack> Unpack for (A, B, C, D) {
    fn unpack(input: &mut Reader<'_>) -> Option<Self> {
        Some((
            A::unpack(input)?,
            B::unpack(input)?,
            C::unpack(input)?,
            D::unpack(input)?,
        ))
    }
}

// ============================================================================
// Action context
// ============================================================================

/// Returns the raw payload of the action being executed.
pub fn action_data() -> Vec<u8> {
    let size = action_data_size();
    let mut buf = vec![0u8; size];
    if size > 0 {
        read_action_data(&mut buf);
    }
    buf
}

/// Decodes the payload of the action being executed, aborting when it does not decode.
pub fn read_action<T: Unpack>() -> T {
    let data = action_data();
    match unpack::<T>(&data) {
        Some(value) => value,
        None => assert_fail("action data could not be decoded"),
    }
}

/// Reads the arguments of the action being executed one at a time, in the order the action
/// declares them. Use it when an action has more arguments than a tuple covers.
pub struct ActionArgs {
    data: Vec<u8>,
    pos: usize,
}

impl ActionArgs {
    /// Loads the payload of the action being executed.
    pub fn read() -> Self {
        Self {
            data: action_data(),
            pos: 0,
        }
    }

    /// Decodes the next argument, aborting when the payload does not hold one.
    pub fn next_arg<T: Unpack>(&mut self) -> T {
        let mut reader = Reader::new(&self.data[self.pos..]);
        match T::unpack(&mut reader) {
            Some(value) => {
                self.pos += reader.pos();
                value
            }
            None => assert_fail("action data could not be decoded"),
        }
    }

    /// Bytes of the payload not decoded yet.
    #[inline]
    pub fn remaining(&self) -> usize {
        self.data.len() - self.pos
    }
}

/// Sets the value the action returns to its caller.
pub fn set_return<T: Pack>(value: &T) {
    let data = pack(value);
    set_action_return_value(&data);
}

/// Current block time in whole seconds since the Unix epoch.
#[inline]
pub fn current_time_sec() -> u32 {
    (current_time() / 1_000_000) as u32
}

/// Current block time as a block timestamp slot (half seconds since 2000-01-01 UTC).
#[inline]
pub fn current_block_slot() -> u32 {
    ((current_time() / 1_000).saturating_sub(946_684_800_000) / 500) as u32
}

/// Number of the block being produced.
#[inline]
pub fn block_num() -> u32 {
    unsafe { raw_ext::get_block_num() }
}

/// SHA-1 digest of `data`.
pub fn sha1(data: &[u8]) -> [u8; 20] {
    let mut out = [0u8; 20];
    unsafe { raw_ext::sha1(data.as_ptr(), data.len() as u32, out.as_mut_ptr()) };
    out
}

/// SHA-512 digest of `data`.
pub fn sha512(data: &[u8]) -> [u8; 64] {
    let mut out = [0u8; 64];
    unsafe { raw_ext::sha512(data.as_ptr(), data.len() as u32, out.as_mut_ptr()) };
    out
}

/// RIPEMD-160 digest of `data`.
pub fn ripemd160(data: &[u8]) -> [u8; 20] {
    let mut out = [0u8; 20];
    unsafe { raw_ext::ripemd160(data.as_ptr(), data.len() as u32, out.as_mut_ptr()) };
    out
}

/// Keccak-256 digest of `data` (the hash Ethereum uses).
pub fn keccak256(data: &[u8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    unsafe { raw_ext::sha3(data.as_ptr(), data.len() as u32, out.as_mut_ptr(), 32, 1) };
    out
}

/// SHA3-256 digest of `data` (the NIST standard).
pub fn sha3_256(data: &[u8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    unsafe { raw_ext::sha3(data.as_ptr(), data.len() as u32, out.as_mut_ptr(), 32, 0) };
    out
}

/// Recovers the uncompressed secp256k1 public key (65 bytes) that produced `signature`
/// (`r || s || v`, 65 bytes) over `digest`. Returns `None` when the signature is not valid.
pub fn k1_recover(signature: &[u8; 65], digest: &[u8; 32]) -> Option<[u8; 65]> {
    let mut out = [0u8; 65];
    let status = unsafe {
        raw_ext::k1_recover(
            signature.as_ptr(),
            65,
            digest.as_ptr(),
            32,
            out.as_mut_ptr(),
            65,
        )
    };
    if status == 0 {
        Some(out)
    } else {
        None
    }
}

// ============================================================================
// Inline actions
// ============================================================================

/// An `actor@permission` pair that authorises an action.
#[derive(Copy, Clone, PartialEq, Eq, Default)]
pub struct PermissionLevel {
    pub actor: Name,
    pub permission: Name,
}

impl PermissionLevel {
    #[inline]
    pub const fn new(actor: Name, permission: Name) -> Self {
        Self { actor, permission }
    }

    /// `actor@active`.
    #[inline]
    pub const fn active(actor: Name) -> Self {
        Self {
            actor,
            permission: Name::new("active"),
        }
    }
}

impl Pack for PermissionLevel {
    fn pack(&self, out: &mut Vec<u8>) {
        self.actor.pack(out);
        self.permission.pack(out);
    }
}
impl Unpack for PermissionLevel {
    fn unpack(input: &mut Reader<'_>) -> Option<Self> {
        Some(Self {
            actor: Name::unpack(input)?,
            permission: Name::unpack(input)?,
        })
    }
}

/// An action to send to a contract from inside another action.
///
/// The sending contract needs the `eosio.code` permission on every authorising account for the
/// chain to accept it.
pub struct Action {
    pub account: Name,
    pub name: Name,
    pub authorization: Vec<PermissionLevel>,
    pub data: Vec<u8>,
}

impl Action {
    /// Builds an action authorised by one permission level, packing `args` as its payload.
    pub fn new<T: Pack + ?Sized>(
        account: Name,
        name: Name,
        authorization: PermissionLevel,
        args: &T,
    ) -> Self {
        let mut data = Vec::new();
        args.pack(&mut data);
        Self {
            account,
            name,
            authorization: vec![authorization],
            data,
        }
    }

    /// Queues the action to run after the current one, in the same transaction.
    pub fn send(&self) {
        let mut out = Vec::with_capacity(32 + 16 * self.authorization.len() + self.data.len());
        self.account.pack(&mut out);
        self.name.pack(&mut out);
        self.authorization.pack(&mut out);
        self.data.pack(&mut out);
        send_inline(&out);
    }
}

/// Arguments of the standard token `transfer` action.
#[derive(Clone, PartialEq, Eq)]
pub struct Transfer {
    pub from: Name,
    pub to: Name,
    pub quantity: Asset,
    pub memo: String,
}

impl Pack for Transfer {
    fn pack(&self, out: &mut Vec<u8>) {
        self.from.pack(out);
        self.to.pack(out);
        self.quantity.pack(out);
        self.memo.pack(out);
    }
}
impl Unpack for Transfer {
    fn unpack(input: &mut Reader<'_>) -> Option<Self> {
        Some(Self {
            from: Name::unpack(input)?,
            to: Name::unpack(input)?,
            quantity: Asset::unpack(input)?,
            memo: String::unpack(input)?,
        })
    }
}

// ============================================================================
// Typed tables with secondary indexes
// ============================================================================

/// Kind of a secondary index key.
#[derive(Copy, Clone, PartialEq, Eq)]
pub enum KeyKind {
    U64,
    U128,
    /// 256 bits as two 128-bit words, most significant first.
    U256,
}

/// Value of a secondary index key.
#[derive(Copy, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum Key {
    U64(u64),
    U128(u128),
    /// 256 bits as two 128-bit words, most significant first.
    U256([u128; 2]),
}

impl Key {
    /// Smallest key of a kind, used to start a scan.
    pub const fn min(kind: KeyKind) -> Self {
        match kind {
            KeyKind::U64 => Key::U64(0),
            KeyKind::U128 => Key::U128(0),
            KeyKind::U256 => Key::U256([0, 0]),
        }
    }

    pub const fn kind(&self) -> KeyKind {
        match self {
            Key::U64(_) => KeyKind::U64,
            Key::U128(_) => KeyKind::U128,
            Key::U256(_) => KeyKind::U256,
        }
    }

    /// Key for a 256-bit digest, ordered byte by byte.
    pub fn from_checksum256(digest: &Checksum256) -> Self {
        let mut hi = [0u8; 16];
        let mut lo = [0u8; 16];
        copy_bytes(&mut hi, &digest[..16]);
        copy_bytes(&mut lo, &digest[16..]);
        Key::U256([u128::from_be_bytes(hi), u128::from_be_bytes(lo)])
    }
}

/// A table row: something that packs, unpacks and has a primary key.
///
/// Rows with secondary indexes list the kind of each index in [`Row::SECONDARY`], in index order,
/// and return the matching key from [`Row::secondary`]. The storage layout matches the one the
/// C++ toolchain uses, so both can read each other's tables.
pub trait Row: Pack + Unpack {
    /// Kinds of the secondary indexes, in index order. At most 16.
    const SECONDARY: &'static [KeyKind] = &[];

    fn primary_key(&self) -> u64;

    /// Key of secondary index `index`. Only called for positions listed in [`Row::SECONDARY`].
    fn secondary(&self, _index: usize) -> Key {
        assert_fail("row declares no such secondary index")
    }
}

#[inline]
fn index_table(table: u64, index: usize) -> u64 {
    (table & !0x0f) | (index as u64 & 0x0f)
}

fn key_find_primary(code: u64, scope: u64, table: u64, kind: KeyKind, primary: u64) -> (i32, Key) {
    match kind {
        KeyKind::U64 => {
            let mut k = 0u64;
            let itr =
                unsafe { raw_ext::db_idx64_find_primary(code, scope, table, &mut k, primary) };
            (itr, Key::U64(k))
        }
        KeyKind::U128 => {
            let mut k = 0u128;
            let itr =
                unsafe { raw_ext::db_idx128_find_primary(code, scope, table, &mut k, primary) };
            (itr, Key::U128(k))
        }
        KeyKind::U256 => {
            let mut k = [0u128; 2];
            let itr = unsafe {
                raw_ext::db_idx256_find_primary(code, scope, table, k.as_mut_ptr(), 2, primary)
            };
            (itr, Key::U256(k))
        }
    }
}

fn key_store(scope: u64, table: u64, payer: u64, primary: u64, key: Key) {
    unsafe {
        match key {
            Key::U64(k) => {
                raw_ext::db_idx64_store(scope, table, payer, primary, &k);
            }
            Key::U128(k) => {
                raw_ext::db_idx128_store(scope, table, payer, primary, &k);
            }
            Key::U256(k) => {
                raw_ext::db_idx256_store(scope, table, payer, primary, k.as_ptr(), 2);
            }
        }
    }
}

fn key_update(itr: i32, payer: u64, key: Key) {
    unsafe {
        match key {
            Key::U64(k) => raw_ext::db_idx64_update(itr, payer, &k),
            Key::U128(k) => raw_ext::db_idx128_update(itr, payer, &k),
            Key::U256(k) => raw_ext::db_idx256_update(itr, payer, k.as_ptr(), 2),
        }
    }
}

fn key_remove(itr: i32, kind: KeyKind) {
    unsafe {
        match kind {
            KeyKind::U64 => raw_ext::db_idx64_remove(itr),
            KeyKind::U128 => raw_ext::db_idx128_remove(itr),
            KeyKind::U256 => raw_ext::db_idx256_remove(itr),
        }
    }
}

/// Returns `(iterator, primary key)` of the first entry at or after `key` (`upper == false`) or
/// strictly after it (`upper == true`).
fn key_bound(code: u64, scope: u64, table: u64, key: Key, upper: bool) -> (i32, u64) {
    let mut primary = 0u64;
    let itr = unsafe {
        match key {
            Key::U64(mut k) => {
                if upper {
                    raw_ext::db_idx64_upperbound(code, scope, table, &mut k, &mut primary)
                } else {
                    raw_ext::db_idx64_lowerbound(code, scope, table, &mut k, &mut primary)
                }
            }
            Key::U128(mut k) => {
                if upper {
                    raw_ext::db_idx128_upperbound(code, scope, table, &mut k, &mut primary)
                } else {
                    raw_ext::db_idx128_lowerbound(code, scope, table, &mut k, &mut primary)
                }
            }
            Key::U256(mut k) => {
                if upper {
                    raw_ext::db_idx256_upperbound(
                        code,
                        scope,
                        table,
                        k.as_mut_ptr(),
                        2,
                        &mut primary,
                    )
                } else {
                    raw_ext::db_idx256_lowerbound(
                        code,
                        scope,
                        table,
                        k.as_mut_ptr(),
                        2,
                        &mut primary,
                    )
                }
            }
        }
    };
    (itr, primary)
}

fn key_step(itr: i32, kind: KeyKind, forward: bool) -> (i32, u64) {
    let mut primary = 0u64;
    let next = unsafe {
        match (kind, forward) {
            (KeyKind::U64, true) => raw_ext::db_idx64_next(itr, &mut primary),
            (KeyKind::U64, false) => raw_ext::db_idx64_previous(itr, &mut primary),
            (KeyKind::U128, true) => raw_ext::db_idx128_next(itr, &mut primary),
            (KeyKind::U128, false) => raw_ext::db_idx128_previous(itr, &mut primary),
            (KeyKind::U256, true) => raw_ext::db_idx256_next(itr, &mut primary),
            (KeyKind::U256, false) => raw_ext::db_idx256_previous(itr, &mut primary),
        }
    };
    (next, primary)
}

fn key_end(code: u64, scope: u64, table: u64, kind: KeyKind) -> i32 {
    unsafe {
        match kind {
            KeyKind::U64 => raw_ext::db_idx64_end(code, scope, table),
            KeyKind::U128 => raw_ext::db_idx128_end(code, scope, table),
            KeyKind::U256 => raw_ext::db_idx256_end(code, scope, table),
        }
    }
}

/// A typed table `(code, scope, table)` whose rows are `R`.
///
/// Rows are addressed by primary key, so nothing here holds a chain iterator between calls. To
/// walk a table and erase as you go, fetch the next row before erasing the current one.
pub struct Table<R: Row> {
    pub code: Name,
    pub scope: u64,
    pub table: Name,
    _row: PhantomData<R>,
}

impl<R: Row> Table<R> {
    #[inline]
    pub const fn new(code: Name, scope: u64, table: Name) -> Self {
        Self {
            code,
            scope,
            table,
            _row: PhantomData,
        }
    }

    fn load(itr: i32) -> R {
        let size =
            unsafe { raw::db_get_i64(itr, core::ptr::NonNull::<u8>::dangling().as_ptr(), 0) };
        let mut buf = vec![0u8; if size > 0 { size as usize } else { 0 }];
        if !buf.is_empty() {
            unsafe { raw::db_get_i64(itr, buf.as_mut_ptr(), buf.len() as u32) };
        }
        match R::unpack(&mut Reader::new(&buf)) {
            Some(row) => row,
            None => assert_fail("table row could not be decoded"),
        }
    }

    fn require_own(&self, msg: &str) {
        check(self.code.0 == current_receiver(), msg);
    }

    /// Returns the row with this primary key, if any.
    pub fn find(&self, primary: u64) -> Option<R> {
        let itr = unsafe { raw::db_find_i64(self.code.0, self.scope, self.table.0, primary) };
        if itr < 0 {
            None
        } else {
            Some(Self::load(itr))
        }
    }

    /// Returns the row with this primary key, aborting with `msg` when there is none.
    pub fn get(&self, primary: u64, msg: &str) -> R {
        match self.find(primary) {
            Some(row) => row,
            None => assert_fail(msg),
        }
    }

    #[inline]
    pub fn contains(&self, primary: u64) -> bool {
        unsafe { raw::db_find_i64(self.code.0, self.scope, self.table.0, primary) >= 0 }
    }

    /// First row at or after `primary`.
    pub fn lower_bound(&self, primary: u64) -> Option<R> {
        let itr = unsafe { raw::db_lowerbound_i64(self.code.0, self.scope, self.table.0, primary) };
        if itr < 0 {
            None
        } else {
            Some(Self::load(itr))
        }
    }

    /// First row strictly after `primary`. Use it to step forward: `table.next_after(row.primary_key())`.
    pub fn next_after(&self, primary: u64) -> Option<R> {
        let itr = unsafe { raw::db_upperbound_i64(self.code.0, self.scope, self.table.0, primary) };
        if itr < 0 {
            None
        } else {
            Some(Self::load(itr))
        }
    }

    /// Last row strictly before `primary`.
    pub fn prev_before(&self, primary: u64) -> Option<R> {
        let itr = unsafe { raw::db_lowerbound_i64(self.code.0, self.scope, self.table.0, primary) };
        if itr == -1 {
            return None;
        }
        let mut found = 0u64;
        let prev = unsafe { raw::db_previous_i64(itr, &mut found) };
        if prev < 0 {
            None
        } else {
            Some(Self::load(prev))
        }
    }

    /// Row with the smallest primary key.
    #[inline]
    pub fn first(&self) -> Option<R> {
        self.lower_bound(0)
    }

    /// Row with the largest primary key.
    pub fn last(&self) -> Option<R> {
        let end = unsafe { raw::db_end_i64(self.code.0, self.scope, self.table.0) };
        if end == -1 {
            return None;
        }
        let mut found = 0u64;
        let prev = unsafe { raw::db_previous_i64(end, &mut found) };
        if prev < 0 {
            None
        } else {
            Some(Self::load(prev))
        }
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        unsafe { raw::db_lowerbound_i64(self.code.0, self.scope, self.table.0, 0) < 0 }
    }

    /// One past the largest primary key in use (0 for an empty table).
    pub fn available_primary_key(&self) -> u64 {
        let end = unsafe { raw::db_end_i64(self.code.0, self.scope, self.table.0) };
        if end == -1 {
            return 0;
        }
        let mut last = 0u64;
        let prev = unsafe { raw::db_previous_i64(end, &mut last) };
        if prev < 0 {
            return 0;
        }
        check(
            last < u64::MAX - 1,
            "next primary key in table is at autoincrement limit",
        );
        last + 1
    }

    /// Stores a new row, billing its memory to `payer`.
    pub fn insert(&self, payer: Name, row: &R) {
        self.require_own("cannot create objects in table of another contract");
        let primary = row.primary_key();
        let data = pack(row);
        unsafe {
            raw::db_store_i64(
                self.scope,
                self.table.0,
                payer.0,
                primary,
                data.as_ptr(),
                data.len() as u32,
            );
        }
        let mut i = 0usize;
        while i < R::SECONDARY.len() {
            let key = row.secondary(i);
            check(
                key.kind() == R::SECONDARY[i],
                "secondary key kind does not match the declared index",
            );
            key_store(
                self.scope,
                index_table(self.table.0, i),
                payer.0,
                primary,
                key,
            );
            i += 1;
        }
    }

    /// Replaces the stored row that has `row`'s primary key. Pass [`Name::EMPTY`] as `payer` to
    /// keep the current payer.
    pub fn update(&self, payer: Name, row: &R) {
        self.require_own("cannot modify objects in table of another contract");
        let primary = row.primary_key();
        let itr = unsafe { raw::db_find_i64(self.code.0, self.scope, self.table.0, primary) };
        check(itr >= 0, "cannot update a row that does not exist");
        let data = pack(row);
        unsafe { raw::db_update_i64(itr, payer.0, data.as_ptr(), data.len() as u32) };
        let mut i = 0usize;
        while i < R::SECONDARY.len() {
            let kind = R::SECONDARY[i];
            let key = row.secondary(i);
            check(
                key.kind() == kind,
                "secondary key kind does not match the declared index",
            );
            let table = index_table(self.table.0, i);
            let (sec_itr, old) = key_find_primary(self.code.0, self.scope, table, kind, primary);
            if sec_itr < 0 {
                let bill = if payer.0 == 0 { self.code.0 } else { payer.0 };
                key_store(self.scope, table, bill, primary, key);
            } else if old != key || payer.0 != 0 {
                key_update(sec_itr, payer.0, key);
            }
            i += 1;
        }
    }

    /// Removes the row with this primary key, aborting when there is none.
    pub fn erase(&self, primary: u64) {
        self.require_own("cannot erase objects in table of another contract");
        let itr = unsafe { raw::db_find_i64(self.code.0, self.scope, self.table.0, primary) };
        check(itr >= 0, "cannot erase a row that does not exist");
        let mut i = 0usize;
        while i < R::SECONDARY.len() {
            let kind = R::SECONDARY[i];
            let (sec_itr, _) = key_find_primary(
                self.code.0,
                self.scope,
                index_table(self.table.0, i),
                kind,
                primary,
            );
            if sec_itr >= 0 {
                key_remove(sec_itr, kind);
            }
            i += 1;
        }
        unsafe { raw::db_remove_i64(itr) };
    }

    /// Secondary index number `index` (0 for the first one declared).
    pub fn index(&self, index: usize) -> Index<'_, R> {
        check(
            index < R::SECONDARY.len(),
            "row declares no such secondary index",
        );
        Index { table: self, index }
    }
}

/// One secondary index of a [`Table`], ordered by `(secondary key, primary key)`.
pub struct Index<'t, R: Row> {
    table: &'t Table<R>,
    index: usize,
}

impl<'t, R: Row> Index<'t, R> {
    #[inline]
    fn kind(&self) -> KeyKind {
        R::SECONDARY[self.index]
    }

    #[inline]
    fn index_table(&self) -> u64 {
        index_table(self.table.table.0, self.index)
    }

    fn load(&self, primary: u64) -> R {
        self.table.get(
            primary,
            "secondary index points at a row that does not exist",
        )
    }

    fn bound(&self, key: Key, upper: bool) -> Option<R> {
        check(
            key.kind() == self.kind(),
            "secondary key kind does not match the declared index",
        );
        let (itr, primary) = key_bound(
            self.table.code.0,
            self.table.scope,
            self.index_table(),
            key,
            upper,
        );
        if itr < 0 {
            None
        } else {
            Some(self.load(primary))
        }
    }

    /// First row whose key is at or after `key`.
    #[inline]
    pub fn lower_bound(&self, key: Key) -> Option<R> {
        self.bound(key, false)
    }

    /// First row whose key is strictly after `key`.
    #[inline]
    pub fn upper_bound(&self, key: Key) -> Option<R> {
        self.bound(key, true)
    }

    /// First row whose key equals `key`.
    pub fn find(&self, key: Key) -> Option<R> {
        let row = self.lower_bound(key)?;
        if row.secondary(self.index) == key {
            Some(row)
        } else {
            None
        }
    }

    /// Row with the smallest key.
    #[inline]
    pub fn first(&self) -> Option<R> {
        self.bound(Key::min(self.kind()), false)
    }

    /// Row with the largest key.
    pub fn last(&self) -> Option<R> {
        let kind = self.kind();
        let end = key_end(
            self.table.code.0,
            self.table.scope,
            self.index_table(),
            kind,
        );
        if end == -1 {
            return None;
        }
        let (itr, primary) = key_step(end, kind, false);
        if itr < 0 {
            None
        } else {
            Some(self.load(primary))
        }
    }

    fn step(&self, row: &R, forward: bool) -> Option<R> {
        let kind = self.kind();
        let (itr, _) = key_find_primary(
            self.table.code.0,
            self.table.scope,
            self.index_table(),
            kind,
            row.primary_key(),
        );
        check(
            itr >= 0,
            "cannot step from a row that is no longer in the index",
        );
        let (next, primary) = key_step(itr, kind, forward);
        if next < 0 {
            None
        } else {
            Some(self.load(primary))
        }
    }

    /// Row that follows `row` in this index. Fetch it before erasing `row`.
    #[inline]
    pub fn next(&self, row: &R) -> Option<R> {
        self.step(row, true)
    }

    /// Row that precedes `row` in this index.
    #[inline]
    pub fn prev(&self, row: &R) -> Option<R> {
        self.step(row, false)
    }
}

/// A table that holds at most one row, stored under the table's own name.
pub struct Singleton<T: Pack + Unpack> {
    pub code: Name,
    pub scope: u64,
    pub table: Name,
    _value: PhantomData<T>,
}

impl<T: Pack + Unpack> Singleton<T> {
    #[inline]
    pub const fn new(code: Name, scope: u64, table: Name) -> Self {
        Self {
            code,
            scope,
            table,
            _value: PhantomData,
        }
    }

    #[inline]
    fn find_itr(&self) -> i32 {
        unsafe { raw::db_find_i64(self.code.0, self.scope, self.table.0, self.table.0) }
    }

    #[inline]
    pub fn exists(&self) -> bool {
        self.find_itr() >= 0
    }

    /// Returns the stored value, if any.
    pub fn get(&self) -> Option<T> {
        let itr = self.find_itr();
        if itr < 0 {
            return None;
        }
        let size =
            unsafe { raw::db_get_i64(itr, core::ptr::NonNull::<u8>::dangling().as_ptr(), 0) };
        let mut buf = vec![0u8; if size > 0 { size as usize } else { 0 }];
        if !buf.is_empty() {
            unsafe { raw::db_get_i64(itr, buf.as_mut_ptr(), buf.len() as u32) };
        }
        match unpack::<T>(&buf) {
            Some(value) => Some(value),
            None => assert_fail("singleton could not be decoded"),
        }
    }

    /// Stores `value`, creating the row (billed to `payer`) or replacing it. Pass
    /// [`Name::EMPTY`] as `payer` to keep the current payer of an existing row.
    pub fn set(&self, payer: Name, value: &T) {
        check(
            self.code.0 == current_receiver(),
            "cannot modify a singleton of another contract",
        );
        let data = pack(value);
        let itr = self.find_itr();
        unsafe {
            if itr < 0 {
                let bill = if payer.0 == 0 { self.code.0 } else { payer.0 };
                raw::db_store_i64(
                    self.scope,
                    self.table.0,
                    bill,
                    self.table.0,
                    data.as_ptr(),
                    data.len() as u32,
                );
            } else {
                raw::db_update_i64(itr, payer.0, data.as_ptr(), data.len() as u32);
            }
        }
    }

    /// Removes the stored value, if any.
    pub fn remove(&self) {
        check(
            self.code.0 == current_receiver(),
            "cannot modify a singleton of another contract",
        );
        let itr = self.find_itr();
        if itr >= 0 {
            unsafe { raw::db_remove_i64(itr) };
        }
    }
}

// ============================================================================
// Floating point
// ============================================================================

impl Pack for f32 {
    fn pack(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.to_bits().to_le_bytes());
    }
}
impl Unpack for f32 {
    fn unpack(input: &mut Reader<'_>) -> Option<Self> {
        input.read_u32().map(f32::from_bits)
    }
}

impl Pack for f64 {
    fn pack(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.to_bits().to_le_bytes());
    }
}
impl Unpack for f64 {
    fn unpack(input: &mut Reader<'_>) -> Option<Self> {
        input.read_u64().map(f64::from_bits)
    }
}

/// Largest integer whose square does not exceed `n`.
pub fn isqrt_u128(n: u128) -> u128 {
    if n == 0 {
        return 0;
    }
    let mut rest = n;
    let mut root = 0u128;
    let mut bit = 1u128 << ((127 - n.leading_zeros()) & !1);
    while bit != 0 {
        if rest >= root + bit {
            rest -= root + bit;
            root = (root >> 1) + bit;
        } else {
            root >>= 1;
        }
        bit >>= 2;
    }
    root
}

/// Square root of `x`, rounded to the nearest representable value (ties to even) as IEEE 754
/// requires, so the result is the same bit pattern on every machine and in every toolchain.
///
/// `core` has no square root, so this one works on the bit pattern with integer arithmetic.
/// Negative input (other than `-0.0`) gives a quiet NaN.
pub fn sqrt_f64(x: f64) -> f64 {
    const FRACTION: u64 = (1u64 << 52) - 1;
    let bits = x.to_bits();
    let negative = bits >> 63 != 0;
    let exponent = ((bits >> 52) & 0x7ff) as i32;
    let fraction = bits & FRACTION;
    if exponent == 0x7ff {
        if fraction != 0 {
            return f64::from_bits(bits | (1u64 << 51));
        }
        return if negative { f64::NAN } else { x };
    }
    if exponent == 0 && fraction == 0 {
        return x;
    }
    if negative {
        return f64::NAN;
    }
    // x = mantissa * 2^(power - 52), with mantissa in [2^52, 2^53).
    let (mut mantissa, mut power) = if exponent == 0 {
        let shift = fraction.leading_zeros() - 11;
        (fraction << shift, -1022 - shift as i32)
    } else {
        (fraction | (1u64 << 52), exponent - 1023)
    };
    if power & 1 != 0 {
        mantissa <<= 1;
        power -= 1;
    }
    // 54 bits of the root: 53 for the result and one to round on.
    let scaled = (mantissa as u128) << 54;
    let root = isqrt_u128(scaled) as u64;
    let exact = (root as u128) * (root as u128) == scaled;
    let mut result = root >> 1;
    if root & 1 == 1 && (!exact || result & 1 == 1) {
        result += 1;
    }
    let mut result_power = power / 2;
    if result == 1u64 << 53 {
        result >>= 1;
        result_power += 1;
    }
    f64::from_bits((((result_power + 1023) as u64) << 52) | (result & FRACTION))
}

// ============================================================================
// 256-bit integers
// ============================================================================

/// Unsigned 256-bit integer: wide enough for the product of two 128-bit values, which is what
/// fixed-point arithmetic on 128-bit numbers needs.
///
/// Methods named `wrapping_*` work modulo 2^256, so the same type serves as a two's complement
/// signed integer (see [`U256::sar`] and [`U256::is_negative`]); `checked_*` return `None` instead
/// of wrapping.
#[derive(Copy, Clone, PartialEq, Eq, PartialOrd, Ord, Default)]
pub struct U256 {
    hi: u128,
    lo: u128,
}

const LIMB_MASK: u128 = u64::MAX as u128;

impl U256 {
    pub const ZERO: Self = Self { hi: 0, lo: 0 };
    pub const ONE: Self = Self { hi: 0, lo: 1 };
    pub const MAX: Self = Self {
        hi: u128::MAX,
        lo: u128::MAX,
    };

    /// Builds a value from its high and low 128-bit halves.
    #[inline]
    pub const fn new(hi: u128, lo: u128) -> Self {
        Self { hi, lo }
    }

    #[inline]
    pub const fn from_u128(value: u128) -> Self {
        Self { hi: 0, lo: value }
    }

    /// Sign-extends a 128-bit signed value.
    #[inline]
    pub const fn from_i128(value: i128) -> Self {
        Self {
            hi: if value < 0 { u128::MAX } else { 0 },
            lo: value as u128,
        }
    }

    /// High 128 bits.
    #[inline]
    pub const fn hi(self) -> u128 {
        self.hi
    }

    /// Low 128 bits, discarding the rest.
    #[inline]
    pub const fn lo(self) -> u128 {
        self.lo
    }

    #[inline]
    pub const fn is_zero(self) -> bool {
        self.hi == 0 && self.lo == 0
    }

    /// `true` when the top bit is set, which is a negative number in two's complement.
    #[inline]
    pub const fn is_negative(self) -> bool {
        self.hi >> 127 != 0
    }

    /// The value as 128 bits, or `None` when it does not fit.
    #[inline]
    pub const fn to_u128(self) -> Option<u128> {
        if self.hi == 0 {
            Some(self.lo)
        } else {
            None
        }
    }

    /// Number of leading zero bits (256 for zero).
    #[inline]
    pub const fn leading_zeros(self) -> u32 {
        if self.hi != 0 {
            self.hi.leading_zeros()
        } else {
            128 + self.lo.leading_zeros()
        }
    }

    /// Bits needed to write the value (0 for zero).
    #[inline]
    pub const fn bits(self) -> u32 {
        256 - self.leading_zeros()
    }

    /// Big-endian bytes, the order a 256-bit digest is written in.
    pub fn to_be_bytes(self) -> [u8; 32] {
        let mut out = [0u8; 32];
        copy_bytes(&mut out[..16], &self.hi.to_be_bytes());
        copy_bytes(&mut out[16..], &self.lo.to_be_bytes());
        out
    }

    pub fn from_be_bytes(bytes: &[u8; 32]) -> Self {
        let mut hi = [0u8; 16];
        let mut lo = [0u8; 16];
        copy_bytes(&mut hi, &bytes[..16]);
        copy_bytes(&mut lo, &bytes[16..]);
        Self {
            hi: u128::from_be_bytes(hi),
            lo: u128::from_be_bytes(lo),
        }
    }

    /// The full 256-bit product of two 128-bit values.
    pub const fn mul_u128(a: u128, b: u128) -> Self {
        let (a0, a1) = (a & LIMB_MASK, a >> 64);
        let (b0, b1) = (b & LIMB_MASK, b >> 64);
        let p00 = a0 * b0;
        let p01 = a0 * b1;
        let p10 = a1 * b0;
        let p11 = a1 * b1;
        let mid = (p00 >> 64) + (p01 & LIMB_MASK) + (p10 & LIMB_MASK);
        Self {
            hi: p11 + (p01 >> 64) + (p10 >> 64) + (mid >> 64),
            lo: (p00 & LIMB_MASK) | (mid << 64),
        }
    }

    pub const fn overflowing_add(self, other: Self) -> (Self, bool) {
        let (lo, carry) = self.lo.overflowing_add(other.lo);
        let (hi, over1) = self.hi.overflowing_add(other.hi);
        let (hi, over2) = hi.overflowing_add(carry as u128);
        (Self { hi, lo }, over1 || over2)
    }

    pub const fn overflowing_sub(self, other: Self) -> (Self, bool) {
        let (lo, borrow) = self.lo.overflowing_sub(other.lo);
        let (hi, under1) = self.hi.overflowing_sub(other.hi);
        let (hi, under2) = hi.overflowing_sub(borrow as u128);
        (Self { hi, lo }, under1 || under2)
    }

    #[inline]
    pub const fn wrapping_add(self, other: Self) -> Self {
        self.overflowing_add(other).0
    }

    #[inline]
    pub const fn wrapping_sub(self, other: Self) -> Self {
        self.overflowing_sub(other).0
    }

    /// Two's complement negation.
    #[inline]
    pub const fn wrapping_neg(self) -> Self {
        Self::ZERO.wrapping_sub(self)
    }

    pub const fn checked_add(self, other: Self) -> Option<Self> {
        match self.overflowing_add(other) {
            (sum, false) => Some(sum),
            _ => None,
        }
    }

    pub const fn checked_sub(self, other: Self) -> Option<Self> {
        match self.overflowing_sub(other) {
            (diff, false) => Some(diff),
            _ => None,
        }
    }

    /// Product modulo 2^256.
    pub const fn wrapping_mul(self, other: Self) -> Self {
        let low = Self::mul_u128(self.lo, other.lo);
        Self {
            hi: low
                .hi
                .wrapping_add(self.hi.wrapping_mul(other.lo))
                .wrapping_add(self.lo.wrapping_mul(other.hi)),
            lo: low.lo,
        }
    }

    pub const fn checked_mul(self, other: Self) -> Option<Self> {
        if self.hi != 0 && other.hi != 0 {
            return None;
        }
        let low = Self::mul_u128(self.lo, other.lo);
        let cross = if self.hi != 0 {
            Self::mul_u128(self.hi, other.lo)
        } else {
            Self::mul_u128(self.lo, other.hi)
        };
        if cross.hi != 0 {
            return None;
        }
        match low.hi.checked_add(cross.lo) {
            Some(hi) => Some(Self { hi, lo: low.lo }),
            None => None,
        }
    }

    /// Shift left; bits pushed past the top are lost and a shift of 256 or more gives zero.
    pub const fn shl(self, bits: u32) -> Self {
        if bits == 0 {
            self
        } else if bits < 128 {
            Self {
                hi: (self.hi << bits) | (self.lo >> (128 - bits)),
                lo: self.lo << bits,
            }
        } else if bits < 256 {
            Self {
                hi: self.lo << (bits - 128),
                lo: 0,
            }
        } else {
            Self::ZERO
        }
    }

    /// Logical shift right: zeros come in at the top.
    pub const fn shr(self, bits: u32) -> Self {
        if bits == 0 {
            self
        } else if bits < 128 {
            Self {
                hi: self.hi >> bits,
                lo: (self.lo >> bits) | (self.hi << (128 - bits)),
            }
        } else if bits < 256 {
            Self {
                hi: 0,
                lo: self.hi >> (bits - 128),
            }
        } else {
            Self::ZERO
        }
    }

    /// Arithmetic shift right: copies of the sign bit come in at the top.
    pub const fn sar(self, bits: u32) -> Self {
        if !self.is_negative() {
            return self.shr(bits);
        }
        if bits >= 256 {
            return Self::MAX;
        }
        if bits == 0 {
            return self;
        }
        let shifted = self.shr(bits);
        let fill = Self::MAX.shl(256 - bits);
        Self {
            hi: shifted.hi | fill.hi,
            lo: shifted.lo | fill.lo,
        }
    }

    const fn limbs(self) -> [u64; 4] {
        [
            self.lo as u64,
            (self.lo >> 64) as u64,
            self.hi as u64,
            (self.hi >> 64) as u64,
        ]
    }

    const fn from_limbs(limbs: [u64; 4]) -> Self {
        Self {
            hi: (limbs[2] as u128) | ((limbs[3] as u128) << 64),
            lo: (limbs[0] as u128) | ((limbs[1] as u128) << 64),
        }
    }

    /// Quotient and remainder, or `None` when `divisor` is zero.
    pub fn div_rem(self, divisor: Self) -> Option<(Self, Self)> {
        if divisor.is_zero() {
            return None;
        }
        if self < divisor {
            return Some((Self::ZERO, self));
        }
        if self.hi == 0 {
            // Both fit in 128 bits, because the divisor is not larger than the dividend.
            return Some((
                Self::from_u128(self.lo / divisor.lo),
                Self::from_u128(self.lo % divisor.lo),
            ));
        }
        let u = self.limbs();
        let v = divisor.limbs();
        let mut n = 4usize;
        while v[n - 1] == 0 {
            n -= 1;
        }
        let mut q = [0u64; 4];
        if n == 1 {
            let d = v[0] as u128;
            let mut rem = 0u128;
            let mut i = 4usize;
            while i > 0 {
                i -= 1;
                let cur = (rem << 64) | u[i] as u128;
                q[i] = (cur / d) as u64;
                rem = cur % d;
            }
            return Some((Self::from_limbs(q), Self::from_u128(rem)));
        }
        // Long division by a divisor of two to four limbs (Knuth, algorithm D).
        let shift = v[n - 1].leading_zeros();
        let mut vn = [0u64; 4];
        let mut un = [0u64; 5];
        if shift == 0 {
            vn = v;
            un[0] = u[0];
            un[1] = u[1];
            un[2] = u[2];
            un[3] = u[3];
        } else {
            let back = 64 - shift;
            let mut i = n - 1;
            while i > 0 {
                vn[i] = (v[i] << shift) | (v[i - 1] >> back);
                i -= 1;
            }
            vn[0] = v[0] << shift;
            un[4] = u[3] >> back;
            un[3] = (u[3] << shift) | (u[2] >> back);
            un[2] = (u[2] << shift) | (u[1] >> back);
            un[1] = (u[1] << shift) | (u[0] >> back);
            un[0] = u[0] << shift;
        }
        let top = vn[n - 1] as u128;
        let next = vn[n - 2] as u128;
        let mut j = 4 - n + 1;
        while j > 0 {
            j -= 1;
            let num = ((un[j + n] as u128) << 64) | un[j + n - 1] as u128;
            let mut qhat = num / top;
            let mut rhat = num % top;
            while qhat > LIMB_MASK || qhat * next > ((rhat << 64) | un[j + n - 2] as u128) {
                qhat -= 1;
                rhat += top;
                if rhat > LIMB_MASK {
                    break;
                }
            }
            // un[j..=j+n] -= qhat * vn
            let mut carry = 0u128;
            let mut borrow = false;
            let mut i = 0usize;
            while i < n {
                let p = qhat * (vn[i] as u128) + carry;
                carry = p >> 64;
                let (d, b1) = un[i + j].overflowing_sub(p as u64);
                let (d, b2) = d.overflowing_sub(borrow as u64);
                un[i + j] = d;
                borrow = b1 || b2;
                i += 1;
            }
            let (d, b1) = un[j + n].overflowing_sub(carry as u64);
            let (d, b2) = d.overflowing_sub(borrow as u64);
            un[j + n] = d;
            if b1 || b2 {
                // The estimate was one too large: add the divisor back.
                qhat -= 1;
                let mut carry = false;
                let mut i = 0usize;
                while i < n {
                    let (s, c1) = un[i + j].overflowing_add(vn[i]);
                    let (s, c2) = s.overflowing_add(carry as u64);
                    un[i + j] = s;
                    carry = c1 || c2;
                    i += 1;
                }
                un[j + n] = un[j + n].wrapping_add(carry as u64);
            }
            q[j] = qhat as u64;
        }
        let mut r = [0u64; 4];
        if shift == 0 {
            let mut i = 0usize;
            while i < n {
                r[i] = un[i];
                i += 1;
            }
        } else {
            let back = 64 - shift;
            let mut i = 0usize;
            while i < n {
                r[i] = (un[i] >> shift) | (un[i + 1] << back);
                i += 1;
            }
        }
        Some((Self::from_limbs(q), Self::from_limbs(r)))
    }

    /// Quotient, or `None` when `divisor` is zero.
    #[inline]
    pub fn checked_div(self, divisor: Self) -> Option<Self> {
        self.div_rem(divisor).map(|(q, _)| q)
    }

    /// Remainder, or `None` when `divisor` is zero.
    #[inline]
    pub fn checked_rem(self, divisor: Self) -> Option<Self> {
        self.div_rem(divisor).map(|(_, r)| r)
    }
}

impl From<u128> for U256 {
    #[inline]
    fn from(value: u128) -> Self {
        Self::from_u128(value)
    }
}

impl From<u64> for U256 {
    #[inline]
    fn from(value: u64) -> Self {
        Self::from_u128(value as u128)
    }
}

impl From<U256> for Key {
    /// A 256-bit secondary key with the same ordering as the number.
    #[inline]
    fn from(value: U256) -> Key {
        Key::U256([value.hi, value.lo])
    }
}

impl core::ops::BitAnd for U256 {
    type Output = Self;
    #[inline]
    fn bitand(self, other: Self) -> Self {
        Self {
            hi: self.hi & other.hi,
            lo: self.lo & other.lo,
        }
    }
}

impl core::ops::BitOr for U256 {
    type Output = Self;
    #[inline]
    fn bitor(self, other: Self) -> Self {
        Self {
            hi: self.hi | other.hi,
            lo: self.lo | other.lo,
        }
    }
}

impl core::ops::BitXor for U256 {
    type Output = Self;
    #[inline]
    fn bitxor(self, other: Self) -> Self {
        Self {
            hi: self.hi ^ other.hi,
            lo: self.lo ^ other.lo,
        }
    }
}

impl core::ops::Not for U256 {
    type Output = Self;
    #[inline]
    fn not(self) -> Self {
        Self {
            hi: !self.hi,
            lo: !self.lo,
        }
    }
}

impl core::fmt::Display for U256 {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        // 2^256 has 78 decimal digits; peel them off 19 at a time.
        const CHUNK: U256 = U256::from_u128(10_000_000_000_000_000_000);
        let mut parts = [0u64; 5];
        let mut count = 0usize;
        let mut rest = *self;
        loop {
            let (q, r) = match rest.div_rem(CHUNK) {
                Some(qr) => qr,
                None => return Err(core::fmt::Error),
            };
            parts[count] = r.lo as u64;
            count += 1;
            rest = q;
            if rest.is_zero() {
                break;
            }
        }
        write!(f, "{}", parts[count - 1])?;
        let mut i = count - 1;
        while i > 0 {
            i -= 1;
            write!(f, "{:019}", parts[i])?;
        }
        Ok(())
    }
}

/// `a * b / divisor` rounded down, with the product kept at full width. `None` when `divisor` is
/// zero or the result does not fit in 128 bits.
pub fn mul_div(a: u128, b: u128, divisor: u128) -> Option<u128> {
    let (q, _) = U256::mul_u128(a, b).div_rem(U256::from_u128(divisor))?;
    q.to_u128()
}

/// `a * b / divisor` rounded up, with the product kept at full width. `None` when `divisor` is
/// zero or the result does not fit in 128 bits.
pub fn mul_div_ceil(a: u128, b: u128, divisor: u128) -> Option<u128> {
    let (q, r) = U256::mul_u128(a, b).div_rem(U256::from_u128(divisor))?;
    let q = q.to_u128()?;
    if r.is_zero() {
        Some(q)
    } else {
        q.checked_add(1)
    }
}
