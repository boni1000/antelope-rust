//! Out-of-process Cranelift optimizing compiler IPC client, `.cwasm` artifact cache,
//! cryptographic envelope verification, and isolated `Module::deserialize` boundary.
//!
//! Security & DoS properties:
//! - Cranelift compilation ALWAYS runs in a separate OS child process
//!   (`antelope-cranelift-compiler`) with a hard wall-clock `compile_timeout_ms` timeout.
//! - On timeout, crash, missing worker binary, or verification error, the child process is
//!   killed and reaped cleanly and the caller transparently falls back to Winch.
//! - Every `.cwasm` artifact is framed with `(magic, envelope format version, wasmtime_version,
//!   profile_id, module name, module version, host_registry_fingerprint, config_fingerprint,
//!   code_hash, cwasm_sha256)` and every field is verified BEFORE entering the single
//!   `#[allow(unsafe_code)]` [`deserialize_verified_cwasm`] boundary. `code_hash` on the
//!   envelope is the rewritten code hash.
//! - The bound fields come from a [`CodeCacheBinding`]. The compiler process echoes them back
//!   and the parent refuses any echo that differs from what it asked for. A cached file whose
//!   bound fields differ from the caller's is a cache miss and a recompile, never a load: the
//!   file name is a hint only.

use std::collections::{HashMap, VecDeque};
use std::fs;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, PoisonError};
use std::thread;
use std::time::{Duration, Instant};

use antelope_primitives::{SPRING_MODULE_NAME, SPRING_MODULE_VERSION, SPRING_PROFILE_ID};
use antelope_wasm_engine::Checksum256;
use antelope_wasm_frontend::HostFunctionRegistry;
use sha2::{Digest, Sha256};
use thiserror::Error;
use wasmtime::{Engine, Module, Precompiled};

use crate::config_builder::{SharedCompilerSettings, WASMTIME_VERSION};

/// Environment variable overriding the path to the `antelope-cranelift-compiler` binary.
pub const CRANELIFT_COMPILER_BIN_ENV: &str = "ANTELOPE_CRANELIFT_COMPILER_BIN";

/// Magic header for OOP compiler stdin requests (`Antelope Cranelift Compile`).
pub const IPC_REQ_MAGIC: [u8; 4] = *b"ACLC";

/// Magic header for OOP compiler stdout responses and verified on-disk `.cwasm` envelopes.
pub const IPC_RESP_MAGIC: [u8; 4] = *b"ACLR";

/// Format version of the `antelope-cranelift-compiler` request, its response, and the
/// on-disk `.aclr` envelope (which is byte-for-byte the success response).
///
/// Version 2 binds the [`CodeCacheBinding`] fields. A frame or file of any other version,
/// version 1 included, is refused outright with no lenient parse: on disk that is a cache
/// miss and a recompile.
pub const IPC_PROTOCOL_VERSION: u32 = 2;

/// Maximum accepted `.cwasm` payload size (128 MiB cap against corrupt IPC framing).
const MAX_CWASM_BYTES: usize = 128 * 1024 * 1024;

/// Maximum accepted error message length from compiler worker.
const MAX_ERR_BYTES: usize = 64 * 1024;

/// Maximum accepted length of the Wasmtime version string in an envelope.
const MAX_WASMTIME_VERSION_BYTES: usize = 64;

/// Maximum UTF-8 byte length of each variable-length [`CodeCacheBinding`] field
/// (`profile_id`, module name, module version). Checked before any allocation.
pub const MAX_CODE_CACHE_BINDING_FIELD_BYTES: usize = 128;

/// Bytes of a success envelope outside its variable-length fields: magic, version, status,
/// four `u16` lengths, four 32-byte digests (host registry fingerprint, config fingerprint,
/// rewritten code hash, `.cwasm` SHA-256), and the `u64` payload length.
const ENVELOPE_FIXED_BYTES: usize = 4 + 4 + 1 + 4 * 2 + 4 * 32 + 8;

/// Largest well-formed success envelope. Checked against a cached file's size before the
/// file is read.
pub const MAX_ENVELOPE_BYTES: usize = ENVELOPE_FIXED_BYTES
    + MAX_WASMTIME_VERSION_BYTES
    + 3 * MAX_CODE_CACHE_BINDING_FIELD_BYTES
    + MAX_CWASM_BYTES;

/// Why a [`CodeCacheBinding`] could not be built.
#[derive(Debug, Clone, Eq, PartialEq, Error)]
pub enum CodeCacheBindingError {
    /// A variable-length field was empty.
    #[error("compiled-code cache binding field `{field}` must not be empty")]
    Empty {
        /// Field name.
        field: &'static str,
    },
    /// A variable-length field exceeded [`MAX_CODE_CACHE_BINDING_FIELD_BYTES`].
    #[error(
        "compiled-code cache binding field `{field}` is {len} bytes, above the {MAX_CODE_CACHE_BINDING_FIELD_BYTES}-byte maximum"
    )]
    TooLong {
        /// Field name.
        field: &'static str,
        /// Observed UTF-8 byte length.
        len: usize,
    },
    /// A variable-length field contained ASCII control characters.
    #[error("compiled-code cache binding field `{field}` contains control characters")]
    ControlCharacters {
        /// Field name.
        field: &'static str,
    },
}

/// What a compiled `.cwasm` artifact is bound to besides its code and compiler configuration:
/// the profile that owns the chain (`profile_id`), the profile module's `name` and `version`,
/// and the fingerprint of the host-function registry the module was validated against (which
/// covers each host function's precondition flags).
///
/// The binding is part of the on-disk cache key, is carried in every `.aclr` envelope, is
/// echoed by the out-of-process compiler, and is checked before `Module::deserialize`. An
/// artifact whose binding differs from the caller's is never loaded.
#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub struct CodeCacheBinding {
    profile_id: String,
    module_name: String,
    module_version: String,
    host_registry_fingerprint: [u8; 32],
}

impl CodeCacheBinding {
    /// Builds a binding, refusing empty, oversized, or control-character fields.
    pub fn new(
        profile_id: impl Into<String>,
        module_name: impl Into<String>,
        module_version: impl Into<String>,
        host_registry_fingerprint: Checksum256,
    ) -> Result<Self, CodeCacheBindingError> {
        let profile_id = profile_id.into();
        let module_name = module_name.into();
        let module_version = module_version.into();
        check_binding_field("profile_id", &profile_id)?;
        check_binding_field("module_name", &module_name)?;
        check_binding_field("module_version", &module_version)?;
        Ok(Self {
            profile_id,
            module_name,
            module_version,
            host_registry_fingerprint: host_registry_fingerprint.0,
        })
    }

    /// The built-in Spring profile module bound to `host_registry_fingerprint`.
    #[must_use]
    pub fn spring(host_registry_fingerprint: Checksum256) -> Self {
        Self {
            profile_id: SPRING_PROFILE_ID.to_owned(),
            module_name: SPRING_MODULE_NAME.to_owned(),
            module_version: SPRING_MODULE_VERSION.to_owned(),
            host_registry_fingerprint: host_registry_fingerprint.0,
        }
    }

    /// The built-in Spring profile module bound to the built-in host-function registry. This
    /// is what an engine uses until it is given another binding.
    #[must_use]
    pub fn spring_builtin() -> Self {
        Self::spring(HostFunctionRegistry::builtin().fingerprint())
    }

    /// Profile identifier (e.g. `"spring"`).
    #[must_use]
    pub fn profile_id(&self) -> &str {
        &self.profile_id
    }

    /// Profile module name (e.g. `"spring"`).
    #[must_use]
    pub fn module_name(&self) -> &str {
        &self.module_name
    }

    /// Profile module version (e.g. `"1"`).
    #[must_use]
    pub fn module_version(&self) -> &str {
        &self.module_version
    }

    /// Host-function registry fingerprint.
    #[must_use]
    pub fn host_registry_fingerprint(&self) -> Checksum256 {
        Checksum256::from_bytes(self.host_registry_fingerprint)
    }

    /// The same profile module bound to another host-function registry.
    #[must_use]
    pub fn with_host_registry_fingerprint(&self, host_registry_fingerprint: Checksum256) -> Self {
        Self {
            host_registry_fingerprint: host_registry_fingerprint.0,
            ..self.clone()
        }
    }

    /// SHA-256 over the canonical encoding of every field. Used only to make cache file names
    /// distinct; the envelope check compares the fields themselves.
    fn digest(&self) -> [u8; 32] {
        let mut hasher = Sha256::new();
        for field in [&self.profile_id, &self.module_name, &self.module_version] {
            hasher.update((field.len() as u16).to_le_bytes());
            hasher.update(field.as_bytes());
        }
        hasher.update(self.host_registry_fingerprint);
        hasher.finalize().into()
    }
}

fn check_binding_field(field: &'static str, value: &str) -> Result<(), CodeCacheBindingError> {
    if value.is_empty() {
        return Err(CodeCacheBindingError::Empty { field });
    }
    if value.len() > MAX_CODE_CACHE_BINDING_FIELD_BYTES {
        return Err(CodeCacheBindingError::TooLong {
            field,
            len: value.len(),
        });
    }
    if value.chars().any(char::is_control) {
        return Err(CodeCacheBindingError::ControlCharacters { field });
    }
    Ok(())
}

/// Request frame sent to `antelope-cranelift-compiler` over stdin.
#[derive(Clone, Debug)]
pub struct CompileRequest {
    pub settings: SharedCompilerSettings,
    pub expected_config_fingerprint: [u8; 32],
    /// The rewritten code hash: SHA-256 of `wasm_bytes`.
    pub code_hash: [u8; 32],
    /// Bound fields the compiler must echo unchanged in its response.
    pub binding: CodeCacheBinding,
    pub wasm_bytes: Vec<u8>,
}

/// Verified compiled response frame emitted by `antelope-cranelift-compiler` over stdout
/// (and persisted in the same verified envelope when an on-disk cache directory is configured).
#[derive(Clone, Debug)]
pub struct VerifiedCwasmEnvelope {
    pub wasmtime_version: String,
    /// Bound fields, echoed by the compiler from its request.
    pub binding: CodeCacheBinding,
    pub config_fingerprint: [u8; 32],
    /// The rewritten code hash the artifact was compiled from.
    pub code_hash: [u8; 32],
    pub cwasm_sha256: [u8; 32],
    pub cwasm_bytes: Vec<u8>,
}

fn write_str16(writer: &mut impl Write, value: &str) -> io::Result<()> {
    let len = u16::try_from(value.len()).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "length-prefixed envelope field longer than 65535 bytes",
        )
    })?;
    writer.write_all(&len.to_le_bytes())?;
    writer.write_all(value.as_bytes())
}

fn write_binding(writer: &mut impl Write, binding: &CodeCacheBinding) -> io::Result<()> {
    write_str16(writer, &binding.profile_id)?;
    write_str16(writer, &binding.module_name)?;
    write_str16(writer, &binding.module_version)?;
    writer.write_all(&binding.host_registry_fingerprint)
}

/// Writes a framed [`CompileRequest`] to `writer`.
pub fn write_compile_request(writer: &mut impl Write, req: &CompileRequest) -> io::Result<()> {
    writer.write_all(&IPC_REQ_MAGIC)?;
    writer.write_all(&IPC_PROTOCOL_VERSION.to_le_bytes())?;
    writer.write_all(&(req.settings.max_wasm_stack_bytes as u64).to_le_bytes())?;
    writer.write_all(&(req.settings.async_stack_size_bytes as u64).to_le_bytes())?;
    writer.write_all(&[u8::from(req.settings.allow_inlining_softfloat)])?;
    writer.write_all(&req.expected_config_fingerprint)?;
    writer.write_all(&req.code_hash)?;
    write_binding(writer, &req.binding)?;
    writer.write_all(&(req.wasm_bytes.len() as u64).to_le_bytes())?;
    writer.write_all(&req.wasm_bytes)?;
    writer.flush()
}

/// Reads a `u16`-length-prefixed UTF-8 field, checking the length against `max` before
/// allocating.
fn read_str16(reader: &mut impl Read, field: &str, max: usize) -> io::Result<String> {
    let len = read_u16_le(reader)? as usize;
    if len == 0 || len > max {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("invalid {field} length {len} (maximum {max})"),
        ));
    }
    let mut bytes = vec![0u8; len];
    reader.read_exact(&mut bytes)?;
    String::from_utf8(bytes).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("{field} is not valid UTF-8"),
        )
    })
}

/// Reads a framed [`CompileRequest`] from `reader`.
pub fn read_compile_request(reader: &mut impl Read) -> io::Result<CompileRequest> {
    let mut magic = [0u8; 4];
    reader.read_exact(&mut magic)?;
    if magic != IPC_REQ_MAGIC {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid OOP compiler request magic",
        ));
    }

    let version = read_u32_le(reader)?;
    if version != IPC_PROTOCOL_VERSION {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("unsupported OOP compiler protocol version {version}"),
        ));
    }

    let max_wasm_stack_bytes = read_u64_le(reader)? as usize;
    let async_stack_size_bytes = read_u64_le(reader)? as usize;
    let mut inline_flag = [0u8; 1];
    reader.read_exact(&mut inline_flag)?;
    let allow_inlining_softfloat = inline_flag[0] != 0;

    let mut expected_config_fingerprint = [0u8; 32];
    reader.read_exact(&mut expected_config_fingerprint)?;

    let mut code_hash = [0u8; 32];
    reader.read_exact(&mut code_hash)?;

    let profile_id = read_str16(reader, "profile_id", MAX_CODE_CACHE_BINDING_FIELD_BYTES)?;
    let module_name = read_str16(reader, "module_name", MAX_CODE_CACHE_BINDING_FIELD_BYTES)?;
    let module_version = read_str16(reader, "module_version", MAX_CODE_CACHE_BINDING_FIELD_BYTES)?;
    let mut host_registry_fingerprint = [0u8; 32];
    reader.read_exact(&mut host_registry_fingerprint)?;
    let binding = CodeCacheBinding::new(
        profile_id,
        module_name,
        module_version,
        Checksum256::from_bytes(host_registry_fingerprint),
    )
    .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;

    let wasm_len = read_u64_le(reader)? as usize;
    if wasm_len == 0 || wasm_len > MAX_CWASM_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("invalid input WASM byte length {wasm_len}"),
        ));
    }
    let mut wasm_bytes = vec![0u8; wasm_len];
    reader.read_exact(&mut wasm_bytes)?;

    Ok(CompileRequest {
        settings: SharedCompilerSettings {
            max_wasm_stack_bytes,
            async_stack_size_bytes,
            allow_inlining_softfloat,
        },
        expected_config_fingerprint,
        code_hash,
        binding,
        wasm_bytes,
    })
}

/// Writes a successful `.cwasm` response envelope to `writer`.
pub fn write_compile_ok_response(
    writer: &mut impl Write,
    envelope: &VerifiedCwasmEnvelope,
) -> io::Result<()> {
    writer.write_all(&IPC_RESP_MAGIC)?;
    writer.write_all(&IPC_PROTOCOL_VERSION.to_le_bytes())?;
    writer.write_all(&[0u8])?; // status = Ok
    write_str16(writer, &envelope.wasmtime_version)?;
    write_binding(writer, &envelope.binding)?;
    writer.write_all(&envelope.config_fingerprint)?;
    writer.write_all(&envelope.code_hash)?;
    writer.write_all(&envelope.cwasm_sha256)?;
    writer.write_all(&(envelope.cwasm_bytes.len() as u64).to_le_bytes())?;
    writer.write_all(&envelope.cwasm_bytes)?;
    writer.flush()
}

/// Writes an error response frame to `writer`.
pub fn write_compile_err_response(writer: &mut impl Write, message: &str) -> io::Result<()> {
    let bytes = message.as_bytes();
    let capped = &bytes[..bytes.len().min(MAX_ERR_BYTES)];
    writer.write_all(&IPC_RESP_MAGIC)?;
    writer.write_all(&IPC_PROTOCOL_VERSION.to_le_bytes())?;
    writer.write_all(&[1u8])?; // status = Err
    writer.write_all(&(capped.len() as u32).to_le_bytes())?;
    writer.write_all(capped)?;
    writer.flush()
}

/// Bounds-checked cursor over a complete response frame or envelope file. Every length is
/// checked against the bytes that remain before anything is allocated.
struct FrameCursor<'a> {
    rest: &'a [u8],
}

impl<'a> FrameCursor<'a> {
    fn take(&mut self, len: usize, what: &str) -> Result<&'a [u8], String> {
        if len > self.rest.len() {
            return Err(format!(
                "truncated envelope: {what} needs {len} bytes, {} remain",
                self.rest.len()
            ));
        }
        let (head, tail) = self.rest.split_at(len);
        self.rest = tail;
        Ok(head)
    }

    fn array32(&mut self, what: &str) -> Result<[u8; 32], String> {
        let mut out = [0u8; 32];
        out.copy_from_slice(self.take(32, what)?);
        Ok(out)
    }

    fn u16(&mut self, what: &str) -> Result<u16, String> {
        let b = self.take(2, what)?;
        Ok(u16::from_le_bytes([b[0], b[1]]))
    }

    fn u32(&mut self, what: &str) -> Result<u32, String> {
        let mut buf = [0u8; 4];
        buf.copy_from_slice(self.take(4, what)?);
        Ok(u32::from_le_bytes(buf))
    }

    fn u64(&mut self, what: &str) -> Result<u64, String> {
        let mut buf = [0u8; 8];
        buf.copy_from_slice(self.take(8, what)?);
        Ok(u64::from_le_bytes(buf))
    }

    /// Reads a `u16`-length-prefixed UTF-8 field of 1..=`max` bytes.
    fn str16(&mut self, what: &str, max: usize) -> Result<String, String> {
        let len = self.u16(what)? as usize;
        if len == 0 || len > max {
            return Err(format!("invalid {what} length {len} (maximum {max})"));
        }
        let bytes = self.take(len, what)?;
        std::str::from_utf8(bytes)
            .map(str::to_owned)
            .map_err(|_| format!("{what} is not valid UTF-8"))
    }
}

/// Parses a complete response frame (or cached envelope file) into `Ok(envelope)` or
/// `Err(reason)`.
///
/// The parse is strict: wrong magic, any format version other than
/// [`IPC_PROTOCOL_VERSION`], an out-of-range length, or a single trailing byte is an error.
/// Lengths are checked against the bytes present before anything is allocated.
pub fn parse_compile_response(frame: &[u8]) -> Result<VerifiedCwasmEnvelope, String> {
    let mut cur = FrameCursor { rest: frame };
    if cur.take(4, "magic")? != IPC_RESP_MAGIC {
        return Err("invalid OOP compiler response magic".to_owned());
    }
    let version = cur.u32("format version")?;
    if version != IPC_PROTOCOL_VERSION {
        return Err(format!(
            "unsupported OOP compiler response version {version} (expected {IPC_PROTOCOL_VERSION})"
        ));
    }
    let status = cur.take(1, "status")?[0];
    match status {
        0 => {
            let wasmtime_version = cur.str16("wasmtime version", MAX_WASMTIME_VERSION_BYTES)?;
            let profile_id = cur.str16("profile_id", MAX_CODE_CACHE_BINDING_FIELD_BYTES)?;
            let module_name = cur.str16("module_name", MAX_CODE_CACHE_BINDING_FIELD_BYTES)?;
            let module_version = cur.str16("module_version", MAX_CODE_CACHE_BINDING_FIELD_BYTES)?;
            let host_registry_fingerprint = cur.array32("host_registry_fingerprint")?;
            let binding = CodeCacheBinding::new(
                profile_id,
                module_name,
                module_version,
                Checksum256::from_bytes(host_registry_fingerprint),
            )
            .map_err(|e| e.to_string())?;
            let config_fingerprint = cur.array32("config fingerprint")?;
            let code_hash = cur.array32("code_hash")?;
            let cwasm_sha256 = cur.array32("cwasm_sha256")?;
            let cwasm_len = usize::try_from(cur.u64("cwasm length")?).unwrap_or(usize::MAX);
            if cwasm_len == 0 || cwasm_len > MAX_CWASM_BYTES {
                return Err(format!("invalid cwasm payload length {cwasm_len}"));
            }
            if cwasm_len != cur.rest.len() {
                return Err(format!(
                    "cwasm payload length {cwasm_len} does not match the {} bytes that remain",
                    cur.rest.len()
                ));
            }
            let cwasm_bytes = cur.take(cwasm_len, "cwasm payload")?.to_vec();
            Ok(VerifiedCwasmEnvelope {
                wasmtime_version,
                binding,
                config_fingerprint,
                code_hash,
                cwasm_sha256,
                cwasm_bytes,
            })
        }
        1 => {
            let err_len = cur.u32("worker error length")? as usize;
            let capped = err_len.min(MAX_ERR_BYTES).min(cur.rest.len());
            let bytes = cur.take(capped, "worker error message")?;
            Err(String::from_utf8_lossy(bytes).into_owned())
        }
        other => Err(format!("unknown OOP compiler response status {other}")),
    }
}

/// Reads a `u16`-length-prefixed UTF-8 field from `reader` into a stack buffer, checking
/// both the fixed maximum `max` and UTF-8 validity before allocating a `String`.
fn read_str16_bounded(
    reader: &mut impl Read,
    remaining: &mut usize,
    field: &str,
    max: usize,
) -> Result<String, String> {
    debug_assert!(max <= MAX_CODE_CACHE_BINDING_FIELD_BYTES);
    if *remaining < 2 {
        return Err(format!(
            "truncated envelope: {field} length needs 2 bytes, {} remain",
            *remaining
        ));
    }
    let len =
        read_u16_le(reader).map_err(|e| format!("failed reading {field} length: {e}"))? as usize;
    *remaining -= 2;
    if len == 0 || len > max {
        return Err(format!("invalid {field} length {len} (maximum {max})"));
    }
    if len > *remaining {
        return Err(format!(
            "truncated envelope: {field} length {len} exceeds remaining file size {}",
            *remaining
        ));
    }
    let mut stack_buf = [0u8; MAX_CODE_CACHE_BINDING_FIELD_BYTES];
    let slice = &mut stack_buf[..len];
    reader
        .read_exact(slice)
        .map_err(|e| format!("failed reading {field}: {e}"))?;
    *remaining -= len;
    let s = std::str::from_utf8(slice).map_err(|_| format!("{field} is not valid UTF-8"))?;
    Ok(s.to_owned())
}

/// Reads and parses a cached `.aclr` envelope file without allocating for invalid or
/// old-version headers.
///
/// The magic, format version, status byte, fixed maximums for every variable-length field
/// (`wasmtime_version`, `profile_id`, `module_name`, `module_version`), and `cwasm_len` are
/// all checked against the file's actual size before any payload allocation occurs.
fn read_envelope_file(path: &Path) -> Result<VerifiedCwasmEnvelope, String> {
    let mut file = fs::File::open(path).map_err(|e| format!("cannot open cached envelope: {e}"))?;
    let size = file
        .metadata()
        .map_err(|e| format!("cannot stat cached envelope: {e}"))?
        .len();
    let size = usize::try_from(size).unwrap_or(usize::MAX);
    if !(ENVELOPE_FIXED_BYTES..=MAX_ENVELOPE_BYTES).contains(&size) {
        return Err(format!("cached envelope size {size} is out of range"));
    }

    // Parse magic (4B) + format version (4B) + status (1B) on the stack before any heap
    // allocation so old-version (e.g. v1) or corrupt files fail immediately with zero allocs.
    let mut prefix = [0u8; 9];
    file.read_exact(&mut prefix)
        .map_err(|e| format!("failed reading envelope prefix: {e}"))?;
    if prefix[0..4] != IPC_RESP_MAGIC {
        return Err("invalid OOP compiler response magic".to_owned());
    }
    let version = u32::from_le_bytes([prefix[4], prefix[5], prefix[6], prefix[7]]);
    if version != IPC_PROTOCOL_VERSION {
        return Err(format!(
            "unsupported OOP compiler response version {version} (expected {IPC_PROTOCOL_VERSION})"
        ));
    }
    if prefix[8] != 0 {
        return Err(format!(
            "cached envelope has non-Ok response status {}",
            prefix[8]
        ));
    }

    let mut remaining = size - prefix.len();
    let wasmtime_version = read_str16_bounded(
        &mut file,
        &mut remaining,
        "wasmtime version",
        MAX_WASMTIME_VERSION_BYTES,
    )?;
    let profile_id = read_str16_bounded(
        &mut file,
        &mut remaining,
        "profile_id",
        MAX_CODE_CACHE_BINDING_FIELD_BYTES,
    )?;
    let module_name = read_str16_bounded(
        &mut file,
        &mut remaining,
        "module_name",
        MAX_CODE_CACHE_BINDING_FIELD_BYTES,
    )?;
    let module_version = read_str16_bounded(
        &mut file,
        &mut remaining,
        "module_version",
        MAX_CODE_CACHE_BINDING_FIELD_BYTES,
    )?;

    // Fixed trailer before cwasm payload: 4 * 32B digests + 8B cwasm_len = 136B.
    const DIGESTS_AND_LEN_BYTES: usize = 4 * 32 + 8;
    if remaining < DIGESTS_AND_LEN_BYTES {
        return Err(format!(
            "truncated envelope: fixed digests need {DIGESTS_AND_LEN_BYTES} bytes, {remaining} remain"
        ));
    }
    let mut fixed = [0u8; DIGESTS_AND_LEN_BYTES];
    file.read_exact(&mut fixed)
        .map_err(|e| format!("failed reading envelope digests: {e}"))?;
    remaining -= DIGESTS_AND_LEN_BYTES;

    let mut host_registry_fingerprint = [0u8; 32];
    host_registry_fingerprint.copy_from_slice(&fixed[0..32]);
    let binding = CodeCacheBinding::new(
        profile_id,
        module_name,
        module_version,
        Checksum256::from_bytes(host_registry_fingerprint),
    )
    .map_err(|e| e.to_string())?;

    let mut config_fingerprint = [0u8; 32];
    config_fingerprint.copy_from_slice(&fixed[32..64]);
    let mut code_hash = [0u8; 32];
    code_hash.copy_from_slice(&fixed[64..96]);
    let mut cwasm_sha256 = [0u8; 32];
    cwasm_sha256.copy_from_slice(&fixed[96..128]);
    let cwasm_len_u64 = u64::from_le_bytes([
        fixed[128], fixed[129], fixed[130], fixed[131], fixed[132], fixed[133], fixed[134],
        fixed[135],
    ]);
    let cwasm_len = usize::try_from(cwasm_len_u64).unwrap_or(usize::MAX);
    if cwasm_len == 0 || cwasm_len > MAX_CWASM_BYTES {
        return Err(format!("invalid cwasm payload length {cwasm_len}"));
    }
    if cwasm_len != remaining {
        return Err(format!(
            "cwasm payload length {cwasm_len} does not match remaining file size {remaining}"
        ));
    }

    let mut cwasm_bytes = vec![0u8; cwasm_len];
    file.read_exact(&mut cwasm_bytes)
        .map_err(|e| format!("failed reading cwasm payload: {e}"))?;

    // Guard against the file having grown concurrently past the statted size.
    let mut trailing = [0u8; 1];
    if file.read(&mut trailing).unwrap_or(0) != 0 {
        return Err("cached envelope has unexpected trailing bytes".to_owned());
    }

    Ok(VerifiedCwasmEnvelope {
        wasmtime_version,
        binding,
        config_fingerprint,
        code_hash,
        cwasm_sha256,
        cwasm_bytes,
    })
}

fn read_u16_le(reader: &mut impl Read) -> io::Result<u16> {
    let mut buf = [0u8; 2];
    reader.read_exact(&mut buf)?;
    Ok(u16::from_le_bytes(buf))
}

fn read_u32_le(reader: &mut impl Read) -> io::Result<u32> {
    let mut buf = [0u8; 4];
    reader.read_exact(&mut buf)?;
    Ok(u32::from_le_bytes(buf))
}

fn read_u64_le(reader: &mut impl Read) -> io::Result<u64> {
    let mut buf = [0u8; 8];
    reader.read_exact(&mut buf)?;
    Ok(u64::from_le_bytes(buf))
}

/// Checks every bound field of `envelope` against what the caller expects: Wasmtime
/// version, [`CodeCacheBinding`] (`profile_id`, module name and version, host registry
/// fingerprint), compiler config fingerprint, and the rewritten code hash.
fn check_bound_fields(
    envelope: &VerifiedCwasmEnvelope,
    binding: &CodeCacheBinding,
    expected_config_fingerprint: [u8; 32],
    expected_code_hash: [u8; 32],
) -> Result<(), String> {
    if envelope.wasmtime_version != WASMTIME_VERSION {
        return Err(format!(
            "cwasm Wasmtime version mismatch: got `{}`, expected `{WASMTIME_VERSION}`",
            envelope.wasmtime_version
        ));
    }
    let got = &envelope.binding;
    if got.profile_id != binding.profile_id {
        return Err(format!(
            "cwasm profile_id mismatch: got `{}`, expected `{}`",
            got.profile_id, binding.profile_id
        ));
    }
    if got.module_name != binding.module_name {
        return Err(format!(
            "cwasm module name mismatch: got `{}`, expected `{}`",
            got.module_name, binding.module_name
        ));
    }
    if got.module_version != binding.module_version {
        return Err(format!(
            "cwasm module version mismatch: got `{}`, expected `{}`",
            got.module_version, binding.module_version
        ));
    }
    if got.host_registry_fingerprint != binding.host_registry_fingerprint {
        return Err(format!(
            "cwasm host_registry_fingerprint mismatch: got {}, expected {}",
            hex::encode(got.host_registry_fingerprint),
            hex::encode(binding.host_registry_fingerprint)
        ));
    }
    if envelope.config_fingerprint != expected_config_fingerprint {
        return Err("cwasm config fingerprint mismatch".to_owned());
    }
    if envelope.code_hash != expected_code_hash {
        return Err("cwasm code_hash (rewritten code hash) mismatch".to_owned());
    }
    Ok(())
}

/// Compares what the compiler echoed in `envelope` with what `req` asked for. Any
/// difference in a bound field is a refusal.
pub fn check_compiler_echo(
    req: &CompileRequest,
    envelope: &VerifiedCwasmEnvelope,
) -> Result<(), String> {
    check_bound_fields(
        envelope,
        &req.binding,
        req.expected_config_fingerprint,
        req.code_hash,
    )
    .map_err(|reason| format!("OOP compiler echo refused: {reason}"))
}

/// Key uniquely identifying a cached `.cwasm` module by `(code_hash, rewritten_wasm_sha256,
/// config_fingerprint, binding)`. Including `rewritten_wasm_sha256` ensures Approach A vs
/// Approach B or different `CallDepthPolicy` rewrites of the same source `code_hash` never
/// collide, and including the [`CodeCacheBinding`] keeps artifacts of one profile module or
/// host registry apart from another's.
///
/// This key sits behind a prepare miss, never on the per-action path, so it carries the full
/// binding rather than an interned ID.
#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub(crate) struct CwasmCacheKey {
    pub code_hash: [u8; 32],
    pub rewritten_sha256: [u8; 32],
    pub config_fingerprint: [u8; 32],
    pub binding: Arc<CodeCacheBinding>,
}

impl CwasmCacheKey {
    pub(crate) fn new(
        code_hash: Checksum256,
        rewritten_wasm: &[u8],
        config_fingerprint: [u8; 32],
        binding: &Arc<CodeCacheBinding>,
    ) -> Self {
        let rewritten_sha256: [u8; 32] = Sha256::digest(rewritten_wasm).into();
        Self {
            code_hash: code_hash.0,
            rewritten_sha256,
            config_fingerprint,
            binding: Arc::clone(binding),
        }
    }

    /// File name hint for this key. Two keys never share a name in practice, but nothing
    /// trusts the name: a file is loaded only once every bound field in its envelope matches.
    pub(crate) fn cache_filename(&self) -> String {
        format!(
            "cwasm-v{}-e{}-{}-{}-{}-{}.aclr",
            WASMTIME_VERSION,
            IPC_PROTOCOL_VERSION,
            hex::encode(&self.config_fingerprint[..8]),
            hex::encode(&self.code_hash[..8]),
            hex::encode(&self.rewritten_sha256[..8]),
            hex::encode(&self.binding.digest()[..8]),
        )
    }
}

/// The cache file name `.aclr` artifacts of this key are written under. Exposed for tests
/// that copy an artifact onto another key's name to prove the name is a hint only.
pub fn cache_file_name(
    code_hash: Checksum256,
    rewritten_wasm: &[u8],
    config_fingerprint: [u8; 32],
    binding: &CodeCacheBinding,
) -> String {
    CwasmCacheKey::new(
        code_hash,
        rewritten_wasm,
        config_fingerprint,
        &Arc::new(binding.clone()),
    )
    .cache_filename()
}

/// Default maximum compiled Cranelift modules retained in [`OopCraneliftCache`] RAM (PRR-076).
pub const DEFAULT_OOP_CACHE_MAX_MODULES: usize = 512;

/// Default maximum cumulative `.cwasm` bytes retained in [`OopCraneliftCache`] RAM (256 MiB, PRR-076).
pub const DEFAULT_OOP_CACHE_MAX_BYTES: usize = 256 * 1024 * 1024;

/// Default maximum failed/timed-out OOP Cranelift keys retained in the negative cache (PRR-038).
pub const DEFAULT_OOP_NEGATIVE_CACHE_MAX_ENTRIES: usize = 1_024;

/// Telemetry snapshot for [`OopCraneliftCache`].
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq)]
pub struct OopCacheStats {
    /// Compiled Cranelift modules currently resident in the bounded in-memory LRU cache.
    pub modules: usize,
    /// Cumulative `.cwasm` byte size of currently resident modules.
    pub bytes: usize,
    /// Cumulative LRU evictions from the positive in-memory cache.
    pub evictions: u64,
    /// Failed/timed-out keys currently resident in the bounded negative cache.
    pub negative_entries: usize,
    /// Cumulative negative-cache hits that bypassed re-spawning the OOP compiler.
    pub negative_hits: u64,
}

struct CachedModuleEntry {
    module: Arc<Module>,
    cwasm_bytes: usize,
    seq: u64,
}

struct NegativeCacheEntry {
    reason: Arc<str>,
    seq: u64,
}

struct OopCacheInner {
    entries: HashMap<CwasmCacheKey, CachedModuleEntry>,
    lru_order: VecDeque<(CwasmCacheKey, u64)>,
    total_bytes: usize,
    max_modules: usize,
    max_bytes: usize,
    evictions: u64,
    negative: HashMap<CwasmCacheKey, NegativeCacheEntry>,
    negative_order: VecDeque<(CwasmCacheKey, u64)>,
    max_negative_entries: usize,
    negative_hits: u64,
    next_seq: u64,
}

impl OopCacheInner {
    fn new(max_modules: usize, max_bytes: usize, max_negative_entries: usize) -> Self {
        Self {
            entries: HashMap::new(),
            lru_order: VecDeque::new(),
            total_bytes: 0,
            max_modules,
            max_bytes,
            evictions: 0,
            negative: HashMap::new(),
            negative_order: VecDeque::new(),
            max_negative_entries,
            negative_hits: 0,
            next_seq: 1,
        }
    }

    fn alloc_seq(&mut self) -> u64 {
        let s = self.next_seq;
        self.next_seq = self.next_seq.wrapping_add(1).max(1);
        s
    }

    fn evict_positive_to_budget(&mut self) {
        while self.entries.len() > self.max_modules
            || (!self.entries.is_empty() && self.total_bytes > self.max_bytes)
        {
            let Some((key, seq)) = self.lru_order.pop_front() else {
                break;
            };
            let is_live = self.entries.get(&key).is_some_and(|e| e.seq == seq);
            if is_live && let Some(removed) = self.entries.remove(&key) {
                self.total_bytes = self.total_bytes.saturating_sub(removed.cwasm_bytes);
                self.evictions = self.evictions.saturating_add(1);
            }
        }
        if self.lru_order.len() > self.entries.len().saturating_mul(4).max(64) {
            self.lru_order
                .retain(|(k, seq)| self.entries.get(k).is_some_and(|e| e.seq == *seq));
        }
    }

    fn evict_negative_to_budget(&mut self) {
        while self.negative.len() > self.max_negative_entries {
            let Some((key, seq)) = self.negative_order.pop_front() else {
                break;
            };
            let is_live = self.negative.get(&key).is_some_and(|e| e.seq == seq);
            if is_live {
                self.negative.remove(&key);
            }
        }
        if self.negative_order.len() > self.negative.len().saturating_mul(4).max(64) {
            self.negative_order
                .retain(|(k, seq)| self.negative.get(k).is_some_and(|e| e.seq == *seq));
        }
    }
}

/// Thread-safe bounded LRU in-memory + negative cache for OOP Cranelift `.cwasm` modules
/// (PRR-038, PRR-076).
pub(crate) struct OopCraneliftCache {
    inner: Mutex<OopCacheInner>,
    /// Compiles running on their own thread because a caller with a wait limit started
    /// them. See [`compile_out_of_process_until`].
    background: Mutex<HashMap<CwasmCacheKey, Arc<BackgroundCompile>>>,
}

/// Most compiles that may run in the background at one time. Each is a compiler process.
///
/// A caller that gives up at its limit pays only for the time it waited, so the rest of
/// the compile is work nobody is billed for. This cap and the compile's own timeout are
/// what bound it. While every slot is taken, a caller with a limit gets no compile started
/// for its module and is told so at once: waiting for room would hold its thread for work
/// that is not its own.
const MAX_BACKGROUND_COMPILES: usize = 2;

/// A compile that goes on whether or not its callers are still waiting for it.
struct BackgroundCompile {
    result: Mutex<Option<Result<Arc<Module>, String>>>,
    finished: Condvar,
}

impl BackgroundCompile {
    /// Waits for the compile to finish, until `wait_until` at the latest.
    fn wait(&self, wait_until: Option<Instant>) -> Result<Arc<Module>, OopCompileError> {
        let mut result = self.result.lock().unwrap_or_else(PoisonError::into_inner);
        loop {
            if let Some(result) = result.as_ref() {
                return result.clone().map_err(OopCompileError::Failed);
            }
            result = match wait_until {
                None => self
                    .finished
                    .wait(result)
                    .unwrap_or_else(PoisonError::into_inner),
                Some(wait_until) => {
                    let left = wait_until.saturating_duration_since(Instant::now());
                    if left.is_zero() {
                        return Err(OopCompileError::WaitLimit);
                    }
                    self.finished
                        .wait_timeout(result, left)
                        .unwrap_or_else(PoisonError::into_inner)
                        .0
                }
            };
        }
    }
}

/// Why [`compile_out_of_process_until`] returned no module.
#[derive(Debug)]
pub(crate) enum OopCompileError {
    /// The compile failed or ran into its own timeout, and its key is in the negative cache.
    Failed(String),
    /// The caller's wait limit passed first. Nothing is recorded against the module. A
    /// compile of it that was running goes on in the background; a caller whose limit had
    /// already passed started none.
    WaitLimit,
    /// No compile of the module is running and none could be started: as many as may run
    /// in the background at one time were running, or there was no thread to run it on.
    /// Nothing is recorded against the module.
    Busy,
}

/// What [`OopCraneliftCache::join_or_start_background_compile`] found or did.
enum BackgroundSlot {
    /// A compile of the module is running.
    Running(Arc<BackgroundCompile>),
    /// None was running, and the caller now owns this one and must run it.
    Started(Arc<BackgroundCompile>),
    /// None of the module is running, and the caller's limit has passed: it may not start
    /// work it cannot wait for.
    Expired,
    /// None of the module is running, and there is no room for one.
    Full,
}

/// Publishes the result of a background compile when dropped, so that its waiters are
/// released even if the compile thread panics.
struct BackgroundCompileGuard {
    cache: Arc<OopCraneliftCache>,
    key: CwasmCacheKey,
    compile: Arc<BackgroundCompile>,
}

impl BackgroundCompileGuard {
    fn publish(&self, result: Result<Arc<Module>, String>) {
        *self
            .compile
            .result
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some(result);
    }
}

impl Drop for BackgroundCompileGuard {
    fn drop(&mut self) {
        self.compile
            .result
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get_or_insert_with(|| Err("OOP Cranelift compile did not finish".to_owned()));
        self.compile.finished.notify_all();
        self.cache
            .background
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&self.key);
    }
}

impl Default for OopCraneliftCache {
    fn default() -> Self {
        Self::new(
            DEFAULT_OOP_CACHE_MAX_MODULES,
            DEFAULT_OOP_CACHE_MAX_BYTES,
            DEFAULT_OOP_NEGATIVE_CACHE_MAX_ENTRIES,
        )
    }
}

impl OopCraneliftCache {
    pub(crate) fn new(max_modules: usize, max_bytes: usize, max_negative_entries: usize) -> Self {
        Self {
            inner: Mutex::new(OopCacheInner::new(
                max_modules,
                max_bytes,
                max_negative_entries,
            )),
            background: Mutex::new(HashMap::new()),
        }
    }

    /// Finds the background compile of `key`.
    fn running_background_compile(&self, key: &CwasmCacheKey) -> Option<Arc<BackgroundCompile>> {
        self.background
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(key)
            .cloned()
    }

    /// Finds the background compile of `key`, or registers one. It registers none once
    /// `wait_until` has passed, nor while [`MAX_BACKGROUND_COMPILES`] are running, and it
    /// never waits for room.
    fn join_or_start_background_compile(
        &self,
        key: CwasmCacheKey,
        wait_until: Instant,
    ) -> BackgroundSlot {
        let mut running = self
            .background
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if let Some(compile) = running.get(&key) {
            return BackgroundSlot::Running(Arc::clone(compile));
        }
        if Instant::now() >= wait_until {
            return BackgroundSlot::Expired;
        }
        if running.len() >= MAX_BACKGROUND_COMPILES {
            return BackgroundSlot::Full;
        }
        let compile = Arc::new(BackgroundCompile {
            result: Mutex::new(None),
            finished: Condvar::new(),
        });
        running.insert(key, Arc::clone(&compile));
        BackgroundSlot::Started(compile)
    }

    /// Takes every background slot, as compiles of other modules would. Dropping what it
    /// returns releases them.
    #[cfg(test)]
    pub(crate) fn occupy_background_slots(self: &Arc<Self>) -> impl Sized + use<> {
        (0..MAX_BACKGROUND_COMPILES)
            .map(|i| {
                let tag = 0xF0 + u8::try_from(i).expect("few slots");
                let key = CwasmCacheKey::new(
                    Checksum256::from_bytes([tag; 32]),
                    &[tag],
                    [tag; 32],
                    &Arc::new(CodeCacheBinding::spring_builtin()),
                );
                let far = Instant::now() + Duration::from_secs(60);
                let BackgroundSlot::Started(compile) =
                    self.join_or_start_background_compile(key.clone(), far)
                else {
                    panic!("a background slot was already taken");
                };
                BackgroundCompileGuard {
                    cache: Arc::clone(self),
                    key,
                    compile,
                }
            })
            .collect::<Vec<_>>()
    }

    #[cfg(test)]
    pub(crate) fn background_compiles(&self) -> usize {
        self.background
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .len()
    }

    pub(crate) fn reconfigure_limits(
        &self,
        max_modules: usize,
        max_bytes: usize,
        max_negative_entries: usize,
    ) {
        if let Ok(mut guard) = self.inner.lock() {
            guard.max_modules = max_modules;
            guard.max_bytes = max_bytes;
            guard.max_negative_entries = max_negative_entries;
            guard.evict_positive_to_budget();
            guard.evict_negative_to_budget();
        }
    }

    pub(crate) fn get_in_memory(&self, key: &CwasmCacheKey) -> Option<Arc<Module>> {
        let mut guard = self.inner.lock().ok()?;
        let inner = &mut *guard;
        let seq = inner.alloc_seq();
        let module = {
            let entry = inner.entries.get_mut(key)?;
            entry.seq = seq;
            Arc::clone(&entry.module)
        };
        inner.lru_order.push_back((key.clone(), seq));
        if inner.lru_order.len() > inner.entries.len().saturating_mul(4).max(64) {
            let entries = &inner.entries;
            inner
                .lru_order
                .retain(|(k, s)| entries.get(k).is_some_and(|e| e.seq == *s));
        }
        Some(module)
    }

    pub(crate) fn insert_in_memory(
        &self,
        key: CwasmCacheKey,
        module: Arc<Module>,
        cwasm_bytes: usize,
    ) {
        if let Ok(mut guard) = self.inner.lock() {
            guard.negative.remove(&key);
            if guard.max_modules == 0 || cwasm_bytes > guard.max_bytes {
                return;
            }
            let seq = guard.alloc_seq();
            if let Some(prev) = guard.entries.insert(
                key.clone(),
                CachedModuleEntry {
                    module,
                    cwasm_bytes,
                    seq,
                },
            ) {
                guard.total_bytes = guard.total_bytes.saturating_sub(prev.cwasm_bytes);
            }
            guard.total_bytes = guard.total_bytes.saturating_add(cwasm_bytes);
            guard.lru_order.push_back((key, seq));
            guard.evict_positive_to_budget();
        }
    }

    pub(crate) fn get_negative(&self, key: &CwasmCacheKey) -> Option<Arc<str>> {
        let mut guard = self.inner.lock().ok()?;
        let inner = &mut *guard;
        let seq = inner.alloc_seq();
        let reason = {
            let entry = inner.negative.get_mut(key)?;
            entry.seq = seq;
            Arc::clone(&entry.reason)
        };
        inner.negative_hits = inner.negative_hits.saturating_add(1);
        inner.negative_order.push_back((key.clone(), seq));
        if inner.negative_order.len() > inner.negative.len().saturating_mul(4).max(64) {
            let neg = &inner.negative;
            inner
                .negative_order
                .retain(|(k, s)| neg.get(k).is_some_and(|e| e.seq == *s));
        }
        Some(reason)
    }

    pub(crate) fn insert_negative(&self, key: CwasmCacheKey, reason: Arc<str>) {
        if let Ok(mut guard) = self.inner.lock() {
            if guard.max_negative_entries == 0 {
                return;
            }
            let seq = guard.alloc_seq();
            guard
                .negative
                .insert(key.clone(), NegativeCacheEntry { reason, seq });
            guard.negative_order.push_back((key, seq));
            guard.evict_negative_to_budget();
        }
    }

    pub(crate) fn stats(&self) -> OopCacheStats {
        match self.inner.lock() {
            Ok(guard) => OopCacheStats {
                modules: guard.entries.len(),
                bytes: guard.total_bytes,
                evictions: guard.evictions,
                negative_entries: guard.negative.len(),
                negative_hits: guard.negative_hits,
            },
            Err(_) => OopCacheStats::default(),
        }
    }
}

/// Discovers the `antelope-cranelift-compiler` worker binary using explicit config override,
/// environment variable, or paths adjacent to `std::env::current_exe()`.
pub(crate) fn resolve_compiler_binary(explicit: Option<&Path>) -> Result<PathBuf, String> {
    if let Some(path) = explicit {
        if path.is_file() {
            return Ok(path.to_path_buf());
        }
        return Err(format!(
            "configured antelope-cranelift-compiler path does not exist: {}",
            path.display()
        ));
    }

    if let Ok(env_path) = std::env::var(CRANELIFT_COMPILER_BIN_ENV)
        && !env_path.is_empty()
    {
        let p = PathBuf::from(&env_path);
        if p.is_file() {
            return Ok(p);
        }
        return Err(format!(
            "{CRANELIFT_COMPILER_BIN_ENV} points to missing file: {}",
            p.display()
        ));
    }

    let bin_name = format!(
        "antelope-cranelift-compiler{}",
        std::env::consts::EXE_SUFFIX
    );
    if let Ok(exe) = std::env::current_exe() {
        // Cargo places binaries in `target/{debug,release}/`, while integration/unit tests
        // and examples may live in `deps/`, `examples/`, or `build/<crate>/<hash>/out/`.
        for ancestor in exe.ancestors().skip(1).take(6) {
            let candidate = ancestor.join(&bin_name);
            if candidate.is_file() {
                return Ok(candidate);
            }
        }
    }

    Err(format!(
        "could not locate `{bin_name}` worker binary (build it with `cargo build -p antelope-wasm-wasmtime --bin antelope-cranelift-compiler` or set {CRANELIFT_COMPILER_BIN_ENV})"
    ))
}

/// Monotonic suffix for atomic `.aclr` cache temp files so concurrent writers in the same
/// process never collide on a shared temp filename.
static CACHE_TMP_SEQ: AtomicU64 = AtomicU64::new(0);

/// Looks up a previously compiled and cryptographically verified Cranelift [`Module`] from
/// the in-memory cache or optional on-disk `.aclr` cache directory without spawning
/// `antelope-cranelift-compiler`.
///
/// Cache keys bind `(code_hash, rewritten_sha256, wasmtime_version, config_fingerprint,
/// binding)`. The file name is only a hint: a file is loaded only once every bound field in
/// its envelope matches the caller's. A missing, old-format, corrupt, tampered, or
/// differently bound `.aclr` file fails the envelope parse or the checks inside
/// [`deserialize_verified_cwasm`] and is treated as a cache miss (`None`), which callers
/// answer with a recompile. Nothing about such a file is held against the module.
pub(crate) fn lookup_cached_cwasm(
    cranelift_engine: &Engine,
    cache: &OopCraneliftCache,
    expected_config_fingerprint: [u8; 32],
    code_hash: Checksum256,
    rewritten_wasm: &[u8],
    binding: &Arc<CodeCacheBinding>,
    cache_dir: Option<&Path>,
) -> Option<Arc<Module>> {
    let key = CwasmCacheKey::new(
        code_hash,
        rewritten_wasm,
        expected_config_fingerprint,
        binding,
    );
    if let Some(cached) = cache.get_in_memory(&key) {
        return Some(cached);
    }

    let dir = cache_dir?;
    let path = dir.join(key.cache_filename());
    let env = match read_envelope_file(&path) {
        Ok(env) => env,
        Err(_) => {
            // Remove a corrupt, truncated, or old-version file so repeated lookups do not
            // re-parse it if a recompile is skipped or fails (best-effort; ignore I/O errors
            // on missing or read-only files).
            if path.is_file() {
                let _ = fs::remove_file(&path);
            }
            return None;
        }
    };
    let module = match deserialize_verified_cwasm(
        cranelift_engine,
        &env,
        &key.binding,
        expected_config_fingerprint,
        key.rewritten_sha256,
    ) {
        Ok(module) => module,
        Err(_) => {
            let _ = fs::remove_file(&path);
            return None;
        }
    };

    let cwasm_bytes = env.cwasm_bytes.len();
    let arc = Arc::new(module);
    cache.insert_in_memory(key, Arc::clone(&arc), cwasm_bytes);
    Some(arc)
}

/// Compiles `wasm_bytes` out-of-process using `antelope-cranelift-compiler`, enforcing a hard
/// `compile_timeout_ms` wall-clock timeout and verifying every field of the returned `.cwasm`
/// envelope before deserializing into `cranelift_engine`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn compile_out_of_process(
    cranelift_engine: &Engine,
    cache: &OopCraneliftCache,
    settings: SharedCompilerSettings,
    expected_config_fingerprint: [u8; 32],
    code_hash: Checksum256,
    rewritten_wasm: &[u8],
    binding: &Arc<CodeCacheBinding>,
    compile_timeout_ms: u64,
    compiler_bin: Option<&Path>,
    cache_dir: Option<&Path>,
) -> Result<Arc<Module>, String> {
    compile_out_of_process_cancellable(
        cranelift_engine,
        cache,
        settings,
        expected_config_fingerprint,
        code_hash,
        rewritten_wasm,
        binding,
        compile_timeout_ms,
        compiler_bin,
        cache_dir,
        None,
    )
}

/// [`compile_out_of_process`] for a caller that cannot wait past `wait_until`, such as a
/// transaction with a hard deadline on the thread that also applies blocks.
///
/// The compile then runs on its own thread, with its usual timeout, and the caller waits
/// for it only until `wait_until`. If that passes first the caller gets
/// [`OopCompileError::WaitLimit`] and the compile goes on: its result lands in the cache,
/// where the next call finds it, and a call made while it is still running waits for it
/// instead of starting another. Stopping the compile instead would throw its work away, and
/// a module that takes longer to compile than such callers can wait would never get
/// compiled by them.
///
/// At most [`MAX_BACKGROUND_COMPILES`] run at one time. A caller with a wait limit that
/// finds them all busy with other modules gets [`OopCompileError::Busy`] at once, and so
/// does one for whose compile no thread could be started. A caller whose limit has already
/// passed starts no compile and gets [`OopCompileError::WaitLimit`].
///
/// A caller with no wait limit compiles on its own thread as before, unless a compile of
/// the same module is already running, which it then waits for.
#[allow(clippy::too_many_arguments)]
pub(crate) fn compile_out_of_process_until(
    cranelift_engine: &Engine,
    cache: &Arc<OopCraneliftCache>,
    settings: SharedCompilerSettings,
    expected_config_fingerprint: [u8; 32],
    code_hash: Checksum256,
    rewritten_wasm: &[u8],
    binding: &Arc<CodeCacheBinding>,
    compile_timeout_ms: u64,
    compiler_bin: Option<&Path>,
    cache_dir: Option<&Path>,
    wait_until: Option<Instant>,
) -> Result<Arc<Module>, OopCompileError> {
    let compile_here = || {
        compile_out_of_process(
            cranelift_engine,
            cache,
            settings,
            expected_config_fingerprint,
            code_hash,
            rewritten_wasm,
            binding,
            compile_timeout_ms,
            compiler_bin,
            cache_dir,
        )
        .map_err(OopCompileError::Failed)
    };
    let key = CwasmCacheKey::new(
        code_hash,
        rewritten_wasm,
        expected_config_fingerprint,
        binding,
    );
    let Some(limit) = wait_until else {
        return match cache.running_background_compile(&key) {
            Some(compile) => compile.wait(None),
            None => compile_here(),
        };
    };
    let compile = match cache.running_background_compile(&key) {
        Some(compile) => compile,
        None => {
            // Looked up only once no compile of the module is running: one that just ended
            // has left its result in one of the two caches.
            if let Some(module) = lookup_cached_cwasm(
                cranelift_engine,
                cache,
                expected_config_fingerprint,
                code_hash,
                rewritten_wasm,
                binding,
                cache_dir,
            ) {
                return Ok(module);
            }
            if let Some(failed) = cache.get_negative(&key) {
                return Err(OopCompileError::Failed(failed.to_string()));
            }
            match cache.join_or_start_background_compile(key.clone(), limit) {
                BackgroundSlot::Running(compile) => compile,
                BackgroundSlot::Expired => return Err(OopCompileError::WaitLimit),
                BackgroundSlot::Full => return Err(OopCompileError::Busy),
                BackgroundSlot::Started(compile) => {
                    let guard = BackgroundCompileGuard {
                        cache: Arc::clone(cache),
                        key,
                        compile: Arc::clone(&compile),
                    };
                    let engine = cranelift_engine.clone();
                    let wasm = rewritten_wasm.to_vec();
                    let compiler_bin = compiler_bin.map(Path::to_path_buf);
                    let cache_dir = cache_dir.map(Path::to_path_buf);
                    let binding = Arc::clone(binding);
                    let spawned = thread::Builder::new()
                        .name("antelope-oop-compile".to_owned())
                        .spawn(move || {
                            guard.publish(compile_out_of_process(
                                &engine,
                                &guard.cache,
                                settings,
                                expected_config_fingerprint,
                                code_hash,
                                &wasm,
                                &binding,
                                compile_timeout_ms,
                                compiler_bin.as_deref(),
                                cache_dir.as_deref(),
                            ));
                        });
                    if spawned.is_err() {
                        // No thread to run it on. The closure, and the guard in it, were
                        // dropped, which released the slot. Compiling here instead would
                        // hold this caller past its limit.
                        return Err(OopCompileError::Busy);
                    }
                    compile
                }
            }
        }
    };
    compile.wait(wait_until)
}

/// The compiler process of one compile. Dropping a [`Child`] neither stops nor reaps its
/// process, so every way out of the compile that has not seen the process exit, an early
/// return or a panic included, ends it here.
struct CompilerChild(Child);

impl CompilerChild {
    fn kill_and_reap(&mut self) {
        // Both are no-ops for a process that was already waited for.
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

impl Drop for CompilerChild {
    fn drop(&mut self) {
        self.kill_and_reap();
    }
}

/// Starts a thread that feeds or drains one pipe of the compiler process. A thread that
/// cannot be started is an error of this compile, not a panic, and is not held against
/// the module.
fn spawn_compiler_helper<T: Send + 'static>(
    work: impl FnOnce() -> T + Send + 'static,
) -> Result<thread::JoinHandle<T>, String> {
    thread::Builder::new()
        .name("antelope-oop-pipe".to_owned())
        .spawn(work)
        .map_err(|e| format!("failed to start an OOP compiler pipe thread: {e}"))
}

/// Cancellable variant of [`compile_out_of_process`] used by background tiering workers so
/// engine shutdown (`Drop`) can promptly terminate and reap an in-flight child compiler process.
#[allow(clippy::too_many_arguments)]
pub(crate) fn compile_out_of_process_cancellable(
    cranelift_engine: &Engine,
    cache: &OopCraneliftCache,
    settings: SharedCompilerSettings,
    expected_config_fingerprint: [u8; 32],
    code_hash: Checksum256,
    rewritten_wasm: &[u8],
    binding: &Arc<CodeCacheBinding>,
    compile_timeout_ms: u64,
    compiler_bin: Option<&Path>,
    cache_dir: Option<&Path>,
    cancel: Option<&AtomicBool>,
) -> Result<Arc<Module>, String> {
    if cancel.is_some_and(|c| c.load(Ordering::Acquire)) {
        return Err("OOP Cranelift compile cancelled on shutdown".to_owned());
    }

    if let Some(cached) = lookup_cached_cwasm(
        cranelift_engine,
        cache,
        expected_config_fingerprint,
        code_hash,
        rewritten_wasm,
        binding,
        cache_dir,
    ) {
        return Ok(cached);
    }

    let key = CwasmCacheKey::new(
        code_hash,
        rewritten_wasm,
        expected_config_fingerprint,
        binding,
    );
    // PRR-038: Short-circuit previously failed or timed-out compile bombs immediately without
    // spawning a child compiler process or stalling the consensus thread.
    if let Some(neg_reason) = cache.get_negative(&key) {
        return Err(neg_reason.to_string());
    }

    let bin_path = resolve_compiler_binary(compiler_bin)?;

    let mut child = match Command::new(&bin_path)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
    {
        Ok(c) => CompilerChild(c),
        Err(e) => {
            let reason = format!("failed to spawn OOP compiler `{}`: {e}", bin_path.display());
            cache.insert_negative(key, Arc::from(reason.as_str()));
            return Err(reason);
        }
    };

    let req = CompileRequest {
        settings,
        expected_config_fingerprint,
        // The envelope's code_hash is the rewritten code hash, so every distinct rewritten
        // bytecode artifact is cryptographically tied to its exact `.cwasm`.
        code_hash: key.rewritten_sha256,
        binding: CodeCacheBinding::clone(&key.binding),
        wasm_bytes: rewritten_wasm.to_vec(),
    };
    // What the compiler must echo back, kept here because `req` moves to the writer thread.
    let asked = CompileRequest {
        settings,
        expected_config_fingerprint,
        code_hash: key.rewritten_sha256,
        binding: CodeCacheBinding::clone(&key.binding),
        wasm_bytes: Vec::new(),
    };

    // Write request on a helper thread so large WASM modules cannot deadlock on OS pipe buffers.
    let mut stdin = child
        .0
        .stdin
        .take()
        .ok_or_else(|| "OOP compiler stdin pipe unavailable".to_owned())?;
    let writer_handle = spawn_compiler_helper(move || -> io::Result<()> {
        let res = write_compile_request(&mut stdin, &req);
        drop(stdin);
        res
    })?;

    // Read stdout and stderr concurrently so pipes never fill and stall the child.
    let mut stdout = child
        .0
        .stdout
        .take()
        .ok_or_else(|| "OOP compiler stdout pipe unavailable".to_owned())?;
    let stdout_handle = spawn_compiler_helper(move || -> io::Result<Vec<u8>> {
        // A well-formed response is never longer than the largest envelope. Reading one byte
        // past it is enough to refuse the response without buffering an unbounded stream.
        let mut buf = Vec::new();
        (&mut stdout)
            .take(MAX_ENVELOPE_BYTES as u64 + 1)
            .read_to_end(&mut buf)?;
        Ok(buf)
    })?;

    let mut stderr = child
        .0
        .stderr
        .take()
        .ok_or_else(|| "OOP compiler stderr pipe unavailable".to_owned())?;
    let stderr_handle = spawn_compiler_helper(move || -> io::Result<Vec<u8>> {
        let mut buf = Vec::new();
        stderr.read_to_end(&mut buf)?;
        Ok(buf)
    })?;

    let deadline = Instant::now() + Duration::from_millis(compile_timeout_ms);
    let exit_status = loop {
        match child.0.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) => {
                if cancel.is_some_and(|c| c.load(Ordering::Acquire)) {
                    child.kill_and_reap();
                    let _ = writer_handle.join();
                    let _ = stdout_handle.join();
                    let _ = stderr_handle.join();
                    return Err("OOP Cranelift compile cancelled on shutdown".to_owned());
                }
                if Instant::now() >= deadline {
                    child.kill_and_reap();
                    let _ = writer_handle.join();
                    let _ = stdout_handle.join();
                    let _ = stderr_handle.join();
                    let reason =
                        format!("OOP Cranelift compile timeout exceeded ({compile_timeout_ms} ms)");
                    cache.insert_negative(key, Arc::from(reason.as_str()));
                    return Err(reason);
                }
                thread::sleep(Duration::from_millis(2));
            }
            Err(e) => {
                child.kill_and_reap();
                let _ = writer_handle.join();
                let _ = stdout_handle.join();
                let _ = stderr_handle.join();
                let reason = format!("failed polling OOP compiler process: {e}");
                cache.insert_negative(key, Arc::from(reason.as_str()));
                return Err(reason);
            }
        }
    };

    let write_res = writer_handle
        .join()
        .map_err(|_| "OOP compiler stdin writer thread panicked".to_owned())?;
    let stdout_bytes = stdout_handle
        .join()
        .map_err(|_| "OOP compiler stdout reader thread panicked".to_owned())?
        .map_err(|e| format!("failed reading OOP compiler stdout: {e}"))?;
    let stderr_bytes = stderr_handle
        .join()
        .map_err(|_| "OOP compiler stderr reader thread panicked".to_owned())?
        .unwrap_or_default();

    if !exit_status.success() {
        let err_tail = String::from_utf8_lossy(&stderr_bytes);
        let reason = if !stdout_bytes.is_empty()
            && let Err(msg) = parse_compile_response(&stdout_bytes)
        {
            format!("OOP compiler exited with {exit_status}: {msg}")
        } else {
            format!(
                "OOP compiler exited with {exit_status}: {}",
                err_tail.trim()
            )
        };
        cache.insert_negative(key, Arc::from(reason.as_str()));
        return Err(reason);
    }

    if let Err(e) = write_res {
        let reason = format!("failed writing request to OOP compiler: {e}");
        cache.insert_negative(key, Arc::from(reason.as_str()));
        return Err(reason);
    }

    let envelope = match parse_compile_response(&stdout_bytes) {
        Ok(env) => env,
        Err(reason) => {
            cache.insert_negative(key, Arc::from(reason.as_str()));
            return Err(reason);
        }
    };
    if let Err(reason) = check_compiler_echo(&asked, &envelope) {
        cache.insert_negative(key, Arc::from(reason.as_str()));
        return Err(reason);
    }
    let module = match deserialize_verified_cwasm(
        cranelift_engine,
        &envelope,
        &key.binding,
        expected_config_fingerprint,
        key.rewritten_sha256,
    ) {
        Ok(m) => m,
        Err(reason) => {
            cache.insert_negative(key, Arc::from(reason.as_str()));
            return Err(reason);
        }
    };

    // Persist verified envelope atomically to cache_dir if configured.
    if let Some(dir) = cache_dir
        && fs::create_dir_all(dir).is_ok()
    {
        let final_path = dir.join(key.cache_filename());
        let seq = CACHE_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let tmp_path = dir.join(format!(
            "{}.tmp-{}-{seq}",
            key.cache_filename(),
            std::process::id()
        ));
        if let Ok(mut f) = fs::File::create(&tmp_path)
            && write_compile_ok_response(&mut f, &envelope).is_ok()
            && f.sync_all().is_ok()
        {
            drop(f);
            if fs::rename(&tmp_path, &final_path).is_err() {
                let _ = fs::remove_file(&tmp_path);
            }
        } else {
            let _ = fs::remove_file(&tmp_path);
        }
    }

    let cwasm_bytes = envelope.cwasm_bytes.len();
    let arc = Arc::new(module);
    cache.insert_in_memory(key, Arc::clone(&arc), cwasm_bytes);
    Ok(arc)
}

/// Verifies every cryptographic, compatibility, and binding header on `envelope` and then
/// deserializes the precompiled `.cwasm` bytes into `cranelift_engine`.
///
/// `expected_code_hash` is the rewritten code hash. Every check here runs before
/// `Module::deserialize`; callers turn any mismatch into a cache miss and a recompile (or,
/// for a fresh compile, a Winch fallback), never a load.
///
/// This function is the **ONLY** `.cwasm` deserialization boundary in the workspace.
#[allow(unsafe_code)]
pub(crate) fn deserialize_verified_cwasm(
    cranelift_engine: &Engine,
    envelope: &VerifiedCwasmEnvelope,
    binding: &CodeCacheBinding,
    expected_config_fingerprint: [u8; 32],
    expected_code_hash: [u8; 32],
) -> Result<Module, String> {
    check_bound_fields(
        envelope,
        binding,
        expected_config_fingerprint,
        expected_code_hash,
    )?;
    let actual_sha256: [u8; 32] = Sha256::digest(&envelope.cwasm_bytes).into();
    if actual_sha256 != envelope.cwasm_sha256 {
        return Err("cwasm SHA-256 integrity verification failed".to_owned());
    }
    if Engine::detect_precompiled(&envelope.cwasm_bytes) != Some(Precompiled::Module) {
        return Err("cwasm payload failed Engine::detect_precompiled(Module) check".to_owned());
    }

    // SAFETY:
    // 1. `envelope.cwasm_bytes` was produced by our own workspace `antelope-cranelift-compiler`
    //    binary linked against the identical `wasmtime` version (`WASMTIME_VERSION`), verified
    //    above against `expected_config_fingerprint` (which hashes `WASMTIME_VERSION`, host
    //    arch/OS, stack/inlining settings, and `cranelift_engine.precompile_compatibility_hash()`),
    //    and against the caller's `CodeCacheBinding` (profile_id, module name and version,
    //    host registry fingerprint).
    // 2. Payload integrity was cryptographically verified via `Sha256::digest == cwasm_sha256`,
    //    the rewritten code hash matched `expected_code_hash`, and `Engine::detect_precompiled`
    //    confirmed the bytes are a valid Wasmtime precompiled module header.
    // 3. No untrusted external bytes are ever passed to `Module::deserialize`.
    unsafe { Module::deserialize(cranelift_engine, &envelope.cwasm_bytes) }
        .map_err(|err| format!("Wasmtime Module::deserialize failed: {err}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn minimal_module(engine: &Engine) -> Arc<Module> {
        let wasm = [0x00, b'a', b's', b'm', 0x01, 0x00, 0x00, 0x00];
        Arc::new(Module::new(engine, wasm).expect("compile empty wasm"))
    }

    fn key_for(tag: u8) -> CwasmCacheKey {
        CwasmCacheKey::new(
            Checksum256::from_bytes([tag; 32]),
            &[tag],
            [tag; 32],
            &Arc::new(CodeCacheBinding::spring_builtin()),
        )
    }

    fn started(slot: BackgroundSlot) -> Arc<BackgroundCompile> {
        match slot {
            BackgroundSlot::Started(compile) => compile,
            BackgroundSlot::Running(_) => panic!("a compile was already running"),
            BackgroundSlot::Expired => panic!("the limit had passed"),
            BackgroundSlot::Full => panic!("no room for a compile"),
        }
    }

    fn guard_for(
        cache: &Arc<OopCraneliftCache>,
        key: CwasmCacheKey,
        compile: &Arc<BackgroundCompile>,
    ) -> BackgroundCompileGuard {
        BackgroundCompileGuard {
            cache: Arc::clone(cache),
            key,
            compile: Arc::clone(compile),
        }
    }

    #[test]
    fn background_compile_is_joined_not_restarted_and_outlives_a_waiter_that_gave_up() {
        let cache = Arc::new(OopCraneliftCache::default());
        let engine = Engine::default();
        let soon = || Instant::now() + Duration::from_secs(5);
        let compile = started(cache.join_or_start_background_compile(key_for(1), soon()));

        // A second caller for the same module gets the running compile.
        match cache.join_or_start_background_compile(key_for(1), soon()) {
            BackgroundSlot::Running(joined) => assert!(Arc::ptr_eq(&joined, &compile)),
            _ => panic!("the running compile must be joined"),
        }
        assert_eq!(cache.background_compiles(), 1);

        // A waiter whose limit passes gets the wait limit, and the compile is still there.
        let t0 = Instant::now();
        let gave_up = compile.wait(Some(Instant::now() + Duration::from_millis(20)));
        assert!(matches!(gave_up, Err(OopCompileError::WaitLimit)));
        assert!(t0.elapsed() < Duration::from_secs(2));
        assert!(cache.running_background_compile(&key_for(1)).is_some());
        assert!(cache.get_negative(&key_for(1)).is_none());

        // Its result reaches a waiter with no limit, and the slot is released.
        let guard = guard_for(&cache, key_for(1), &compile);
        let waiter = {
            let compile = Arc::clone(&compile);
            thread::spawn(move || compile.wait(None))
        };
        guard.publish(Ok(minimal_module(&engine)));
        drop(guard);
        assert!(waiter.join().expect("waiter").is_ok());
        assert_eq!(cache.background_compiles(), 0);
    }

    #[test]
    fn a_caller_whose_limit_has_passed_starts_no_background_compile_but_may_join_one() {
        let cache = Arc::new(OopCraneliftCache::default());
        let passed = Instant::now();
        assert!(matches!(
            cache.join_or_start_background_compile(key_for(1), passed),
            BackgroundSlot::Expired
        ));
        assert_eq!(cache.background_compiles(), 0);

        // One that is running is still found: joining it starts no work.
        let far = Instant::now() + Duration::from_secs(30);
        let compile = started(cache.join_or_start_background_compile(key_for(1), far));
        match cache.join_or_start_background_compile(key_for(1), passed) {
            BackgroundSlot::Running(joined) => assert!(Arc::ptr_eq(&joined, &compile)),
            _ => panic!("the running compile must be joined"),
        }
        assert!(matches!(
            compile.wait(Some(passed)),
            Err(OopCompileError::WaitLimit)
        ));
        assert_eq!(cache.background_compiles(), 1);
    }

    #[test]
    fn background_compiles_are_capped_and_a_caller_is_not_kept_waiting_for_room() {
        let cache = Arc::new(OopCraneliftCache::default());
        let far = Instant::now() + Duration::from_secs(30);
        let compiles: Vec<_> = (0..MAX_BACKGROUND_COMPILES)
            .map(|i| {
                let key = key_for(u8::try_from(i).expect("small"));
                (
                    key.clone(),
                    started(cache.join_or_start_background_compile(key, far)),
                )
            })
            .collect();
        assert_eq!(cache.background_compiles(), MAX_BACKGROUND_COMPILES);

        // No room: the caller is told at once, however long it could have waited, and
        // nothing is started.
        let t0 = Instant::now();
        let full = cache.join_or_start_background_compile(key_for(200), far);
        assert!(matches!(full, BackgroundSlot::Full));
        assert!(t0.elapsed() < Duration::from_secs(5));
        assert_eq!(cache.background_compiles(), MAX_BACKGROUND_COMPILES);

        // A module whose compile is one of those running is still joined.
        let (key, compile) = &compiles[0];
        assert!(matches!(
            cache.join_or_start_background_compile(key.clone(), far),
            BackgroundSlot::Running(_)
        ));

        // Once one ends there is room again.
        drop(guard_for(&cache, key.clone(), compile));
        assert!(matches!(
            cache.join_or_start_background_compile(key_for(201), far),
            BackgroundSlot::Started(_)
        ));

        // A compile that ends without a result still releases its waiters, with an error.
        assert!(matches!(
            compile.wait(None),
            Err(OopCompileError::Failed(_))
        ));
    }

    #[test]
    fn prr076_oop_cache_enforces_lru_module_count_byte_budget_and_negative_cap() {
        let engine = Engine::default();
        let m1 = minimal_module(&engine);
        let m2 = minimal_module(&engine);
        let m3 = minimal_module(&engine);
        let k1 = key_for(1);
        let k2 = key_for(2);
        let k3 = key_for(3);

        // 1. Module-count LRU eviction (max_modules = 2).
        let cache = OopCraneliftCache::new(2, 1024 * 1024, 2);
        cache.insert_in_memory(k1.clone(), Arc::clone(&m1), 100);
        cache.insert_in_memory(k2.clone(), Arc::clone(&m2), 100);
        // Touch k1 so k2 becomes the LRU victim.
        assert!(cache.get_in_memory(&k1).is_some());
        cache.insert_in_memory(k3.clone(), Arc::clone(&m3), 100);
        assert!(cache.get_in_memory(&k1).is_some(), "MRU entry k1 must stay");
        assert!(cache.get_in_memory(&k3).is_some(), "new entry k3 must stay");
        assert!(
            cache.get_in_memory(&k2).is_none(),
            "LRU entry k2 must be evicted"
        );
        let st = cache.stats();
        assert_eq!(st.modules, 2);
        assert_eq!(st.bytes, 200);
        assert_eq!(st.evictions, 1);

        // 2. Byte-budget LRU eviction + oversized module skip.
        cache.reconfigure_limits(16, 150, 2);
        assert!(cache.stats().bytes <= 150);
        assert_eq!(cache.stats().modules, 1);
        // Oversized entry (> max_bytes = 150) is safely skipped without wiping existing entry.
        cache.insert_in_memory(k2.clone(), Arc::clone(&m2), 999);
        assert!(cache.get_in_memory(&k2).is_none());
        assert_eq!(cache.stats().modules, 1);
        assert!(cache.stats().bytes <= 150);

        // 3. Bounded negative LRU cache (max_negative_entries = 2) + positive insert invalidation.
        cache.insert_negative(k1.clone(), Arc::from("timeout-1"));
        cache.insert_negative(k2.clone(), Arc::from("timeout-2"));
        assert_eq!(cache.get_negative(&k1).as_deref(), Some("timeout-1"));
        assert_eq!(cache.stats().negative_hits, 1);
        // Inserting k3 evicts k2 (LRU negative entry), keeping k1 and k3.
        cache.insert_negative(k3.clone(), Arc::from("timeout-3"));
        assert_eq!(cache.stats().negative_entries, 2);
        assert!(cache.get_negative(&k2).is_none());
        assert_eq!(cache.get_negative(&k1).as_deref(), Some("timeout-1"));
        // Positive insert for k1 clears its negative cache entry.
        cache.insert_in_memory(k1.clone(), Arc::clone(&m1), 100);
        assert!(cache.get_negative(&k1).is_none());
    }

    fn sample_binding() -> CodeCacheBinding {
        CodeCacheBinding::new(
            "test_v0",
            "antelope-profile-test-v0",
            "0.1.0",
            Checksum256::from_bytes([0x33; 32]),
        )
        .expect("sample binding")
    }

    fn sample_envelope(binding: CodeCacheBinding) -> VerifiedCwasmEnvelope {
        let cwasm_bytes = b"not-a-real-cwasm-payload".to_vec();
        let cwasm_sha256: [u8; 32] = Sha256::digest(&cwasm_bytes).into();
        VerifiedCwasmEnvelope {
            wasmtime_version: WASMTIME_VERSION.to_owned(),
            binding,
            config_fingerprint: [0x11; 32],
            code_hash: [0x22; 32],
            cwasm_sha256,
            cwasm_bytes,
        }
    }

    fn encode_envelope(env: &VerifiedCwasmEnvelope) -> Vec<u8> {
        let mut buf = Vec::new();
        write_compile_ok_response(&mut buf, env).expect("encode envelope");
        buf
    }

    #[test]
    fn code_cache_binding_enforces_fixed_maximums_and_sanitation() {
        let fp = Checksum256::from_bytes([0xaa; 32]);
        assert!(matches!(
            CodeCacheBinding::new("", "mod", "1", fp),
            Err(CodeCacheBindingError::Empty {
                field: "profile_id"
            })
        ));
        assert!(matches!(
            CodeCacheBinding::new("p", "", "1", fp),
            Err(CodeCacheBindingError::Empty {
                field: "module_name"
            })
        ));
        assert!(matches!(
            CodeCacheBinding::new("p", "mod", "", fp),
            Err(CodeCacheBindingError::Empty {
                field: "module_version"
            })
        ));
        let exact_max = "a".repeat(MAX_CODE_CACHE_BINDING_FIELD_BYTES);
        assert!(CodeCacheBinding::new(&exact_max, &exact_max, &exact_max, fp).is_ok());

        let too_long = "a".repeat(MAX_CODE_CACHE_BINDING_FIELD_BYTES + 1);
        assert!(matches!(
            CodeCacheBinding::new(&too_long, "mod", "1", fp),
            Err(CodeCacheBindingError::TooLong {
                field: "profile_id",
                ..
            })
        ));
        assert!(matches!(
            CodeCacheBinding::new("p", &too_long, "1", fp),
            Err(CodeCacheBindingError::TooLong {
                field: "module_name",
                ..
            })
        ));
        assert!(matches!(
            CodeCacheBinding::new("p", "mod", &too_long, fp),
            Err(CodeCacheBindingError::TooLong {
                field: "module_version",
                ..
            })
        ));
        assert!(matches!(
            CodeCacheBinding::new("bad\nid", "mod", "1", fp),
            Err(CodeCacheBindingError::ControlCharacters {
                field: "profile_id"
            })
        ));
    }

    #[test]
    fn envelope_version_and_field_bounds_checked_strictly_with_no_lenient_parse() {
        let env = sample_envelope(sample_binding());
        let valid = encode_envelope(&env);
        let parsed = parse_compile_response(&valid).expect("v2 envelope parses");
        assert_eq!(parsed.binding, env.binding);
        assert_eq!(parsed.code_hash, env.code_hash);

        // Old version (v1) and unknown versions (0, 3, u32::MAX) must be refused outright.
        for bad_ver in [0u32, 1, IPC_PROTOCOL_VERSION + 1, u32::MAX] {
            let mut mutated = valid.clone();
            mutated[4..8].copy_from_slice(&bad_ver.to_le_bytes());
            let err = parse_compile_response(&mutated)
                .expect_err("non-v2 version must be rejected with no lenient parse");
            assert!(err.contains("unsupported"), "unexpected err: {err}");
        }

        // Oversized variable-length field (> MAX_CODE_CACHE_BINDING_FIELD_BYTES) rejected
        // before allocation.
        let mut oversized_profile = Vec::new();
        oversized_profile.extend_from_slice(&IPC_RESP_MAGIC);
        oversized_profile.extend_from_slice(&IPC_PROTOCOL_VERSION.to_le_bytes());
        oversized_profile.push(0); // status Ok
        write_str16(&mut oversized_profile, WASMTIME_VERSION).unwrap();
        // Claim profile_id length = 129 (above max 128) with bogus body.
        oversized_profile
            .extend_from_slice(&((MAX_CODE_CACHE_BINDING_FIELD_BYTES + 1) as u16).to_le_bytes());
        oversized_profile.extend_from_slice(&[b'x'; 200]);
        let err = parse_compile_response(&oversized_profile).expect_err("oversized profile_id");
        assert!(err.contains("profile_id"), "unexpected err: {err}");

        // Declared profile_id length within 128 but exceeding remaining file bytes is rejected
        // before allocation (tested via read_envelope_file on a real file).
        let dir =
            std::env::temp_dir().join(format!("antelope_oop_unit_bounds_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp dir");

        let mut truncated_field = Vec::new();
        truncated_field.extend_from_slice(&IPC_RESP_MAGIC);
        truncated_field.extend_from_slice(&IPC_PROTOCOL_VERSION.to_le_bytes());
        truncated_field.push(0);
        write_str16(&mut truncated_field, WASMTIME_VERSION).unwrap();
        // Valid-sized 128B profile_id declared, but file ends shortly after (padded past
        // ENVELOPE_FIXED_BYTES only if we instead inflate module_version at the end of a
        // minimally sized file).
        write_str16(&mut truncated_field, "test_v0").unwrap();
        write_str16(&mut truncated_field, "mod").unwrap();
        truncated_field.extend_from_slice(&128u16.to_le_bytes());
        // Pad to ENVELOPE_FIXED_BYTES total so the file passes the initial size gate,
        // while `remaining` after module_version's u16 length is < 128.
        let pad_len = ENVELOPE_FIXED_BYTES.saturating_sub(truncated_field.len());
        truncated_field.resize(truncated_field.len() + pad_len, b'z');
        let trunc_path = dir.join("trunc_field.aclr");
        fs::write(&trunc_path, &truncated_field).expect("write trunc file");
        let err = read_envelope_file(&trunc_path).expect_err("truncated field must fail");
        assert!(
            err.contains("truncated") || err.contains("fixed digests"),
            "unexpected err: {err}"
        );

        // Valid header + bogus huge cwasm_len (100 MiB) in a tiny file: rejected before alloc.
        let mut huge_cwasm_len = valid.clone();
        let cwasm_len_offset = valid.len() - env.cwasm_bytes.len() - 8;
        huge_cwasm_len[cwasm_len_offset..cwasm_len_offset + 8]
            .copy_from_slice(&(100u64 * 1024 * 1024).to_le_bytes());
        let huge_path = dir.join("huge_cwasm_len.aclr");
        fs::write(&huge_path, &huge_cwasm_len).expect("write huge_cwasm_len");
        let err = read_envelope_file(&huge_path).expect_err("inflated cwasm_len must fail");
        assert!(
            err.contains("does not match remaining file size"),
            "unexpected err: {err}"
        );

        // Trailing byte after valid payload is rejected.
        let mut trailing = valid.clone();
        trailing.push(0x00);
        let trailing_path = dir.join("trailing.aclr");
        fs::write(&trailing_path, &trailing).expect("write trailing");
        assert!(parse_compile_response(&trailing).is_err());
        assert!(read_envelope_file(&trailing_path).is_err());

        // Valid file round-trips through read_envelope_file.
        let valid_path = dir.join("valid.aclr");
        fs::write(&valid_path, &valid).expect("write valid");
        let from_file = read_envelope_file(&valid_path).expect("valid file parses");
        assert_eq!(from_file.binding, env.binding);
        assert_eq!(from_file.cwasm_bytes, env.cwasm_bytes);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn check_compiler_echo_and_deserialize_refuse_every_bound_field_mismatch() {
        let binding = sample_binding();
        let req = CompileRequest {
            settings: SharedCompilerSettings {
                max_wasm_stack_bytes: 6 * 1024 * 1024,
                async_stack_size_bytes: 6 * 1024 * 1024,
                allow_inlining_softfloat: true,
            },
            expected_config_fingerprint: [0x11; 32],
            code_hash: [0x22; 32],
            binding: binding.clone(),
            wasm_bytes: Vec::new(),
        };
        let base_env = sample_envelope(binding.clone());
        assert!(check_compiler_echo(&req, &base_env).is_ok());

        let engine = Engine::default();
        let cases: [(&str, VerifiedCwasmEnvelope); 7] = [
            (
                "Wasmtime version",
                VerifiedCwasmEnvelope {
                    wasmtime_version: "0.0.0-bogus".to_owned(),
                    ..base_env.clone()
                },
            ),
            (
                "profile_id",
                VerifiedCwasmEnvelope {
                    binding: CodeCacheBinding::new(
                        "other_profile",
                        binding.module_name(),
                        binding.module_version(),
                        binding.host_registry_fingerprint(),
                    )
                    .unwrap(),
                    ..base_env.clone()
                },
            ),
            (
                "module name",
                VerifiedCwasmEnvelope {
                    binding: CodeCacheBinding::new(
                        binding.profile_id(),
                        "other-module",
                        binding.module_version(),
                        binding.host_registry_fingerprint(),
                    )
                    .unwrap(),
                    ..base_env.clone()
                },
            ),
            (
                "module version",
                VerifiedCwasmEnvelope {
                    binding: CodeCacheBinding::new(
                        binding.profile_id(),
                        binding.module_name(),
                        "9.9.9",
                        binding.host_registry_fingerprint(),
                    )
                    .unwrap(),
                    ..base_env.clone()
                },
            ),
            (
                "host_registry_fingerprint",
                VerifiedCwasmEnvelope {
                    binding: binding
                        .with_host_registry_fingerprint(Checksum256::from_bytes([0x99; 32])),
                    ..base_env.clone()
                },
            ),
            (
                "config fingerprint",
                VerifiedCwasmEnvelope {
                    config_fingerprint: [0xfe; 32],
                    ..base_env.clone()
                },
            ),
            (
                "rewritten code hash",
                VerifiedCwasmEnvelope {
                    code_hash: [0xed; 32],
                    ..base_env.clone()
                },
            ),
        ];

        for (label, tampered) in cases {
            let echo_err =
                check_compiler_echo(&req, &tampered).expect_err("echo mismatch must be refused");
            assert!(
                echo_err.contains(label),
                "expected `{label}` in echo error, got: {echo_err}"
            );

            // `base_env.cwasm_bytes` is NOT valid `.cwasm` bytes; proving that
            // `deserialize_verified_cwasm` returns the exact bound-field mismatch proves the
            // binding check runs BEFORE `detect_precompiled` and `Module::deserialize`.
            let deser_err = deserialize_verified_cwasm(
                &engine,
                &tampered,
                &binding,
                req.expected_config_fingerprint,
                req.code_hash,
            )
            .expect_err("bound-field mismatch must be refused before Module::deserialize");
            assert!(
                deser_err.contains(label),
                "expected `{label}` in deserialize error before Module::deserialize, got: {deser_err}"
            );
        }
    }
}
