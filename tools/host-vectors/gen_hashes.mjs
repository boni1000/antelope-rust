// Generates the eight legacy hash imports and env.sha3, offline.
//   node tools/host-vectors/gen_hashes.mjs <output-directory>
// node:crypto supplies the hashes except for pre-NIST Keccak-256, for which
// we use published answers. Check each node:crypto algorithm against a KAT.

import { strictEqual } from "node:assert";
import { createHash } from "node:crypto";
import { writeFileSync } from "node:fs";
import { join } from "node:path";

const END = 65536;
const EMPTY = Buffer.alloc(0);
const ABC = Buffer.from("abc");
const LONG = Buffer.alloc(10 * 1024 + 1, 0x61); // Spring hashing_checktime_block_size + 1
const ACCESS = { trap: "access_violation" };
const MISMATCH = { trap: "other", note: "crypto_api_exception: hash mismatch" };
const ALIAS = { trap: "aliasing" };
const BOUNDS = "eos-vm include/eosio/vm/execution_interface.hpp validate_pointer: spans must fit in linear memory";
const ORACLE = "Node.js 26.4.0 node:crypto createHash";
const hex = (bytes) => bytes.toString("hex");
const digest = (algorithm, msg) => createHash(algorithm).update(msg).digest();
const complement = (bytes) => bytes.map((byte) => byte ^ 0xff);
const rule = (ref) => ({ kind: "rule", ref });

function span(bytes, ptr) {
  const data = bytes === LONG ? { repeat: { byte: "61", count: LONG.length } } : { hex: hex(bytes) };
  return { ptr, data };
}

function writeVectors(name, params, activation, args, sources, cases) {
  const file = {
    $schema: "host-vectors.schema.json",
    schema_version: 2,
    function: name,
    module: "env",
    signature: { params, result: null },
    activation,
    args,
    memory: { pages: 1 },
    sources,
    cases,
  };
  writeFileSync(join(process.argv[2], `${name}.json`), JSON.stringify(file, null, 1) + "\n");
  console.log(`${name}: ${cases.length} cases`);
}

// NIST byte-oriented ShortMsg Len = 8, and the RIPEMD-160 authors' "a".
const shortMessages = {
  sha1: ["NIST CAVS 11.0 SHA1ShortMsg.rsp, Len = 8", 0x36, "c1dfd96eea8cc2b62785275bca38ac261256e278"],
  sha256: ["NIST CAVS 11.0 SHA256ShortMsg.rsp, Len = 8", 0xd3,
    "28969cdfa74a12c82f3bad960b0b000aca2ac329deea5c2328ebc6f2ba9802c1"],
  sha512: ["NIST CAVS 11.0 SHA512ShortMsg.rsp, Len = 8", 0x21,
    "3831a6a6155e509dee59a7f451eb35324d8f8f2df6e3708894740f98fdee2388" +
    "9f4de5adb0c5010dfb555cda77c8ab5dc902094c52de3278f35a75ebc25f093a"],
  ripemd160: ['Bosselaers, RIPEMD-160 test vectors (AB-9601), message "a"', 0x61,
    "0bdc9d2d256b3ee9daae347be6f4dc835a467ffe"],
  "sha3-256": ["NIST CAVS 19.0 SHA3_256ShortMsg.rsp, Len = 8", 0xe9,
    "f0d04dd1e6cfc29a4460d521796852f25d9ef8d28b44ee91ff5b759d72c1e6d6"],
};

function shortMessage(algorithm) {
  const [ref, byte, expected] = shortMessages[algorithm];
  const msg = Buffer.from([byte]);
  strictEqual(hex(digest(algorithm, msg)), expected, ref);
  return msg;
}

// A successful assert with one shared byte requires the message's last byte
// to equal the digest's first. For a write, match the prefill instead.
function overlappingMessage(algorithm, asserting) {
  const msg = Buffer.alloc(3);
  for (let i = 0; i <= 0xffff; i++) {
    msg.writeUInt16BE(i, 1);
    if (msg[2] === (digest(algorithm, msg)[0] ^ (asserting ? 0 : 0xff))) return msg;
  }
  throw new Error(`no one-byte overlap for ${algorithm}`);
}

function legacy(algorithm, width, block, asserting) {
  const name = asserting ? `assert_${algorithm}` : algorithm;
  const host = `Spring libraries/chain/webassembly/crypto.cpp interface::${name}`;
  const oracle = `${ORACLE}('${algorithm}')`;
  const cases = [];
  function add(id, source, data, hash_val, expect, memory) {
    cases.push({ id, memory, inputs: { data, hash_val }, expect, source });
  }
  function success(id, msg, { source = "oracle", ptr, hashPtr = 32768, prefill } = {}) {
    const hash = digest(algorithm, msg);
    const initial = asserting ? hash : prefill ?? complement(hash);
    const expect = asserting ? { return: null } : { return: null, outputs: { hash_val: hex(hash) } };
    add(id, source, span(msg, ptr), span(initial, hashPtr), expect);
  }

  success("hash/abc", ABC);
  success("hash/short-message", shortMessage(algorithm), { source: "standard" });
  success("memory/empty-at-end", EMPTY, { source: "memory", ptr: END, hashPtr: END - width });
  success("memory/data-at-zero-unaligned-digest", Buffer.from([0, 0x80, 0xff]), {
    source: "memory", ptr: 0, hashPtr: 3,
  });
  const padding = block - (block === 128 ? 16 : 8);
  for (const length of [padding - 1, padding, block - 1, block, block + 1]) {
    success(`padding/message-${length}`, Buffer.alloc(length, 0x61));
  }
  success("hash/checktime-block-plus-one", LONG);

  const shared = Buffer.alloc(width, 0xa5);
  if (asserting) {
    strictEqual(digest(algorithm, shared).equals(shared), false);
    add("memory/same-address-mismatch", "overlap", span(shared, 256), { ptr: 256 }, MISMATCH);
    for (const [part, index] of [["first", 0], ["last", width - 1]]) {
      const wrong = digest(algorithm, ABC);
      wrong[index] ^= 1;
      add(`mismatch/${part}-byte`, "mismatch", span(ABC), span(wrong, 256), MISMATCH);
    }
  } else {
    success("memory/in-place", shared, { source: "overlap", ptr: 256, hashPtr: 256, prefill: shared });
  }
  success("memory/one-byte-overlap", overlappingMessage(algorithm, asserting), {
    source: "overlap", ptr: 254, hashPtr: 256,
  });

  add("memory/null-digest", "null", span(ABC, 256), span(digest(algorithm, ABC), 0), {
    trap: "other", note: "wasm_execution_error: references cannot be created for null pointers",
  });
  add("memory/data-past-end", "memory", { ptr: END - 1, len: 2 }, { ptr: 256 }, ACCESS);
  add("memory/empty-past-end", "memory", { ptr: END + 1, len: 0 }, { ptr: 256 }, ACCESS);
  add("memory/digest-past-end", "memory", span(ABC, 256), { ptr: END - width + 1 }, ACCESS);
  add("memory/no-memory", "memory", { ptr: 16, len: 1 }, { ptr: 256 }, ACCESS, "none");

  const sources = {
    standard: { kind: "standard", ref: shortMessages[algorithm][0] },
    oracle: { kind: "oracle", ref: oracle },
    memory: rule(`${host}: legacy_span and ${width}-byte legacy_ptr; ${BOUNDS}; digests from ${oracle}`),
    null: rule(`${host}: Spring libraries/chain/include/eosio/chain/webassembly/common.hpp from_wasm rejects legacy_ptr offset 0`),
    overlap: rule(`${host}: hash before ${asserting ? "comparison (mismatch aborts)" : "write"}; Spring webassembly/runtimes/eos-vm.cpp REGISTER_LEGACY_CF_HOST_FUNCTION uses legacy_static_check_wl_args, not core_precondition; ${oracle}`),
  };
  if (asserting) sources.mismatch = rule(`${host}: unequal digest raises crypto_api_exception; ${oracle}`);
  writeVectors(name, ["i32", "i32", "i32"], { kind: "genesis" }, [
    { name: "data", kind: "span" },
    { name: "hash_val", kind: asserting ? "span" : "out_span", fixed_bytes: width },
  ], sources, cases);
}

function sha3() {
  const host = "Spring libraries/chain/webassembly/crypto.cpp interface::sha3";
  const oracle = `${ORACLE}('sha3-256')`;
  const kat = "emn178/js-sha3 v0.9.3 tests/test.js keccak256 ascii: empty and 'The quick brown fox jumps over the lazy dog'";
  const fox = Buffer.from("The quick brown fox jumps over the lazy dog");
  const keccak = new Map([
    [EMPTY, "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470"],
    [fox, "4d741b6f1eb29cb2a9b9911c82f56fa8d73b04959d3d9d222895df6c0b28aa15"],
  ]);
  const cases = [];
  function add(id, source, input, output, flag, expect, memory) {
    cases.push({ id, memory, inputs: { input, output, keccak: { value: flag } }, expect, source });
  }
  function success(id, msg, { flag = 0, size = 32, ptr, outPtr, source = "oracle" } = {}) {
    const hash = flag === 1 ? Buffer.from(keccak.get(msg), "hex") : digest("sha3-256", msg);
    const bytes = Buffer.alloc(size, 0xa5);
    complement(hash.subarray(0, size)).copy(bytes);
    const output = span(bytes, outPtr);
    hash.copy(bytes);
    add(id, source, span(msg, ptr), output, flag, { return: null, outputs: { output: hex(bytes) } });
  }

  success("nist/empty", EMPTY);
  success("nist/short-message", shortMessage("sha3-256"), { source: "standard" });
  success("nist/abc", ABC);
  success("keccak/empty", EMPTY, { flag: 1, source: "keccak" });
  success("keccak/quick-brown-fox", fox, { flag: 1, source: "keccak" });
  success("flag/two", ABC, { flag: 2, source: "mode" });
  success("flag/negative-one", ABC, { flag: -1, source: "mode" });
  for (const length of [135, 136, 137]) {
    success(`rate/message-${length}`, Buffer.alloc(length, 0x61));
  }
  success("nist/checktime-block-plus-one", LONG);
  success("output/zero-inside-input", ABC, { size: 0, ptr: 256, outPtr: 257, source: "overlap" });
  success("output/one-at-end", ABC, { size: 1, outPtr: END - 1, source: "copy" });
  success("output/31", fox, { flag: 1, size: 31, source: "copy" });
  success("output/33-adjacent", ABC, { size: 33, ptr: 33, outPtr: 0, source: "overlap" });
  add("memory/same-address", "overlap", { ptr: 256, len: 32 }, { ptr: 256, len: 32 }, 0, ALIAS);
  add("memory/overlap-only-in-tail", "overlap", span(ABC, 288), { ptr: 256, len: 33 }, 1, ALIAS);
  add("memory/input-past-end", "memory", { ptr: END, len: 1 }, { ptr: 256, len: 32 }, 0, ACCESS);
  add("memory/output-tail-past-end", "memory", span(ABC, 256), { ptr: END - 32, len: 33 }, 0, ACCESS);
  add("memory/no-memory", "memory", { ptr: 0, len: 0 }, { ptr: 0, len: 0 }, 0, ACCESS, "none");

  const copy = `${host}: copy min(output.size(), 32) bytes, preserving the tail`;
  writeVectors("sha3", ["i32", "i32", "i32", "i32", "i32"], {
    kind: "protocol_feature",
    feature_name: "CRYPTO_PRIMITIVES",
    feature_digest: "6bcb40a24e49c26d0a60513b6aeb8551d264e4717f306b81a37a5afb3b47cedc",
    before: "setcode_rejected",
  }, [
    { name: "input", kind: "span" },
    { name: "output", kind: "out_span" },
    { name: "keccak", kind: "i32", note: "1 selects Keccak-256; all other values select SHA3-256" },
  ], {
    standard: { kind: "standard", ref: shortMessages["sha3-256"][0] },
    oracle: { kind: "oracle", ref: oracle },
    keccak: { kind: "standard", ref: kat },
    mode: rule(`${host}: only keccak == 1 selects Keccak-256; ${oracle}`),
    copy: rule(`${copy}; ${oracle}; ${kat}`),
    overlap: rule(`${copy}; Spring libraries/chain/include/eosio/chain/webassembly/preconditions.hpp core_precondition rejects nonempty intersections of the full spans; ${oracle}`),
    memory: rule(`${host}: validate both complete spans before truncation; ${BOUNDS}`),
  }, cases);
}

for (const [algorithm, width, block] of [["sha1", 20, 64], ["sha256", 32, 64], ["sha512", 64, 128], ["ripemd160", 20, 64]]) {
  legacy(algorithm, width, block, false);
  legacy(algorithm, width, block, true);
}
sha3();
