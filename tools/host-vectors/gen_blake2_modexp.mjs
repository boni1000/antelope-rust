// Generates env.blake2_f and env.mod_exp (CRYPTO_PRIMITIVES), offline.
//   bun tools/host-vectors/gen_blake2_modexp.mjs <output-directory>  (or node >= 20)

import { strictEqual } from "node:assert";
import { writeFileSync } from "node:fs";
import { join } from "node:path";

const END = 65536;
const bytes = (hex) => ({ data: { hex } });
const repeated = (byte, count) => ({ data: { repeat: { byte, count } } });
const empty = { ptr: 0, len: 0 };
const spring = "Spring libraries/chain/webassembly/crypto.cpp interface::";
const spans = {
  kind: "rule",
  ref: "Spring libraries/chain/webassembly/runtimes/eos-vm.cpp REGISTER_CF_HOST_FUNCTION (not legacy): " +
    "webassembly/preconditions.hpp core_precondition/is_aliasing forbids any nonempty intersection, even between inputs; " +
    "libraries/eos-vm/include/eosio/vm/execution_interface.hpp validate_pointer checks span bounds.",
};

function writeVectors(name, args, sources, cases, blobs) {
  const file = {
    $schema: "host-vectors.schema.json",
    schema_version: 2,
    function: name,
    module: "env",
    signature: { params: args.flatMap(({ kind }) => kind === "i32" ? ["i32"] : ["i32", "i32"]), result: "i32" },
    activation: {
      kind: "protocol_feature",
      feature_name: "CRYPTO_PRIMITIVES",
      feature_digest: "6bcb40a24e49c26d0a60513b6aeb8551d264e4717f306b81a37a5afb3b47cedc",
      before: "setcode_rejected",
    },
    args,
    memory: { pages: 1 },
    blobs,
    sources: { ...sources, spans },
    cases,
  };
  writeFileSync(join(process.argv[2], `${name}.json`), JSON.stringify(file, null, 1) + "\n");
  console.log(`${name}: ${cases.length} cases`);
}

// Every written byte must change; unwritten bytes must retain the sentinel.
function success(id, source, inputs, result, { tail = 0, ptr } = {}) {
  const before = Buffer.from(result, "hex");
  for (let i = 0; i < before.length; ++i) before[i] ^= 0xff;
  const suffix = "a5".repeat(tail);
  const out = { ptr, ...bytes(before.toString("hex") + suffix) };
  return { id, inputs: { ...inputs, out }, expect: { return: 0, outputs: { out: result + suffix } }, source };
}

function failure(id, inputs, size) {
  const out = "a5".repeat(size);
  return { id, inputs: { ...inputs, out: bytes(out) }, expect: { return: -1, outputs: { out } }, source: "host" };
}

function memoryTrap(id, inputs, trap = "access_violation", memory) {
  return { id: `memory/${id}`, memory, inputs, expect: { trap }, source: "spans" };
}

// --- BLAKE2b compression -----------------------------------------------------

const blobs = {
  state:
    "48c9bdf267e6096a3ba7ca8485ae67bb2bf894fe72f36e3cf1361d5f3af54fa5" +
    "d182e6ad7f520e511f6c3e2b8c68059b6bbd41fbabd9831f79217e1319cde05b",
  abc: "616263" + "00".repeat(125),
};
const abc = {
  rounds: { value: 12 },
  state: { data: { blob: "state" } },
  message: { data: { blob: "abc" } },
  t0_offset: bytes("0300000000000000"),
  t1_offset: bytes("0000000000000000"),
  final: { value: 1 },
};
const zeroRounds =
  "08c9bcf367e6096a3ba7ca8485ae67bb2bf894fe72f36e3cf1361d5f3af54fa5" +
  "d282e6ad7f520e511f6c3e2b8c68059b9442be0454267ce079217e1319cde05b";
const oneRound =
  "b63a380cb2897d521994a85234ee2c181b5f844d2c624c002677e9703449d2fb" +
  "a551b3a8333bcdf5f2f7e08993d53923de3d64fcc68c034e717b9293fed7a421";
const finalBlock =
  "ba80a53f981c4d0d6a2797b69f12f6e94c212f14685ac4b74b12bb6fdbffa2d1" +
  "7d87c5392aab792dc252d5de4533cc9518d38aa8dbf1925ab92386edd4009923";
const nonFinal =
  "75ab69d3190a562c51aef8d88f1c2775876944407270c42c9844252c26d28752" +
  "98743e7f6d5ea2f2d3e8d226039cd31b4e426ac4f2d3d666a610c2116fde4735";

// RFC 7693 section 3.2: without mixing, h cancels itself and t1 XORs only IV[5].
const t1 = "0102030405060780";
const highCounter = Buffer.from(zeroRounds, "hex");
const offset = 5 * 8;
highCounter.writeBigUInt64LE(highCounter.readBigUInt64LE(offset) ^ Buffer.from(t1, "hex").readBigUInt64LE(), offset);

const blakeCases = [
  success("eip152/zero-rounds", "eip152", { ...abc, rounds: { value: 0 } }, zeroRounds),
  success("eip152/one-round", "eip152", { ...abc, rounds: { value: 1 } }, oneRound),
  success("eip152/abc-final", "eip152", abc, finalBlock),
  success("eip152/abc-non-final", "eip152", { ...abc, final: { value: 0 } }, nonFinal),
  success("flag/two-not-final-large-out", "host", { ...abc, final: { value: 2 } }, nonFinal, { tail: 1 }),
  success("counter/high-word", "counter", { ...abc, rounds: { value: 0 }, t1_offset: bytes(t1) }, highCounter.toString("hex")),
  failure("size/state-63", { ...abc, state: repeated("00", 63) }, 64),
  failure("size/message-129", { ...abc, message: repeated("00", 129) }, 64),
  failure("size/t0-9", { ...abc, t0_offset: repeated("00", 9) }, 64),
  failure("size/t1-7", { ...abc, t1_offset: repeated("00", 7) }, 64),
  failure("size/out-63", abc, 63),
  failure("size/out-empty", abc, 0),
  success("memory/adjacent-at-end", "host", { ...abc, state: { ptr: END - 128, ...abc.state } }, finalBlock, { ptr: END - 64 }),
  memoryTrap("offsets-alias", { ...abc, t0_offset: { ptr: 64, ...abc.t0_offset }, t1_offset: { ptr: 64, len: 8 },
    out: repeated("a5", 64) }, "aliasing"),
  memoryTrap("out-overlaps-state", { ...abc, state: { ptr: 128, ...abc.state }, out: { ptr: 191, len: 64 } }, "aliasing"),
  memoryTrap("message-oob", { ...abc, message: { ptr: END - 127, len: 128 }, out: repeated("a5", 64) }),
  memoryTrap("out-oob", { ...abc, out: { ptr: END - 63, len: 64 } }),
  memoryTrap("no-memory", { rounds: abc.rounds, state: empty, message: empty, t0_offset: empty, t1_offset: empty,
    final: abc.final, out: empty }, "access_violation", "none"),
];

writeVectors("blake2_f", [
  { name: "rounds", kind: "i32" },
  { name: "state", kind: "span" },
  { name: "message", kind: "span" },
  { name: "t0_offset", kind: "span" },
  { name: "t1_offset", kind: "span" },
  { name: "final", kind: "i32" },
  { name: "out", kind: "out_span" },
], {
  eip152: { kind: "standard", ref: "EIP-152 test vectors 4–7 for abc: (rounds, final) = (0,1), (12,1), (12,0), (1,1); RFC 7693 Appendix A for (12,1)." },
  counter: { kind: "oracle", ref: "tools/host-vectors/gen_blake2_modexp.mjs: RFC 7693 section 3.2 zero-round feedforward with nonzero t1, derived from EIP-152 (0,1)." },
  host: { kind: "rule", ref: `${spring}blake2_f and libraries/libfc/src/crypto/blake2.cpp fc::blake2b: ` +
    "only final == 1 sets the flag; input widths 64/128/8/8, out >= 64. Failure skips the copy; success writes only the 64-byte EIP-152 result. See spans for adjacency." },
}, blakeCases, blobs);

// --- Modular exponentiation --------------------------------------------------

function modPow(base, exp, modulus) {
  const m = BigInt("0x" + modulus);
  let b = BigInt("0x" + (base || "0")) % m;
  let result = 1n % m;
  for (let e = BigInt("0x" + (exp || "0")); e; e >>= 1n) {
    if (e & 1n) result = result * b % m;
    b = b * b % m;
  }
  return result.toString(16).padStart(modulus.length, "0");
}

const operands = (base, exp, modulus) => ({ base: bytes(base), exp: bytes(exp), modulus: bytes(modulus) });
const p = "fffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2f";
const pMinusOne = "fffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2e";
const one = "00".repeat(31) + "01";
const zero = "00".repeat(32);
strictEqual(modPow("03", pMinusOne, p), one);
strictEqual(modPow("", pMinusOne, p), zero);

const small = operands("03", "05", "0101");
const padded = ["fe012345", "010203", "0000fedc"];
const atLimit = { base: repeated("01", 2049), exp: bytes("01000001"), modulus: bytes("0101") };
const overLimit = { base: bytes("03"), exp: repeated("01", 65), modulus: repeated("01", 257) };

// Use the very same inputs, including the output prefill, in both execution modes.
function policyTwins(id, args, reason) {
  const expand = ({ data }) => data.hex ?? data.repeat.byte.repeat(data.repeat.count);
  const result = modPow(expand(args.base), expand(args.exp), expand(args.modulus));
  const inputs = { ...args, out: repeated("a5", result.length / 2) };
  return [
    {
      id: `speculative/${id}`, applies_to: "speculative", inputs,
      expect: { trap: "other", note: `subjective_block_production_exception: ${reason}` },
      source: "speculative",
    },
    {
      id: `validation/${id}`, applies_to: "block_validation", inputs,
      expect: { return: 0, outputs: { out: result } },
      source: "validation",
    },
  ];
}

const modCases = [
  success("eip198/fermat", "eip198", operands("03", pMinusOne, p), one),
  success("eip198/empty-base", "eip198", operands("", pMinusOne, p), zero),
  success("arithmetic/padded-even-modulus", "oracle", operands(...padded), modPow(...padded)),
  success("arithmetic/zero-to-zero", "oracle", operands("00", "00", "0f"), modPow("00", "00", "0f")),
  success("arithmetic/modulus-one", "oracle", operands("ff", "00", "01"), modPow("ff", "00", "01")),
  success("memory/empty-exp-inside-out", "host", { ...small, exp: { ptr: 257, len: 0 } }, modPow("03", "", "0101"), { ptr: 256 }),
  success("arithmetic/zero-modulus", "host", operands("03", "05", "0000"), "0000"),
  failure("size/empty-modulus", operands("03", "05", ""), 2),
  failure("size/out-one-short", small, 1),
  failure("size/out-empty", small, 0),
  success("memory/large-out-at-end", "host", { ...small, base: { ptr: 0, ...small.base } }, modPow("03", "05", "0101"), { tail: 1, ptr: END - 3 }),
  success("speculative/cost-106", "speculative", atLimit, modPow("01".repeat(2049), "01000001", "0101")),
  ...policyTwins("cost-107", overLimit, "5 * 7 + 8 * 9 = 107 exceeds 106"),
  ...policyTwins("exp-too-long", operands("03", "0005", "11"),
    "exponent length exceeds both base and modulus lengths, even with a leading zero"),
  memoryTrap("inputs-alias", { ...small, base: { ptr: 128, ...small.base }, exp: { ptr: 128, len: 1 },
    out: repeated("a5", 2) }, "aliasing"),
  memoryTrap("out-overlaps-modulus", { ...small, modulus: { ptr: 128, ...small.modulus }, out: { ptr: 129, len: 2 } }, "aliasing"),
  memoryTrap("empty-exp-past-end", { ...small, exp: { ptr: END + 1, len: 0 }, out: repeated("a5", 2) }),
  memoryTrap("out-oob", { ...small, out: { ptr: END - 1, len: 2 } }),
  memoryTrap("no-memory", { base: empty, exp: empty, modulus: empty, out: empty }, "access_violation", "none"),
];

writeVectors("mod_exp", [
  { name: "base", kind: "span" },
  { name: "exp", kind: "span" },
  { name: "modulus", kind: "span" },
  { name: "out", kind: "out_span" },
], {
  eip198: { kind: "standard", ref: "EIP-198 examples: 3^(p-1) and empty base raised to p-1, modulo p = 2^256 - 2^32 - 977, cross-checked by modPow." },
  oracle: { kind: "oracle", ref: "tools/host-vectors/gen_blake2_modexp.mjs modPow: ECMAScript BigInt square-and-multiply, unsigned big-endian, padded to modulus width; checked against EIP-198." },
  host: { kind: "rule", ref: `${spring}mod_exp and libraries/libfc/src/crypto/modular_arithmetic.cpp fc::modexp: ` +
    "empty exponent means zero; empty modulus or short out fails without copying; nonempty zero modulus yields zeros. Only modulus-width bytes are written. See spans for empty intersections and modPow for arithmetic." },
  speculative: { kind: "rule", ref: `${spring}mod_exp, speculative blocks only: for e = exp length and n = max(base, modulus lengths), ` +
    "require e <= n and 5*ceil_log2(e) + 8*ceil_log2(n) <= 106. At e=4, n=2049 the cost is 106; result from modPow." },
  validation: { kind: "rule", ref: `${spring}mod_exp: is_speculative_block() is false during signed block validation. ` +
    "Neither subjective operand limit applies. Expected full-width result from the BigInt modPow oracle." },
}, modCases);
