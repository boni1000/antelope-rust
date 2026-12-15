// Generate env.k1_recover offline: node tools/host-vectors/gen_k1_recover.mjs <directory>
import { ECDH } from "node:crypto";
import { writeFileSync } from "node:fs";
import { join } from "node:path";

const spring = "AntelopeIO/spring@e6a99f68b";
const sources = {
  spring: {
    kind: "standard",
    ref: `${spring} unittests/crypto_primitives_tests.cpp:826-834 k1_recover_test, first known answer.`,
  },
  host: {
    kind: "rule",
    ref: `${spring} libraries/libfc/src/crypto/k1_recover.cpp:17-38 requires 65/32 bytes and header 27..34, ` +
      "uses (header-27)&3, rejects invalid compact scalars or failed secp256k1 recovery, and serializes uncompressed. " +
      "libraries/chain/webassembly/crypto.cpp:245-260 returns -1 without copying on failure or short output.",
  },
  recovery: {
    kind: "oracle",
    ref: "SEC 1 v2 section 4.1.6: Q = r^-1(sR - eG). Negating both R and s preserves Q. For e=0 and r=s=2, " +
      "Q=R; the overflow recovery IDs select x=n+2. Node OpenSSL expands the two SEC 2 secp256k1 points. " +
      "Header and uncompressed serialization per Spring fc::k1_recover (see host).",
  },
  spans: {
    kind: "rule",
    ref: `${spring} libraries/chain/webassembly/runtimes/eos-vm.cpp:640 and webassembly/preconditions.hpp:70,140: ` +
      "core_precondition rejects nonempty intersections including between inputs. EOS VM validate_pointer checks bounds.",
  },
};

const signature = "1b174de755b55bd29026d626f7313a5560353dc5175f29c78d79d961b81a0c0436" +
  "0d833ca789bc16d4ee714a6d1a19461d890966e0ec5c074f67be67e631d33aa7";
const digest = "45fd65f6dd062fe7020f11d19fe5c35dc4d425e1479c0968c8e932c208f25399";
const pub = "0407521b8289ec7b603bd60b1d7efc5f7ad91cda280a6bebbe6d95d0ac96ef93fb" +
  "12f99b751dba9238cd35e3c43b44b11474d2a6561afe331ec48c77cd287e438b";
const n = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141n;
const word = (x) => x.toString(16).padStart(64, "0");
const r = signature.slice(2, 66);
const s = signature.slice(66);
const expand = (prefix) => ECDH.convertKey(prefix + word(n + 2n), "secp256k1", "hex", "hex", "uncompressed");
const data = (hex) => ({ data: { hex } });
const sig = { data: { blob: "signature" } };
const hash = { data: { blob: "digest" } };
const zero = data(word(0n));
const empty = { ptr: 0, len: 0 };
const end = 65536;

// Success and failure both check all output bytes, including any unused tail.
function call(id, { signature = sig, digest = hash, key, size = 65, ptr, source = "host" } = {}) {
  const fill = "a5".repeat(size);
  const inputs = { signature, digest, out: { ptr, ...data(fill) } };
  const outputs = { out: key === undefined ? fill : key + fill.slice(key.length) };
  return { id, inputs, expect: { return: key === undefined ? -1 : 0, outputs }, source };
}

function trap(id, signature, digest, out, trap = "access_violation", memory) {
  return { id: `memory/${id}`, memory, inputs: { signature, digest, out }, expect: { trap }, source: "spans" };
}

const cases = [
  call("spring/uncompressed", { key: pub, source: "spring" }),
  call("header/compression-bit", { signature: data("1f" + r + s), key: pub, size: 73 }),
  call("header/high-s-flip-parity", {
    signature: data("1c" + r + word(n - BigInt(`0x${s}`))), key: pub, source: "recovery",
  }),
  call("header/high-x-even", {
    signature: data("1d" + word(2n).repeat(2)), digest: zero, key: expand("02"), source: "recovery",
  }),
  call("header/high-x-odd-maximum", {
    signature: data("22" + word(2n).repeat(2)), digest: zero, key: expand("03"), source: "recovery",
  }),
  call("header/below-minimum", { signature: data("1a" + r + s) }),
  call("header/above-maximum", { signature: data("23" + r + s) }),
  call("header/x-outside-field", { signature: data("1d" + r + s) }),
  call("scalar/r-zero", { signature: data("1b" + word(0n) + s) }),
  call("scalar/s-zero", { signature: data("1b" + r + word(0n)) }),
  call("scalar/r-order", { signature: data("1b" + word(n) + s) }),
  call("scalar/s-order", { signature: data("1b" + r + word(n)) }),
  call("size/signature-64", { signature: data(signature.slice(2)) }),
  call("size/signature-66", { signature: data(signature + "00") }),
  call("size/digest-31", { digest: data(digest.slice(2)) }),
  call("size/digest-33", { digest: data(digest + "00") }),
  call("size/out-64", { size: 64 }),
  call("size/out-empty", { size: 0 }),
  call("memory/adjacent-at-end", {
    signature: { ptr: 0, ...sig }, digest: { ptr: end - 97, ...hash }, ptr: end - 65, key: pub,
  }),
  trap("inputs-overlap", { ptr: 64, ...sig }, { ptr: 128, len: 32 }, { ptr: 200, len: 65 }, "aliasing"),
  trap("output-overlap", sig, { ptr: 64, ...hash }, { ptr: 95, len: 65 }, "aliasing"),
  trap("signature-oob", { ptr: end - 64, len: 65 }, hash, { ptr: 64, len: 65 }),
  trap("digest-oob", sig, { ptr: end - 31, len: 32 }, { ptr: 64, len: 65 }),
  trap("output-oob", sig, hash, { ptr: end - 64, len: 65 }),
  trap("no-memory", empty, empty, empty, "access_violation", "none"),
];
const file = {
  $schema: "host-vectors.schema.json",
  schema_version: 2,
  function: "k1_recover",
  module: "env",
  signature: { params: Array(6).fill("i32"), result: "i32" },
  activation: {
    kind: "protocol_feature",
    feature_name: "CRYPTO_PRIMITIVES",
    feature_digest: "6bcb40a24e49c26d0a60513b6aeb8551d264e4717f306b81a37a5afb3b47cedc",
    before: "setcode_rejected",
  },
  args: [
    { name: "signature", kind: "span" },
    { name: "digest", kind: "span" },
    { name: "out", kind: "out_span" },
  ],
  memory: { pages: 1 },
  blobs: { signature, digest },
  sources,
  cases,
};
writeFileSync(join(process.argv[2], "k1_recover.json"), JSON.stringify(file, null, 1) + "\n");
console.log(`k1_recover: ${cases.length} cases`);
