// Generates the host-function vector files for the ModernCryptoV2 point functions:
// env.ed25519_point_add, env.ed25519_weighted_sum, env.secp256k1_point_add and
// env.secp256k1_weighted_sum.
//
//   bun tools/host-vectors/gen_curve_ops.mjs <output-directory>   (node >= 20 works too)
//
// The output is deterministic: no randomness, no clock, no network.
//
// Every expected point comes from the affine BigInt group laws in this file, which share no
// code with a node's curve library. Before writing anything the script compares its Ed25519
// arithmetic with the public keys the runtime's built-in Ed25519 derives, and its secp256k1
// arithmetic with the secret and public key pairs of BIP-340 test vectors 0 to 3 (and with the
// runtime's ECDH public keys where the runtime has the curve); it stops if any of them differ.

import { strictEqual, notStrictEqual, ok } from "node:assert";
import { createECDH, createHash, createPrivateKey, createPublicKey } from "node:crypto";
import { writeFileSync } from "node:fs";
import { join } from "node:path";

const sha256 = (...parts) => {
  const h = createHash("sha256");
  for (const p of parts) h.update(p);
  return h.digest();
};
const sha512 = (b) => createHash("sha512").update(b).digest();
const mod = (a, m) => ((a % m) + m) % m;
function pow(base, exp, m) {
  let result = 1n;
  base = mod(base, m);
  for (; exp > 0n; exp >>= 1n) {
    if (exp & 1n) result = (result * base) % m;
    base = (base * base) % m;
  }
  return result;
}
const inv = (a, m) => pow(a, m - 2n, m);
const leBytes = (n, len = 32) => {
  const out = Buffer.alloc(len);
  for (let i = 0; i < len; ++i, n >>= 8n) out[i] = Number(n & 0xffn);
  return out;
};
const beBytes = (n, len = 32) => Buffer.from(leBytes(n, len)).reverse();
const leInt = (b) => [...b].reduceRight((acc, byte) => (acc << 8n) | BigInt(byte), 0n);
const beInt = (b) => [...b].reduce((acc, byte) => (acc << 8n) | BigInt(byte), 0n);
const toHex = (b) => Buffer.from(b).toString("hex");

// --- Ed25519 (RFC 8032 section 5.1) -------------------------------------------------------

const EP = (1n << 255n) - 19n;
const EL = (1n << 252n) + 27742317777372353535851937790883648493n;
const ED = mod(-121665n * inv(121666n, EP), EP);
const SQRT_M1 = pow(2n, (EP - 1n) / 4n, EP);
const E_IDENTITY = { x: 0n, y: 1n };

// The twisted Edwards addition law is complete on this curve: it needs no special cases.
function edAdd(p, q) {
  const t = mod(ED * p.x * q.x * p.y * q.y, EP);
  return {
    x: mod((p.x * q.y + q.x * p.y) * inv(1n + t, EP), EP),
    y: mod((p.y * q.y + p.x * q.x) * inv(1n - t, EP), EP),
  };
}
function edMul(k, p) {
  let r = E_IDENTITY;
  for (let addend = p; k > 0n; k >>= 1n, addend = edAdd(addend, addend)) {
    if (k & 1n) r = edAdd(r, addend);
  }
  return r;
}
const edEq = (p, q) => p.x === q.x && p.y === q.y;
const edNeg = (p) => ({ x: mod(-p.x, EP), y: p.y });
function edEncode(p) {
  const out = leBytes(p.y);
  out[31] |= Number(p.x & 1n) << 7;
  return out;
}
// RFC 8032 section 5.1.3. Returns null where the host must refuse the encoding.
function edDecode(bytes) {
  if (bytes.length !== 32) return null;
  const sign = bytes[31] >> 7;
  const y = leInt(bytes) & ((1n << 255n) - 1n);
  if (y >= EP) return null;
  const u = mod(y * y - 1n, EP);
  const v = mod(ED * y * y + 1n, EP);
  let x = pow(u * inv(v, EP), (EP + 3n) / 8n, EP);
  if (mod(v * x * x, EP) !== u) x = mod(x * SQRT_M1, EP);
  if (mod(v * x * x, EP) !== u) return null;
  if (x === 0n && sign === 1) return null;
  if (Number(x & 1n) !== sign) x = mod(-x, EP);
  return { x, y };
}
const edScalar = (bytes) => leInt(bytes) % EL;

const EB = edDecode(Buffer.from("5866666666666666666666666666666666666666666666666666666666666666", "hex"));
ok(EB && EB.y === mod(4n * inv(5n, EP), EP) && (EB.x & 1n) === 0n, "base point decodes");
ok(edEq(edMul(EL, EB), E_IDENTITY), "L * B is the identity");

// --- secp256k1 (SEC 2) --------------------------------------------------------------------

const KP = 0xfffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2fn;
const KN = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141n;
const KG = {
  x: 0x79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798n,
  y: 0x483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8n,
};
// Affine chord and tangent law; null is the point at infinity.
function kAdd(p, q) {
  if (p === null) return q;
  if (q === null) return p;
  let lam;
  if (p.x === q.x) {
    if (p.y !== q.y || p.y === 0n) return null;
    lam = mod(3n * p.x * p.x * inv(2n * p.y, KP), KP);
  } else {
    lam = mod((q.y - p.y) * inv(q.x - p.x, KP), KP);
  }
  const x = mod(lam * lam - p.x - q.x, KP);
  return { x, y: mod(lam * (p.x - x) - p.y, KP) };
}
function kMul(k, p) {
  let r = null;
  for (let addend = p; k > 0n; k >>= 1n, addend = kAdd(addend, addend)) {
    if (k & 1n) r = kAdd(r, addend);
  }
  return r;
}
const kNeg = (p) => ({ x: p.x, y: mod(-p.y, KP) });
const kEncode = (p) => Buffer.concat([Buffer.from([p.y & 1n ? 3 : 2]), beBytes(p.x)]);
// Compressed SEC1 only. Returns null where the host must refuse the encoding.
function kDecode(bytes) {
  if (bytes.length !== 33 || (bytes[0] !== 2 && bytes[0] !== 3)) return null;
  const x = beInt(bytes.subarray(1));
  if (x >= KP) return null;
  const rhs = mod(x * x * x + 7n, KP);
  let y = pow(rhs, (KP + 1n) / 4n, KP);
  if (mod(y * y, KP) !== rhs) return null;
  if (Number(y & 1n) !== (bytes[0] & 1)) y = mod(-y, KP);
  return { x, y };
}
const kScalar = (bytes) => beInt(bytes) % KN;
strictEqual(kMul(KN, KG), null, "n * G is the point at infinity");

// --- checks against the runtime's own curve code ------------------------------------------

const PKCS8_ED25519 = Buffer.from("302e020100300506032b657004220420", "hex");
for (const label of ["a", "b", "c", "d"]) {
  const seed = sha256(`gen_curve_ops ed25519 seed ${label}`);
  const der = createPublicKey(
    createPrivateKey({ key: Buffer.concat([PKCS8_ED25519, seed]), format: "der", type: "pkcs8" }),
  ).export({ format: "der", type: "spki" });
  const h = sha512(seed).subarray(0, 32);
  h[0] &= 248;
  h[31] &= 127;
  h[31] |= 64;
  // The clamped scalar is not reduced: multiply by it as it is.
  strictEqual(toHex(edEncode(edMul(leInt(h), EB))), toHex(der.subarray(der.length - 32)), "Ed25519 public key");
}
// Bitcoin BIP-340 test-vectors.csv, rows 0 to 3: secret key and x-only public key.
for (const [secret, publicX] of [
  ["0000000000000000000000000000000000000000000000000000000000000003", "f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9"],
  ["b7e151628aed2a6abf7158809cf4f3c762e7160f38b4da56a784d9045190cfef", "dff1d77f2a671c5f36183726db2341be58feae1da2deced843240f7b502ba659"],
  ["c90fdaa22168c234c4c6628b80dc1cd129024e088a67cc74020bbea63b14e5c9", "dd308afec5777e13121fa72b9cc1b7cc0139715309b086c960e18fd969774eb8"],
  ["0b432b2677937381aef05bb02a66ecd012773062cf3fa2549e44f58ed2401710", "25d1dff95105f5253c4022f628a996ad3a0d95fbf21d468a1b33f8c160d8f517"],
]) {
  strictEqual(toHex(beBytes(kMul(BigInt("0x" + secret), KG).x)), publicX, "BIP-340 public key");
}
// Not every runtime has this curve in its built-in ECDH. The files do not depend on it.
let ecdh = null;
try {
  ecdh = createECDH("secp256k1");
} catch {}
for (const label of ecdh ? ["a", "b", "c", "d"] : []) {
  const k = sha256(`gen_curve_ops secp256k1 key ${label}`);
  ecdh.setPrivateKey(k);
  strictEqual(toHex(kEncode(kMul(beInt(k) % KN, KG))), toHex(ecdh.getPublicKey(null, "compressed")), "secp256k1 public key");
}

// --- the files ----------------------------------------------------------------------------

const END = 65536;
const FEATURE_DIGEST = (() => {
  const u32 = (n) => {
    const b = Buffer.alloc(4);
    b.writeUInt32LE(n);
    return b;
  };
  const description = sha256("ANTELOPE_MODERN_CRYPTO_V2_PROTOCOL_FEATURE_V1");
  return toHex(sha256(u32(0), description, Buffer.from([0]), u32(500003)));
})();
const hex = (b) => ({ hex: typeof b === "string" ? b : toHex(b) });
const blob = (name) => ({ blob: name });
const span = (data, ptr) => ({ ptr, data });
const empty = { ptr: 0, len: 0 };

const SOURCES = (name, rule) => ({
  oracle: {
    kind: "oracle",
    ref: "tools/host-vectors/gen_curve_ops.mjs: affine BigInt group laws for Ed25519 (RFC 8032 section 5.1) and secp256k1 (SEC 2), checked against the generating runtime's built-in Ed25519 public-key derivation and the secp256k1 key pairs of BIP-340 test vectors 0 to 3",
  },
  "host-rule": { kind: "rule", ref: `env.${name} (ModernCryptoV2, docs/modern-crypto-v2.md "Contract ABI"): ${rule}` },
  observed: {
    kind: "observed",
    ref: "antelope-rust ModernCryptoV2 host boundary (OOB and no-memory trap access_violation); to be confirmed against a second node implementation",
  },
  "spring-precondition": {
    kind: "rule",
    ref: "Spring libraries/chain/include/eosio/chain/webassembly/preconditions.hpp core_precondition/is_aliasing (lines 131-143), attached to every function registered through REGISTER_HOST_FUNCTION or REGISTER_CF_HOST_FUNCTION in webassembly/runtimes/eos-vm.cpp: no two non-empty span arguments may overlap, inputs and outputs alike, and an empty span overlaps nothing. The check runs before the function body, so it precedes every length rule. This function is not in Spring; a Spring-family node that registers it through those macros applies the rule. Derived from the macro, not from a run of this function on such a node.",
  },
});

function writeVectors(name, args, blobs, rule, cases) {
  const ids = new Set(cases.map((c) => c.id));
  strictEqual(ids.size, cases.length, `${name}: duplicate case id`);
  const file = {
    $schema: "host-vectors.schema.json",
    schema_version: 2,
    function: name,
    module: "env",
    signature: { params: args.flatMap(() => ["i32", "i32"]), result: "i32" },
    activation: {
      kind: "protocol_feature",
      feature_name: "MODERN_CRYPTO_V2",
      feature_digest: FEATURE_DIGEST,
      before: "setcode_rejected",
    },
    args,
    memory: { pages: 1 },
    blobs,
    sources: SOURCES(name, rule),
    cases,
  };
  writeFileSync(join(process.argv[2], `${name}.json`), JSON.stringify(file, null, 1) + "\n");
  console.log(`${name}: ${cases.length} cases`);
}

// One family of cases for a function with two inputs and one `width`-byte output.
// On success every output byte must change; on -1 the output must keep its sentinel.
function family(first, second, width) {
  const inputs = (a, b) => ({ [first]: a, [second]: b });
  const success = (id, description, a, b, result, source = "oracle", ptr) => {
    const before = Buffer.from(result);
    for (let i = 0; i < before.length; ++i) before[i] ^= 0xff;
    return {
      id,
      description,
      inputs: { ...inputs(a, b), result: span(hex(before), ptr) },
      expect: { return: 0, outputs: { result: toHex(result) } },
      source,
    };
  };
  const failure = (id, description, a, b, source = "host-rule", size = width) => {
    const sentinel = "a5".repeat(size);
    return {
      id,
      description,
      inputs: { ...inputs(a, b), result: span(hex(sentinel)) },
      expect: { return: -1, outputs: { result: sentinel } },
      source,
    };
  };
  const out = span({ repeat: { byte: "a5", count: width } });
  const trap = (id, description, ins, kind = "aliasing", memory) => ({
    id: `memory/${id}`,
    description,
    memory,
    inputs: ins,
    expect: { trap: kind },
    source: kind === "aliasing" ? "spring-precondition" : "observed",
  });
  // `a` and `b` are valid inputs as bytes, `result` is what they produce.
  const memory = (a, b, result) => {
    const [la, lb] = [a.length, b.length];
    const at = END - la - lb - width;
    return [
      success(
        "memory/adjacent-at-end",
        "the three spans are back to back with no gap and end at the last byte of memory; spans that only touch do not overlap",
        span(hex(a), at),
        span(hex(b), at + la),
        result,
        "spring-precondition",
        END - width,
      ),
      trap("inputs-alias", `${first} and ${second} start at the same address`, { ...inputs(span(hex(a), 128), { ptr: 128, len: lb }), result: out }),
      trap("inputs-overlap-by-one-byte", `the last byte of ${first} is the first byte of ${second}`, {
        ...inputs(span(hex(a), 128), { ptr: 128 + la - 1, len: lb }),
        result: out,
      }),
      trap("in-place", `result starts at the address of ${first}`, { ...inputs(span(hex(a), 128), span(hex(b), 4096)), result: { ptr: 128, len: width } }),
      trap("result-tail-overlaps-input", `the last byte of result is the first byte of ${second}`, {
        ...inputs(span(hex(a), 128), span(hex(b), 4096)),
        result: { ptr: 4096 - width + 1, len: width },
      }),
      trap("overlap-precedes-size-rule", `a ${first} one byte short would return -1 on its own; it overlaps ${second}, so the call traps first`, {
        ...inputs({ ptr: 128, len: la - 1 }, span(hex(b), 128)),
        result: out,
      }),
      {
        ...failure(
          "memory/empty-input-inside-other",
          `an empty ${first} whose address lies inside ${second} overlaps nothing, so the call reaches the length rule and returns -1`,
          { ptr: 4100, len: 0 },
          span(hex(b), 4096),
          "spring-precondition",
        ),
      },
      trap(`${first}-oob`, `${first} reaches one byte past the end of memory`, { ...inputs({ ptr: END - la + 1, len: la }, span(hex(b), 4096)), result: out }, "access_violation"),
      trap(`${second}-oob`, `${second} reaches one byte past the end of memory`, { ...inputs(span(hex(a), 128), { ptr: END - lb + 1, len: lb }), result: out }, "access_violation"),
      trap("result-oob", "result reaches one byte past the end of memory", { ...inputs(span(hex(a), 128), span(hex(b), 4096)), result: { ptr: END - width + 1, len: width } }, "access_violation"),
      trap("no-memory", "module without memory, every span (0, 0)", { ...inputs(empty, empty), result: empty }, "access_violation", "none"),
    ];
  };
  return { success, failure, memory };
}

const concatBlobs = (name, count) => ({ concat: Array.from({ length: count }, () => blob(name)) });
const POINT_ARGS = (note) => [
  { name: "a", kind: "span", note },
  { name: "b", kind: "span", note },
  { name: "result", kind: "out_span", note },
];
const SUM_ARGS = (scalarNote, pointNote) => [
  { name: "scalars", kind: "span", note: scalarNote },
  { name: "points", kind: "span", note: `N points back to back, each a ${pointNote}` },
  { name: "result", kind: "out_span", note: pointNote },
];

// --- Ed25519 files ------------------------------------------------------------------------

{
  const B = edEncode(EB);
  const B2 = edMul(2n, EB);
  const B3 = edMul(3n, EB);
  const negB = edEncode(edNeg(EB));
  const identity = edEncode(E_IDENTITY);
  const order2 = edEncode({ x: 0n, y: EP - 1n });
  // A point of order 8: clear the prime-order part of a curve point, then look for order 8.
  let T8 = null;
  for (let y = 2n; T8 === null; ++y) {
    const q = edDecode(leBytes(y));
    if (q === null) continue;
    const t = edMul(EL, q);
    if (!edEq(edMul(4n, t), E_IDENTITY)) T8 = t;
  }
  ok(edEq(edMul(8n, T8), E_IDENTITY) && !edEq(edMul(4n, T8), E_IDENTITY), "T8 has order 8");
  const t8 = edEncode(T8);
  let offCurve = null;
  for (let y = 2n; offCurve === null; ++y) if (edDecode(leBytes(y)) === null) offCurve = leBytes(y);
  // y = p and y = p + 1 name the points with y = 0 and y = 1 in a non-canonical way.
  const yIsP = leBytes(EP);
  const yIsPPlus1 = leBytes(EP + 1n);
  notStrictEqual(edDecode(leBytes(0n)), null, "y = 0 is on the curve");
  for (const bad of [yIsP, yIsPPlus1, offCurve]) strictEqual(edDecode(bad), null);
  const withSign = (b) => {
    const out = Buffer.from(b);
    out[31] |= 0x80;
    return out;
  };
  for (const bad of [withSign(identity), withSign(order2), Buffer.alloc(32, 0xff)]) strictEqual(edDecode(bad), null);
  for (const good of [B, negB, identity, order2, t8]) strictEqual(toHex(edEncode(edDecode(good))), toHex(good));

  const pointNote = "32-byte canonical compressed Edwards point (RFC 8032 section 5.1.2)";

  {
    const { success, failure, memory } = family("a", "b", 32);
    const add = (a, b) => edEncode(edAdd(edDecode(a), edDecode(b)));
    const sum = (id, description, a, b, source) => success(id, description, span(hex(a)), span(hex(b)), add(a, b), source);
    const reject = (id, description, a, b) => {
      ok(edDecode(a) === null || edDecode(b) === null, id);
      return failure(id, description, span(hex(a)), span(hex(b)));
    };
    const b2 = edEncode(B2);
    writeVectors("ed25519_point_add", POINT_ARGS(pointNote), undefined,
      "a, b and result are 32 bytes each; a wrong length, a point that is not on the curve or an encoding that is not canonical returns -1 and leaves result unchanged. The identity and points of small order are valid operands and valid results.",
      [
        sum("group/base-plus-two-base", "B + 2B = 3B", B, b2),
        sum("group/two-base-plus-base", "2B + B = 3B", b2, B),
        sum("group/double-from-two-copies", "B + B = 2B, from two separate copies of B", B, B),
        sum("group/base-plus-identity", "B + identity = B", B, identity),
        sum("group/identity-plus-base", "identity + B = B", identity, B),
        sum("group/identity-plus-identity", "identity + identity = identity", identity, identity),
        sum("group/inverses", "B + (-B) = identity; the identity is a valid result", B, negB),
        sum("group/order-2-twice", "(0, -1) + (0, -1) = identity", order2, order2),
        sum("group/order-8-plus-base", "a point of order 8 plus B", t8, B),
        sum("group/order-8-twice", "a point of order 8 doubled has order 4", t8, t8),
        reject("point/a-not-on-curve", "a has a y coordinate with no matching x", offCurve, B),
        reject("point/b-not-on-curve", "b has a y coordinate with no matching x", B, offCurve),
        reject("point/a-y-equals-p", "a encodes y = p, a non-canonical name for y = 0", yIsP, B),
        reject("point/b-y-equals-p-plus-1", "b encodes y = p + 1, a non-canonical name for the identity", B, yIsPPlus1),
        reject("point/identity-with-sign-bit", "the identity with the sign bit set: x is 0, so the sign bit must be clear", withSign(identity), B),
        reject("point/order-2-with-sign-bit", "(0, -1) with the sign bit set", B, withSign(order2)),
        reject("point/all-ff", "32 bytes of ff: y is above p", Buffer.alloc(32, 0xff), B),
        failure("size/a-31-bytes", "a is one byte short", span(hex(B.subarray(0, 31))), span(hex(B))),
        failure("size/a-33-bytes", "a is one byte long", span(hex(Buffer.concat([B, Buffer.from([0])]))), span(hex(B))),
        failure("size/a-empty", "a is empty", { ptr: 0, len: 0 }, span(hex(B))),
        failure("size/b-31-bytes", "b is one byte short", span(hex(B)), span(hex(B.subarray(0, 31)))),
        failure("size/b-33-bytes", "b is one byte long", span(hex(B)), span(hex(Buffer.concat([B, Buffer.from([0])])))),
        failure("size/result-31-bytes", "result is one byte short; nothing is written", span(hex(B)), span(hex(b2)), "host-rule", 31),
        failure("size/result-33-bytes", "result is one byte long; nothing is written, not even the first 32 bytes", span(hex(B)), span(hex(b2)), "host-rule", 33),
        failure("size/result-empty", "result is empty", span(hex(B)), span(hex(b2)), "host-rule", 0),
        ...memory(B, b2, edEncode(B3)),
      ]);
  }

  {
    const { success, failure, memory } = family("scalars", "points", 32);
    const scalar = (n) => leBytes(n);
    const weighted = (scalars, points) => {
      let acc = E_IDENTITY;
      for (let i = 0; i < scalars.length; ++i) acc = edAdd(acc, edMul(edScalar(scalars[i]), edDecode(points[i])));
      return edEncode(acc);
    };
    const sum = (id, description, scalars, points) =>
      success(id, description, span(hex(Buffer.concat(scalars))), span(hex(Buffer.concat(points))), weighted(scalars, points));
    const derived = (label) => sha256(`gen_curve_ops ed25519 scalar ${label}`);
    const p5 = edEncode(edMul(5n, EB));
    const p7 = edEncode(edMul(7n, EB));
    const one = scalar(1n);
    const blobs = { one: toHex(one), base: toHex(B) };
    const many = (n) => edEncode(edMul(BigInt(n), EB));
    writeVectors("ed25519_weighted_sum", SUM_ARGS("N scalars back to back, each 32 bytes little-endian, reduced modulo the subgroup order L before use", pointNote), blobs,
      "scalars holds N 32-byte scalars and points N 32-byte points, 1 <= N <= 128, and result is 32 bytes. Any other length, a point that is not on the curve or an encoding that is not canonical returns -1 and leaves result unchanged. Every scalar is reduced modulo L before it multiplies its point, including a point of small order.",
      [
        sum("single/one-times-base", "1 * B = B", [one], [B]),
        sum("single/zero-times-base", "0 * B = identity", [scalar(0n)], [B]),
        sum("single/two-times-base", "2 * B", [scalar(2n)], [B]),
        sum("single/order-minus-one", "(L - 1) * B = -B", [scalar(EL - 1n)], [B]),
        sum("single/order", "L * B = identity: the scalar reduces to 0", [scalar(EL)], [B]),
        sum("single/order-plus-one", "(L + 1) * B = B: the scalar reduces to 1", [scalar(EL + 1n)], [B]),
        sum("single/all-ff-scalar", "a scalar of 32 ff bytes is reduced modulo L", [Buffer.alloc(32, 0xff)], [B]),
        sum("single/derived-scalar", "a full-width scalar times 5B", [derived("a")], [p5]),
        sum("single/identity-point", "a scalar times the identity is the identity", [derived("b")], [identity]),
        sum("torsion/one-times-order-8", "1 * T for T of order 8", [one], [t8]),
        sum("torsion/eight-times-order-8", "8 * T = identity", [scalar(8n)], [t8]),
        sum("torsion/order-times-order-8", "L * T = identity: L reduces to 0 before it multiplies, although L is not a multiple of 8", [scalar(EL)], [t8]),
        sum("torsion/order-plus-one-times-order-8", "(L + 1) * T = T, for the same reason", [scalar(EL + 1n)], [t8]),
        sum("multi/two-terms", "2 * B + 3 * 5B = 17B", [scalar(2n), scalar(3n)], [B, p5]),
        sum("multi/cancel", "1 * B + (L - 1) * B = identity", [one, scalar(EL - 1n)], [B, B]),
        sum("multi/three-derived", "three full-width scalars over B, 5B and 7B", [derived("c"), derived("d"), derived("e")], [B, p5, p7]),
        sum("multi/with-torsion-term", "a prime-order term plus a term of order 8", [derived("f"), scalar(3n)], [p7, t8]),
        success("count/128-terms", "128 terms of 1 * B = 128B, the largest count", span(concatBlobs("one", 128)), span(concatBlobs("base", 128)), many(128)),
        failure("count/129-terms", "129 terms is one over the limit", span(concatBlobs("one", 129)), span(concatBlobs("base", 129))),
        failure("count/zero-terms", "both arrays empty", { ptr: 0, len: 0 }, { ptr: 0, len: 0 }),
        failure("point/second-not-on-curve", "the second of two points is not on the curve", span(hex(Buffer.concat([one, one]))), span(hex(Buffer.concat([B, offCurve])))),
        failure("point/y-equals-p", "the point encodes y = p", span(hex(one)), span(hex(yIsP))),
        failure("point/identity-with-sign-bit", "the identity with the sign bit set", span(hex(one)), span(hex(withSign(identity)))),
        failure("point/zero-scalar-does-not-excuse-bad-point", "0 * (a point that is not on the curve) is still refused", span(hex(scalar(0n))), span(hex(offCurve))),
        failure("size/scalars-31-bytes", "scalars is one byte short of one scalar", span(hex(one.subarray(0, 31))), span(hex(B))),
        failure("size/scalars-33-bytes", "scalars is one byte over one scalar", span(hex(Buffer.concat([one, Buffer.from([0])]))), span(hex(B))),
        failure("size/two-scalars-one-point", "two scalars and one point", span(hex(Buffer.concat([one, one]))), span(hex(B))),
        failure("size/one-scalar-two-points", "one scalar and two points", span(hex(one)), span(hex(Buffer.concat([B, B])))),
        failure("size/points-33-bytes", "points is one byte over one point", span(hex(one)), span(hex(Buffer.concat([B, Buffer.from([0])])))),
        failure("size/result-31-bytes", "result is one byte short; nothing is written", span(hex(one)), span(hex(B)), "host-rule", 31),
        failure("size/result-33-bytes", "result is one byte long; nothing is written", span(hex(one)), span(hex(B)), "host-rule", 33),
        ...memory(scalar(2n), B, edEncode(B2)),
      ]);
  }
}

// --- secp256k1 files ----------------------------------------------------------------------

{
  const G = kEncode(KG);
  const G2 = kMul(2n, KG);
  const G3 = kMul(3n, KG);
  const negG = kEncode(kNeg(KG));
  const g2 = kEncode(G2);
  const g5 = kEncode(kMul(5n, KG));
  const g7 = kEncode(kMul(7n, KG));
  const prefixed = (prefix, x) => Buffer.concat([Buffer.from([prefix]), beBytes(x)]);
  const xNoPoint = prefixed(2, 0n);
  strictEqual(kDecode(xNoPoint), null, "no point has x = 0");
  const xIsP = prefixed(2, KP);
  const xAllFf = prefixed(3, (1n << 256n) - 1n);
  for (const good of [G, negG, g2, g5]) strictEqual(toHex(kEncode(kDecode(good))), toHex(good));
  const uncompressed = Buffer.concat([Buffer.from([4]), beBytes(KG.x), beBytes(KG.y)]);
  const pointNote = "33-byte compressed SEC1 secp256k1 point (prefix 02 or 03)";

  {
    const { success, failure, memory } = family("a", "b", 33);
    const sum = (id, description, a, b) => {
      const r = kAdd(kDecode(a), kDecode(b));
      notStrictEqual(r, null, id);
      return success(id, description, span(hex(a)), span(hex(b)), kEncode(r));
    };
    const reject = (id, description, a, b) => {
      const [p, q] = [kDecode(a), kDecode(b)];
      ok(p === null || q === null || kAdd(p, q) === null, id);
      return failure(id, description, span(hex(a)), span(hex(b)));
    };
    writeVectors("secp256k1_point_add", POINT_ARGS(pointNote), undefined,
      "a, b and result are 33 bytes each; a wrong length, a prefix other than 02 or 03, an x coordinate that is not below the field prime or has no point, or a sum at infinity returns -1 and leaves result unchanged.",
      [
        sum("group/generator-plus-two-generator", "G + 2G = 3G", G, g2),
        sum("group/two-generator-plus-generator", "2G + G = 3G", g2, G),
        sum("group/double-from-two-copies", "G + G = 2G, from two separate copies of G", G, G),
        sum("group/five-plus-seven", "5G + 7G = 12G", g5, g7),
        sum("group/negated-operand", "2G + (-G) = G", g2, negG),
        reject("group/inverses", "G + (-G) is the point at infinity, which has no 33-byte encoding", G, negG),
        reject("point/a-x-has-no-point", "a has x = 0, and no point has that x", xNoPoint, G),
        reject("point/b-x-has-no-point", "b has x = 0", G, xNoPoint),
        reject("point/a-x-equals-p", "a encodes x = p", xIsP, G),
        reject("point/b-x-all-ff", "b encodes x = 2^256 - 1", G, xAllFf),
        reject("point/prefix-00", "a has prefix 00", prefixed(0, KG.x), G),
        reject("point/prefix-01", "a has prefix 01", prefixed(1, KG.x), G),
        reject("point/prefix-04", "a has prefix 04 on 33 bytes", prefixed(4, KG.x), G),
        reject("point/prefix-06", "b has the hybrid prefix 06", G, prefixed(6, KG.x)),
        reject("point/all-zero", "33 zero bytes", Buffer.alloc(33), G),
        failure("size/a-32-bytes", "a is the bare x coordinate, 32 bytes", span(hex(G.subarray(1))), span(hex(G))),
        failure("size/a-34-bytes", "a is one byte long", span(hex(Buffer.concat([G, Buffer.from([0])]))), span(hex(G))),
        failure("size/a-uncompressed", "a is the 65-byte uncompressed encoding of G", span(hex(uncompressed)), span(hex(G))),
        failure("size/a-empty", "a is empty", { ptr: 0, len: 0 }, span(hex(G))),
        failure("size/b-32-bytes", "b is one byte short", span(hex(G)), span(hex(G.subarray(0, 32)))),
        failure("size/b-34-bytes", "b is one byte long", span(hex(G)), span(hex(Buffer.concat([G, Buffer.from([0])])))),
        failure("size/result-32-bytes", "result is one byte short; nothing is written", span(hex(G)), span(hex(g2)), "host-rule", 32),
        failure("size/result-34-bytes", "result is one byte long; nothing is written", span(hex(G)), span(hex(g2)), "host-rule", 34),
        failure("size/result-empty", "result is empty", span(hex(G)), span(hex(g2)), "host-rule", 0),
        ...memory(G, g2, kEncode(G3)),
      ]);
  }

  {
    const { success, failure, memory } = family("scalars", "points", 33);
    const scalar = (n) => beBytes(n);
    const weighted = (scalars, points) => {
      let acc = null;
      for (let i = 0; i < scalars.length; ++i) acc = kAdd(acc, kMul(kScalar(scalars[i]), kDecode(points[i])));
      return acc;
    };
    const sum = (id, description, scalars, points) => {
      const r = weighted(scalars, points);
      notStrictEqual(r, null, id);
      return success(id, description, span(hex(Buffer.concat(scalars))), span(hex(Buffer.concat(points))), kEncode(r));
    };
    const infinite = (id, description, scalars, points) => {
      strictEqual(weighted(scalars, points), null, id);
      return failure(id, description, span(hex(Buffer.concat(scalars))), span(hex(Buffer.concat(points))));
    };
    const derived = (label) => sha256(`gen_curve_ops secp256k1 scalar ${label}`);
    const one = scalar(1n);
    const blobs = { one: toHex(one), generator: toHex(G) };
    writeVectors("secp256k1_weighted_sum", SUM_ARGS("N scalars back to back, each 32 bytes big-endian, reduced modulo the curve order n before use", pointNote), blobs,
      "scalars holds N 32-byte scalars and points N 33-byte points, 1 <= N <= 128, and result is 33 bytes. Any other length, a point the single-point rules refuse, or a sum at infinity returns -1 and leaves result unchanged. Every scalar is reduced modulo n before it multiplies its point.",
      [
        sum("single/one-times-generator", "1 * G = G", [one], [G]),
        sum("single/two-times-generator", "2 * G", [scalar(2n)], [G]),
        sum("single/order-minus-one", "(n - 1) * G = -G", [scalar(KN - 1n)], [G]),
        sum("single/order-plus-one", "(n + 1) * G = G: the scalar reduces to 1", [scalar(KN + 1n)], [G]),
        sum("single/all-ff-scalar", "a scalar of 32 ff bytes is reduced modulo n", [Buffer.alloc(32, 0xff)], [G]),
        sum("single/derived-scalar", "a full-width scalar times 5G", [derived("a")], [g5]),
        infinite("single/zero-times-generator", "0 * G is the point at infinity", [scalar(0n)], [G]),
        infinite("single/order-times-generator", "n * G is the point at infinity: the scalar reduces to 0", [scalar(KN)], [G]),
        sum("multi/two-terms", "2 * G + 3 * 5G = 17G", [scalar(2n), scalar(3n)], [G, g5]),
        sum("multi/three-derived", "three full-width scalars over G, 5G and 7G", [derived("b"), derived("c"), derived("d")], [G, g5, g7]),
        sum("multi/zero-term-ignored", "0 * 5G + 1 * G = G", [scalar(0n), one], [g5, G]),
        infinite("multi/cancel", "1 * G + 1 * (-G) is the point at infinity", [one, one], [G, negG]),
        success("count/128-terms", "128 terms of 1 * G = 128G, the largest count", span(concatBlobs("one", 128)), span(concatBlobs("generator", 128)), kEncode(kMul(128n, KG))),
        failure("count/129-terms", "129 terms is one over the limit", span(concatBlobs("one", 129)), span(concatBlobs("generator", 129))),
        failure("count/zero-terms", "both arrays empty", { ptr: 0, len: 0 }, { ptr: 0, len: 0 }),
        failure("point/second-has-no-point", "the second of two points has x = 0", span(hex(Buffer.concat([one, one]))), span(hex(Buffer.concat([G, xNoPoint])))),
        failure("point/x-equals-p", "the point encodes x = p", span(hex(one)), span(hex(xIsP))),
        failure("point/prefix-04", "the point has prefix 04 on 33 bytes", span(hex(one)), span(hex(prefixed(4, KG.x)))),
        failure("point/zero-scalar-does-not-excuse-bad-point", "0 * (an encoding with no point) plus 1 * G is still refused", span(hex(Buffer.concat([scalar(0n), one]))), span(hex(Buffer.concat([xNoPoint, G])))),
        failure("size/scalars-31-bytes", "scalars is one byte short of one scalar", span(hex(one.subarray(0, 31))), span(hex(G))),
        failure("size/scalars-33-bytes", "scalars is one byte over one scalar", span(hex(Buffer.concat([one, Buffer.from([0])]))), span(hex(G))),
        failure("size/two-scalars-one-point", "two scalars and one point", span(hex(Buffer.concat([one, one]))), span(hex(G))),
        failure("size/one-scalar-two-points", "one scalar and two points", span(hex(one)), span(hex(Buffer.concat([G, G])))),
        failure("size/points-32-bytes", "points is one byte short of one point", span(hex(one)), span(hex(G.subarray(0, 32)))),
        failure("size/result-32-bytes", "result is one byte short; nothing is written", span(hex(one)), span(hex(G)), "host-rule", 32),
        failure("size/result-34-bytes", "result is one byte long; nothing is written", span(hex(one)), span(hex(G)), "host-rule", 34),
        ...memory(scalar(2n), G, kEncode(G2)),
      ]);
  }
}
