// Generates env.alt_bn128_{add,mul,pair} (CRYPTO_PRIMITIVES), offline.
//   node tools/host-vectors/gen_bn254.mjs <output-directory>

import { deepStrictEqual, notStrictEqual, strictEqual } from "node:assert";
import { writeFileSync } from "node:fs";
import { join } from "node:path";

const END = 65536;
const spring = "AntelopeIO/spring e6a99f68b";
const host = `${spring} libraries/chain/webassembly/crypto.cpp`;
const tests = `${spring} unittests/crypto_primitives_tests.cpp`;
const bn = `${spring} libraries/libfc/libraries/bn256 @ 161ca72af src/`;
const rule = (ref) => ({ kind: "rule", ref });
const standard = (ref) => ({ kind: "standard", ref });
const hex = (hex) => ({ hex });
const blob = (blob) => ({ blob });
const span = (data, ptr) => ({ ptr, data });
const empty = { ptr: 0, len: 0 };

function writeVectors(name, args, blobs, sources, cases) {
  const file = {
    $schema: "host-vectors.schema.json",
    schema_version: 2,
    function: name,
    module: "env",
    signature: { params: args.flatMap(() => ["i32", "i32"]), result: "i32" },
    activation: {
      kind: "protocol_feature",
      feature_name: "CRYPTO_PRIMITIVES",
      feature_digest: "6bcb40a24e49c26d0a60513b6aeb8551d264e4717f306b81a37a5afb3b47cedc",
      before: "setcode_rejected",
    },
    args,
    memory: { pages: 1 },
    blobs,
    sources: {
      ...sources,
      spans: rule(`${spring} libraries/chain/webassembly/runtimes/eos-vm.cpp:634-636 REGISTER_CF_HOST_FUNCTION; ` +
        "libraries/eos-vm @ e5b1fc79c include/eosio/vm/execution_interface.hpp:24-35 validate_pointer requires in-bounds memory; " +
        "libraries/chain/include/eosio/chain/webassembly/preconditions.hpp:70-92,131-143 core_precondition forbids nonempty intersections even between inputs."),
    },
    cases,
  };
  writeFileSync(join(process.argv[2], `${name}.json`), JSON.stringify(file, null, 1) + "\n");
  console.log(`${name}: ${cases.length} cases`);
}

function trap(id, inputs, trap = "access_violation", memory) {
  return { id: `memory/${id}`, memory, inputs, expect: { trap }, source: "spans" };
}

// EIP-196/197. Work in Fp[i]/(i^2+1), including the real subfield for G1.
// Internally [real, imaginary]; the wire puts the imaginary coefficient first.
const p = 0x30644e72e131a029b85045b68181585d97816a916871ca8d3c208c16d87cfd47n;
const r = 0x30644e72e131a029b85045b68181585d2833e84879b9709143e1f593f0000001n;
const word = (n) => n.toString(16).padStart(64, "0");
const mod = (n) => ((n % p) + p) % p;
const real = (x) => [x, 0n];
const plus = ([a, b], [c, d]) => [mod(a + c), mod(b + d)];
const minus = ([a, b], [c, d]) => [mod(a - c), mod(b - d)];
const times = ([a, b], [c, d]) => [mod(a * c - b * d), mod(a * d + b * c)];
const equal = ([a, b], [c, d]) => a === c && b === d;

function pow(base, exponent) {
  let result = 1n;
  for (; exponent; exponent >>= 1n) {
    if (exponent & 1n) result = (result * base) % p;
    base = (base * base) % p;
  }
  return result;
}

function divide(numerator, [a, b]) {
  const norm = mod(a * a + b * b);
  notStrictEqual(norm, 0n);
  const inverse = pow(norm, p - 2n);
  return times(numerator, [mod(a * inverse), mod(-b * inverse)]);
}

// Affine chord/tangent law, null = infinity. Do not reduce scalars modulo r:
// we also need [r]T for a point T on the twist but outside the G2 subgroup.
function add(A, B) {
  if (!A) return B;
  if (!B) return A;
  const [x, y] = A;
  const [u, v] = B;
  const doubling = equal(x, u);
  if (doubling && equal(plus(y, v), real(0n))) return null;
  const slope = doubling
    ? divide(times(real(3n), times(x, x)), plus(y, y))
    : divide(minus(v, y), minus(u, x));
  const X = minus(times(slope, slope), plus(x, u));
  return [X, minus(times(slope, minus(x, X)), y)];
}

function multiply(point, n) {
  let result = null;
  for (const bit of n.toString(2)) {
    result = add(result, result);
    if (bit === "1") result = add(result, point);
  }
  return result;
}

const negate = ([x, y]) => [x, minus(real(0n), y)];
const g1 = (x, y) => [real(x), real(y)];
const encodeG1 = (point) => point ? word(point[0][0]) + word(point[1][0]) : "00".repeat(64);
const encodeG2 = (point) => point.map(([a, b]) => word(b) + word(a)).join("");
const P = g1(1n, 2n);
const Q = [
  [0x1800deef121f1e76426a00665e5c4479674322d4f75edadd46debd5cd992f6edn, 0x198e9393920d483a7260bfb731fb5d25f1aa493335a9e71297e485b7aef312c2n],
  [0x12c85ea5db8c6deb4aab71808dcb408fe3d1e7690c43d37b4ce6cc0166fa7daan, 0x090689d0585ff075ec9e99ad690c3395bc4b313370b38ef355acdadcd122975bn],
];
const twistB = divide(real(3n), [9n, 1n]);
const twistRhs = (x) => plus(times(times(x, x), x), twistB);
deepStrictEqual(times(Q[1], Q[1]), twistRhs(Q[0]));
strictEqual(multiply(Q, r), null);
strictEqual(multiply(P, r), null);

// For real x, write x^3 + 3/(9+i) = a+bi, b != 0. A square root u+vi
// satisfies 2u^2 = a +/- sqrt(a^2+b^2) and 2uv = b. Since p = 3 mod 4,
// exponentiation gives the root for a square; check the resulting equation.
const sqrt = (x) => pow(x, (p + 1n) / 4n);
function outsideSubgroup() {
  for (let x = 1n; x < p; ++x) {
    const rhs = twistRhs(real(x));
    const [a, b] = rhs;
    const root = sqrt(mod(a * a + b * b));
    for (const sign of [root, -root]) {
      const u = sqrt(mod((a + sign) * ((p + 1n) / 2n)));
      if (!u) continue;
      const y = [u, mod(b * pow(2n * u, p - 2n))];
      if (!equal(times(y, y), rhs)) continue;
      const point = [real(x), y];
      if (multiply(point, r) !== null) return point;
    }
  }
  throw new Error("No non-subgroup twist point found");
}

// Spring crypto_primitives_tests.cpp:50-56,168-174. Check the independent
// affine oracle against both published answers before using it for new cases.
const A = g1(0x222480c9f95409bfa4ac6ae890b9c150bc88542b87b352e92950c340458b0c09n, 0x2976efd698cf23b414ea622b3f720dd9080d679042482ff3668cb2e32cad8ae2n);
const B = g1(0x1bd20beca3d8d28e536d2b5bd3bf36d76af68af5e6c96ca6e5519ba9ff8f5332n, 0x2a53edf6b48bcf5cb1c0b4ad1d36dfce06a79dcd6526f1c386a14d8ce4649844n);
const sum = "16c7c4042e3a725ddbacf197c519c3dcad2bc87dfd9ac7e1e1631154ee0b7d9c19cd640dd28c9811ebaaa095a16b16190d08d6906c4f926fce581985fe35be0e";
const C = g1(0x007c43fcd125b2b13e2521e395a81727710a46b34fe279adbf1b94c72f7f9136n, 0x0db2f980370fb8962751c6ff064f4516a6a93d563388518bb77ab9a6b30755ben);
const scalar = 0x0312ed43559cf8ecbab5221256a56e567aac5035308e3f1d54954d8b97cd1c9bn;
const product = "2d66cdeca5e1715896a5a924c50a149be87ddd2347b862150fbb0fd7d0b1833c11c76319ebefc5379f7aa6d85d40169a612597637242a4bbb39e5cd3b844becd";
strictEqual(encodeG1(add(A, B)), sum);
strictEqual(encodeG1(multiply(C, scalar)), product);

const generator = encodeG1(P);
const negative = encodeG1(negate(P));
const twice = encodeG1(add(P, P));
const infinity = encodeG1(null);
const edge = g1(p - 1n, sqrt(2n)); // (-1)^3 + 3 = 2
strictEqual(mod(edge[1][0] ** 2n), 2n);
const G = blob("generator");
const O = blob("infinity");
const point = (x, y) => hex(word(x) + word(y));
const g1Rule = "bn256.cpp:88-112 g1::unmarshal, gfp.h:66-84 and curve.h:47-57: both coordinates must be < p; except for (0,0) require y^2 = x^3 + 3.";
const oracle = "tools/host-vectors/gen_bn254.mjs: EIP-196/197 affine BigInt addition and double-and-add, checked against Spring alt_bn128_add_test and alt_bn128_mul_test first vectors.";

// Every result byte must change on success, while any extra capacity and
// the entire destination on failure must retain the original sentinel.
function success(id, source, inputs, result, { tail = 0, ptr } = {}) {
  const before = Buffer.from(result, "hex");
  for (let i = 0; i < before.length; ++i) before[i] ^= 0xff;
  const suffix = "a5".repeat(tail);
  const out = span(hex(before.toString("hex") + suffix), ptr);
  return { id, inputs: { ...inputs, result: out }, expect: { return: 0, outputs: { result: result + suffix } }, source };
}

function failure(id, inputs, size = 64, source = "g1") {
  const result = "a5".repeat(size);
  return { id, inputs: { ...inputs, result: span(hex(result)) }, expect: { return: -1, outputs: { result } }, source };
}

function arithmetic(op, cases) {
  const adding = op === "add";
  const name = `alt_bn128_${op}`;
  const [left, right] = adding ? ["op1", "op2"] : ["g1_point", "scalar"];
  const inputs = (a, b) => ({ [left]: a, [right]: b });
  const rhs = adding ? generator : word(2n);
  const width = rhs.length / 2;
  const second = adding ? G : hex(rhs);
  const valid = inputs(span(G), span(second));
  const out = span({ repeat: { byte: "a5", count: 64 } });
  const size = (id, args, len = 64) => failure(`size/${id}`, args, len, "host");
  const entry = `${host}:${adding ? "129-136" : "138-145"} interface::${name}`;
  const operation = adding ? "g1_add" : "g1_scalar_mul";
  writeVectors(name, [
    { name: left, kind: "span" },
    { name: right, kind: "span" },
    { name: "result", kind: "out_span" },
  ], { generator, infinity }, {
    kat: standard(`${tests}:${adding ? "50-56" : "168-174"} ${name}_test first vector.`),
    oracle: { kind: "oracle", ref: oracle },
    host: rule(`${entry}: ${left} must be 64 bytes, ${right} exactly ${width}, result at least 64; bad sizes return -1 without writing. ` +
      "Success writes only the first 64 bytes. See spans for empty and adjacent intervals; both boundary operands yield 2P (see oracle)."),
    g1: rule(`${entry} and ${bn}bn256.cpp:${adding ? "349-360" : "362-372"} ${operation}: unmarshal errors return -1 before writing. ${g1Rule}`),
  }, [
    ...cases,
    size(`${left}-empty-inside-input`, inputs({ ptr: 129, len: 0 }, span(second, 128))),
    size(`${left}-short`, inputs(span(hex(generator.slice(2))), span(second))),
    size(`${left}-long`, inputs(span(hex(generator + "00")), span(second))),
    size(`${right}-empty`, inputs(span(G), span(hex("")))),
    size(`${right}-short`, inputs(span(G), span(hex(rhs.slice(2))))),
    size(`${right}-long`, inputs(span(G), span(hex(rhs + "00")))),
    size("result-short", valid, 63),
    size("result-empty", valid, 0),
    success("memory/adjacent-at-end", "host", inputs(span(G, END - 65 - width - 64), span(second, END - 65 - width)), twice, { ptr: END - 65, tail: 1 }),
    trap("inputs-alias", { ...inputs(span(G, 128), { ptr: 128, len: width }), result: out }, "aliasing"),
    trap("in-place", { ...inputs(span(G, 128), span(second)), result: { ptr: 128, len: 64 } }, "aliasing"),
    trap("result-tail-overlaps-input", { ...inputs(span(G), span(second, 192)), result: { ptr: 128, len: 65 } }, "aliasing"),
    trap(`${left}-oob`, { ...inputs({ ptr: END - 63, len: 64 }, span(second)), result: out }),
    trap(`${right}-oob`, { ...inputs(span(G), { ptr: END - width + 1, len: width }), result: out }),
    trap("result-tail-oob", { ...valid, result: { ptr: END - 64, len: 65 } }),
    trap("no-memory", { ...inputs(empty, empty), result: empty }, "access_violation", "none"),
  ]);
}

const operands = (a, b) => ({ op1: span(a), op2: span(b) });
arithmetic("add", [
  success("spring/distinct-points", "kat", operands(hex(encodeG1(A)), hex(encodeG1(B))), sum),
  success("group/both-infinity", "oracle", operands(O, O), infinity),
  success("group/left-infinity", "oracle", operands(O, G), generator),
  success("group/right-infinity", "oracle", operands(hex(negative), O), negative),
  success("group/inverses", "oracle", operands(G, hex(negative)), infinity),
  success("group/double", "oracle", operands(G, G), twice),
  success("group/triple", "oracle", operands(hex(twice), G), encodeG1(multiply(P, 3n))),
  success("group/x-modulus-minus-one", "oracle", operands(hex(encodeG1(edge)), G), encodeG1(add(edge, P))),
  failure("point/off-curve-left", operands(point(1n, 3n), O)),
  failure("point/off-curve-right", operands(G, point(0n, 1n))),
  failure("point/x-modulus", operands(point(p, 0n), G)),
  failure("point/y-modulus", operands(G, point(0n, p))),
  failure("point/unreduced-generator-x", operands(point(p + 1n, 2n), G), 65),
  failure("point/unreduced-generator-y", operands(O, point(1n, p + 2n))),
]);

const factors = (a, n) => ({ g1_point: span(a), scalar: span(hex(word(n))) });
const maxScalar = (1n << 256n) - 1n;
arithmetic("mul", [
  success("spring/distinct-point", "kat", factors(hex(encodeG1(C)), scalar), product),
  success("group/infinity", "oracle", factors(O, scalar), infinity),
  success("scalar/zero", "oracle", factors(G, 0n), infinity),
  success("scalar/one", "oracle", factors(G, 1n), generator),
  success("scalar/two", "oracle", factors(G, 2n), twice),
  success("scalar/order-minus-one", "oracle", factors(G, r - 1n), negative),
  success("scalar/order", "oracle", factors(G, r), infinity),
  success("scalar/order-plus-one", "oracle", factors(G, r + 1n), generator),
  success("scalar/field-modulus", "oracle", factors(G, p), encodeG1(multiply(P, p))),
  success("scalar/max-uint256", "oracle", factors(G, maxScalar), encodeG1(multiply(P, maxScalar))),
  success("group/x-modulus-minus-one", "oracle", factors(hex(encodeG1(edge)), 2n), encodeG1(add(edge, edge))),
  failure("point/off-curve", factors(point(1n, 1n), 1n)),
  failure("point/off-curve-zero-scalar", factors(point(1n, 0n), 0n)),
  failure("point/x-modulus", factors(point(p, 0n), 2n)),
  failure("point/y-modulus", factors(point(0n, p), 1n)),
  failure("point/unreduced-generator-x", factors(point(p + 1n, 2n), 1n)),
  failure("point/unreduced-generator-y", factors(point(1n, p + 2n), 0n), 65),
]);

// Pairing answers need no pairing implementation: use Spring's published
// nontrivial product, and EIP-197's sum of products of discrete logarithms.
const pairEntry = `${host}:147-154 interface::alt_bn128_pair and ${bn}bn256.cpp:320-347 pairing_check`;
const pairRule = `${pairEntry}: unmarshal both points before skipping infinities; any error returns -1.`;
const H = blob("g2");
const Z = blob("g2_infinity");
const negG = blob("negative");
const outside = blob("outside_subgroup");
const springPair = hex(
  "0f25929bcb43d5a57391564615c9e70a992b10eafa4db109709649cf48c50dd2" +
  "16da2f5cb6be7a0aa72c440c53c9bbdfec6c36c7d515536431b3a865468acbba" +
  "2e89718ad33c8bed92e210e81d1853435399a271913a6520736a4729cf0d51eb" +
  "01a9e2ffa2e92599b68e44de5bcf354fa2642bd4f26b259daa6f7ce3ed57aeb3" +
  "14a9a87b789a58af499b314e13c3d65bede56c07ea2d418d6874857b70763713" +
  "178fb49a2d6cd347dc58973ff49613a20757d0fcc22079f9abd10c3baee24590" +
  "1b9e027bd5cfc2cb5db82d4dc9677ac795ec500ecd47deee3b5da006d6d049b8" +
  "11d7511c78158de484232fc68daf8a45cf217d1c2fae693ff5871e8752d73b21");
const pairs = (data, ptr) => ({ g1_g2_pairs: span(data, ptr) });
function pairing(id, source, result, ...parts) {
  const data = parts.length === 1 ? parts[0] : { concat: parts };
  return { id, inputs: pairs(data), expect: { return: result }, source };
}
const badTwist = hex(encodeG2([real(0n), real(1n)]));
const g2 = encodeG2(Q);
writeVectors("alt_bn128_pair", [{ name: "g1_g2_pairs", kind: "span" }], {
  generator, infinity, negative, g2, g2_infinity: "00".repeat(128), outside_subgroup: encodeG2(outsideSubgroup()),
}, {
  kat: standard(`${tests}:298-320 alt_bn128_pair_test test1: two nontrivial pairs, true (0).`),
  product: rule(`${pairEntry}: product identity returns 0, nonidentity 1. EIP-197: sum of products of generator coefficients modulo r, empty sum zero. ` +
    "See also bn256 test/bn256_test.cpp:274-282 for the false generator pair. " + oracle),
  length: rule(`${pairEntry}: lengths not divisible by 64 + 128 return -1.`),
  g1: rule(`${pairRule} ${g1Rule}`),
  g2: rule(`${pairRule} bn256.cpp:168-202 g2::unmarshal, gfp.h:66-84 and twist.h:49-63: all four components must be < p; except for infinity require y^2 = x^3 + 3/(9+i) and [r]Q = O.`),
  subgroup: rule(`${pairRule} bn256.cpp:168-202 g2::unmarshal calls twist.h:49-63 is_on_curve, which requires [r]T = O. ` +
    "gen_bn254.mjs outsideSubgroup selects the first positive real x with a twist solution satisfying [r]T != O by unreduced affine multiplication."),
}, [
  pairing("spring/two-pairs", "kat", 0, springPair, H),
  pairing("product/empty", "product", 0, hex("")),
  pairing("product/both-infinity", "product", 0, O, Z),
  pairing("product/g1-infinity", "product", 0, O, H),
  pairing("product/g2-infinity", "product", 0, G, Z),
  pairing("product/generators-false", "product", 1, G, H),
  pairing("product/repeated-false", "product", 1, G, H, G, H),
  pairing("product/cancel-g1", "product", 0, G, H, negG, H),
  pairing("product/cancel-g2", "product", 0, G, H, G, hex(encodeG2(negate(Q)))),
  pairing("product/bilinear", "product", 0, hex(twice), H, negG, hex(encodeG2(add(Q, Q)))),
  pairing("product/nonidentity-after-cancellation", "product", 1, G, H, negG, H, G, H),
  pairing("point/g1-x-modulus", "g1", -1, point(p, 0n), H),
  pairing("point/g1-unreduced-y", "g1", -1, point(1n, p + 2n), H),
  pairing("point/g1-off-curve-with-g2-infinity", "g1", -1, point(1n, 3n), Z),
  pairing("point/g2-off-curve", "g2", -1, G, badTwist),
  pairing("point/invalid-second-pair", "g2", -1, G, H, O, badTwist),
  pairing("point/g2-x-imag-modulus", "g2", -1, G, hex(word(p) + "00".repeat(96))),
  pairing("point/g2-y-real-modulus", "g2", -1, G, hex("00".repeat(96) + word(p))),
  pairing("point/g2-unreduced-x-real", "g2", -1, G, hex(encodeG2([[Q[0][0] + p, Q[0][1]], Q[1]]))),
  pairing("point/g2-unreduced-y-imag", "g2", -1, G, hex(encodeG2([Q[0], [Q[1][0], Q[1][1] + p]]))),
  pairing("point/g2-outside-subgroup", "subgroup", -1, G, outside),
  pairing("point/g2-outside-subgroup-with-g1-infinity", "subgroup", -1, O, outside),
  pairing("size/one-byte", "length", -1, hex("00")),
  pairing("size/one-short", "length", -1, hex(generator.slice(2)), H),
  pairing("size/one-long", "length", -1, G, H, hex("00")),
  pairing("size/second-short", "length", -1, G, H, negG, hex(g2.slice(0, -2))),
  { id: "memory/empty-at-end", inputs: pairs(hex(""), END), expect: { return: 0 }, source: "product" },
  { id: "memory/pair-at-end", inputs: pairs({ concat: [G, H] }, END - 192), expect: { return: 1 }, source: "product" },
  trap("empty-past-end", { g1_g2_pairs: { ptr: END + 1, len: 0 } }),
  trap("one-byte-oob", { g1_g2_pairs: { ptr: END - 191, len: 192 } }),
  trap("no-memory", { g1_g2_pairs: empty }, "access_violation", "none"),
]);
