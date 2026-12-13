// Generates the host-function vector file for `env.ed25519_verify`.
//
//   bun tools/host-vectors/gen_ed25519.mjs <output.json>      (node >= 20 works too)
//
// The output is deterministic: no randomness, no clock, no network.
//
// The cases come from an implementation of RFC 8032 written here with BigInt, independent
// of any node's verification library. Two cross-checks run on every case:
//
//   * every signature this file produces with an RFC 8032 seed must be byte-identical to the
//     one the runtime's built-in Ed25519 (node:crypto) produces, and the RFC 8032 section
//     7.1 vectors must come out exactly as published;
//   * the runtime's built-in verifier is asked about every case. Where its verdict differs
//     from the expected outcome the case is tagged `builtin-verifier:accept`, which marks an
//     input on which verification libraries are known to disagree.
//
// Expected outcomes of the edge cases follow the strict rule set stated in STRICT below.
// That is a model of the rule, not a run of a node: the runner is what checks a node
// against it, and until a second node implementation confirms them these cases stay
// `observed`.

import { createHash, createPrivateKey, createPublicKey, sign, verify } from "node:crypto";
import { writeFileSync } from "node:fs";

// --- edwards25519 -------------------------------------------------------------------------

const P = 2n ** 255n - 19n;
const L = 2n ** 252n + 27742317777372353535851937790883648493n;
const mod = (a, m = P) => ((a % m) + m) % m;
function pow(base, exp, m = P) {
  let result = 1n;
  base = mod(base, m);
  while (exp > 0n) {
    if (exp & 1n) result = (result * base) % m;
    base = (base * base) % m;
    exp >>= 1n;
  }
  return result;
}
const inv = (a) => pow(a, P - 2n);
const D = mod(-121665n * inv(121666n));
const SQRT_M1 = pow(2n, (P - 1n) / 4n);

// Extended coordinates (X:Y:Z:T), a = -1; the unified addition is complete on this curve.
const point = (x, y) => ({ X: x, Y: y, Z: 1n, T: mod(x * y) });
const IDENTITY = point(0n, 1n);
function add(p, q) {
  const A = mod((p.Y - p.X) * (q.Y - q.X));
  const B = mod((p.Y + p.X) * (q.Y + q.X));
  const C = mod(p.T * 2n * D * q.T);
  const Dd = mod(p.Z * 2n * q.Z);
  const E = B - A, F = Dd - C, G = Dd + C, H = B + A;
  return { X: mod(E * F), Y: mod(G * H), T: mod(E * H), Z: mod(F * G) };
}
function mul(k, p) {
  let result = IDENTITY;
  let addend = p;
  while (k > 0n) {
    if (k & 1n) result = add(result, addend);
    addend = add(addend, addend);
    k >>= 1n;
  }
  return result;
}
const neg = (p) => ({ X: mod(-p.X), Y: p.Y, Z: p.Z, T: mod(-p.T) });
const equal = (p, q) =>
  mod(p.X * q.Z - q.X * p.Z) === 0n && mod(p.Y * q.Z - q.Y * p.Z) === 0n;
const isIdentity = (p) => equal(p, IDENTITY);
const isSmallOrder = (p) => isIdentity(mul(8n, p));

const fromLE = (bytes) => bytes.reduceRight((acc, b) => (acc << 8n) | BigInt(b), 0n);
function toLE(n, len) {
  const out = Buffer.alloc(len);
  for (let i = 0; i < len; i++) {
    out[i] = Number(n & 0xffn);
    n >>= 8n;
  }
  return out;
}
function encode(p) {
  const zi = inv(p.Z);
  const x = mod(p.X * zi);
  const y = mod(p.Y * zi);
  return toLE(y | ((x & 1n) << 255n), 32);
}
// RFC 8032 section 5.1.3, but permissive: a y of p or more is reduced, and x = 0 with the
// sign bit set is accepted. `canonical` says whether the encoding was the unique one.
function decode(bytes) {
  const n = fromLE(bytes);
  const sign = n >> 255n;
  const yRaw = n & ((1n << 255n) - 1n);
  const y = mod(yRaw);
  const u = mod(y * y - 1n);
  const v = mod(D * y * y + 1n);
  let x = mod(u * pow(v, 3n) * pow(u * pow(v, 7n), (P - 5n) / 8n));
  const vxx = mod(v * x * x);
  if (vxx !== u) {
    if (vxx !== mod(-u)) return null;
    x = mod(x * SQRT_M1);
  }
  if ((x & 1n) !== sign) x = mod(-x);
  return { point: point(x, y), canonical: yRaw < P && !(x === 0n && sign === 1n) };
}
const BASE = decode(Buffer.from("58" + "66".repeat(31), "hex")).point;

const sha512 = (...parts) => createHash("sha512").update(Buffer.concat(parts)).digest();
const challenge = (rEnc, aEnc, msg) => mod(fromLE(sha512(rEnc, aEnc, msg)), L);

function keyFromSeed(seed) {
  const h = sha512(seed);
  const a = (fromLE(h.subarray(0, 32)) & ((1n << 254n) - 8n)) | (1n << 254n);
  return { seed, a, prefix: h.subarray(32), pub: encode(mul(a, BASE)) };
}
function signRfc(key, msg) {
  const r = mod(fromLE(sha512(key.prefix, msg)), L);
  const rEnc = encode(mul(r, BASE));
  const s = mod(r + challenge(rEnc, key.pub, msg) * key.a, L);
  return Buffer.concat([rEnc, toLE(s, 32)]);
}

// The strict rule set the expected outcomes of the edge cases follow:
//   1. S is less than the group order L;
//   2. A and R decode to points of the curve;
//   3. neither A nor R has small order (order 1, 2, 4 or 8);
//   4. [S]B = R + [k]A holds exactly (no multiplication by the cofactor), with
//      k = SHA-512(R || A || M) reduced modulo L, taken over the bytes as given.
function strictVerify(pub, msg, sig) {
  const s = fromLE(sig.subarray(32));
  if (s >= L) return false;
  const a = decode(pub);
  const r = decode(sig.subarray(0, 32));
  if (!a || !r) return false;
  if (isSmallOrder(a.point) || isSmallOrder(r.point)) return false;
  const k = challenge(sig.subarray(0, 32), pub, msg);
  return equal(mul(s, BASE), add(r.point, mul(k, a.point)));
}

// The runtime's built-in Ed25519, used as a second implementation.
const PKCS8_PREFIX = Buffer.from("302e020100300506032b657004220420", "hex");
const SPKI_PREFIX = Buffer.from("302a300506032b6570032100", "hex");
function builtinSign(seed, msg) {
  const key = createPrivateKey({
    key: Buffer.concat([PKCS8_PREFIX, seed]),
    format: "der",
    type: "pkcs8",
  });
  return sign(null, msg, key);
}
function builtinVerify(pub, msg, sig) {
  try {
    const key = createPublicKey({
      key: Buffer.concat([SPKI_PREFIX, pub]),
      format: "der",
      type: "spki",
    });
    return verify(null, msg, key, sig);
  } catch {
    return false;
  }
}

// --- building the file ---------------------------------------------------------------------

const MAX_MESSAGE = 65536;
const hex = (bytes) => Buffer.from(bytes).toString("hex");
const check = (ok, what) => {
  if (!ok) throw new Error(`self-check failed: ${what}`);
};
const cases = [];
const ids = new Set();

function bytesOf(data) {
  // Long runs of one byte are written as `repeat`, as the format allows.
  if (data.length > 1024 && data.every((b) => b === data[0])) {
    return { repeat: { byte: hex([data[0]]), count: data.length } };
  }
  return { hex: hex(data) };
}

// A call with every span placed by the runner.
function verifyCase({ id, description, tags, msg, sig, pub, expect, source }) {
  check(!ids.has(id), `duplicate id ${id}`);
  ids.add(id);
  const allTags = [...tags];
  if (sig.length === 64 && pub.length === 32 && msg.length <= MAX_MESSAGE) {
    const builtin = builtinVerify(pub, msg, sig);
    if (builtin !== (expect === 0)) {
      allTags.push(`builtin-verifier:${builtin ? "accept" : "reject"}`);
    }
  }
  cases.push({
    id,
    description,
    tags: allTags,
    inputs: {
      msg: { data: bytesOf(msg) },
      sig: { data: bytesOf(sig) },
      pub: { data: bytesOf(pub) },
    },
    expect: { return: expect },
    source,
  });
}

const ascii = (text) => Buffer.from(text, "ascii");
const seedFor = (label) => sha512(ascii(`host-vectors ed25519 seed ${label}`)).subarray(0, 32);
const messageOf = (len) => {
  const out = Buffer.alloc(len);
  for (let i = 0; i < len; i++) out[i] = (i * 31 + len) & 0xff;
  return out;
};

// 1. RFC 8032 section 7.1. The published public keys and signatures are stated here and
//    must be reproduced by both implementations, or generation stops.
const RFC = [
  {
    name: "test-1",
    seed: "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
    pub: "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
    msg: "",
    sig: "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155" +
      "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
  },
  {
    name: "test-2",
    seed: "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
    pub: "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
    msg: "72",
    sig: "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da" +
      "085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00",
  },
  {
    name: "test-3",
    seed: "c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7",
    pub: "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025",
    msg: "af82",
    sig: "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac" +
      "18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a",
  },
];
for (const v of RFC) {
  const key = keyFromSeed(Buffer.from(v.seed, "hex"));
  const msg = Buffer.from(v.msg, "hex");
  const sig = signRfc(key, msg);
  check(hex(key.pub) === v.pub, `RFC 8032 ${v.name} public key`);
  check(hex(sig) === v.sig, `RFC 8032 ${v.name} signature`);
  check(hex(builtinSign(key.seed, msg)) === v.sig, `RFC 8032 ${v.name} built-in signature`);
  verifyCase({
    id: `rfc8032/${v.name}`,
    description: `RFC 8032 section 7.1 ${v.name.toUpperCase().replace("-", " ")}`,
    tags: ["accept"],
    msg,
    sig,
    pub: key.pub,
    expect: 0,
    source: "rfc8032",
  });
}

// 2. Valid signatures over messages of lengths around the SHA-512 block and at the limit.
const signer = keyFromSeed(seedFor("signer"));
const other = keyFromSeed(seedFor("other"));
function validSignature(key, msg) {
  const sig = signRfc(key, msg);
  check(hex(builtinSign(key.seed, msg)) === hex(sig), `signature over ${msg.length} bytes`);
  check(strictVerify(key.pub, msg, sig), `strict rule accepts ${msg.length} bytes`);
  check(builtinVerify(key.pub, msg, sig), `built-in accepts ${msg.length} bytes`);
  return sig;
}
for (const len of [0, 1, 32, 63, 64, 65, 111, 112, 127, 128, 129, 1024, MAX_MESSAGE]) {
  const msg = messageOf(len);
  verifyCase({
    id: `valid/message-${len}-bytes`,
    description: `valid signature over a ${len}-byte message`,
    tags: ["accept"],
    msg,
    sig: validSignature(signer, msg),
    pub: signer.pub,
    expect: 0,
    source: "oracle",
  });
}

// 3. One change to a valid call makes it invalid.
const baseMsg = ascii("host function vectors");
const baseSig = validSignature(signer, baseMsg);
const flip = (bytes, at, bit) => {
  const out = Buffer.from(bytes);
  out[at] ^= 1 << bit;
  return out;
};
const tampered = [
  ["message-first-bit", "first bit of the message flipped", flip(baseMsg, 0, 0), baseSig, signer.pub],
  ["message-last-bit", "last bit of the message flipped", flip(baseMsg, baseMsg.length - 1, 7), baseSig, signer.pub],
  ["message-truncated", "last byte of the message removed", baseMsg.subarray(0, baseMsg.length - 1), baseSig, signer.pub],
  ["message-extended", "a zero byte appended to the message", Buffer.concat([baseMsg, Buffer.alloc(1)]), baseSig, signer.pub],
  ["r-first-bit", "first bit of R flipped", baseMsg, flip(baseSig, 0, 0), signer.pub],
  ["r-sign-bit", "sign bit of R flipped", baseMsg, flip(baseSig, 31, 7), signer.pub],
  ["s-first-bit", "first bit of S flipped", baseMsg, flip(baseSig, 32, 0), signer.pub],
  ["key-first-bit", "first bit of the public key flipped", baseMsg, baseSig, flip(signer.pub, 0, 0)],
  ["key-sign-bit", "sign bit of the public key flipped", baseMsg, baseSig, flip(signer.pub, 31, 7)],
  ["other-key", "a different, valid public key", baseMsg, baseSig, other.pub],
  ["other-signature", "the other key's signature over the same message", baseMsg, validSignature(other, baseMsg), signer.pub],
  ["zero-signature", "an all-zero signature", baseMsg, Buffer.alloc(64), signer.pub],
];
for (const [name, description, msg, sig, pub] of tampered) {
  check(!strictVerify(pub, msg, sig), `strict rule rejects ${name}`);
  check(!builtinVerify(pub, msg, sig), `built-in rejects ${name}`);
  verifyCase({ id: `tampered/${name}`, description, tags: ["reject"], msg, sig, pub, expect: -1, source: "oracle" });
}

// 4. Sizes and the message limit: -1 without a trap, whatever the bytes are.
const sizes = [
  ["signature-63-bytes", "signature one byte short", baseMsg, baseSig.subarray(0, 63), signer.pub],
  ["signature-65-bytes", "signature with a zero byte appended", baseMsg, Buffer.concat([baseSig, Buffer.alloc(1)]), signer.pub],
  ["signature-empty", "empty signature", baseMsg, Buffer.alloc(0), signer.pub],
  ["key-31-bytes", "public key one byte short", baseMsg, baseSig, signer.pub.subarray(0, 31)],
  ["key-33-bytes", "public key with a zero byte appended", baseMsg, baseSig, Buffer.concat([signer.pub, Buffer.alloc(1)])],
  ["key-empty", "empty public key", baseMsg, baseSig, Buffer.alloc(0)],
  ["all-empty", "every span empty", Buffer.alloc(0), Buffer.alloc(0), Buffer.alloc(0)],
];
for (const [name, description, msg, sig, pub] of sizes) {
  verifyCase({ id: `size/${name}`, description, tags: ["size"], msg, sig, pub, expect: -1, source: "host-rule" });
}
{
  // A correct signature over a message one byte past the limit is still -1.
  const msg = Buffer.alloc(MAX_MESSAGE + 1, 0x61);
  const sig = validSignature(signer, msg);
  verifyCase({
    id: "size/message-64-kib-plus-1",
    description: "valid signature over a message one byte past the 64 KiB limit",
    tags: ["size"],
    msg,
    sig,
    pub: signer.pub,
    expect: -1,
    source: "host-rule",
  });
}

// 5. Inputs on which verification rules differ. Expected outcomes follow STRICT above.
//
// T8 is a point of order 8: [L] of a curve point outside the prime-order subgroup.
let T8 = null;
for (let y = 2n; T8 === null; y++) {
  const candidate = decode(toLE(y, 32));
  if (!candidate) continue;
  const torsion = mul(L, candidate.point);
  if (!isIdentity(mul(4n, torsion))) T8 = torsion;
}
check(isIdentity(mul(8n, T8)) && !isIdentity(mul(4n, T8)), "T8 has order 8");
const T4 = mul(2n, T8);
const T2 = mul(4n, T8);
check(hex(encode(T2)) === "ec" + "ff".repeat(30) + "7f", "the point of order 2 is (0, -1)");

// Finds a message for which `accept(k)` holds, k being the challenge for (R, A, message).
function grind(label, rEnc, aEnc, accept) {
  for (let counter = 0; ; counter++) {
    const msg = ascii(`host-vectors ed25519 ${label} ${counter}`);
    if (accept(challenge(rEnc, aEnc, msg))) return msg;
  }
}
// Signs with a chosen secret scalar and nonce, for keys and nonces that are not of the form
// RFC 8032 produces.
const sigWith = (aScalar, r, rEnc, aEnc, msg) =>
  Buffer.concat([rEnc, toLE(mod(r + challenge(rEnc, aEnc, msg) * aScalar, L), 32)]);
const nonce = (label) => mod(fromLE(sha512(ascii(`host-vectors ed25519 nonce ${label}`))), L);

function edge({ name, description, msg, sig, pub, cofactorless, cofactored }) {
  const expect = strictVerify(pub, msg, sig) ? 0 : -1;
  // The two plain verification equations, with no check on the order or encoding of points.
  const s = fromLE(sig.subarray(32));
  const a = decode(pub);
  const r = decode(sig.subarray(0, 32));
  let plain = false;
  let times8 = false;
  if (a && r) {
    const k = challenge(sig.subarray(0, 32), pub, msg);
    const left = mul(s, BASE);
    const right = add(r.point, mul(k, a.point));
    plain = equal(left, right);
    times8 = equal(mul(8n, left), mul(8n, right));
  }
  check(plain === cofactorless, `${name}: cofactorless equation`);
  check(times8 === cofactored, `${name}: cofactored equation`);
  const tags = ["edge"];
  if (plain) tags.push("equation:cofactorless-holds");
  else if (times8) tags.push("equation:cofactored-only");
  else tags.push("equation:fails");
  verifyCase({ id: `edge/${name}`, description, tags, msg, sig, pub, expect, source: "observed" });
  return expect;
}

// 5a. S is not reduced: S + L satisfies the same equation as S.
{
  const sig = Buffer.from(baseSig);
  const sPlusL = fromLE(baseSig.subarray(32)) + L;
  check(sPlusL < 2n ** 256n, "S + L fits in 32 bytes");
  toLE(sPlusL, 32).copy(sig, 32);
  const expect = edge({
    name: "s-plus-group-order",
    description: "valid signature with the group order added to S (RFC 8032 requires S < L)",
    msg: baseMsg,
    sig,
    pub: signer.pub,
    cofactorless: true,
    cofactored: true,
  });
  check(expect === -1, "S + L is rejected");
}

// 5b. Small-order public keys. With A of small order, [k]A vanishes for suitable k, so a
//     signature exists that any message-independent forger can produce.
{
  const identityEnc = encode(IDENTITY);
  for (const [name, order, A] of [["order-8", 8n, T8], ["order-4", 4n, T4], ["order-2", 2n, T2]]) {
    const aEnc = encode(A);
    const msg = grind(`small-order key ${name}`, identityEnc, aEnc, (k) => k % order === 0n);
    edge({
      name: `key-${name}-r-identity-s-zero`,
      description: `public key of order ${order}, R the identity, S zero, message chosen so [k]A vanishes`,
      msg,
      sig: Buffer.concat([identityEnc, Buffer.alloc(32)]),
      pub: aEnc,
      cofactorless: true,
      cofactored: true,
    });
  }
  // A the identity: R = [s]B, S = s verifies for every message.
  const s = nonce("identity key");
  edge({
    name: "key-identity",
    description: "public key the identity; R = [s]B and S = s satisfy the equation for any message",
    msg: baseMsg,
    sig: Buffer.concat([encode(mul(s, BASE)), toLE(s, 32)]),
    pub: identityEnc,
    cofactorless: true,
    cofactored: true,
  });
  // The identity in two encodings that are not the canonical one.
  const yPlusP = toLE(1n + P, 32); // y = p + 1
  const negativeZero = Buffer.from(identityEnc);
  negativeZero[31] |= 0x80; // x = 0 with the sign bit set
  check(decode(yPlusP) && !decode(yPlusP).canonical, "y = p + 1 is a non-canonical identity");
  check(decode(negativeZero) && !decode(negativeZero).canonical, "sign bit on x = 0 is non-canonical");
  for (const [name, what, aEnc] of [
    ["key-identity-y-not-reduced", "y = p + 1", yPlusP],
    ["key-identity-sign-bit-set", "x = 0 with the sign bit set", negativeZero],
  ]) {
    edge({
      name,
      description: `public key the identity in a non-canonical encoding (${what}); R = [s]B, S = s`,
      msg: baseMsg,
      sig: Buffer.concat([encode(mul(s, BASE)), toLE(s, 32)]),
      pub: aEnc,
      cofactorless: true,
      cofactored: true,
    });
  }
}

// 5c. Small-order R with an ordinary key: S = k * a makes [S]B = [k]A, so the equation
//     fails by exactly R, which the cofactor removes.
{
  const rEnc = encode(T8);
  const msg = ascii("host-vectors ed25519 small-order R");
  edge({
    name: "r-order-8",
    description: "R of order 8 with an ordinary key and S = k * a; holds only after multiplying by 8",
    msg,
    sig: sigWith(signer.a, 0n, rEnc, signer.pub, msg),
    pub: signer.pub,
    cofactorless: false,
    cofactored: true,
  });
}
// R the identity with an ordinary key: S = k * a gives [S]B = [k]A = R + [k]A, so the
// equation holds as written. Every other rule passes too, so the small-order check on R is
// the only one that rejects this input.
{
  const rEnc = encode(IDENTITY);
  const msg = ascii("host-vectors ed25519 identity R ordinary key");
  check(!isSmallOrder(decode(signer.pub).point), "the signer key is not of small order");
  const expect = edge({
    name: "r-identity-key-ordinary",
    description:
      "R the identity with an ordinary key and S = k * a; the equation holds, and only the small-order check on R rejects it",
    msg,
    sig: sigWith(signer.a, 0n, rEnc, signer.pub, msg),
    pub: signer.pub,
    cofactorless: true,
    cofactored: true,
  });
  check(expect === -1, "strict verification rejects an identity R");
}

// 5d. Mixed-order points: a prime-order point plus T8. They are not of small order, so a
//     check for small order does not catch them.
{
  const mixedKey = encode(add(mul(signer.a, BASE), T8));
  check(!isSmallOrder(decode(mixedKey).point), "mixed-order key is not of small order");
  check(!isIdentity(mul(L, decode(mixedKey).point)), "mixed-order key is outside the subgroup");
  const r = nonce("mixed-order key");
  const rEnc = encode(mul(r, BASE));
  // [k]T8 vanishes when k is a multiple of 8, and then the plain equation holds.
  const holds = grind("mixed-order key, k multiple of 8", rEnc, mixedKey, (k) => k % 8n === 0n);
  const accepted = edge({
    name: "key-mixed-order-k-multiple-of-8",
    description: "public key = [a]B + (order-8 point), message chosen so k is a multiple of 8; the plain equation holds",
    msg: holds,
    sig: sigWith(signer.a, r, rEnc, mixedKey, holds),
    pub: mixedKey,
    cofactorless: true,
    cofactored: true,
  });
  check(accepted === 0, "the strict rule accepts a mixed-order key when the plain equation holds");
  const fails = grind("mixed-order key, k odd", rEnc, mixedKey, (k) => k % 2n === 1n);
  edge({
    name: "key-mixed-order-k-odd",
    description: "public key = [a]B + (order-8 point), k odd; holds only after multiplying by 8",
    msg: fails,
    sig: sigWith(signer.a, r, rEnc, mixedKey, fails),
    pub: mixedKey,
    cofactorless: false,
    cofactored: true,
  });

  const mixedR = encode(add(mul(r, BASE), T8));
  const msg = ascii("host-vectors ed25519 mixed-order R");
  edge({
    name: "r-mixed-order",
    description: "R = [r]B + (order-8 point) with an ordinary key and S = r + k * a; holds only after multiplying by 8",
    msg,
    sig: sigWith(signer.a, r, mixedR, signer.pub, msg),
    pub: signer.pub,
    cofactorless: false,
    cofactored: true,
  });
}

// 5e. Bytes that are not a point of the curve.
{
  let notOnCurve = null;
  for (let y = 2n; notOnCurve === null; y++) if (!decode(toLE(y, 32))) notOnCurve = toLE(y, 32);
  for (const [name, description, sig, pub] of [
    ["key-not-on-curve", "public key bytes that are not a point of the curve", baseSig, notOnCurve],
    ["r-not-on-curve", "R bytes that are not a point of the curve", Buffer.concat([notOnCurve, baseSig.subarray(32)]), signer.pub],
  ]) {
    edge({ name, description, msg: baseMsg, sig, pub, cofactorless: false, cofactored: false });
  }
}

// 6. The host boundary: where spans sit in linear memory. Three pages are 196608 bytes.
const MEMORY_BYTES = 3 * 65536;
const emptyMsgSig = validSignature(signer, Buffer.alloc(0));
function memoryCase(id, description, memory, inputs, expect) {
  check(!ids.has(id), `duplicate id ${id}`);
  ids.add(id);
  cases.push({ id, description, tags: ["memory"], ...(memory ? { memory } : {}), inputs, expect, source: "observed" });
}
const placedSig = { data: { hex: hex(emptyMsgSig) } };
const placedPub = { data: { hex: hex(signer.pub) } };
memoryCase("memory/empty-message-ptr-zero", "empty message at pointer 0", null,
  { msg: { ptr: 0, len: 0 }, sig: placedSig, pub: placedPub }, { return: 0 });
memoryCase("memory/empty-message-ptr-at-end", "empty message whose pointer equals the memory size", null,
  { msg: { ptr: MEMORY_BYTES, len: 0 }, sig: placedSig, pub: placedPub }, { return: 0 });
memoryCase("memory/empty-message-ptr-past-end", "empty message whose pointer is one past the memory size", null,
  { msg: { ptr: MEMORY_BYTES + 1, len: 0 }, sig: placedSig, pub: placedPub }, { trap: "access_violation" });
memoryCase("memory/key-ends-at-end", "public key occupying the last 32 bytes of memory", null,
  { msg: { ptr: 0, len: 0 }, sig: placedSig, pub: { ptr: MEMORY_BYTES - 32, data: { hex: hex(signer.pub) } } }, { return: 0 });
memoryCase("memory/key-one-past-end", "public key span reaching one byte past the end of memory", null,
  { msg: { ptr: 0, len: 0 }, sig: placedSig, pub: { ptr: MEMORY_BYTES - 31, len: 32 } }, { trap: "access_violation" });
memoryCase("memory/no-memory", "module without memory, every span (0, 0)", "none",
  { msg: { ptr: 0, len: 0 }, sig: { ptr: 0, len: 0 }, pub: { ptr: 0, len: 0 } }, { trap: "access_violation" });
memoryCase("memory/message-overlaps-signature", "non-empty message and signature spans overlap", null,
  { msg: { ptr: 256, len: 8 }, sig: { ptr: 256, data: { hex: hex(baseSig) } }, pub: { ptr: 4096, data: { hex: hex(signer.pub) } } },
  { trap: "aliasing" });
memoryCase("memory/signature-overlaps-key", "signature and public key spans overlap", null,
  { msg: { ptr: 0, len: 0 }, sig: { ptr: 256, data: { hex: hex(emptyMsgSig) } }, pub: { ptr: 288, len: 32 } },
  { trap: "aliasing" });

const file = {
  $schema: "host-vectors.schema.json",
  schema_version: 1,
  function: "ed25519_verify",
  module: "env",
  signature: { params: ["i32", "i32", "i32", "i32", "i32", "i32"], result: "i32" },
  activation: {
    kind: "genesis",
    note: "available from genesis on chains whose specification lists it; no protocol feature",
  },
  args: [
    { name: "msg", kind: "span" },
    { name: "sig", kind: "span", note: "R || S, 64 bytes" },
    { name: "pub", kind: "span", note: "32 bytes" },
  ],
  memory: { pages: 3 },
  limits: { max_message_size: MAX_MESSAGE },
  sources: {
    rfc8032: { kind: "standard", ref: "RFC 8032 section 7.1, TEST 1 to TEST 3" },
    oracle: {
      kind: "oracle",
      ref: "tools/host-vectors/gen_ed25519.mjs: RFC 8032 implemented with BigInt; signatures byte-identical to, and rejections confirmed by, the runtime's built-in Ed25519",
    },
    "host-rule": {
      kind: "rule",
      ref: "a signature that is not 64 bytes, a key that is not 32 bytes, or a message above max_message_size returns -1 without verifying",
    },
    observed: {
      kind: "observed",
      ref: "expected outcomes computed from the strict rule set in tools/host-vectors/gen_ed25519.mjs and matched by antelope-rust; not confirmed against a second node implementation. A `builtin-verifier:` tag marks an input a second verification library judges differently",
    },
  },
  cases,
};
writeFileSync(process.argv[2], JSON.stringify(file, null, 1) + "\n");

const by = (pick) => {
  const counts = {};
  for (const c of cases) for (const key of [pick(c)].flat()) counts[key] = (counts[key] ?? 0) + 1;
  return counts;
};
console.log(`${cases.length} cases`);
console.log("by source:", JSON.stringify(by((c) => c.source)));
console.log("by outcome:", JSON.stringify(by((c) => (c.expect.trap ? `trap:${c.expect.trap}` : `return:${c.expect.return}`))));
for (const c of cases.filter((c) => c.tags.some((t) => t.startsWith("builtin-verifier:")))) {
  console.log(`differs: ${c.id} expect ${c.expect.return}, ${c.tags.filter((t) => t.includes(":")).join(", ")}`);
}
