// Generates the host-function vector file for `env.ed25519_verify_batch` (ModernCryptoV2).
//
//   bun tools/host-vectors/gen_ed25519_batch.mjs <output.json>      (node >= 20 works too)
//
// The output is deterministic: no randomness, no clock, no network.
//
// Uses an independent pure-BigInt RFC 8032 Ed25519 implementation cross-checked against
// `node:crypto` Ed25519 and RFC 8032 section 7.1 TEST 1..3.

import { createHash, createPrivateKey, sign } from "node:crypto";
import { writeFileSync } from "node:fs";

// --- edwards25519 (RFC 8032) --------------------------------------------------------------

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
const equal = (p, q) =>
  mod(p.X * q.Z - q.X * p.Z) === 0n && mod(p.Y * q.Z - q.Y * p.Z) === 0n;
const isIdentity = (p) => equal(p, IDENTITY);
const isSmallOrder = (p) => isIdentity(mul(8n, p));

const fromLE = (bytes) => bytes.reduceRight((acc, b) => (acc << 8n) | BigInt(b), 0n);
function toLE(n, len) {
  const out = Buffer.alloc(len);
  let v = n;
  for (let i = 0; i < len; i++) {
    out[i] = Number(v & 0xffn);
    v >>= 8n;
  }
  return out;
}
function encode(p) {
  const zi = inv(p.Z);
  const x = mod(p.X * zi);
  const y = mod(p.Y * zi);
  return toLE(y | ((x & 1n) << 255n), 32);
}
function decode(bytes) {
  const n = fromLE(bytes);
  const signBit = n >> 255n;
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
  if ((x & 1n) !== signBit) x = mod(-x);
  return { point: point(x, y), canonical: yRaw < P && !(x === 0n && signBit === 1n) };
}
const BASE = decode(Buffer.from("58" + "66".repeat(31), "hex")).point;

const sha256 = (...parts) => createHash("sha256").update(Buffer.concat(parts)).digest();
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

const PKCS8_PREFIX = Buffer.from("302e020100300506032b657004220420", "hex");
function builtinSign(seed, msg) {
  const key = createPrivateKey({
    key: Buffer.concat([PKCS8_PREFIX, seed]),
    format: "der",
    type: "pkcs8",
  });
  return sign(null, msg, key);
}

function validSig(key, msg) {
  const sig = signRfc(key, msg);
  check(sig.equals(builtinSign(key.seed, msg)), "BigInt Ed25519 matches node:crypto");
  return sig;
}

function modernCryptoV2FeatureDigest() {
  const desc = sha256(Buffer.from("ANTELOPE_MODERN_CRYPTO_V2_PROTOCOL_FEATURE_V1", "utf8"));
  const header = Buffer.alloc(4);
  header.writeUInt32LE(0, 0);
  const deps = Buffer.from([0]);
  const id = Buffer.alloc(4);
  id.writeUInt32LE(500003, 0);
  return sha256(header, desc, deps, id).toString("hex");
}

// --- building the file --------------------------------------------------------------------

const MAX_BATCH_ITEMS = 128;
const MAX_BATCH_BYTES = 262144;
const MAX_MESSAGE = 65536;
const MEMORY_BYTES = 3 * 65536;

const hex = (b) => Buffer.from(b).toString("hex");
const ascii = (s) => Buffer.from(s, "ascii");
const check = (ok, what) => {
  if (!ok) throw new Error(`self-check failed: ${what}`);
};

const blobs = {};
const cases = [];
const ids = new Set();

function bytesOf(data) {
  if (data.length > 1024 && data.every((b) => b === data[0])) {
    return { repeat: { byte: hex([data[0]]), count: data.length } };
  }
  return { hex: hex(data) };
}

function u32le(n) {
  const b = Buffer.alloc(4);
  b.writeUInt32LE(n >>> 0, 0);
  return b;
}

function packBatch(items) {
  const msgs = Buffer.concat(items.map((x) => x.msg));
  const lens = Buffer.concat(items.map((x) => u32le(x.msg.length)));
  const sigs = Buffer.concat(items.map((x) => x.sig));
  const pubs = Buffer.concat(items.map((x) => x.pub));
  return { msgs, lens, sigs, pubs };
}

function addCase({ id, description, tags, memory, inputs, expect, source }) {
  check(!ids.has(id), `duplicate id ${id}`);
  ids.add(id);
  cases.push({
    id,
    description,
    tags,
    ...(memory ? { memory } : {}),
    inputs,
    expect,
    source,
  });
}

function batchCase({ id, description, tags, memory, msgs, lens, sigs, pubs, expect, source }) {
  const asData = (v) => (Buffer.isBuffer(v) ? { data: bytesOf(v) } : { data: v });
  addCase({
    id,
    description,
    tags,
    memory,
    inputs: {
      msgs: asData(msgs),
      lens: asData(lens),
      sigs: asData(sigs),
      pubs: asData(pubs),
    },
    expect: { return: expect },
    source,
  });
}

// 1. RFC 8032 section 7.1 TEST 1..3.
const RFC = [
  {
    name: "test-1",
    seed: "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
    pub: "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
    msg: "",
    sig:
      "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155" +
      "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
  },
  {
    name: "test-2",
    seed: "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
    pub: "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
    msg: "72",
    sig:
      "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da" +
      "085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00",
  },
  {
    name: "test-3",
    seed: "c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7",
    pub: "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025",
    msg: "af82",
    sig:
      "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac" +
      "18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a",
  },
].map((v) => {
  const key = keyFromSeed(Buffer.from(v.seed, "hex"));
  const msg = Buffer.from(v.msg, "hex");
  const sig = validSig(key, msg);
  check(hex(key.pub) === v.pub, `RFC ${v.name} pub`);
  check(hex(sig) === v.sig, `RFC ${v.name} sig`);
  return { name: v.name, msg, sig, pub: key.pub };
});

blobs.rfc1_pub = hex(RFC[0].pub);
blobs.rfc1_sig = hex(RFC[0].sig);

batchCase({
  id: "rfc8032/single-test-1",
  description: "1-item batch containing RFC 8032 TEST 1 (empty message)",
  tags: ["accept", "standard"],
  ...packBatch([RFC[0]]),
  expect: 0,
  source: "rfc8032",
});
batchCase({
  id: "rfc8032/pair-test-1-2",
  description: "2-item batch containing RFC 8032 TEST 1 and TEST 2",
  tags: ["accept", "standard"],
  ...packBatch([RFC[0], RFC[1]]),
  expect: 0,
  source: "rfc8032",
});
batchCase({
  id: "rfc8032/triple-test-1-2-3",
  description: "3-item batch containing RFC 8032 TEST 1, TEST 2, and TEST 3",
  tags: ["accept", "standard"],
  ...packBatch([RFC[0], RFC[1], RFC[2]]),
  expect: 0,
  source: "rfc8032",
});

// 2. Oracle valid batches: mixed lengths, 16 distinct keys, max items (128), max msg (64 KiB), max batch bytes (256 KiB).
const seedFor = (label) => sha512(ascii(`host-vectors ed25519_batch seed ${label}`)).subarray(0, 32);
const messageOf = (len, salt = 0) => {
  const out = Buffer.alloc(len);
  for (let i = 0; i < len; i++) out[i] = (i * 31 + len + salt) & 0xff;
  return out;
};
const signer0 = keyFromSeed(seedFor("signer-0"));

{
  const items = [0, 1, 32, 1024].map((len, i) => {
    const k = keyFromSeed(seedFor(`mixed-${i}`));
    const msg = messageOf(len, i);
    return { msg, sig: validSig(k, msg), pub: k.pub };
  });
  batchCase({
    id: "valid/n-4-mixed-lengths",
    description: "4-item batch with distinct keys and message lengths 0, 1, 32, 1024",
    tags: ["accept"],
    ...packBatch(items),
    expect: 0,
    source: "oracle",
  });
}

{
  const items = Array.from({ length: 16 }, (_, i) => {
    const k = keyFromSeed(seedFor(`distinct-${i}`));
    const msg = messageOf(16 + i, i * 7);
    return { msg, sig: validSig(k, msg), pub: k.pub };
  });
  batchCase({
    id: "valid/n-16-distinct-keys",
    description: "16-item batch with 16 distinct keys and messages",
    tags: ["accept"],
    ...packBatch(items),
    expect: 0,
    source: "oracle",
  });
}

// 128 items (exact MAX_BATCH_ITEMS cap) using blob concatenation to keep fixture compact.
batchCase({
  id: "valid/n-128-max-items",
  description: "128-item batch (exact max_batch_items limit)",
  tags: ["accept", "limit"],
  msgs: { hex: "" },
  lens: { repeat: { byte: "00", count: MAX_BATCH_ITEMS * 4 } },
  sigs: { concat: Array.from({ length: MAX_BATCH_ITEMS }, () => ({ blob: "rfc1_sig" })) },
  pubs: { concat: Array.from({ length: MAX_BATCH_ITEMS }, () => ({ blob: "rfc1_pub" })) },
  expect: 0,
  source: "oracle",
});

// 1 item at exact 64 KiB message limit, and 4 items at exact 256 KiB total batch bytes limit.
const msg64k = Buffer.alloc(MAX_MESSAGE, 0x2a);
const sig64k = validSig(signer0, msg64k);
blobs.signer0_pub = hex(signer0.pub);
blobs.sig_64k_2a = hex(sig64k);

batchCase({
  id: "valid/n-1-max-message-65536",
  description: "1-item batch with a 65536-byte message (exact max_message_size limit)",
  tags: ["accept", "limit"],
  msgs: { repeat: { byte: "2a", count: MAX_MESSAGE } },
  lens: u32le(MAX_MESSAGE),
  sigs: { blob: "sig_64k_2a" },
  pubs: { blob: "signer0_pub" },
  expect: 0,
  source: "oracle",
});

batchCase({
  id: "valid/n-4-max-batch-bytes-262144",
  description: "4-item batch of 65536-byte messages totaling 262144 bytes (exact max_batch_bytes limit)",
  tags: ["accept", "limit"],
  memory: { pages: 6 },
  msgs: { repeat: { byte: "2a", count: MAX_BATCH_BYTES } },
  lens: Buffer.concat([u32le(MAX_MESSAGE), u32le(MAX_MESSAGE), u32le(MAX_MESSAGE), u32le(MAX_MESSAGE)]),
  sigs: { concat: Array.from({ length: 4 }, () => ({ blob: "sig_64k_2a" })) },
  pubs: { concat: Array.from({ length: 4 }, () => ({ blob: "signer0_pub" })) },
  expect: 0,
  source: "oracle",
});

// 3. Tamper cases (single bad item in each position + framing shift).
const flip = (buf, idx, mask) => {
  const out = Buffer.from(buf);
  out[idx] ^= mask;
  return out;
};
{
  const b = packBatch([RFC[0], RFC[1], RFC[2]]);
  batchCase({
    id: "tamper/first-of-3-bad-sig",
    description: "3-item batch with 1 bit flipped in the first signature",
    tags: ["reject", "tamper"],
    msgs: b.msgs,
    lens: b.lens,
    sigs: flip(b.sigs, 0, 0x01),
    pubs: b.pubs,
    expect: -1,
    source: "oracle",
  });
  batchCase({
    id: "tamper/middle-of-3-bad-msg",
    description: "3-item batch with 1 bit flipped in the second message",
    tags: ["reject", "tamper"],
    msgs: flip(b.msgs, 0, 0x01),
    lens: b.lens,
    sigs: b.sigs,
    pubs: b.pubs,
    expect: -1,
    source: "oracle",
  });
  batchCase({
    id: "tamper/last-of-3-bad-pub",
    description: "3-item batch with the last public key replaced by another valid key",
    tags: ["reject", "tamper"],
    msgs: b.msgs,
    lens: b.lens,
    sigs: b.sigs,
    pubs: Buffer.concat([RFC[0].pub, RFC[1].pub, signer0.pub]),
    expect: -1,
    source: "oracle",
  });
  batchCase({
    id: "tamper/swapped-lengths",
    description: "2-item batch with the same message bytes split as [1, 0] instead of [0, 1]",
    tags: ["reject", "tamper"],
    msgs: Buffer.from([0x72]),
    lens: Buffer.concat([u32le(1), u32le(0)]),
    sigs: Buffer.concat([RFC[0].sig, RFC[1].sig]),
    pubs: Buffer.concat([RFC[0].pub, RFC[1].pub]),
    expect: -1,
    source: "oracle",
  });
}

// 4. Cryptographic edge cases (canonicality, small order, mixed-order fallback).
// Order-8 torsion point from RFC 8032 / edwards25519.
const T8 = decode(Buffer.from("c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa", "hex")).point;
check(!isIdentity(T8) && isSmallOrder(T8) && !isIdentity(mul(4n, T8)), "T8 has exact order 8");

const nonce = (label) => mod(fromLE(sha512(ascii(`host-vectors ed25519_batch nonce ${label}`))), L);
const sigWith = (a, r, rEnc, aEnc, msg) =>
  Buffer.concat([rEnc, toLE(mod(r + challenge(rEnc, aEnc, msg) * a, L), 32)]);
function grind(label, rEnc, aEnc, want) {
  for (let i = 0; i < 10000; i++) {
    const msg = ascii(`${label} #${i}`);
    if (want(challenge(rEnc, aEnc, msg))) return msg;
  }
  throw new Error(`grind failed: ${label}`);
}

// Non-canonical public key y = p + 3 (on curve after reduction, not small-order, rejected by decompress_rfc8032).
{
  const nonCanonPub = toLE(P + 3n, 32);
  const dec = decode(nonCanonPub);
  check(dec && !dec.canonical && !isSmallOrder(dec.point), "non-canonical pubkey y = p + 3");
  batchCase({
    id: "edge/noncanonical-pubkey",
    description: "non-canonical public key (y = p + 3) rejected before single-verifier fallback",
    tags: ["reject", "edge"],
    msgs: Buffer.alloc(0),
    lens: u32le(0),
    sigs: RFC[0].sig,
    pubs: nonCanonPub,
    expect: -1,
    source: "observed",
  });
}
// Non-canonical R (y = p + 3).
{
  const nonCanonR = toLE(P + 3n, 32);
  batchCase({
    id: "edge/noncanonical-r",
    description: "non-canonical R encoding (y = p + 3) rejected",
    tags: ["reject", "edge"],
    msgs: Buffer.alloc(0),
    lens: u32le(0),
    sigs: Buffer.concat([nonCanonR, RFC[0].sig.subarray(32)]),
    pubs: RFC[0].pub,
    expect: -1,
    source: "observed",
  });
}
// S == L (non-canonical scalar).
batchCase({
  id: "edge/s-equals-l",
  description: "signature scalar S == L (group order) rejected",
  tags: ["reject", "edge"],
  msgs: Buffer.alloc(0),
  lens: u32le(0),
  sigs: Buffer.concat([RFC[0].sig.subarray(0, 32), toLE(L, 32)]),
  pubs: RFC[0].pub,
  expect: -1,
  source: "observed",
});
// Small-order pubkey (identity) with R = [s]B, S = s.
{
  const s = nonce("id-key");
  batchCase({
    id: "edge/small-order-pubkey-identity",
    description: "identity public key with R = [s]B, S = s rejected",
    tags: ["reject", "edge"],
    msgs: ascii("id-key"),
    lens: u32le(6),
    sigs: Buffer.concat([encode(mul(s, BASE)), toLE(s, 32)]),
    pubs: encode(IDENTITY),
    expect: -1,
    source: "observed",
  });
}
// Small-order R (order 8 and identity) with ordinary key.
{
  const msg = ascii("small-order-r8");
  batchCase({
    id: "edge/small-order-r-order-8",
    description: "order-8 R with ordinary key and S = k*a rejected",
    tags: ["reject", "edge"],
    msgs: msg,
    lens: u32le(msg.length),
    sigs: sigWith(signer0.a, 0n, encode(T8), signer0.pub, msg),
    pubs: signer0.pub,
    expect: -1,
    source: "observed",
  });
}
{
  const msg = ascii("small-order-r-id");
  batchCase({
    id: "edge/small-order-r-identity",
    description: "identity R with ordinary key and S = k*a rejected",
    tags: ["reject", "edge"],
    msgs: msg,
    lens: u32le(msg.length),
    sigs: sigWith(signer0.a, 0n, encode(IDENTITY), signer0.pub, msg),
    pubs: signer0.pub,
    expect: -1,
    source: "observed",
  });
}

// Mixed-order key: canonical encoding of [a]B + T8.
// Batch verifier routes non-torsion-free items to strict single verifier:
//   - when k % 8 == 0, cofactorless equation holds -> returns 0 (accept)
//   - when k is odd, cofactorless equation fails -> returns -1 (reject)
{
  const mixedKey = encode(add(mul(signer0.a, BASE), T8));
  const r = nonce("mixed-key");
  const rEnc = encode(mul(r, BASE));
  const msgHolds = grind("batch mixed key k%8==0", rEnc, mixedKey, (k) => k % 8n === 0n);
  const sigHolds = sigWith(signer0.a, r, rEnc, mixedKey, msgHolds);
  batchCase({
    id: "edge/mixed-order-key-k-multiple-of-8",
    description: "mixed-order key ([a]B + T8) with k % 8 == 0; falls back to strict single verifier and accepts",
    tags: ["accept", "edge"],
    msgs: msgHolds,
    lens: u32le(msgHolds.length),
    sigs: sigHolds,
    pubs: mixedKey,
    expect: 0,
    source: "observed",
  });

  // Mixed batch combining ordinary prime-order item + valid mixed-order item.
  batchCase({
    id: "edge/batch-ordinary-plus-mixed-order-valid",
    description: "2-item batch combining RFC 8032 TEST 2 (MSM path) with a valid mixed-order item (strict fallback path)",
    tags: ["accept", "edge"],
    ...packBatch([RFC[1], { msg: msgHolds, sig: sigHolds, pub: mixedKey }]),
    expect: 0,
    source: "observed",
  });

  const msgFails = grind("batch mixed key k odd", rEnc, mixedKey, (k) => k % 2n === 1n);
  const sigFails = sigWith(signer0.a, r, rEnc, mixedKey, msgFails);
  batchCase({
    id: "edge/mixed-order-key-k-odd",
    description: "mixed-order key ([a]B + T8) with odd k; strict single-verifier fallback rejects",
    tags: ["reject", "edge"],
    msgs: msgFails,
    lens: u32le(msgFails.length),
    sigs: sigFails,
    pubs: mixedKey,
    expect: -1,
    source: "observed",
  });

  const mixedR = encode(add(mul(r, BASE), T8));
  const msgMixedR = ascii("batch mixed R");
  batchCase({
    id: "edge/mixed-order-r",
    description: "mixed-order R ([r]B + T8) with ordinary key; strict single-verifier fallback rejects",
    tags: ["reject", "edge"],
    msgs: msgMixedR,
    lens: u32le(msgMixedR.length),
    sigs: sigWith(signer0.a, r, mixedR, signer0.pub, msgMixedR),
    pubs: signer0.pub,
    expect: -1,
    source: "observed",
  });
}

// 5. Host framing and limit rules (return -1 without trapping).
batchCase({
  id: "size/n-0-all-empty",
  description: "empty batch (n = 0) rejected",
  tags: ["reject", "size"],
  msgs: Buffer.alloc(0),
  lens: Buffer.alloc(0),
  sigs: Buffer.alloc(0),
  pubs: Buffer.alloc(0),
  expect: -1,
  source: "host-rule",
});
batchCase({
  id: "size/n-129-over-max-items",
  description: "129 valid items (one over max_batch_items) rejected",
  tags: ["reject", "size"],
  msgs: { hex: "" },
  lens: { repeat: { byte: "00", count: (MAX_BATCH_ITEMS + 1) * 4 } },
  sigs: { concat: Array.from({ length: MAX_BATCH_ITEMS + 1 }, () => ({ blob: "rfc1_sig" })) },
  pubs: { concat: Array.from({ length: MAX_BATCH_ITEMS + 1 }, () => ({ blob: "rfc1_pub" })) },
  expect: -1,
  source: "host-rule",
});
{
  const msgOver = Buffer.alloc(MAX_MESSAGE + 1, 0x2a);
  const sigOver = validSig(signer0, msgOver);
  batchCase({
    id: "size/msg-65537-over-max-message",
    description: "1 valid item with a 65537-byte message (one over max_message_size) rejected",
    tags: ["reject", "size"],
    msgs: { repeat: { byte: "2a", count: MAX_MESSAGE + 1 } },
    lens: u32le(MAX_MESSAGE + 1),
    sigs: sigOver,
    pubs: { blob: "signer0_pub" },
    expect: -1,
    source: "host-rule",
  });
}
{
  const msg1b = Buffer.from([0x2a]);
  const sig1b = validSig(signer0, msg1b);
  batchCase({
    id: "size/batch-bytes-262145-over-max-batch",
    description: "5 valid items totaling 262145 bytes (one over max_batch_bytes) rejected",
    tags: ["reject", "size"],
    memory: { pages: 6 },
    msgs: { repeat: { byte: "2a", count: MAX_BATCH_BYTES + 1 } },
    lens: Buffer.concat([
      u32le(MAX_MESSAGE),
      u32le(MAX_MESSAGE),
      u32le(MAX_MESSAGE),
      u32le(MAX_MESSAGE),
      u32le(1),
    ]),
    sigs: {
      concat: [
        { blob: "sig_64k_2a" },
        { blob: "sig_64k_2a" },
        { blob: "sig_64k_2a" },
        { blob: "sig_64k_2a" },
        { hex: hex(sig1b) },
      ],
    },
    pubs: { concat: Array.from({ length: 5 }, () => ({ blob: "signer0_pub" })) },
    expect: -1,
    source: "host-rule",
  });
}
for (const [id, description, msgs, lens, sigs, pubs] of [
  ["size/lens-not-multiple-of-4-len-3", "lens length 3 (not a multiple of 4)", Buffer.alloc(0), Buffer.alloc(3), RFC[0].sig, RFC[0].pub],
  ["size/lens-not-multiple-of-4-len-5", "lens length 5 (not a multiple of 4)", Buffer.alloc(0), Buffer.alloc(5), RFC[0].sig, RFC[0].pub],
  ["size/lens-sum-short-of-msgs", "msgs has 1 extra byte beyond sum(lens)", Buffer.from([0x42]), u32le(0), RFC[0].sig, RFC[0].pub],
  ["size/lens-sum-exceeds-msgs", "lens claims 1 byte but msgs is empty", Buffer.alloc(0), u32le(1), RFC[0].sig, RFC[0].pub],
  ["size/lens-u32-max-overflow", "lens entry 0xffffffff rejected", Buffer.alloc(0), Buffer.from([0xff, 0xff, 0xff, 0xff]), RFC[0].sig, RFC[0].pub],
  ["size/sigs-short-63", "sigs length 63 for n = 1", Buffer.alloc(0), u32le(0), RFC[0].sig.subarray(0, 63), RFC[0].pub],
  ["size/sigs-long-65", "sigs length 65 for n = 1", Buffer.alloc(0), u32le(0), Buffer.concat([RFC[0].sig, Buffer.from([0])]), RFC[0].pub],
  ["size/pubs-short-31", "pubs length 31 for n = 1", Buffer.alloc(0), u32le(0), RFC[0].sig, RFC[0].pub.subarray(0, 31)],
  ["size/pubs-long-33", "pubs length 33 for n = 1", Buffer.alloc(0), u32le(0), RFC[0].sig, Buffer.concat([RFC[0].pub, Buffer.from([0])])],
]) {
  batchCase({ id, description, tags: ["reject", "size"], msgs, lens, sigs, pubs, expect: -1, source: "host-rule" });
}

// 6. Memory boundary and read-only aliasing cases.
const placedLens0 = { data: { hex: "00000000" } };
const placedSig1 = { data: { blob: "rfc1_sig" } };
const placedPub1 = { data: { blob: "rfc1_pub" } };

addCase({
  id: "memory/empty-msgs-ptr-zero",
  description: "empty msgs at pointer 0",
  tags: ["memory"],
  inputs: { msgs: { ptr: 0, len: 0 }, lens: placedLens0, sigs: placedSig1, pubs: placedPub1 },
  expect: { return: 0 },
  source: "observed",
});
addCase({
  id: "memory/empty-msgs-ptr-at-end",
  description: "empty msgs whose pointer equals the memory size",
  tags: ["memory"],
  inputs: { msgs: { ptr: MEMORY_BYTES, len: 0 }, lens: placedLens0, sigs: placedSig1, pubs: placedPub1 },
  expect: { return: 0 },
  source: "observed",
});
addCase({
  id: "memory/empty-msgs-ptr-past-end",
  description: "empty msgs whose pointer is one past the memory size",
  tags: ["memory"],
  inputs: { msgs: { ptr: MEMORY_BYTES + 1, len: 0 }, lens: placedLens0, sigs: placedSig1, pubs: placedPub1 },
  expect: { trap: "access_violation" },
  source: "observed",
});
addCase({
  id: "memory/pubs-ends-at-end",
  description: "pubs occupying the last 32 bytes of memory",
  tags: ["memory"],
  inputs: {
    msgs: { ptr: 0, len: 0 },
    lens: placedLens0,
    sigs: placedSig1,
    pubs: { ptr: MEMORY_BYTES - 32, data: { blob: "rfc1_pub" } },
  },
  expect: { return: 0 },
  source: "observed",
});
addCase({
  id: "memory/pubs-one-past-end",
  description: "pubs span reaching one byte past the end of memory",
  tags: ["memory"],
  inputs: { msgs: { ptr: 0, len: 0 }, lens: placedLens0, sigs: placedSig1, pubs: { ptr: MEMORY_BYTES - 31, len: 32 } },
  expect: { trap: "access_violation" },
  source: "observed",
});
addCase({
  id: "memory/lens-one-past-end",
  description: "lens span reaching one byte past the end of memory",
  tags: ["memory"],
  inputs: { msgs: { ptr: 0, len: 0 }, lens: { ptr: MEMORY_BYTES - 3, len: 4 }, sigs: placedSig1, pubs: placedPub1 },
  expect: { trap: "access_violation" },
  source: "observed",
});
addCase({
  id: "memory/sigs-one-past-end",
  description: "sigs span reaching one byte past the end of memory",
  tags: ["memory"],
  inputs: { msgs: { ptr: 0, len: 0 }, lens: placedLens0, sigs: { ptr: MEMORY_BYTES - 63, len: 64 }, pubs: placedPub1 },
  expect: { trap: "access_violation" },
  source: "observed",
});
addCase({
  id: "memory/no-memory",
  description: "module without memory, every span (0, 0)",
  tags: ["memory"],
  memory: "none",
  inputs: {
    msgs: { ptr: 0, len: 0 },
    lens: { ptr: 0, len: 0 },
    sigs: { ptr: 0, len: 0 },
    pubs: { ptr: 0, len: 0 },
  },
  expect: { trap: "access_violation" },
  source: "observed",
});

// Read-only inputs allow aliasing: sign signer0.pub itself so msgs and pubs share [256, 288).
const selfSig = validSig(signer0, signer0.pub);
addCase({
  id: "memory/msgs-aliases-pubs-valid",
  description: "read-only msgs and pubs spans share the exact same 32-byte address; valid batch returns 0 (no aliasing trap)",
  tags: ["memory", "accept"],
  inputs: {
    msgs: { ptr: 256, len: 32 },
    lens: { ptr: 512, data: { hex: hex(u32le(32)) } },
    sigs: { ptr: 640, data: { hex: hex(selfSig) } },
    pubs: { ptr: 256, data: { blob: "signer0_pub" } },
  },
  expect: { return: 0 },
  source: "observed",
});

const file = {
  $schema: "host-vectors.schema.json",
  schema_version: 1,
  function: "ed25519_verify_batch",
  module: "env",
  signature: { params: ["i32", "i32", "i32", "i32", "i32", "i32", "i32", "i32"], result: "i32" },
  activation: {
    kind: "protocol_feature",
    feature_name: "MODERN_CRYPTO_V2",
    feature_digest: modernCryptoV2FeatureDigest(),
    before: "setcode_rejected",
  },
  args: [
    { name: "msgs", kind: "span", note: "concatenated messages" },
    { name: "lens", kind: "span", note: "n little-endian u32 message byte lengths" },
    { name: "sigs", kind: "span", note: "n concatenated 64-byte Ed25519 signatures" },
    { name: "pubs", kind: "span", note: "n concatenated 32-byte Ed25519 public keys" },
  ],
  memory: { pages: 3 },
  limits: {
    max_batch_items: MAX_BATCH_ITEMS,
    max_batch_bytes: MAX_BATCH_BYTES,
    max_message_size: MAX_MESSAGE,
  },
  blobs,
  sources: {
    rfc8032: {
      kind: "standard",
      ref: "RFC 8032 section 7.1, TEST 1 to TEST 3 combined into 1-, 2-, and 3-item batches",
    },
    oracle: {
      kind: "oracle",
      ref: "tools/host-vectors/gen_ed25519_batch.mjs: RFC 8032 implemented with BigInt and cross-checked byte-for-byte against node:crypto Ed25519",
    },
    "host-rule": {
      kind: "rule",
      ref: "env.ed25519_verify_batch (ModernCryptoV2): n in 1..=128, sum(lens) == msgs.len() <= 262144, each len <= 65536, sigs == 64*n, pubs == 32*n; otherwise returns -1",
    },
    observed: {
      kind: "observed",
      ref: "antelope-rust ModernCryptoV2 batch verifier (canonical point decode, strict fallback for mixed-order points, read-only spans allow aliasing, OOB/no-memory traps access_violation); to be confirmed against a second node implementation",
    },
  },
  cases,
};

writeFileSync(process.argv[2], JSON.stringify(file, null, 1) + "\n");
console.log(`ed25519_verify_batch: ${cases.length} cases, feature_digest=${file.activation.feature_digest}`);
