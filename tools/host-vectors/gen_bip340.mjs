// Generates the host-function vector file for `env.bip340_verify` (ModernCryptoV2).
//
//   bun tools/host-vectors/gen_bip340.mjs <output.json>      (node >= 20 works too)
//
// The output is deterministic: no randomness, no clock, no network.
//
// All cases come from a pure BigInt + SHA-256 implementation of BIP-340 over secp256k1,
// independent of any node's verification library. Every official BIP-340 test vector
// (vectors 0..=4, 5..=14, and extended variable-length vectors 15..=18) is verified
// during generation; generation stops if any self-check disagrees.

import { createHash } from "node:crypto";
import { writeFileSync } from "node:fs";

// --- secp256k1 & BIP-340 ------------------------------------------------------------------

const P = 0xfffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2fn;
const N = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141n;
const GX = 0x79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798n;
const GY = 0x483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8n;
const G = { x: GX, y: GY };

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
const inv = (a, m = P) => pow(a, m - 2n, m);

function pointAdd(p1, p2) {
  if (p1 === null) return p2;
  if (p2 === null) return p1;
  if (p1.x === p2.x) {
    if (p1.y !== p2.y) return null;
    if (p1.y === 0n) return null;
    const lam = mod(3n * p1.x * p1.x * inv(2n * p1.y));
    const x3 = mod(lam * lam - 2n * p1.x);
    const y3 = mod(lam * (p1.x - x3) - p1.y);
    return { x: x3, y: y3 };
  }
  const lam = mod((p2.y - p1.y) * inv(p2.x - p1.x));
  const x3 = mod(lam * lam - p1.x - p2.x);
  const y3 = mod(lam * (p1.x - x3) - p1.y);
  return { x: x3, y: y3 };
}

function pointMul(k, p = G) {
  let r = null;
  let addend = p;
  let n = k;
  while (n > 0n) {
    if (n & 1n) r = pointAdd(r, addend);
    addend = pointAdd(addend, addend);
    n >>= 1n;
  }
  return r;
}

const fromBE = (bytes) => bytes.reduce((acc, b) => (acc << 8n) | BigInt(b), 0n);
function toBE(n, len = 32) {
  const out = Buffer.alloc(len);
  let v = n;
  for (let i = len - 1; i >= 0; i--) {
    out[i] = Number(v & 0xffn);
    v >>= 8n;
  }
  return out;
}

const sha256 = (...parts) => createHash("sha256").update(Buffer.concat(parts)).digest();
function taggedHash(tag, ...parts) {
  const tagHash = sha256(Buffer.from(tag, "utf8"));
  return sha256(tagHash, tagHash, ...parts);
}

function liftX(x) {
  if (x >= P) return null;
  const c = mod(pow(x, 3n) + 7n);
  const y = pow(c, (P + 1n) / 4n);
  if (mod(y * y) !== c) return null;
  return { x, y: (y & 1n) === 0n ? y : P - y };
}

function bip340Pubkey(seckey) {
  const d0 = fromBE(seckey);
  if (d0 === 0n || d0 >= N) throw new Error("invalid secret key");
  const pt = pointMul(d0, G);
  return toBE(pt.x, 32);
}

function bip340Sign(seckey, msg, aux) {
  const d0 = fromBE(seckey);
  if (d0 === 0n || d0 >= N) throw new Error("invalid secret key");
  const pt = pointMul(d0, G);
  const d = (pt.y & 1n) === 0n ? d0 : N - d0;
  const t = d ^ fromBE(taggedHash("BIP0340/aux", aux));
  const pk = toBE(pt.x, 32);
  const rand = taggedHash("BIP0340/nonce", toBE(t, 32), pk, msg);
  const k0 = mod(fromBE(rand), N);
  if (k0 === 0n) throw new Error("zero nonce");
  const R = pointMul(k0, G);
  const k = (R.y & 1n) === 0n ? k0 : N - k0;
  const rBytes = toBE(R.x, 32);
  const e = mod(fromBE(taggedHash("BIP0340/challenge", rBytes, pk, msg)), N);
  const s = mod(k + e * d, N);
  return Buffer.concat([rBytes, toBE(s, 32)]);
}

function bip340Verify(pkBytes, msg, sigBytes) {
  if (pkBytes.length !== 32 || sigBytes.length !== 64) return false;
  const pk = liftX(fromBE(pkBytes));
  if (pk === null) return false;
  const rBytes = sigBytes.subarray(0, 32);
  const r = fromBE(rBytes);
  const s = fromBE(sigBytes.subarray(32, 64));
  if (r >= P || s >= N) return false;
  // Note: k256::schnorr also rejects r == 0 or s == 0; check BIP-340 equation too.
  // In BIP-340, r = 0 cannot be x(R) because 0^3 + 7 = 7 is not a quadratic residue mod p,
  // and s = 0 gives R = -e*P which fails unless x(-e*P) == r. We enforce BIP-340 exactly:
  const e = mod(fromBE(taggedHash("BIP0340/challenge", rBytes, pkBytes, msg)), N);
  const negE = e === 0n ? 0n : N - e;
  const R = pointAdd(pointMul(s, G), pointMul(negE, pk));
  if (R === null || (R.y & 1n) !== 0n || R.x !== r) return false;
  return true;
}

// --- ProtocolFeature::ModernCryptoV2 default_digest ---------------------------------------
// SHA-256(u32_le(0) || description_digest || varuint32(0) || u32_le(500003))
function modernCryptoV2FeatureDigest() {
  const desc = sha256(Buffer.from("ANTELOPE_MODERN_CRYPTO_V2_PROTOCOL_FEATURE_V1", "utf8"));
  const header = Buffer.alloc(4);
  header.writeUInt32LE(0, 0);
  const deps = Buffer.from([0]); // varuint32(0)
  const id = Buffer.alloc(4);
  id.writeUInt32LE(500003, 0);
  return sha256(header, desc, deps, id).toString("hex");
}

// --- building the file --------------------------------------------------------------------

const MAX_MESSAGE = 65536;
const MEMORY_BYTES = 3 * 65536;
const hex = (b) => Buffer.from(b).toString("hex");
const unhex = (h) => Buffer.from(h.replace(/\s+/g, ""), "hex");
const check = (ok, what) => {
  if (!ok) throw new Error(`self-check failed: ${what}`);
};

const cases = [];
const ids = new Set();

function bytesOf(data) {
  if (data.length > 1024 && data.every((b) => b === data[0])) {
    return { repeat: { byte: hex([data[0]]), count: data.length } };
  }
  return { hex: hex(data) };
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

function verifyCase({ id, description, tags, msg, sig, pub, expect, source }) {
  if (msg.length <= MAX_MESSAGE && sig.length === 64 && pub.length === 32) {
    const ok = bip340Verify(pub, msg, sig);
    check(ok === (expect === 0), `oracle disagreement on ${id}: oracle=${ok} expect=${expect}`);
  }
  addCase({
    id,
    description,
    tags,
    inputs: {
      msg: { data: bytesOf(msg) },
      sig: { data: bytesOf(sig) },
      pub: { data: bytesOf(pub) },
    },
    expect: { return: expect },
    source,
  });
}

// 1. Official BIP-340 valid vectors 0..=4 and 15..=18 (zero secrets emitted to JSON).
const BIP340_VALID = [
  {
    idx: 0,
    pk: "f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9",
    msg: "0000000000000000000000000000000000000000000000000000000000000000",
    sig:
      "e907831f80848d1069a5371b402410364bdf1c5f8307b0084c55f1ce2dca8215" +
      "25f66a4a85ea8b71e482a74f382d2ce5ebeee8fdb2172f477df4900d310536c0",
  },
  {
    idx: 1,
    pk: "dff1d77f2a671c5f36183726db2341be58feae1da2deced843240f7b502ba659",
    msg: "243f6a8885a308d313198a2e03707344a4093822299f31d0082efa98ec4e6c89",
    sig:
      "6896bd60eeae296db48a229ff71dfe071bde413e6d43f917dc8dcf8c78de3341" +
      "8906d11ac976abccb20b091292bff4ea897efcb639ea871cfa95f6de339e4b0a",
  },
  {
    idx: 2,
    pk: "dd308afec5777e13121fa72b9cc1b7cc0139715309b086c960e18fd969774eb8",
    msg: "7e2d58d8b3bcdf1abadec7829054f90dda9805aab56c77333024b9d0a508b75c",
    sig:
      "5831aaeed7b44bb74e5eab94ba9d4294c49bcf2a60728d8b4c200f50dd313c1b" +
      "ab745879a5ad954a72c45a91c3a51d3c7adea98d82f8481e0e1e03674a6f3fb7",
  },
  {
    idx: 3,
    pk: "25d1dff95105f5253c4022f628a996ad3a0d95fbf21d468a1b33f8c160d8f517",
    msg: "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
    sig:
      "7eb0509757e246f19449885651611cb965ecc1a187dd51b64fda1edc9637d5ec" +
      "97582b9cb13db3933705b32ba982af5af25fd78881ebb32771fc5922efc66ea3",
  },
  {
    idx: 4,
    pk: "d69c3509bb99e412e68b0fe8544e72837dfa30746d8be2aa65975f29d22dc7b9",
    msg: "4df3c3f68fcc83b27e9d42c90431a72499f17875c81a599b566c9889b9696703",
    sig:
      "00000000000000000000003b78ce563f89a0ed9414f5aa28ad0d96d6795f9c63" +
      "76afb1548af603b3eb45c9f8207dee1060cb71c04e80f593060b07d28308d7f4",
  },
  {
    idx: 15,
    pk: "778caa53b4393ac467774d09497a87224bf9fab6f6e68b23086497324d6fd117",
    msg: "",
    sig:
      "71535db165ecd9fbbc046e5ffaea61186bb6ad436732fccc25291a55895464cf" +
      "6069ce26bf03466228f19a3a62db8a649f2d560fac652827d1af0574e427ab63",
  },
  {
    idx: 16,
    pk: "778caa53b4393ac467774d09497a87224bf9fab6f6e68b23086497324d6fd117",
    msg: "11",
    sig:
      "08a20a0afef64124649232e0693c583ab1b9934ae63b4c3511f3ae1134c6a303" +
      "ea3173bfea6683bd101fa5aa5dbc1996fe7cacfc5a577d33ec14564cec2bacbf",
  },
  {
    idx: 17,
    pk: "778caa53b4393ac467774d09497a87224bf9fab6f6e68b23086497324d6fd117",
    msg: "0102030405060708090a0b0c0d0e0f1011",
    sig:
      "5130f39a4059b43bc7cac09a19ece52b5d8699d1a71e3c52da9afdb6b50ac370" +
      "c4a482b77bf960f8681540e25b6771ece1e5a37fd80e5a51897c5566a97ea5a5",
  },
  {
    idx: 18,
    pk: "778caa53b4393ac467774d09497a87224bf9fab6f6e68b23086497324d6fd117",
    msg: "99".repeat(100),
    sig:
      "403b12b0d8555a344175ea7ec746566303321e5dbfa8be6f091635163eca79a8" +
      "585ed3e3170807e7c03b720fc54c7b23897fcba0e9d0b4a06894cfd249f22367",
  },
];

// Self-check our signer against BIP-340 vector 0 (sk = 3, aux = 0^32).
check(
  hex(bip340Sign(toBE(3n, 32), Buffer.alloc(32), Buffer.alloc(32))) === BIP340_VALID[0].sig,
  "BIP-340 signer reproduces vector 0"
);

for (const v of BIP340_VALID) {
  verifyCase({
    id: `bip340/vector-${v.idx}`,
    description: `BIP-340 official test vector ${v.idx}`,
    tags: ["accept", "standard"],
    msg: unhex(v.msg),
    sig: unhex(v.sig),
    pub: unhex(v.pk),
    expect: 0,
    source: "bip340",
  });
}

// 2. Official BIP-340 invalid vectors 5..=14.
const V1_MSG = unhex("243f6a8885a308d313198a2e03707344a4093822299f31d0082efa98ec4e6c89");
const V1_PK = unhex("dff1d77f2a671c5f36183726db2341be58feae1da2deced843240f7b502ba659");
const BIP340_INVALID = [
  {
    idx: 5,
    desc: "BIP-340 vector 5: public key x-coordinate not on secp256k1 curve",
    pk: "eefdea4cdb677750a420fee807eacf21eb9898ae79b9768766e4faa04a2d4a34",
    sig:
      "6cff5c3ba86c69ea4b7376f31a9bcb4f74c1976089b2d9963da2e5543e177769" +
      "69e89b4c5564d00349106b8497785dd7d1d713a8ae82b32fa79d5f7fc407d39b",
  },
  {
    idx: 6,
    desc: "BIP-340 vector 6: has_even_y(R) is false",
    pk: hex(V1_PK),
    sig:
      "fff97bd5755eeea420453a14355235d382f6472f8568a18b2f057a1460297556" +
      "3cc27944640ac607cd107ae10923d9ef7a73c643e166be5ebeafa34b1ac553e2",
  },
  {
    idx: 7,
    desc: "BIP-340 vector 7: negated message",
    pk: hex(V1_PK),
    sig:
      "1fa62e331edbc21c394792d2ab1100a7b432b013df3f6ff4f99fcb33e0e1515f" +
      "28890b3edb6e7189b630448b515ce4f8622a954cfe545735aaea5134fccdb2bd",
  },
  {
    idx: 8,
    desc: "BIP-340 vector 8: negated s value",
    pk: hex(V1_PK),
    sig:
      "6cff5c3ba86c69ea4b7376f31a9bcb4f74c1976089b2d9963da2e5543e177769" +
      "961764b3aa9b2ffcb6ef947b6887a226e8d7c93e00c5ed0c1834ff0d0c2e6da6",
  },
  {
    idx: 9,
    desc: "BIP-340 vector 9: r == 0 (sG - eP is infinite)",
    pk: hex(V1_PK),
    sig:
      "0000000000000000000000000000000000000000000000000000000000000000" +
      "123dda8328af9c23a94c1feecfd123ba4fb73476f0d594dcb65c6425bd186051",
  },
  {
    idx: 10,
    desc: "BIP-340 vector 10: sG - eP is infinite (r == 1)",
    pk: hex(V1_PK),
    sig:
      "0000000000000000000000000000000000000000000000000000000000000001" +
      "7615fbaf5ae28864013c099742deadb4dba87f11ac6754f93780d5a1837cf197",
  },
  {
    idx: 11,
    desc: "BIP-340 vector 11: r not an x-coordinate on secp256k1",
    pk: hex(V1_PK),
    sig:
      "4a298dacae57395a15d0795ddbfd1dcb564da82b0f269bc70a74f8220429ba1d" +
      "69e89b4c5564d00349106b8497785dd7d1d713a8ae82b32fa79d5f7fc407d39b",
  },
  {
    idx: 12,
    desc: "BIP-340 vector 12: r == p (field modulus)",
    pk: hex(V1_PK),
    sig:
      "fffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2f" +
      "69e89b4c5564d00349106b8497785dd7d1d713a8ae82b32fa79d5f7fc407d39b",
  },
  {
    idx: 13,
    desc: "BIP-340 vector 13: s == n (curve order)",
    pk: hex(V1_PK),
    sig:
      "6cff5c3ba86c69ea4b7376f31a9bcb4f74c1976089b2d9963da2e5543e177769" +
      "fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141",
  },
  {
    idx: 14,
    desc: "BIP-340 vector 14: public key x > p",
    pk: "fffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc30",
    sig:
      "6cff5c3ba86c69ea4b7376f31a9bcb4f74c1976089b2d9963da2e5543e177769" +
      "69e89b4c5564d00349106b8497785dd7d1d713a8ae82b32fa79d5f7fc407d39b",
  },
];

for (const v of BIP340_INVALID) {
  verifyCase({
    id: `bip340/vector-${v.idx}`,
    description: v.desc,
    tags: ["reject", "standard"],
    msg: V1_MSG,
    sig: unhex(v.sig),
    pub: unhex(v.pk),
    expect: -1,
    source: "bip340",
  });
}

// 3. Oracle valid message-length sweep up to exact 64 KiB cap.
const signerSk = sha256(Buffer.from("host-vectors bip340 key 1", "ascii"));
const signerPk = bip340Pubkey(signerSk);
const otherPk = bip340Pubkey(sha256(Buffer.from("host-vectors bip340 key 2", "ascii")));
const auxFor = (label) => sha256(Buffer.from(`host-vectors bip340 aux ${label}`, "ascii"));

const messageOf = (len) => {
  const out = Buffer.alloc(len);
  for (let i = 0; i < len; i++) out[i] = (i * 29 + len) & 0xff;
  return out;
};

for (const [len, make] of [
  [0, () => Buffer.alloc(0)],
  [1, () => messageOf(1)],
  [32, () => messageOf(32)],
  [64, () => messageOf(64)],
  [1024, () => messageOf(1024)],
  [MAX_MESSAGE, () => Buffer.alloc(MAX_MESSAGE, 0x42)],
]) {
  const msg = make();
  const sig = bip340Sign(signerSk, msg, auxFor(`valid-${len}`));
  verifyCase({
    id: `valid/message-${len}-bytes`,
    description: `valid BIP-340 signature over a ${len}-byte message`,
    tags: ["accept"],
    msg,
    sig,
    pub: signerPk,
    expect: 0,
    source: "oracle",
  });
}

// 4. Tamper cases.
const baseMsg = Buffer.from("host-vectors bip340 base message", "ascii");
const baseSig = bip340Sign(signerSk, baseMsg, auxFor("base"));
const flipBit = (buf, byteIdx, mask) => {
  const out = Buffer.from(buf);
  out[byteIdx] ^= mask;
  return out;
};

verifyCase({
  id: "tamper/msg-first-bit",
  description: "valid signature with bit 0 of the first message byte flipped",
  tags: ["reject", "tamper"],
  msg: flipBit(baseMsg, 0, 0x01),
  sig: baseSig,
  pub: signerPk,
  expect: -1,
  source: "oracle",
});
verifyCase({
  id: "tamper/msg-last-bit",
  description: "valid signature with bit 7 of the last message byte flipped",
  tags: ["reject", "tamper"],
  msg: flipBit(baseMsg, baseMsg.length - 1, 0x80),
  sig: baseSig,
  pub: signerPk,
  expect: -1,
  source: "oracle",
});
verifyCase({
  id: "tamper/sig-r-first-bit",
  description: "valid signature with bit 0 of r[0] flipped",
  tags: ["reject", "tamper"],
  msg: baseMsg,
  sig: flipBit(baseSig, 0, 0x01),
  pub: signerPk,
  expect: -1,
  source: "oracle",
});
verifyCase({
  id: "tamper/sig-s-last-bit",
  description: "valid signature with bit 0 of s[31] flipped",
  tags: ["reject", "tamper"],
  msg: baseMsg,
  sig: flipBit(baseSig, 63, 0x01),
  pub: signerPk,
  expect: -1,
  source: "oracle",
});
verifyCase({
  id: "tamper/wrong-pubkey",
  description: "valid signature verified under a different valid x-only public key",
  tags: ["reject", "tamper"],
  msg: baseMsg,
  sig: baseSig,
  pub: otherPk,
  expect: -1,
  source: "oracle",
});

// 5. Additional scalar/point canonicality edge cases.
verifyCase({
  id: "edge/pubkey-equals-p",
  description: "x-only public key equal to field prime p",
  tags: ["reject", "edge"],
  msg: baseMsg,
  sig: baseSig,
  pub: toBE(P, 32),
  expect: -1,
  source: "oracle",
});
verifyCase({
  id: "edge/pubkey-all-zeros",
  description: "all-zero x-only public key (x = 0 is not on secp256k1)",
  tags: ["reject", "edge"],
  msg: baseMsg,
  sig: baseSig,
  pub: Buffer.alloc(32, 0x00),
  expect: -1,
  source: "oracle",
});
verifyCase({
  id: "edge/pubkey-all-ff",
  description: "all-0xff x-only public key (2^256 - 1 > p)",
  tags: ["reject", "edge"],
  msg: baseMsg,
  sig: baseSig,
  pub: Buffer.alloc(32, 0xff),
  expect: -1,
  source: "oracle",
});
verifyCase({
  id: "edge/sig-r-gt-p",
  description: "signature with r = p + 1",
  tags: ["reject", "edge"],
  msg: baseMsg,
  sig: Buffer.concat([toBE(P + 1n, 32), baseSig.subarray(32)]),
  pub: signerPk,
  expect: -1,
  source: "oracle",
});
verifyCase({
  id: "edge/sig-s-zero",
  description: "signature with s = 0",
  tags: ["reject", "edge"],
  msg: baseMsg,
  sig: Buffer.concat([baseSig.subarray(0, 32), Buffer.alloc(32, 0x00)]),
  pub: signerPk,
  expect: -1,
  source: "oracle",
});
verifyCase({
  id: "edge/sig-s-gt-n",
  description: "signature with s = n + 1",
  tags: ["reject", "edge"],
  msg: baseMsg,
  sig: Buffer.concat([baseSig.subarray(0, 32), toBE(N + 1n, 32)]),
  pub: signerPk,
  expect: -1,
  source: "oracle",
});
verifyCase({
  id: "edge/sig-all-zeros",
  description: "all-zero 64-byte signature (r = 0, s = 0)",
  tags: ["reject", "edge"],
  msg: baseMsg,
  sig: Buffer.alloc(64, 0x00),
  pub: signerPk,
  expect: -1,
  source: "oracle",
});

// 6. Host length and cap rules (returns -1 without trapping).
{
  const overMsg = Buffer.alloc(MAX_MESSAGE + 1, 0x42);
  const overSig = bip340Sign(signerSk, overMsg, auxFor("over-cap"));
  check(bip340Verify(signerPk, overMsg, overSig), "over-cap signature is cryptographically valid");
  verifyCase({
    id: "size/msg-65537-bytes",
    description: "valid BIP-340 signature over 65537 bytes (one over max_message_size); host returns -1",
    tags: ["reject", "size"],
    msg: overMsg,
    sig: overSig,
    pub: signerPk,
    expect: -1,
    source: "host-rule",
  });
}

for (const [id, description, msg, sig, pub] of [
  ["size/sig-empty", "empty signature", baseMsg, Buffer.alloc(0), signerPk],
  ["size/sig-63-bytes", "63-byte signature (one short)", baseMsg, baseSig.subarray(0, 63), signerPk],
  ["size/sig-65-bytes", "65-byte signature (one long)", baseMsg, Buffer.concat([baseSig, Buffer.from([0])]), signerPk],
  ["size/pub-empty", "empty public key", baseMsg, baseSig, Buffer.alloc(0)],
  ["size/pub-31-bytes", "31-byte public key (one short)", baseMsg, baseSig, signerPk.subarray(0, 31)],
  ["size/pub-33-bytes", "33-byte SEC1 compressed public key rejected (x-only 32 bytes required)", baseMsg, baseSig, Buffer.concat([Buffer.from([0x02]), signerPk])],
  ["size/all-empty", "every span empty", Buffer.alloc(0), Buffer.alloc(0), Buffer.alloc(0)],
]) {
  verifyCase({ id, description, tags: ["reject", "size"], msg, sig, pub, expect: -1, source: "host-rule" });
}

// 7. Host memory boundary & read-only aliasing cases.
const emptySig = bip340Sign(signerSk, Buffer.alloc(0), auxFor("empty-mem"));
const placedSig = { data: { hex: hex(emptySig) } };
const placedPub = { data: { hex: hex(signerPk) } };

addCase({
  id: "memory/empty-message-ptr-zero",
  description: "empty message at pointer 0",
  tags: ["memory"],
  inputs: { msg: { ptr: 0, len: 0 }, sig: placedSig, pub: placedPub },
  expect: { return: 0 },
  source: "observed",
});
addCase({
  id: "memory/empty-message-ptr-at-end",
  description: "empty message whose pointer equals the memory size",
  tags: ["memory"],
  inputs: { msg: { ptr: MEMORY_BYTES, len: 0 }, sig: placedSig, pub: placedPub },
  expect: { return: 0 },
  source: "observed",
});
addCase({
  id: "memory/empty-message-ptr-past-end",
  description: "empty message whose pointer is one past the memory size",
  tags: ["memory"],
  inputs: { msg: { ptr: MEMORY_BYTES + 1, len: 0 }, sig: placedSig, pub: placedPub },
  expect: { trap: "access_violation" },
  source: "observed",
});
addCase({
  id: "memory/key-ends-at-end",
  description: "public key occupying the last 32 bytes of memory",
  tags: ["memory"],
  inputs: { msg: { ptr: 0, len: 0 }, sig: placedSig, pub: { ptr: MEMORY_BYTES - 32, data: { hex: hex(signerPk) } } },
  expect: { return: 0 },
  source: "observed",
});
addCase({
  id: "memory/key-one-past-end",
  description: "public key span reaching one byte past the end of memory",
  tags: ["memory"],
  inputs: { msg: { ptr: 0, len: 0 }, sig: placedSig, pub: { ptr: MEMORY_BYTES - 31, len: 32 } },
  expect: { trap: "access_violation" },
  source: "observed",
});
addCase({
  id: "memory/sig-one-past-end",
  description: "signature span reaching one byte past the end of memory",
  tags: ["memory"],
  inputs: { msg: { ptr: 0, len: 0 }, sig: { ptr: MEMORY_BYTES - 63, len: 64 }, pub: placedPub },
  expect: { trap: "access_violation" },
  source: "observed",
});
addCase({
  id: "memory/no-memory",
  description: "module without memory, every span (0, 0)",
  tags: ["memory"],
  memory: "none",
  inputs: { msg: { ptr: 0, len: 0 }, sig: { ptr: 0, len: 0 }, pub: { ptr: 0, len: 0 } },
  expect: { trap: "access_violation" },
  source: "observed",
});

// No two non-empty spans of a call may overlap, read-only or not (Spring core_precondition).
// Sign the public key bytes themselves, so that msg and pub can be the same 32 bytes and the
// call would return 0 if the overlap were allowed.
const selfMsgSig = bip340Sign(signerSk, signerPk, auxFor("self-alias"));
check(bip340Verify(signerPk, signerPk, selfMsgSig), "self-aliased signature is valid");
const overlapCase = (id, description, inputs) =>
  addCase({ id, description, tags: ["memory"], inputs, expect: { trap: "aliasing" }, source: "spring-precondition" });
overlapCase(
  "memory/msg-aliases-pub-valid",
  "msg and pub are the same 32 bytes; the signature is valid for that message, and the overlap still traps. The id is kept from the revision that expected no trap.",
  {
    msg: { ptr: 256, len: 32 },
    sig: { ptr: 512, data: { hex: hex(selfMsgSig) } },
    pub: { ptr: 256, data: { hex: hex(signerPk) } },
  },
);
overlapCase("memory/sig-overlaps-pub-no-trap", "the second half of sig is pub. The id is kept from the revision that expected no trap.", {
  msg: { ptr: 0, len: 0 },
  sig: { ptr: 256, data: { hex: hex(emptySig) } },
  pub: { ptr: 288, len: 32 },
});
overlapCase("memory/msg-overlaps-sig-by-one-byte", "the last byte of msg is the first byte of sig", {
  msg: { ptr: 511, len: 2 },
  sig: { ptr: 512, data: { hex: hex(selfMsgSig) } },
  pub: { ptr: 256, data: { hex: hex(signerPk) } },
});
overlapCase(
  "memory/overlap-precedes-size-rule",
  "a 63-byte sig would return -1 on its own; it overlaps pub, so the call traps first",
  { msg: { ptr: 0, len: 0 }, sig: { ptr: 256, len: 63 }, pub: { ptr: 256, len: 32 } },
);
addCase({
  id: "memory/adjacent-spans-do-not-overlap",
  description: "msg, sig and pub are back to back with no gap; the signature is valid, so the call returns 0",
  tags: ["memory", "accept"],
  inputs: {
    msg: { ptr: 256, data: { hex: hex(signerPk) } },
    sig: { ptr: 288, data: { hex: hex(selfMsgSig) } },
    pub: { ptr: 352, data: { hex: hex(signerPk) } },
  },
  expect: { return: 0 },
  source: "spring-precondition",
});
check(bip340Verify(signerPk, Buffer.alloc(0), emptySig), "empty-message signature is valid");
addCase({
  id: "memory/empty-msg-inside-sig",
  description: "an empty msg whose address lies inside sig overlaps nothing; the signature is valid, so the call returns 0",
  tags: ["memory", "accept"],
  inputs: {
    msg: { ptr: 300, len: 0 },
    sig: { ptr: 256, data: { hex: hex(emptySig) } },
    pub: { ptr: 4096, data: { hex: hex(signerPk) } },
  },
  expect: { return: 0 },
  source: "spring-precondition",
});

const file = {
  $schema: "host-vectors.schema.json",
  schema_version: 1,
  function: "bip340_verify",
  module: "env",
  signature: { params: ["i32", "i32", "i32", "i32", "i32", "i32"], result: "i32" },
  activation: {
    kind: "protocol_feature",
    feature_name: "MODERN_CRYPTO_V2",
    feature_digest: modernCryptoV2FeatureDigest(),
    before: "setcode_rejected",
  },
  args: [
    { name: "msg", kind: "span" },
    { name: "sig", kind: "span", note: "r || s, 64 bytes" },
    { name: "pub", kind: "span", note: "x-only secp256k1 public key, 32 bytes" },
  ],
  memory: { pages: 3 },
  limits: { max_message_size: MAX_MESSAGE },
  sources: {
    bip340: {
      kind: "standard",
      ref: "Bitcoin BIP-340 test-vectors.csv, vectors 0..=18 (including variable-length message vectors 15..=18)",
    },
    oracle: {
      kind: "oracle",
      ref: "tools/host-vectors/gen_bip340.mjs: independent pure-BigInt secp256k1 BIP-340 implementation cross-checked against all 19 official BIP-340 vectors",
    },
    "host-rule": {
      kind: "rule",
      ref: "env.bip340_verify (ModernCryptoV2): sig != 64 B, pub != 32 B, or msg > max_message_size returns -1 without trapping",
    },
    observed: {
      kind: "observed",
      ref: "antelope-rust ModernCryptoV2 host boundary (OOB and no-memory trap access_violation); to be confirmed against a second node implementation",
    },
    "spring-precondition": {
      kind: "rule",
      ref: "Spring libraries/chain/include/eosio/chain/webassembly/preconditions.hpp core_precondition/is_aliasing (lines 131-143), attached to every function registered through REGISTER_HOST_FUNCTION or REGISTER_CF_HOST_FUNCTION in webassembly/runtimes/eos-vm.cpp: no two non-empty span arguments may overlap, read-only or not, and an empty span overlaps nothing. The check runs before the function body, so it precedes every length rule. This function is not in Spring; a Spring-family node that registers it through those macros applies the rule. Derived from the macro, not from a run of this function on such a node.",
    },
  },
  cases,
};

writeFileSync(process.argv[2], JSON.stringify(file, null, 1) + "\n");
console.log(`bip340_verify: ${cases.length} cases, feature_digest=${file.activation.feature_digest}`);
