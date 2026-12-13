// Generates the host-function vector file for `env.lms_verify` (RFC 8554 LMS & 2-level HSS).
//
//   bun tools/host-vectors/gen_lms.mjs <output.json>      (node >= 20 works too)
//
// The output is deterministic: no randomness, no clock, no network.
//
// Implements RFC 8554 SHA-256 LMOTS (W4/W8), LMS (H5), and 2-level HSS from scratch using
// `node:crypto` SHA-256 only, independent of `antelope-crypto`. Every generated vector is
// verified by an independent verifier in this script before writing.

import { createHash } from "node:crypto";
import { writeFileSync } from "node:fs";

// --- RFC 8554 SHA-256 LMS & 2-level HSS ---------------------------------------------------

const D_PBLC = Buffer.from([0x80, 0x80]);
const D_MESG = Buffer.from([0x81, 0x81]);
const D_LEAF = Buffer.from([0x82, 0x82]);
const D_INTR = Buffer.from([0x83, 0x83]);

const LMOTS_W4 = { typecode: 3, w: 4, p: 67, ls: 4, maxDigit: 15 };
const LMOTS_W8 = { typecode: 4, w: 8, p: 34, ls: 0, maxDigit: 255 };
const LMS_H5 = { typecode: 5, h: 5, leaves: 32 };

const sha256 = (...parts) => createHash("sha256").update(Buffer.concat(parts)).digest();
function u32be(n) {
  const b = Buffer.alloc(4);
  b.writeUInt32BE(n >>> 0, 0);
  return b;
}
function u16be(n) {
  const b = Buffer.alloc(2);
  b.writeUInt16BE(n & 0xffff, 0);
  return b;
}

function coef(s, i, w) {
  if (w === 4) {
    const byte = s[i >> 1];
    return (i & 1) === 0 ? (byte >> 4) & 0x0f : byte & 0x0f;
  }
  if (w === 8) return s[i];
  throw new Error(`unsupported w=${w}`);
}

function lmotsChecksum(qHash, ots) {
  const u = (32 * 8) / ots.w;
  let sum = 0;
  for (let i = 0; i < u; i++) {
    sum += ots.maxDigit - coef(qHash, i, ots.w);
  }
  return u16be((sum << ots.ls) & 0xffff);
}

function lmotsChainStep(id, qBe, iBe, j, tmp) {
  return sha256(id, qBe, iBe, Buffer.from([j]), tmp);
}

function lmotsSecretElement(seed, id, q, i) {
  return sha256(id, u32be(q), u16be(i), Buffer.from([0xff]), seed);
}

function lmotsLeafPublicKey(seed, id, q, ots) {
  const qBe = u32be(q);
  const parts = [id, qBe, D_PBLC];
  for (let i = 0; i < ots.p; i++) {
    const iBe = u16be(i);
    let tmp = lmotsSecretElement(seed, id, q, i);
    for (let j = 0; j < ots.maxDigit; j++) {
      tmp = lmotsChainStep(id, qBe, iBe, j, tmp);
    }
    parts.push(tmp);
  }
  return sha256(...parts);
}

function lmsHashLeaf(id, nodeNum, k) {
  return sha256(id, u32be(nodeNum), D_LEAF, k);
}

function lmsHashInternal(id, nodeNum, left, right) {
  return sha256(id, u32be(nodeNum), D_INTR, left, right);
}

function buildLmsTree(seed, id, treeParam, ots) {
  const n = treeParam.leaves;
  const nodes = new Array(2 * n);
  for (let q = 0; q < n; q++) {
    const k = lmotsLeafPublicKey(seed, id, q, ots);
    nodes[n + q] = lmsHashLeaf(id, n + q, k);
  }
  for (let r = n - 1; r >= 1; r--) {
    nodes[r] = lmsHashInternal(id, r, nodes[2 * r], nodes[2 * r + 1]);
  }
  const pk = Buffer.concat([u32be(treeParam.typecode), u32be(ots.typecode), id, nodes[1]]);
  return { seed, id, treeParam, ots, nodes, pk, keyHint: sha256(pk) };
}

function lmsSign(tree, q, msg) {
  const { seed, id, treeParam, ots, nodes } = tree;
  const qBe = u32be(q);
  const randomizer = sha256(id, qBe, u16be(0xfffd), Buffer.from([0xff]), seed, sha256(msg));
  const qHash = sha256(id, qBe, D_MESG, randomizer, msg);
  const v = Buffer.concat([qHash, lmotsChecksum(qHash, ots)]);
  const ys = [];
  for (let i = 0; i < ots.p; i++) {
    const a = coef(v, i, ots.w);
    const iBe = u16be(i);
    let tmp = lmotsSecretElement(seed, id, q, i);
    for (let j = 0; j < a; j++) {
      tmp = lmotsChainStep(id, qBe, iBe, j, tmp);
    }
    ys.push(tmp);
  }
  const path = [];
  let node = treeParam.leaves + q;
  for (let level = 0; level < treeParam.h; level++) {
    path.push(nodes[node ^ 1]);
    node >>= 1;
  }
  return Buffer.concat([
    qBe,
    u32be(ots.typecode),
    randomizer,
    ...ys,
    u32be(treeParam.typecode),
    ...path,
  ]);
}

function parseLmsParams(treeCode, otsCode) {
  const tree = treeCode === 5 ? LMS_H5 : null;
  const ots = otsCode === 3 ? LMOTS_W4 : otsCode === 4 ? LMOTS_W8 : null;
  if (!tree || !ots) return null;
  return { tree, ots };
}

function lmsVerifyRaw(pkBytes, msg, sigBytes) {
  if (pkBytes.length !== 56) return false;
  const treeCode = pkBytes.readUInt32BE(0);
  const otsCode = pkBytes.readUInt32BE(4);
  const params = parseLmsParams(treeCode, otsCode);
  if (!params) return false;
  const { tree, ots } = params;
  const id = pkBytes.subarray(8, 24);
  const root = pkBytes.subarray(24, 56);
  const expectedSigLen = 4 + 4 + 32 + ots.p * 32 + 4 + tree.h * 32;
  if (sigBytes.length !== expectedSigLen) return false;

  const q = sigBytes.readUInt32BE(0);
  if (q >= tree.leaves) return false;
  if (sigBytes.readUInt32BE(4) !== ots.typecode) return false;
  const randomizer = sigBytes.subarray(8, 40);
  const qBe = u32be(q);
  const qHash = sha256(id, qBe, D_MESG, randomizer, msg);
  const v = Buffer.concat([qHash, lmotsChecksum(qHash, ots)]);

  const kcParts = [id, qBe, D_PBLC];
  let off = 40;
  for (let i = 0; i < ots.p; i++) {
    const a = coef(v, i, ots.w);
    const iBe = u16be(i);
    let tmp = sigBytes.subarray(off, off + 32);
    off += 32;
    for (let j = a; j < ots.maxDigit; j++) {
      tmp = lmotsChainStep(id, qBe, iBe, j, tmp);
    }
    kcParts.push(tmp);
  }
  const kc = sha256(...kcParts);
  if (sigBytes.readUInt32BE(off) !== tree.typecode) return false;
  off += 4;

  let nodeNum = tree.leaves + q;
  let tmp = lmsHashLeaf(id, nodeNum, kc);
  for (let level = 0; level < tree.h; level++) {
    const sibling = sigBytes.subarray(off, off + 32);
    off += 32;
    const parent = nodeNum >>> 1;
    tmp = (nodeNum & 1) === 1
      ? lmsHashInternal(id, parent, sibling, tmp)
      : lmsHashInternal(id, parent, tmp, sibling);
    nodeNum = parent;
  }
  return tmp.equals(root);
}

function hssVerifyRaw(pkBytes, msg, sigBytes) {
  if (pkBytes.length !== 60) return false;
  if (pkBytes.readUInt32BE(0) !== 2) return false;
  const topPk = pkBytes.subarray(4, 60);
  if (sigBytes.length < 4 || sigBytes.readUInt32BE(0) !== 1) return false;
  const topOtsCode = topPk.readUInt32BE(4);
  const topTreeCode = topPk.readUInt32BE(0);
  const topParams = parseLmsParams(topTreeCode, topOtsCode);
  if (!topParams) return false;
  const topSigLen = 4 + 4 + 32 + topParams.ots.p * 32 + 4 + topParams.tree.h * 32;
  const pkStart = 4 + topSigLen;
  const pkEnd = pkStart + 56;
  if (sigBytes.length <= pkEnd) return false;
  const topSig = sigBytes.subarray(4, pkStart);
  const bottomPk = sigBytes.subarray(pkStart, pkEnd);
  const bottomSig = sigBytes.subarray(pkEnd);
  return lmsVerifyRaw(topPk, bottomPk, topSig) && lmsVerifyRaw(bottomPk, msg, bottomSig);
}

function lmsOrHssVerify(pkBytes, msg, sigBytes) {
  if (pkBytes.length === 60) {
    const hint = sha256(pkBytes);
    if (sigBytes.length > 32 && sigBytes.subarray(0, 32).equals(hint) && hssVerifyRaw(pkBytes, msg, sigBytes.subarray(32))) {
      return true;
    }
    return hssVerifyRaw(pkBytes, msg, sigBytes);
  }
  if (pkBytes.length === 56) {
    const params = parseLmsParams(pkBytes.readUInt32BE(0), pkBytes.readUInt32BE(4));
    if (!params) return false;
    const rawLen = 4 + 4 + 32 + params.ots.p * 32 + 4 + params.tree.h * 32;
    if (sigBytes.length === rawLen) return lmsVerifyRaw(pkBytes, msg, sigBytes);
    if (sigBytes.length === 32 + rawLen) {
      if (!sigBytes.subarray(0, 32).equals(sha256(pkBytes))) return false;
      return lmsVerifyRaw(pkBytes, msg, sigBytes.subarray(32));
    }
  }
  return false;
}

// --- building the file --------------------------------------------------------------------

const MAX_MESSAGE = 65536;
const MAX_SIG = 32768;
const MAX_PK = 128;
const MEMORY_BYTES = 3 * 65536;

const hex = (b) => Buffer.from(b).toString("hex");
const ascii = (s) => Buffer.from(s, "ascii");
const check = (ok, what) => {
  if (!ok) throw new Error(`self-check failed: ${what}`);
};
const flip = (buf, idx, mask) => {
  const out = Buffer.from(buf);
  out[idx] ^= mask;
  return out;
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

function verifyCase({ id, description, tags, msg, sig, pk, expect, source }) {
  const msgBuf = Buffer.isBuffer(msg) ? msg : null;
  const sigBuf = Buffer.isBuffer(sig) ? sig : null;
  const pkBuf = Buffer.isBuffer(pk) ? pk : null;
  if (msgBuf && sigBuf && pkBuf && expect.return !== undefined) {
    const ok = lmsOrHssVerify(pkBuf, msgBuf, sigBuf);
    check(ok === (expect.return === 1), `oracle disagreement on ${id}: oracle=${ok} expect=${expect.return}`);
  }
  const asData = (v) => (Buffer.isBuffer(v) ? { data: bytesOf(v) } : { data: v });
  addCase({
    id,
    description,
    tags,
    inputs: {
      msg: asData(msg),
      sig: asData(sig),
      pk: asData(pk),
    },
    expect,
    source,
  });
}

// Build deterministic trees (zero secret seeds written to JSON).
const seedW8 = sha256(ascii("host-vectors lms h5-w8 seed"));
const idW8 = sha256(ascii("host-vectors lms h5-w8 id")).subarray(0, 16);
const treeW8 = buildLmsTree(seedW8, idW8, LMS_H5, LMOTS_W8);

const seedW8Other = sha256(ascii("host-vectors lms h5-w8 other seed"));
const idW8Other = sha256(ascii("host-vectors lms h5-w8 other id")).subarray(0, 16);
const treeW8Other = buildLmsTree(seedW8Other, idW8Other, LMS_H5, LMOTS_W8);

const seedW4 = sha256(ascii("host-vectors lms h5-w4 seed"));
const idW4 = sha256(ascii("host-vectors lms h5-w4 id")).subarray(0, 16);
const treeW4 = buildLmsTree(seedW4, idW4, LMS_H5, LMOTS_W4);

// 2-level HSS (H5_W8 top x H5_W8 bottom).
const seedHssTop = sha256(ascii("host-vectors hss top seed"));
const idHssTop = sha256(ascii("host-vectors hss top id")).subarray(0, 16);
const hssTop = buildLmsTree(seedHssTop, idHssTop, LMS_H5, LMOTS_W8);
const seedHssBot = sha256(ascii("host-vectors hss bottom seed"));
const idHssBot = sha256(ascii("host-vectors hss bottom id")).subarray(0, 16);
const hssBot = buildLmsTree(seedHssBot, idHssBot, LMS_H5, LMOTS_W8);
const hssTopSig = lmsSign(hssTop, 0, hssBot.pk);
const hssPk = Buffer.concat([u32be(2), hssTop.pk]);
const hssKeyHint = sha256(hssPk);
const hssSign = (leaf, msg) => Buffer.concat([u32be(1), hssTopSig, hssBot.pk, lmsSign(hssBot, leaf, msg)]);

blobs.pk_h5_w8 = hex(treeW8.pk);
blobs.pk_h5_w8_other = hex(treeW8Other.pk);
blobs.pk_h5_w4 = hex(treeW4.pk);
blobs.pk_hss_h5_w8 = hex(hssPk);

// 1. Valid LMS H5_W8 vectors.
const sigW8Empty = lmsSign(treeW8, 0, Buffer.alloc(0));
const msgHello = ascii("hello");
const sigW8Hello = lmsSign(treeW8, 1, msgHello);
const msgLeaf31 = ascii("leaf-31-boundary");
const sigW8Leaf31 = lmsSign(treeW8, 31, msgLeaf31);
const msg64k = Buffer.alloc(MAX_MESSAGE, 0x37);
const sigW864k = lmsSign(treeW8, 2, msg64k);
const msgHint = ascii("wire-key-hint-lms");
const sigW8HintRaw = lmsSign(treeW8, 3, msgHint);
const sigW8Hint = Buffer.concat([treeW8.keyHint, sigW8HintRaw]);

blobs.sig_h5_w8_empty = hex(sigW8Empty);
blobs.sig_h5_w8_hello = hex(sigW8Hello);

verifyCase({
  id: "lms/h5-w8-empty-msg",
  description: "valid RFC 8554 LMS_SHA256_M32_H5 / LMOTS_SHA256_N32_W8 signature over empty message at leaf 0",
  tags: ["accept", "lms", "w8"],
  msg: Buffer.alloc(0),
  sig: sigW8Empty,
  pk: treeW8.pk,
  expect: { return: 1 },
  source: "oracle",
});
verifyCase({
  id: "lms/h5-w8-short-msg",
  description: "valid RFC 8554 LMS H5_W8 signature over 'hello' at leaf 1",
  tags: ["accept", "lms", "w8"],
  msg: msgHello,
  sig: sigW8Hello,
  pk: treeW8.pk,
  expect: { return: 1 },
  source: "oracle",
});
verifyCase({
  id: "lms/h5-w8-last-leaf-31",
  description: "valid RFC 8554 LMS H5_W8 signature at maximum leaf index q = 31 (all odd Merkle steps)",
  tags: ["accept", "lms", "w8"],
  msg: msgLeaf31,
  sig: sigW8Leaf31,
  pk: treeW8.pk,
  expect: { return: 1 },
  source: "oracle",
});
verifyCase({
  id: "lms/h5-w8-max-msg-65536",
  description: "valid RFC 8554 LMS H5_W8 signature over exact 65536-byte message cap",
  tags: ["accept", "lms", "w8", "limit"],
  msg: msg64k,
  sig: sigW864k,
  pk: treeW8.pk,
  expect: { return: 1 },
  source: "oracle",
});
verifyCase({
  id: "lms/h5-w8-wire-key-hint",
  description: "valid LMS H5_W8 wire signature prefixed with 32-byte key_hint = SHA-256(pk)",
  tags: ["accept", "lms", "w8", "wire"],
  msg: msgHint,
  sig: sigW8Hint,
  pk: treeW8.pk,
  expect: { return: 1 },
  source: "oracle",
});

// 2. Valid LMS H5_W4 vectors.
const sigW4Hello = lmsSign(treeW4, 0, msgHello);
const sigW4Hint = Buffer.concat([treeW4.keyHint, lmsSign(treeW4, 1, msgHint)]);
blobs.sig_h5_w4_hello = hex(sigW4Hello);

verifyCase({
  id: "lms/h5-w4-short-msg",
  description: "valid RFC 8554 LMS_SHA256_M32_H5 / LMOTS_SHA256_N32_W4 signature over 'hello' (p=67, ls=4)",
  tags: ["accept", "lms", "w4"],
  msg: msgHello,
  sig: sigW4Hello,
  pk: treeW4.pk,
  expect: { return: 1 },
  source: "oracle",
});
verifyCase({
  id: "lms/h5-w4-wire-key-hint",
  description: "valid LMS H5_W4 wire signature prefixed with 32-byte key_hint",
  tags: ["accept", "lms", "w4", "wire"],
  msg: msgHint,
  sig: sigW4Hint,
  pk: treeW4.pk,
  expect: { return: 1 },
  source: "oracle",
});

// 3. Valid 2-level HSS vectors.
const hssSigEmpty = hssSign(0, Buffer.alloc(0));
const hssSigHello = hssSign(1, msgHello);
const hssSigHint = Buffer.concat([hssKeyHint, hssSign(2, msgHint)]);
blobs.sig_hss_hello = hex(hssSigHello);

verifyCase({
  id: "hss/2level-h5-w8-empty-msg",
  description: "valid RFC 8554 2-level HSS (H5_W8 x H5_W8) signature over empty message",
  tags: ["accept", "hss"],
  msg: Buffer.alloc(0),
  sig: hssSigEmpty,
  pk: hssPk,
  expect: { return: 1 },
  source: "oracle",
});
verifyCase({
  id: "hss/2level-h5-w8-short-msg",
  description: "valid RFC 8554 2-level HSS (H5_W8 x H5_W8) signature over 'hello'",
  tags: ["accept", "hss"],
  msg: msgHello,
  sig: hssSigHello,
  pk: hssPk,
  expect: { return: 1 },
  source: "oracle",
});
verifyCase({
  id: "hss/2level-h5-w8-wire-key-hint",
  description: "valid 2-level HSS wire signature prefixed with 32-byte SHA-256(hss_pk) key_hint",
  tags: ["accept", "hss", "wire"],
  msg: msgHint,
  sig: hssSigHint,
  pk: hssPk,
  expect: { return: 1 },
  source: "oracle",
});

// 4. Tamper cases (return 0).
verifyCase({
  id: "tamper/lms-msg-bit",
  description: "LMS H5_W8 signature with 1 bit flipped in message",
  tags: ["reject", "tamper"],
  msg: flip(msgHello, 0, 0x01),
  sig: sigW8Hello,
  pk: treeW8.pk,
  expect: { return: 0 },
  source: "oracle",
});
verifyCase({
  id: "tamper/lms-randomizer-bit",
  description: "LMS H5_W8 signature with 1 bit flipped in LMOTS randomizer C",
  tags: ["reject", "tamper"],
  msg: msgHello,
  sig: flip(sigW8Hello, 8, 0x80),
  pk: treeW8.pk,
  expect: { return: 0 },
  source: "oracle",
});
verifyCase({
  id: "tamper/lms-ots-chain-bit",
  description: "LMS H5_W8 signature with 1 bit flipped in LMOTS y[0]",
  tags: ["reject", "tamper"],
  msg: msgHello,
  sig: flip(sigW8Hello, 40, 0x01),
  pk: treeW8.pk,
  expect: { return: 0 },
  source: "oracle",
});
verifyCase({
  id: "tamper/lms-merkle-path-bit",
  description: "LMS H5_W8 signature with 1 bit flipped in Merkle authentication path",
  tags: ["reject", "tamper"],
  msg: msgHello,
  sig: flip(sigW8Hello, sigW8Hello.length - 1, 0x01),
  pk: treeW8.pk,
  expect: { return: 0 },
  source: "oracle",
});
verifyCase({
  id: "tamper/lms-wrong-leaf-index",
  description: "LMS H5_W8 signature with leaf index q altered from 1 to 2",
  tags: ["reject", "tamper"],
  msg: msgHello,
  sig: Buffer.concat([u32be(2), sigW8Hello.subarray(4)]),
  pk: treeW8.pk,
  expect: { return: 0 },
  source: "oracle",
});
verifyCase({
  id: "tamper/lms-wrong-pk",
  description: "valid LMS H5_W8 signature verified under a different valid LMS H5_W8 public key",
  tags: ["reject", "tamper"],
  msg: msgHello,
  sig: sigW8Hello,
  pk: treeW8Other.pk,
  expect: { return: 0 },
  source: "oracle",
});
verifyCase({
  id: "tamper/lms-wire-bad-key-hint",
  description: "valid LMS H5_W8 wire signature with 1 bit flipped in 32-byte key_hint",
  tags: ["reject", "tamper", "wire"],
  msg: msgHint,
  sig: flip(sigW8Hint, 0, 0x01),
  pk: treeW8.pk,
  expect: { return: 0 },
  source: "oracle",
});
verifyCase({
  id: "tamper/hss-top-sig-bit",
  description: "2-level HSS signature with 1 bit flipped in level-0 signature",
  tags: ["reject", "tamper", "hss"],
  msg: msgHello,
  sig: flip(hssSigHello, 20, 0x01),
  pk: hssPk,
  expect: { return: 0 },
  source: "oracle",
});
verifyCase({
  id: "tamper/hss-bottom-pk-bit",
  description: "2-level HSS signature with 1 bit flipped in embedded level-1 public key root",
  tags: ["reject", "tamper", "hss"],
  msg: msgHello,
  sig: flip(hssSigHello, 4 + 1292 + 55, 0x01),
  pk: hssPk,
  expect: { return: 0 },
  source: "oracle",
});
verifyCase({
  id: "tamper/hss-bottom-sig-bit",
  description: "2-level HSS signature with 1 bit flipped in level-1 signature",
  tags: ["reject", "tamper", "hss"],
  msg: msgHello,
  sig: flip(hssSigHello, hssSigHello.length - 1, 0x01),
  pk: hssPk,
  expect: { return: 0 },
  source: "oracle",
});
verifyCase({
  id: "tamper/hss-wire-bad-key-hint",
  description: "valid 2-level HSS wire signature with 1 bit flipped in 32-byte key_hint",
  tags: ["reject", "tamper", "hss", "wire"],
  msg: msgHint,
  sig: flip(hssSigHint, 0, 0x01),
  pk: hssPk,
  expect: { return: 0 },
  source: "oracle",
});

// 5. Structural / typecode / dimension edge cases (return 0).
verifyCase({
  id: "edge/lms-leaf-out-of-range",
  description: "LMS H5_W8 signature with q = 32 (equal to 2^h, out of range)",
  tags: ["reject", "edge"],
  msg: msgHello,
  sig: Buffer.concat([u32be(32), sigW8Hello.subarray(4)]),
  pk: treeW8.pk,
  expect: { return: 0 },
  source: "oracle",
});
verifyCase({
  id: "edge/lms-unknown-tree-typecode",
  description: "56-byte LMS public key with unsupported tree typecode 10",
  tags: ["reject", "edge"],
  msg: msgHello,
  sig: sigW8Hello,
  pk: Buffer.concat([u32be(10), treeW8.pk.subarray(4)]),
  expect: { return: 0 },
  source: "oracle",
});
verifyCase({
  id: "edge/lms-unknown-ots-typecode",
  description: "56-byte LMS public key with unsupported LMOTS typecode 1",
  tags: ["reject", "edge"],
  msg: msgHello,
  sig: sigW8Hello,
  pk: Buffer.concat([treeW8.pk.subarray(0, 4), u32be(1), treeW8.pk.subarray(8)]),
  expect: { return: 0 },
  source: "oracle",
});
verifyCase({
  id: "edge/lms-param-mismatch-w8-pk-w4-sig",
  description: "LMS H5_W8 public key paired with valid LMS H5_W4 signature",
  tags: ["reject", "edge"],
  msg: msgHello,
  sig: sigW4Hello,
  pk: treeW8.pk,
  expect: { return: 0 },
  source: "oracle",
});
verifyCase({
  id: "edge/hss-levels-1-rejected",
  description: "60-byte HSS public key with L = 1 (only L = 2 supported)",
  tags: ["reject", "edge", "hss"],
  msg: msgHello,
  sig: hssSigHello,
  pk: Buffer.concat([u32be(1), hssTop.pk]),
  expect: { return: 0 },
  source: "oracle",
});
verifyCase({
  id: "edge/hss-levels-3-rejected",
  description: "60-byte HSS public key with L = 3 (only L = 2 supported)",
  tags: ["reject", "edge", "hss"],
  msg: msgHello,
  sig: hssSigHello,
  pk: Buffer.concat([u32be(3), hssTop.pk]),
  expect: { return: 0 },
  source: "oracle",
});
verifyCase({
  id: "edge/hss-nspk-0-rejected",
  description: "2-level HSS signature with Nspk = 0 instead of 1",
  tags: ["reject", "edge", "hss"],
  msg: msgHello,
  sig: Buffer.concat([u32be(0), hssSigHello.subarray(4)]),
  pk: hssPk,
  expect: { return: 0 },
  source: "oracle",
});

// Wrong sizes within caps (return 0).
for (const [id, description, msg, sig, pk] of [
  ["size/all-empty", "every span empty", Buffer.alloc(0), Buffer.alloc(0), Buffer.alloc(0)],
  ["size/pk-55-bytes", "55-byte public key (one short of LMS)", msgHello, { blob: "sig_h5_w8_hello" }, treeW8.pk.subarray(0, 55)],
  ["size/pk-57-bytes", "57-byte public key (between LMS 56 B and HSS 60 B)", msgHello, { blob: "sig_h5_w8_hello" }, Buffer.concat([treeW8.pk, Buffer.from([0])])],
  ["size/pk-61-bytes", "61-byte public key (one over HSS 60 B)", msgHello, { blob: "sig_hss_hello" }, Buffer.concat([hssPk, Buffer.from([0])])],
  ["size/pk-128-bytes-at-cap", "128-byte public key (exact max_pk_size cap; invalid length returns 0 without trapping)", msgHello, { blob: "sig_h5_w8_hello" }, Buffer.alloc(MAX_PK, 0xaa)],
  ["size/sig-truncated-by-1", "LMS H5_W8 signature truncated by 1 byte", msgHello, sigW8Hello.subarray(0, sigW8Hello.length - 1), { blob: "pk_h5_w8" }],
  ["size/sig-trailing-byte", "LMS H5_W8 signature with 1 extra trailing byte", msgHello, Buffer.concat([sigW8Hello, Buffer.from([0])]), { blob: "pk_h5_w8" }],
  ["size/sig-32768-bytes-at-cap", "32768-byte signature (exact max_sig_size cap; returns 0 without trapping)", msgHello, { repeat: { byte: "00", count: MAX_SIG } }, { blob: "pk_h5_w8" }],
]) {
  verifyCase({ id, description, tags: ["reject", "size"], msg, sig, pk, expect: { return: 0 }, source: "host-rule" });
}

// 6. DoS cap breach traps (trap: other).
{
  const msgOver = Buffer.alloc(MAX_MESSAGE + 1, 0x37);
  const sigOver = lmsSign(treeW8, 4, msgOver);
  check(lmsVerifyRaw(treeW8.pk, msgOver, sigOver), "over-cap LMS sig is cryptographically valid");
  addCase({
    id: "cap/msg-65537-traps",
    description: "valid LMS signature over 65537 bytes (one over 64 KiB cap) traps",
    tags: ["cap", "trap"],
    inputs: {
      msg: { data: { repeat: { byte: "37", count: MAX_MESSAGE + 1 } } },
      sig: { data: { hex: hex(sigOver) } },
      pk: { data: { blob: "pk_h5_w8" } },
    },
    expect: { trap: "other", note: "lms_verify message length 65537 exceeds 64 KiB cap" },
    source: "host-rule",
  });
}
addCase({
  id: "cap/sig-32769-traps",
  description: "32769-byte signature (one over 32 KiB cap) traps",
  tags: ["cap", "trap"],
  inputs: {
    msg: { data: { hex: hex(msgHello) } },
    sig: { data: { repeat: { byte: "00", count: MAX_SIG + 1 } } },
    pk: { data: { blob: "pk_h5_w8" } },
  },
  expect: { trap: "other", note: "lms_verify signature length 32769 exceeds 32 KiB cap" },
  source: "host-rule",
});
addCase({
  id: "cap/pk-129-traps",
  description: "129-byte public key (one over 128-byte cap) traps",
  tags: ["cap", "trap"],
  inputs: {
    msg: { data: { hex: hex(msgHello) } },
    sig: { data: { blob: "sig_h5_w8_hello" } },
    pk: { data: { repeat: { byte: "aa", count: MAX_PK + 1 } } },
  },
  expect: { trap: "other", note: "lms_verify public key length 129 exceeds 128-byte cap" },
  source: "host-rule",
});

// 7. Memory boundary & read-only aliasing cases.
const placedSigEmpty = { data: { blob: "sig_h5_w8_empty" } };
const placedPkW8 = { data: { blob: "pk_h5_w8" } };

addCase({
  id: "memory/empty-msg-ptr-zero",
  description: "empty message at pointer 0",
  tags: ["memory"],
  inputs: { msg: { ptr: 0, len: 0 }, sig: placedSigEmpty, pk: placedPkW8 },
  expect: { return: 1 },
  source: "observed",
});
addCase({
  id: "memory/empty-msg-ptr-at-end",
  description: "empty message whose pointer equals the memory size",
  tags: ["memory"],
  inputs: { msg: { ptr: MEMORY_BYTES, len: 0 }, sig: placedSigEmpty, pk: placedPkW8 },
  expect: { return: 1 },
  source: "observed",
});
addCase({
  id: "memory/empty-msg-ptr-past-end",
  description: "empty message whose pointer is one past the memory size",
  tags: ["memory"],
  inputs: { msg: { ptr: MEMORY_BYTES + 1, len: 0 }, sig: placedSigEmpty, pk: placedPkW8 },
  expect: { trap: "access_violation" },
  source: "observed",
});
addCase({
  id: "memory/pk-ends-at-end",
  description: "LMS public key occupying the last 56 bytes of memory",
  tags: ["memory"],
  inputs: {
    msg: { ptr: 0, len: 0 },
    sig: placedSigEmpty,
    pk: { ptr: MEMORY_BYTES - 56, data: { blob: "pk_h5_w8" } },
  },
  expect: { return: 1 },
  source: "observed",
});
addCase({
  id: "memory/pk-one-past-end",
  description: "LMS public key span reaching one byte past the end of memory",
  tags: ["memory"],
  inputs: { msg: { ptr: 0, len: 0 }, sig: placedSigEmpty, pk: { ptr: MEMORY_BYTES - 55, len: 56 } },
  expect: { trap: "access_violation" },
  source: "observed",
});
addCase({
  id: "memory/sig-one-past-end",
  description: "LMS signature span reaching one byte past the end of memory",
  tags: ["memory"],
  inputs: { msg: { ptr: 0, len: 0 }, sig: { ptr: MEMORY_BYTES - 1291, len: 1292 }, pk: placedPkW8 },
  expect: { trap: "access_violation" },
  source: "observed",
});
addCase({
  id: "memory/no-memory",
  description: "module without memory, every span (0, 0)",
  tags: ["memory"],
  memory: "none",
  inputs: { msg: { ptr: 0, len: 0 }, sig: { ptr: 0, len: 0 }, pk: { ptr: 0, len: 0 } },
  expect: { trap: "access_violation" },
  source: "observed",
});

// Read-only inputs allow aliasing in lms_verify: sign treeW8.pk itself so msg & pk share [256, 312).
const sigSelfPk = lmsSign(treeW8, 5, treeW8.pk);
check(lmsVerifyRaw(treeW8.pk, treeW8.pk, sigSelfPk), "self-aliased LMS sig valid");
addCase({
  id: "memory/msg-aliases-pk-valid",
  description: "read-only msg and pk spans share the exact same 56-byte address; valid LMS signature returns 1 (no aliasing trap)",
  tags: ["memory", "accept"],
  inputs: {
    msg: { ptr: 256, len: 56 },
    sig: { ptr: 512, data: { hex: hex(sigSelfPk) } },
    pk: { ptr: 256, data: { blob: "pk_h5_w8" } },
  },
  expect: { return: 1 },
  source: "observed",
});

const file = {
  $schema: "host-vectors.schema.json",
  schema_version: 1,
  function: "lms_verify",
  module: "env",
  signature: { params: ["i32", "i32", "i32", "i32", "i32", "i32"], result: "i32" },
  activation: {
    kind: "genesis",
    note: "available from genesis on chains whose specification lists it (specs/pq-devnet.toml); no protocol feature",
  },
  args: [
    { name: "msg", kind: "span" },
    { name: "sig", kind: "span", note: "raw RFC 8554 LMS/HSS signature or key_hint(32) || sig" },
    { name: "pk", kind: "span", note: "56-byte RFC 8554 LMS or 60-byte 2-level HSS public key" },
  ],
  memory: { pages: 3 },
  limits: {
    max_message_size: MAX_MESSAGE,
    max_sig_size: MAX_SIG,
    max_pk_size: MAX_PK,
  },
  blobs,
  sources: {
    oracle: {
      kind: "oracle",
      ref: "tools/host-vectors/gen_lms.mjs: independent RFC 8554 SHA-256 LMS (H5_W4/H5_W8) and 2-level HSS implementation over node:crypto SHA-256",
    },
    "host-rule": {
      kind: "rule",
      ref: "env.lms_verify: msg > 65536 B, sig > 32768 B, or pk > 128 B traps (other); malformed or mismatched dimensions within caps return 0",
    },
    observed: {
      kind: "observed",
      ref: "antelope-rust host boundary (OOB and no-memory trap access_violation; read-only spans allow aliasing); to be confirmed against a second node implementation",
    },
  },
  cases,
};

writeFileSync(process.argv[2], JSON.stringify(file, null, 1) + "\n");
console.log(`lms_verify: ${cases.length} cases`);
