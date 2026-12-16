// Generates the two genesis key recovery imports offline.
//   node tools/host-vectors/gen_recover_key.mjs <output-directory>

import { ok, strictEqual, throws } from "node:assert";
import { createHash, createPublicKey, ECDH, verify } from "node:crypto";
import { writeFileSync } from "node:fs";
import { join } from "node:path";

const END = 65536;
const message = Buffer.from("abc");
const digest = createHash("sha256").update(message).digest("hex");
strictEqual(digest, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
const z = BigInt("0x" + digest);
const scalar = (x) => x.toString(16).padStart(64, "0");
const byte = (x) => x.toString(16).padStart(2, "0");
const hex = (hex, ptr) => ({ ptr, data: { hex } });
const blob = (blob, ptr) => ({ ptr, data: { blob } });
const other = (note) => ({ trap: "other", note });
const access = { trap: "access_violation" };
const rule = (ref) => ({ kind: "rule", ref });

function checkSignature(spkiPrefix, point, payload, rs) {
  // DER SubjectPublicKeyInfo: id-ecPublicKey, named curve, compressed point.
  const key = createPublicKey({ key: Buffer.from(spkiPrefix + point, "hex"), format: "der", type: "spki" });
  strictEqual(verify("sha256", payload, { key, dsaEncoding: "ieee-p1363" }, Buffer.from(rs, "hex")), true);
}

// SEC 2 v2.0, sections 2.4.1 and 2.4.2. Use only the published generators
// and their negatives as public points. Test-only nonce 1 gives R = G, so
// s = z +/- r (mod n) makes r^-1(sR - zG) = +/-G. Negating both R and s
// gives the same public point, but toggles the recovery parity and high S.
function answers(tag, generator, n, spkiPrefix) {
  const parity = Number(generator[1]) & 1;
  const x = generator.slice(2);
  const r = BigInt("0x" + x);
  const s = (z + r) % n;
  const minusS = (z - r + n) % n;
  ok(r < n && s > 0n && s <= n / 2n && minusS > 0n && minusS <= n / 2n);
  const negative = byte(2 + (parity ^ 1)) + x;
  function checked(point, value, recid) {
    const rs = x + scalar(value);
    checkSignature(spkiPrefix, point, message, rs);
    return tag + byte(31 + recid) + rs;
  }
  return {
    pub: tag + generator,
    negativePub: tag + negative,
    sig: checked(generator, s, parity),
    negativeSig: checked(negative, minusS, parity),
    highSig: checked(generator, n - s, parity ^ 1),
    n,
  };
}

const k1 = answers("00", "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798",
  0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141n,
  "3036301006072a8648ce3d020106052b8104000a032200");
const r1Prefix = "3039301306072a8648ce3d020106082a8648ce3d030107032200";
const r1 = answers("01", "036b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296",
  0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551n,
  r1Prefix);

// The default assertion is shared by the before/after WEBAUTHN_KEY cases.
function webauthn({ flags = 1, host = "example.invalid", origin = `https://${host}`,
  type = "webauthn.get", authSize = 37, highS = false } = {}) {
  const sha256 = (bytes) => createHash("sha256").update(bytes).digest();
  const rp = Buffer.from(host);
  const client = Buffer.from(JSON.stringify({
    type, origin, challenge: Buffer.from(digest, "hex").toString("base64url"),
  }));
  const auth = Buffer.concat([sha256(rp), Buffer.from([flags, 0, 0, 0, 0])]).subarray(0, authSize);
  const signed = Buffer.concat([auth, sha256(client)]);
  const point = r1.pub.slice(2);
  const x = point.slice(2);
  const s = (BigInt("0x" + sha256(signed).toString("hex")) + BigInt("0x" + x)) % r1.n;
  const negate = (s > r1.n / 2n) !== highS;
  const rs = x + scalar(negate ? r1.n - s : s);
  checkSignature(r1Prefix, point, signed, rs);
  // R1 generator has odd y; negating s negates R and flips parity.
  const compact = byte(negate ? 31 : 32) + rs;
  function pack(bytes) {
    let len = bytes.length;
    let prefix = "";
    while (len >= 128) {
      prefix += byte(128 | (len & 127));
      len >>>= 7;
    }
    return prefix + byte(len) + bytes.toString("hex");
  }
  const presence = (flags & 4) ? 2 : (flags & 1);
  return { sig: "02" + compact + pack(auth) + pack(client), pub: "02" + point + byte(presence) + pack(rp) };
}
const wa = webauthn();

// A nonzero scalar need not be the x-coordinate of a point on the curve.
const nonPointX = scalar(5n);
throws(() => ECDH.convertKey("02" + nonPointX, "secp256k1", "hex", "hex", "compressed"));

function activeVectors(asserting, host, initial, algebra) {
  const requires_feature = {
    feature_name: "WEBAUTHN_KEY",
    feature_digest: "4fca8bd82bbd181e714e283f83e1b45d95ca5af40fb89ad3977b653c448f78c2",
  };
  const sources = {
    algebra,
    assertion: { kind: "oracle", ref: `${host}: Spring libraries/libfc/src/crypto/elliptic_webauthn.cpp:219-274. ` +
      "gen_recover_key.mjs webauthn: P-256 R=G, s=SHA256(authData || SHA256(clientJSON)) + x(G) mod n; " +
      "node:crypto verifies against G. Negate s and R together for the other parity. FC packs tag 2, the compressed " +
      "point, presence (UV overrides UP), and length-prefixed RP ID without the HTTPS scheme or port." },
    checks: rule(`${host}: elliptic_webauthn.cpp:219-258 requires webauthn.get, matching raw digest, HTTPS origin, ` +
      "at least 37 authenticator bytes, matching RP-ID hash and a compact header in [31,35)."),
    wire: rule(`${host}: fc::raw::unpack consumes each declared field; truncated fields fail, unused trailing bytes are ignored.`),
  };
  const blobs = { digest, sig: wa.sig, pub: initial(wa.pub) };
  const base = { digest: blob("digest", 256), sig: blob("sig"), pub: blob("pub") };
  const cases = [];
  function add(id, source, overrides, expect) {
    cases.push({ id, inputs: { ...base, ...overrides }, expect, source });
  }
  const success = (key, written = key) => asserting ? { return: null }
    : { return: key.length / 2, outputs: { pub: written } };
  add("presence/present", "assertion", {}, success(wa.pub));
  for (const [id, options] of [
    ["presence/none", { flags: 0 }],
    ["presence/verified-with-port", { flags: 5, origin: "https://example.invalid:8443" }],
    ["presence/verified-only", { flags: 4 }],
    ["signature/high-s", { highS: true }],
    ["key/rp-id-128", { host: "a".repeat(60) + "." + "b".repeat(59) + ".invalid" }],
  ]) {
    const { sig, pub } = webauthn(options);
    add(id, "assertion", { sig: hex(sig), pub: hex(initial(pub)) }, success(pub));
  }
  // An origin with nothing after the scheme, or only a port, gives an empty RP ID. Recovery
  // returns that key; a packed key with an empty RP ID does not unpack, so the assertion fails.
  sources.emptyRpId = rule(`${host}: elliptic_webauthn.cpp:233 takes the RP ID from the origin between "https://" and ` +
    "the last colon, which is empty for \"https://\" and \"https://:8443\"; line 243 then needs the SHA-256 of the " +
    "empty string in the authenticator data. The recovering constructor (elliptic_webauthn.hpp:36) does not run " +
    "post_init, so recover_key packs and returns the 36-byte key. Unpacking a key runs post_init " +
    "(elliptic_webauthn.hpp:62 and elliptic_webauthn.cpp:276-277, \"webauthn pubkey must have non empty rpid\"), so assert_recover_key fails " +
    "on its public key argument.");
  for (const [id, origin] of [["key/rp-id-empty", "https://"], ["key/rp-id-empty-with-port", "https://:8443"]]) {
    const { sig, pub } = webauthn({ host: "", origin });
    strictEqual(pub.length / 2, 36);
    add(id, "emptyRpId", { sig: hex(sig), pub: hex(initial(pub)) },
      asserting ? other("public key with an empty RP ID does not unpack") : success(pub));
  }
  add("signature/trailing", "wire", { sig: hex(wa.sig + "ff") }, success(wa.pub));
  add("signature/truncated", "wire", { sig: hex(wa.sig.slice(0, -2)) }, other("missing last client JSON byte"));
  add("signature/header-30", "checks", { sig: hex("021e" + wa.sig.slice(4)) }, other("header below 31"));
  // Start with parity zero so incorrectly masking either recovery ID would recover the matching key.
  const parityZero = wa.sig.startsWith("021f") ? wa.sig : webauthn({ highS: true }).sig;
  strictEqual(parityZero.slice(0, 4), "021f");
  add("signature/header-35", "checks", { sig: hex("0223" + parityZero.slice(4)) }, other("header above 34"));
  // Header 33 is permitted, but recovery ID 2 selects x = r + n (Spring elliptic_r1.cpp:81-97).
  const p256Prime = 0xffffffff00000001000000000000000000000000ffffffffffffffffffffffffn;
  ok(BigInt("0x" + parityZero.slice(4, 68)) + r1.n >= p256Prime);
  add("signature/header-33", "checks", { sig: hex("0221" + parityZero.slice(4)) },
    other("elliptic_r1.cpp:81-97: recovery x = x(G) + n exceeds the P-256 field"));
  add("client/wrong-challenge", "checks", { digest: hex("00".repeat(32), 256) }, other("digest differs from challenge"));
  for (const [id, options, reason] of [
    ["client/registration", { type: "webauthn.create" }, "not an assertion"],
    ["client/http", { origin: "http://example.invalid" }, "origin is not HTTPS"],
    ["client/rp-id-mismatch", { origin: "https://another.invalid" }, "origin differs from signed RP ID hash"],
    ["auth/short", { authSize: 36 }, "authenticator data shorter than 37 bytes"],
  ]) {
    add(id, "checks", { sig: hex(webauthn(options).sig) }, other(reason));
  }
  if (asserting) {
    sources.match = rule(`${host}: crypto.cpp:53-54 compares the entire recovered key including variant, presence and RP ID.`);
    add("key/trailing", "wire", { pub: hex(wa.pub + "a5") }, success(wa.pub));
    add("key/truncated", "wire", { pub: hex(wa.pub.slice(0, -2)) }, other("truncated RP ID"));
    add("key/wrong-presence", "match", { pub: hex(webauthn({ flags: 0 }).pub) }, other("wrong presence"));
    add("key/wrong-rp-id", "match", { pub: hex(webauthn({ host: "another.invalid" }).pub) }, other("wrong RP ID"));
    add("key/r1-same-point", "match", { pub: hex(r1.pub) }, other("same point but different key variant"));
  } else {
    sources.pack = rule(`${host}: crypto.cpp:74-81 requires at least 33 bytes, copies the prefix that fits, ` +
      "returns the entire variable-length packed key size and leaves any tail untouched.");
    add("key/32-bytes", "pack", { pub: hex(blobs.pub.slice(0, 64)) }, other("destination smaller than 33 bytes"));
    for (const n of [33, 34, wa.pub.length / 2 - 1]) {
      add(`key/${n}-bytes`, "pack", { pub: hex(blobs.pub.slice(0, 2 * n)) }, success(wa.pub, wa.pub.slice(0, 2 * n)));
    }
    add("key/oversized", "pack", { pub: hex(blobs.pub + "a55a") }, success(wa.pub, wa.pub + "a55a"));
  }
  // These use the same inputs and expected keys as the two-key genesis cases.
  for (const [curve, { sig, pub }] of [["k1", k1], ["r1", r1]]) {
    add(`${curve}/generator`, "algebra", { sig: hex(sig), pub: hex(initial(pub)) }, success(pub));
  }
  return { schema_version: 3, requires_feature, blobs, sources, cases };
}

function vectors(asserting) {
  const name = asserting ? "assert_recover_key" : "recover_key";
  const host = `Spring e6a99f68b libraries/chain/webassembly/crypto.cpp interface::${name}`;
  const fc = "Spring libraries/libfc";
  const wire = `${host}: ${fc}/include/fc/crypto/{signature,public_key,elliptic,elliptic_r1}.hpp and io/raw.hpp ` +
    "pack/unpack std::variant and fc::array: unsigned_int tag (K1=0, R1=1), then 65 signature or 33 compressed key bytes.";
  const sources = {
    algebra: { kind: "oracle", ref: "tools/host-vectors/gen_recover_key.mjs answers: SEC 1 v2.0 section 4.1.6, SEC 2 v2.0 sections 2.4.1-2; " +
      "R=G, r=x(G), z=SHA-256(abc), s=z +/- r mod n recovers +/-G. Cross-checked with node:crypto verify (IEEE P1363). " + wire +
      (asserting ? " Equality returns void." : " Legacy pack returns datastream::tellp(), 1 + 33 = 34, not the bare point size.") },
    unpack: rule(`${wire} io/datastream.hpp get/read throw on a missing tag byte or incomplete fixed array.`),
    variant: rule(`${wire} static_variant.hpp from_index throws assert_exception on a variant index outside the storage alternatives.`),
    variant3: rule(`${host}: FC unpack rejects unassigned tags (see variant). If the chain assigns tag 3, ` +
      "crypto.cpp:44-47,64-65 rejects it with only K1 and R1 active."),
    inactive: rule(`${host}: crypto.cpp:41-47,62-65 rejects decoded type 2 before recovery. ` +
      "chain/config.hpp:41 genesis_num_supported_key_types=2 until WEBAUTHN_KEY. " +
      `${fc}/include/fc/crypto/elliptic_webauthn.hpp and src/crypto/elliptic_webauthn.cpp:219-274: ` +
      "R1 compact signature over authenticator data and hashed client JSON, challenge equals digest. " +
      "Node verifies the signature against the matching user-present key."),
    trailing: rule(`${wire} Each input stream is unpacked once without checking remaining(); trailing bytes are ignored. See algebra.`),
    header: rule(`${host}: ${fc}/src/crypto/{elliptic_secp256k1,elliptic_r1}.cpp public_key constructors require 27 <= header < 35. ` +
      "Recovery ID is (header - 27) & 3; the recovered point serializes compressed even for header 27. See algebra."),
    k1: rule(`${host}: ${fc}/src/crypto/elliptic_secp256k1.cpp public_key with check_canonical=false asserts parse_compact and recover. ` +
      "secp256k1 642c885b6 src/modules/recovery/main_impl.h: require 0 < r,s < n (no low-S rule), x=r+(recid>>1)*n below p, " +
      "and a lift to the curve. x=5 fails node:crypto ECDH.convertKey. Negating s and R together preserves Q; see algebra."),
    r1: rule(`${host}: ${fc}/src/crypto/elliptic_r1.cpp public_key rejects s > floor(n/2) even with check_canonical=false. ` +
      "ECDSA_SIG_recover_key_GFp rejects x=r+(recid/2)*n >= p. See algebra for the high-S twin."),
    null: rule(`${host}: libraries/chain/include/eosio/chain/webassembly/common.hpp from_wasm rejects offset zero for the digest legacy_ptr.`),
    memory: rule(`${host}: libraries/eos-vm/include/eosio/vm/execution_interface.hpp validate_pointer checks the fixed 32-byte digest ` +
      "and the full declared legacy spans, including unused tails. Span offset zero is permitted; see algebra."),
    overlap: rule(`${host}: libraries/chain/webassembly/runtimes/eos-vm.cpp REGISTER_LEGACY_CF_HOST_FUNCTION uses ` +
      "preconditions.hpp legacy_static_check_wl_args, not the non-aliasing core_precondition. " +
      (asserting ? "The key can occupy an ignored signature tail." : "Signature and digest are consumed before packing the key.") + " See algebra."),
  };
  if (asserting) {
    sources.mismatch = rule(`${host}: ${fc}/src/crypto/public_key.cpp operator== and include/fc/crypto/common.hpp eq_comparator ` +
      "compare variant index and serialized shim bytes. A different index or payload raises crypto_api_exception. See algebra.");
  } else {
    sources.pack = rule(`${wire} For both legacy variants fc::raw::pack writes directly to pub. io/datastream.hpp write ` +
      "throws if either the tag or the complete point will not fit, otherwise tellp() is 34 and no tail bytes are written. See algebra.");
  }

  // Complement every output byte so a partial copy cannot pass unnoticed.
  const initial = (key) => asserting ? key : Buffer.from(key, "hex").map((b) => b ^ 0xff).toString("hex");
  const blobs = { digest, k1_sig: k1.sig, r1_sig: r1.sig, k1_pub: initial(k1.pub), r1_pub: initial(r1.pub) };
  const k = { digest: blob("digest", 256), sig: blob("k1_sig"), pub: blob("k1_pub") };
  const r = { digest: k.digest, sig: blob("r1_sig"), pub: blob("r1_pub") };
  const success = (key, tail = "") => asserting ? { return: null } : { return: 34, outputs: { pub: key + tail } };
  const cases = [];
  function add(id, source, inputs, expect, memory) {
    cases.push({ id, memory, inputs, expect, source });
  }

  add("k1/generator", "algebra", k, success(k1.pub));
  add("r1/generator", "algebra", r, success(r1.pub));
  for (const [curve, a] of [["k1", k1], ["r1", r1]]) {
    add(`${curve}/negative-generator`, "algebra", { digest: k.digest, sig: hex(a.negativeSig), pub: hex(initial(a.negativePub)) },
      success(a.negativePub));
  }
  add("k1/header-27", "header", { ...k, sig: hex("001b" + k1.sig.slice(4)) }, success(k1.pub));
  add("k1/high-s-flipped-parity", "k1", { ...k, sig: hex(k1.highSig) }, success(k1.pub));
  add("r1/high-s-flipped-parity", "r1", { ...r, sig: hex(r1.highSig) }, other("R1 high s-value"));
  add("k1/header-26", "header", { ...k, sig: hex("001a" + k1.sig.slice(4)) }, other("K1 header below 27"));
  add("r1/header-35", "header", { ...r, sig: hex("0123" + r1.sig.slice(4)) }, other("R1 header above 34"));
  add("k1/header-33", "k1", { ...k, sig: hex("0021" + k1.sig.slice(4)) }, other("K1 recovery x = x(G) + n exceeds field"));
  add("r1/header-34", "r1", { ...r, sig: hex("0122" + r1.sig.slice(4)) }, other("R1 recovery x = x(G) + n exceeds field"));
  for (const [id, value] of [["zero", 0n], ["order", k1.n]]) {
    add(`k1/r-${id}`, "k1", { ...k, sig: hex("001f" + scalar(value) + k1.sig.slice(68)) }, other(`K1 r equals ${id}`));
    add(`k1/s-${id}`, "k1", { ...k, sig: hex(k1.sig.slice(0, 68) + scalar(value)) }, other(`K1 s equals ${id}`));
  }
  add("k1/no-point", "k1", { ...k, sig: hex("001f" + nonPointX + k1.sig.slice(68)) }, other("K1 x=5 has no curve point"));

  add("signature/empty", "unpack", { ...k, sig: { ptr: 128, len: 0 } }, other("missing signature tag"));
  add("signature/truncated-tag", "unpack", { ...k, sig: hex("80") }, other("missing continuation of signature tag"));
  // 127 is the largest one-byte FC unsigned_int, outside the known variant tables.
  const tag3 = other("Variant 3 traps on every two-key genesis lane: unknown where unassigned, unactivated where assigned.");
  add("signature/unknown-tag", "variant", { ...k, sig: hex("7f" + k1.sig.slice(2)) }, other("unknown signature variant index 127"));
  add("signature/variant-3", "variant3", { ...k, sig: hex("03" + k1.sig.slice(2)) }, tag3);
  add("signature/webauthn-inactive", "inactive",
    { digest: k.digest, sig: hex(wa.sig), pub: hex(initial(wa.pub)) }, other("unactivated_signature_type"));
  add("signature/k1-tag-only", "unpack", { ...k, sig: hex("00") }, other("missing K1 compact signature"));
  add("signature/r1-one-short", "unpack", { ...r, sig: hex(r1.sig.slice(0, -2)) }, other("truncated R1 compact signature"));
  add("signature/trailing-bytes", "trailing", { ...r, sig: hex(r1.sig + "ff0080") }, success(r1.pub));

  const tail = "a5".repeat(7);
  add("key/oversized", asserting ? "trailing" : "pack", { ...k, pub: hex(blobs.k1_pub + tail) }, success(k1.pub, tail));
  add("key/empty", asserting ? "unpack" : "pack", { ...k, pub: { ptr: 128, len: 0 } }, other("no space for key variant tag"));
  add("key/33-bytes", asserting ? "unpack" : "pack", { ...r, pub: hex(blobs.r1_pub.slice(0, -2)) },
    other("only 32 bytes for the R1 point after the tag"));
  if (asserting) {
    const mismatch = other("crypto_api_exception: expected key differs from recovered key");
    add("key/unknown-tag", "variant", { ...k, pub: hex("7f" + k1.pub.slice(2)) }, other("unknown public key variant index 127"));
    add("key/variant-3", "variant3", { ...k, pub: hex("03" + k1.pub.slice(2)) }, tag3);
    add("key/webauthn-inactive", "inactive", { ...k, pub: hex(wa.pub) }, other("unactivated_key_type"));
    add("key/k1-opposite-parity", "mismatch", { ...k, pub: hex(k1.negativePub) }, mismatch);
    add("key/r1-opposite-parity", "mismatch", { ...r, pub: hex(r1.negativePub) }, mismatch);
    add("key/different-tag", "mismatch", { ...k, pub: hex("01" + k1.pub.slice(2)) }, mismatch);
    add("key/invalid-point-prefix", "mismatch", { ...r, pub: hex("0104" + r1.pub.slice(4)) }, mismatch);
    add("memory/key-inside-signature-tail", "overlap", { ...k, sig: { ...blob("k1_sig", 512), len: 100 }, pub: blob("k1_pub", 578) },
      success(k1.pub));
  } else {
    add("memory/key-over-signature", "overlap", { ...k, sig: blob("k1_sig", 512), pub: hex(k1.sig.slice(-68), 544) }, success(k1.pub));
    add("memory/key-over-digest", "overlap", { ...r, pub: hex(digest + "a5a5", 256) }, success(r1.pub));
  }

  add("memory/signature-at-zero-key-at-end", "memory", { digest: blob("digest", 129), sig: blob("k1_sig", 0), pub: blob("k1_pub", END - 34) },
    success(k1.pub));
  add("memory/key-at-zero-digest-at-end", "memory", { ...r, digest: blob("digest", END - 32), pub: blob("r1_pub", 0) }, success(r1.pub));
  add("memory/null-digest", "null", { ...k, digest: blob("digest", 0) }, other("wasm_execution_error: references cannot be created for null pointers"));
  add("memory/digest-past-end", "memory", { ...k, digest: { ptr: END - 31 } }, access);
  add("memory/signature-tail-past-end", "memory", { ...k, sig: { ...blob("k1_sig", END - 66), len: 67 } }, access);
  add("memory/key-tail-past-end", "memory", { ...r, pub: { ...blob("r1_pub", END - 34), len: 35 } }, access);
  add("memory/no-memory", "memory", { digest: { ptr: 256 }, sig: { ptr: 512, len: 66 }, pub: { ptr: 768, len: 34 } }, access, "none");

  const file = {
    $schema: "host-vectors.schema.json",
    schema_version: 2,
    function: name,
    module: "env",
    signature: { params: ["i32", "i32", "i32", "i32", "i32"], result: asserting ? null : "i32" },
    activation: { kind: "genesis" },
    args: [
      { name: "digest", kind: "span", fixed_bytes: 32 },
      { name: "sig", kind: "span" },
      { name: "pub", kind: asserting ? "span" : "out_span" },
    ],
    memory: { pages: 1 },
  };
  for (const [suffix, data] of [
    ["", { blobs, sources, cases }],
    ["_webauthn", activeVectors(asserting, host, initial, sources.algebra)],
  ]) {
    const filename = `${name}${suffix}.json`;
    writeFileSync(join(process.argv[2], filename), JSON.stringify({ ...file, ...data }, null, 1) + "\n");
    console.log(`${filename}: ${data.cases.length} cases`);
  }
}

vectors(false);
vectors(true);
