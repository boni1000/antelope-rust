// Generate all ten BLS_PRIMITIVES2 files offline: node tools/host-vectors/gen_bls.mjs <directory>
import { ok, strictEqual } from "node:assert";
import { writeFileSync } from "node:fs";
import { join } from "node:path";
import { fieldCases } from "./bls_fields.mjs";
import { groupCases } from "./bls_groups.mjs";
import { g1, g2, mapAndPairingCases } from "./bls_maps_pairing.mjs";

const p = 0x1a0111ea397fe69a4b1ba7b6434bacd764774b84f38512bf6730d2a0f6b0f6241eabfffeb153ffffb9feffffffffaaabn;
function le(value, width = 48) {
  ok(value >= 0n && value < (1n << BigInt(8 * width)));
  return Buffer.from(value.toString(16).padStart(width * 2, "0"), "hex").reverse().toString("hex");
}

const activation = {
  kind: "protocol_feature",
  feature_name: "BLS_PRIMITIVES2",
  feature_digest: "63320dd4a58212e4d32d1f58926b73ca33a247326c2a5e9fd39268d2384e011a",
  before: "setcode_rejected",
};
const spans = {
  kind: "rule",
  ref: "AntelopeIO/spring@e6a99f68b libraries/chain/webassembly/runtimes/eos-vm.cpp registers BLS with " +
    "REGISTER_CF_HOST_FUNCTION. webassembly/preconditions.hpp core_precondition forbids any nonempty " +
    "span intersection; EOS VM validate_pointer checks bounds and requires memory.",
};
const page = 65536;
const bytes = (hex) => ({ data: { hex } });
const files = [];

// Only the count n is a scalar. All other arguments, including the exact-width
// result, are pointer/length pairs. Each import starts with a known good call.
function vectors(name, names, width, sources) {
  const args = names.map((name) => ({ name, kind: name === "n" ? "i32" : "span" }));
  args.push({ name: "out", kind: "out_span" });
  const params = args.flatMap(({ kind }) => kind === "i32" ? ["i32"] : ["i32", "i32"]);
  const host = {
    kind: "rule",
    ref: `AntelopeIO/spring@e6a99f68b libraries/chain/webassembly/crypto.cpp interface::${name} ` +
      "(lines 263-432): exact lengths, positive count where applicable, check_valid on decoded fields and points. " +
      "Return -1 without writing on failure. Scalars are unsigned little-endian integers, not field encodings.",
  };
  const cases = [];
  const file = {
    $schema: "host-vectors.schema.json", schema_version: 2, function: name, module: "env",
    signature: { params, result: "i32" }, activation, args, memory: { pages: 1 },
    sources: { host, spans, ...sources }, cases,
  };
  files.push(file);
  function inputs(values, out) {
    strictEqual(values.length, names.length);
    const result = {};
    names.forEach((key, i) => {
      if (key === "n") {
        ok(Number.isInteger(values[i]));
        result[key] = { value: values[i] };
      } else {
        ok(typeof values[i] === "string" && /^(?:[0-9a-f]{2})*$/.test(values[i]));
        result[key] = bytes(values[i]);
      }
    });
    result.out = out;
    return result;
  }
  return {
    ok(id, values, out, source) {
      strictEqual(out.length, width * 2, `${name}/${id} output width`);
      const before = Buffer.from(out, "hex").map((b) => b ^ 0xff).toString("hex");
      cases.push({ id, inputs: inputs(values, bytes(before)), expect: { return: 0, outputs: { out } }, source });
    },
    fail(id, values, source = "host", count = width) {
      const fill = { data: { repeat: { byte: "a5", count } } };
      cases.push({ id, inputs: inputs(values, fill), expect: { return: -1, outputs: { out: "a5".repeat(count) } }, source });
    },
  };
}

function boundaries({ cases, args }) {
  const first = cases[0];
  strictEqual(first.expect.return, 0);
  const buffers = args.filter(({ kind }) => kind !== "i32").map(({ name }) => name);
  const width = first.expect.outputs.out.length / 2;
  for (const count of [width - 1, width + 1]) {
    const out = { data: { repeat: { byte: "a5", count } } };
    cases.push({ id: `size/out-${count}`, inputs: { ...first.inputs, out },
      expect: { return: -1, outputs: { out: "a5".repeat(count) } }, source: "host" });
  }

  // Place the entire known answer at the page boundary. Use the same pointers
  // with no writes for trap cases: preconditions run before curve arithmetic.
  const adjacent = { ...first.inputs };
  const ranges = { ...first.inputs };
  const none = { ...first.inputs };
  let ptr = page;
  for (const name of buffers.toReversed()) {
    const len = first.inputs[name].data.hex.length / 2;
    ptr -= len;
    adjacent[name] = { ptr, ...first.inputs[name] };
    ranges[name] = { ptr, len };
    none[name] = { ptr: 0, len: 0 };
  }
  cases.push({ id: "memory/adjacent-at-end", inputs: adjacent, expect: first.expect, source: first.source });
  function trap(id, inputs, trap = "access_violation", memory) {
    cases.push({ id: `memory/${id}`, memory, inputs, expect: { trap }, source: "spans" });
  }
  const [a, b] = buffers;
  trap("out-overlap", { ...ranges, out: { ptr: ranges.out.ptr - 1, len: width } }, "aliasing");
  if (b !== "out") {
    trap("inputs-overlap", { ...ranges, [b]: { ptr: ranges[b].ptr - 1, len: ranges[b].len } }, "aliasing");
  }
  trap("out-oob", { ...ranges, out: { ptr: page - width + 1, len: width } });
  trap("input-oob", { ...ranges, [a]: { ptr: page, len: ranges[a].len } });
  trap("no-memory", none, "access_violation", "none");
}

// Chains differ in how wide the product of the count n and the element size is when it is
// compared with a span length; the chain spec says which form a chain uses
// (`[extensions].bls_count_size_check`). In 32 bits (Spring) a large count wraps, the check
// passes with spans that do not hold n elements, and the elements are then read from linear
// memory past the spans. In 64 bits the same call is a size mismatch. A case that differs
// between the two forms is emitted twice, with identical inputs, each tagged with its form.
function counts(file) {
  const { cases, args, sources } = file;
  if (!args.some(({ name }) => name === "n")) return;
  // `chain_settings` is a schema v3 field.
  file.schema_version = 3;
  const first = cases[0];
  strictEqual(first.inputs.n.value, 1);
  const [a, b] = args.filter(({ kind }) => kind === "span").map(({ name }) => name);
  const one = (name) => first.inputs[name].data.hex;
  const size = one(a).length / 2;
  const width = first.expect.outputs.out.length / 2;
  sources.count = {
    kind: "rule",
    ref: "AntelopeIO/spring@e6a99f68b libraries/chain/webassembly/crypto.cpp:288, :323, :358: n is uint32_t, " +
      "so n*96, n*32 and n*192 are 32-bit products that wrap. Element i is read at data() + i*size, past " +
      "the span when the product wrapped (lines 306-316, 341-351, 362-370). An invalid point returns -1; " +
      "a read outside linear memory is an access violation. A whole element is read before it is checked " +
      "(bls12-381 472a13f1f8 src/g.cpp:76-96, :789-809), and bls_pairing reads both points of a pair first.",
  };
  sources.count_checked = {
    kind: "rule",
    ref: "docs/SPRING-FORK-BACKPORTS.md SB-03 (teloszero-core@6e0201c742 casts n to uint64_t in the three " +
      "comparisons): with 64-bit products a count the spans cannot hold is a size mismatch. The call " +
      "returns -1 before any element is read and writes nothing.",
  };
  // 2^27 times 96, 32 or 192 is a multiple of 2^32.
  const wrap = 2 ** 27;
  const untouched = { ptr: 1024, data: { repeat: { byte: "a5", count: width } } };
  const trap = { trap: "access_violation" };
  const failure = { return: -1, outputs: { out: "a5".repeat(width) } };
  // The same outcome under both forms: one untagged case, run under each.
  const both = (id, inputs) =>
    cases.push({ id: `count/${id}`, inputs: { ...inputs, out: untouched }, expect: failure, source: "count" });
  // Different outcomes: the 32-bit form walks linear memory, the 64-bit form returns -1.
  const split = (id, inputs, wrapping) => {
    inputs = { ...inputs, out: untouched };
    cases.push({ id: `count/wrapping_u32/${id}`, chain_settings: { bls_count_size_check: "wrapping_u32" },
      inputs, expect: wrapping, source: "count" });
    cases.push({ id: `count/checked_u64/${id}`, chain_settings: { bls_count_size_check: "checked_u64" },
      inputs, expect: failure, source: "count_checked" });
  };
  const empty = { [a]: { ptr: 4096, len: 0 }, [b]: { ptr: 4096, len: 0 } };

  // Memory is zero from the pointers to the end, and zero bytes are the point at infinity:
  // every element is valid until a read leaves memory.
  split("valid-to-end", { ...empty, n: { value: wrap } }, trap);
  split("high-bit", { ...empty, n: { value: 2 ** 31 } }, trap);
  // The spans hold one element, the 32-bit product is zero: a size mismatch in both forms.
  both("wrap-one-element", { [a]: { ptr: 4096, data: { hex: one(a) } }, [b]: { ptr: 2048, data: { hex: one(b) } },
    n: { value: wrap } });
  // Empty spans, with an invalid third element in memory behind the first pointer. The
  // 32-bit form reaches it and returns -1, which is also what the 64-bit form returns.
  both("wrap-invalid-ahead", { [a]: { ptr: 4096, len: 0, data: { hex: "00".repeat(2 * size) + "ff".repeat(size) } },
    [b]: { ptr: 2048, len: 0 }, n: { value: wrap } });
  // Spans that hold exactly two elements, with a count of 2^27 + 2. The third element of the
  // first span lies outside memory.
  const two = (name) => ({ hex: one(name) + one(name) });
  split("exact-spans-at-end", { [a]: { ptr: page - 2 * size, data: two(a) }, [b]: { ptr: 2048, data: two(b) },
    n: { value: wrap + 2 } }, trap);
  // The same spans, with an invalid element in memory right after the first one.
  both("wrap-invalid-after-spans", { [a]: { ptr: 4096, len: 2 * size, data: { hex: one(a) + one(a) + "ff".repeat(size) } },
    [b]: { ptr: 2048, data: two(b) }, n: { value: wrap + 2 } });
  // The count the ledger names for SB-03, 0x0800_0001, with spans that hold one element.
  strictEqual(wrap + 1, 0x08000001);
  split("ledger-sb03", { [a]: { ptr: page - size, data: { hex: one(a) } }, [b]: { ptr: 2048, data: { hex: one(b) } },
    n: { value: wrap + 1 } }, trap);
}

const helpers = { vectors, le, p, g1, g2 };
groupCases(helpers);
fieldCases(helpers);
mapAndPairingCases(helpers);
for (const file of files) {
  boundaries(file);
  counts(file);
  writeFileSync(join(process.argv[2], `${file.function}.json`), JSON.stringify(file, null, 1) + "\n");
  console.log(`${file.function}: ${file.cases.length} cases`);
}
