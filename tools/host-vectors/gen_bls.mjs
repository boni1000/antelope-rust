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

const helpers = { vectors, le, p, g1, g2 };
groupCases(helpers);
fieldCases(helpers);
mapAndPairingCases(helpers);
for (const file of files) {
  boundaries(file);
  writeFileSync(join(process.argv[2], `${file.function}.json`), JSON.stringify(file, null, 1) + "\n");
  console.log(`${file.function}: ${file.cases.length} cases`);
}
