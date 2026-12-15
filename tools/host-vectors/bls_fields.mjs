import { strictEqual } from 'node:assert';

function sources(test, lines, operation) {
  return {
    spring: { kind: 'standard', ref: `Spring e6a99f68b unittests/bls_primitives_tests.cpp:${lines} (${test})` },
    algebra: { kind: 'oracle', ref: `ECMAScript BigInt ${operation} modulo the BLS12-381 base field prime` },
  };
}

export function fieldCases({ vectors, le, p }) {
  const wide = x => le(x, 64);
  const high = 1n << 511n;
  const max = (high << 1n) - 1n;
  const mixed = (1n << 376n) + (1n << 193n) + 0x0123456789abcdefn;
  const last = p - 1n;
  const lastHex = 'aaaafffffffffeb9ffff53b1feffab1e24f6b0f6a0d23067bf1285f3844b7764d7ac4b43b6a71b4b9ae67f39ea11011a';
  const one = '01' + '00'.repeat(47);
  strictEqual(le(last), lastHex);
  strictEqual(wide(last), lastHex + '00'.repeat(16));

  const mod = vectors('bls_fp_mod', ['s'], 48, sources('bls_testfpmod', '802-811', 'remainder'));
  const reduce = x => le(x % p);
  strictEqual(reduce(last), lastHex);
  strictEqual(reduce(p), '00'.repeat(48));
  mod.ok('p_minus_one', [wide(last)], lastHex, 'spring');
  mod.ok('p', [wide(p)], '00'.repeat(48), 'spring');
  for (const [id, x] of [
    ['zero', 0n], ['one', 1n], ['p_plus_one', p + 1n], ['twice_p_minus_one', 2n * p - 1n],
    ['bit_384', 1n << 384n], ['bit_511', high], ['mixed_limbs', high + mixed], ['max', max],
  ]) mod.ok(id, [wide(x)], reduce(x), 'algebra');
  mod.fail('short_s', [le(2n, 63)], 'host');
  mod.fail('long_s', [le(2n, 65)], 'host');

  const mul = vectors('bls_fp_mul', ['a', 'b'], 48, sources('bls_testfpmul', '689-694', 'multiplication'));
  const product = (a, b) => reduce(a * b);
  strictEqual(product(last, last), one);
  mul.ok('p_minus_one_squared', [lastHex, lastHex], one, 'spring');
  for (const [id, a, b] of [
    ['zero', 0n, last], ['identity', mixed, 1n], ['negate', last, mixed],
    ['carry', (1n << 192n) - 1n, (1n << 192n) + 1n],
    ['mixed_limbs', mixed, p - 0x10203n], ['near_p', p - 2n, p - 3n],
  ]) mul.ok(id, [le(a), le(b)], product(a, b), 'algebra');
  mul.fail('a_at_p', [le(p), one], 'host');
  mul.fail('b_at_p', [one, le(p)], 'host');
  mul.fail('a_above_p', [le(p + 1n), le(0n)], 'host');
  mul.fail('b_max', [le(0n), 'ff'.repeat(48)], 'host');
  mul.fail('short_a', [le(2n, 47), one], 'host');
  mul.fail('long_a', [le(2n, 49), one], 'host');
  mul.fail('short_b', [one, le(2n, 47)], 'host');
  mul.fail('long_b', [one, le(2n, 49)], 'host');

  const exp = vectors('bls_fp_exp', ['base', 'exp'], 48, sources('bls_testfpexp', '751-762', 'square-and-multiply'));
  function power(base, exponent) {
    let result = 1n;
    for (let e = exponent; e; e >>= 1n) {
      if (e & 1n) result = result * base % p;
      if (e > 1n) base = base * base % p;
    }
    return le(result);
  }
  strictEqual(power(last, last), one);
  strictEqual(power(0n, 0n), one);
  exp.ok('p_minus_one_to_p_minus_one', [lastHex, wide(last)], one, 'spring');
  exp.ok('zero_to_zero', [le(0n), wide(0n)], one, 'spring');
  for (const [id, base, e] of [
    ['zero_base', 0n, last], ['zero_exponent', mixed, 0n], ['identity', mixed, 1n],
    ['inverse', mixed, p - 2n], ['exponent_p', mixed, p], ['bit_511', 3n, high],
    ['mixed_limbs', mixed, high + (1n << 256n) + 0x0102n], ['max_exponent', 2n, max],
  ]) exp.ok(id, [le(base), wide(e)], power(base, e), 'algebra');
  exp.fail('base_at_p', [le(p), wide(0n)], 'host');
  exp.fail('base_max', ['ff'.repeat(48), wide(2n)], 'host');
  exp.fail('short_base', [le(2n, 47), wide(3n)], 'host');
  exp.fail('long_base', [le(2n, 49), wide(3n)], 'host');
  exp.fail('short_exp', [le(2n), le(3n, 63)], 'host');
  exp.fail('long_exp', [le(2n), le(3n, 65)], 'host');
}
