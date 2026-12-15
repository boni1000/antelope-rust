export function groupCases({ vectors, le, p, g1, g2 }) {
  const r = 0x73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001n;
  const scalar = n => le(n, 32);
  const zero = scalar(0n), one = scalar(1n), two = scalar(2n);
  const tests = 'Spring e6a99f68b unittests/bls_primitives_tests.cpp';
  const field = hex => BigInt('0x' + Buffer.from(hex, 'hex').reverse().toString('hex'));

  for (const [group, g, twice, addLines, sumLines] of [
    ['g1', g1,
      '4e0fbf29558c9ac3427c1c8fbb758fe22aa658c30a2d90432501289130db21970c45a950ebc8088846674d90eacb7205' +
      '289d7479198886ba1bbd16cdd4d9564c6ad75f1d02b93bf761e47086cb3eba22388e9d7773a6fd22a373c6ab8c9d6a16',
      '57-59', '210-213'],
    ['g2', g2,
      '53a027b8caaa52c9781b61f30b4bf181aedb004d1e1eeae10e5e82b895b9c03b86d57ecc170f37d2a940d55739533816' +
      '7735c3478c2878612ac77eb5f686c8c672151e03d11481727410ba04a96206d74f120a73470e529f727fedc1f9de4e0a' +
      '99984c1ed7959d99bdf34b76e9ec8de88aaa471e22bde6bf9c0091bf69da669a7856522bca8deb0a63b0820d44fb6804' +
      'f3cc366e8bfddeac67899ca5a01a2e42f508c3137a3f009716416cc6d95332a43671883f5461b33826dd65fa52456d0f',
      '127-129', '320-323'],
  ]) {
    const size = g.length / 2;
    const infinity = '00'.repeat(size);
    const negate = point => point.slice(0, size) + point.slice(size).replace(/.{96}/g, y => le((p - field(y)) % p));
    const minus = negate(g);
    const offCurve = le(1n) + infinity.slice(96);
    // Reduction instead of validation would turn these into infinity and G.
    const xAtP = le(p) + infinity.slice(96);
    const yPlusP = g.slice(0, -96) + le(field(g.slice(-96)) + p);
    const algebra = {
      kind: 'oracle',
      ref: `BLS12-381 group law, generator order r and affine negation (x,-y); G and 2G from ${tests}:${addLines}`,
    };
    const add = vectors(`bls_${group}_add`, ['a', 'b'], size, {
      spring: { kind: 'standard', ref: `${tests}:${addLines} bls_test${group}add` }, algebra,
    });
    add.ok('double', [g, g], twice, 'spring');
    add.ok('infinity_left', [infinity, g], g, 'algebra');
    add.ok('infinity_right', [twice, infinity], twice, 'algebra');
    add.ok('both_infinity', [infinity, infinity], infinity, 'algebra');
    add.ok('inverses', [g, minus], infinity, 'algebra');
    add.ok('subtract_generator', [twice, minus], g, 'algebra');
    add.ok('negative_double', [minus, minus], negate(twice), 'algebra');
    add.fail('off_curve_left', [offCurve, g], 'host');
    add.fail('off_curve_right', [infinity, offCurve], 'host');
    add.fail('x_at_p', [xAtP, g], 'host');
    add.fail('y_plus_p', [g, yPlusP], 'host');
    add.fail('short_a', [g.slice(0, -2), g], 'host');
    add.fail('long_a', [g + '00', g], 'host');
    add.fail('short_b', [g, g.slice(0, -2)], 'host');
    add.fail('long_b', [g, g + '00'], 'host');

    const sum = vectors(`bls_${group}_weighted_sum`, ['points', 'scalars', 'n'], size, {
      spring: { kind: 'standard', ref: `${tests}:${sumLines} bls_test${group}weightedsum` }, algebra,
    });
    sum.ok('unit', [g, one, 1], g, 'spring');
    sum.ok('zero_weight', [g, zero, 1], infinity, 'algebra');
    sum.ok('double', [g, two, 1], twice, 'algebra');
    sum.ok('order_minus_one', [g, scalar(r - 1n), 1], minus, 'algebra');
    sum.ok('order', [g, scalar(r), 1], infinity, 'algebra');
    sum.ok('order_plus_one', [g, scalar(r + 1n), 1], g, 'algebra');
    sum.ok('cancel', [twice + minus, one + two, 2], infinity, 'algebra');
    sum.ok('little_endian', [g + negate(twice), scalar(258n) + scalar(128n), 2], twice, 'algebra');
    sum.ok('full_width', [g + negate(twice), 'ff'.repeat(32) + scalar((1n << 255n) - 1n), 2], g, 'algebra');
    sum.ok('mixed', [infinity + twice + minus + g, two + two + scalar(3n) + zero, 4], g, 'algebra');
    sum.fail('empty', ['', '', 0], 'host');
    sum.fail('wrong_count', [g, one, 2], 'host');
    sum.fail('short_points', [g.slice(0, -2), one, 1], 'host');
    sum.fail('long_points', [g + '00', one, 1], 'host');
    sum.fail('short_scalars', [g, one.slice(0, -2), 1], 'host');
    sum.fail('long_scalars', [g, one + '00', 1], 'host');
    sum.fail('off_curve', [offCurve, one, 1], 'host');
    sum.fail('x_at_p', [xAtP, one, 1], 'host');
    sum.fail('invalid_zero_weight', [g + yPlusP, one + zero, 2], 'host');

    if (group === 'g1') {
      // fromAffineBytesLE (bls12-381 472a13f1f8 src/g.cpp:76-96) checks the curve only.
      // T=(0,2) has horizontal tangent, so 2T=-T and rT=T since r mod 3 = 1.
      const t = le(0n) + le(2n);
      add.ok('order_three_double', [t, t], negate(t), 'algebra');
      sum.ok('order_three_unreduced', [t, scalar(r), 1], t, 'algebra');
    }
  }
}
