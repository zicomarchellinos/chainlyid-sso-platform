const { test } = require('node:test');
const assert = require('node:assert/strict');
const { totpCode, verifyTotpStep, base32Encode } = require('../src/crypto');

// RFC 6238 Appendix B SHA-1 vectors, secret ASCII "12345678901234567890".
const SECRET = base32Encode(Buffer.from('12345678901234567890'));
const VECTORS = [
  [59, '94287082'], [1111111109, '07081804'], [1111111111, '14050471'],
  [1234567890, '89005924'], [2000000000, '69279037'], [20000000000, '65353130'],
];
test('RFC 6238 SHA-1 test vectors (6-digit truncation)', () => {
  assert.equal(SECRET, 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ');
  for (const [t, expected8] of VECTORS) {
    assert.equal(totpCode(SECRET, t * 1000), expected8.slice(-6), `t=${t}`);
  }
});
test('verifyTotpStep window ±1 and step identity for replay checks', () => {
  const at = 1234567890 * 1000;
  const step = Math.floor(at / 30000);
  assert.equal(verifyTotpStep(SECRET, totpCode(SECRET, at), 1, at), step);
  assert.equal(verifyTotpStep(SECRET, totpCode(SECRET, at - 30000), 1, at), step - 1);
  assert.equal(verifyTotpStep(SECRET, totpCode(SECRET, at + 30000), 1, at), step + 1);
  assert.equal(verifyTotpStep(SECRET, totpCode(SECRET, at + 90000), 1, at), -1);
  assert.equal(verifyTotpStep(SECRET, '000000', 1, at), -1);
});
