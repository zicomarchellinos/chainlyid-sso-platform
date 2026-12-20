'use strict';
const crypto = require('node:crypto');

const b64url = (buf) => Buffer.from(buf).toString('base64url');
const sha256 = (s) => crypto.createHash('sha256').update(String(s)).digest();
const sha256hex = (s) => sha256(s).toString('hex');
const randomToken = (bytes = 32) => b64url(crypto.randomBytes(bytes));
const newId = (prefix) => `${prefix}_${randomToken(12)}`;

/* Password / PIN hashing: scrypt with per-secret random salt. */
function hashSecret(secret) {
  const salt = crypto.randomBytes(16);
  const hash = crypto.scryptSync(String(secret), salt, 64, { N: 16384, r: 8, p: 1 });
  return `scrypt$16384$8$1$${salt.toString('base64url')}$${hash.toString('base64url')}`;
}
function verifySecret(secret, stored) {
  try {
    const [scheme, N, r, p, saltB64, hashB64] = String(stored || '').split('$');
    if (scheme !== 'scrypt') return false;
    const expected = Buffer.from(hashB64, 'base64url');
    const actual = crypto.scryptSync(String(secret), Buffer.from(saltB64, 'base64url'), expected.length,
      { N: Number(N), r: Number(r), p: Number(p) });
    return actual.length === expected.length && crypto.timingSafeEqual(actual, expected);
  } catch { return false; }
}

/* JWT HS256 (documented symmetric signing; see README "Security notes"). */
function signJwt(claims, secret) {
  const header = { alg: 'HS256', typ: 'JWT', kid: 'chainlyid-hs256-1' };
  const head = b64url(JSON.stringify(header));
  const body = b64url(JSON.stringify(claims));
  const sig = b64url(crypto.createHmac('sha256', secret).update(`${head}.${body}`).digest());
  return `${head}.${body}.${sig}`;
}
function verifyJwt(token, secret) {
  const parts = String(token || '').split('.');
  if (parts.length !== 3) return null;
  const [head, body, sig] = parts;
  let header, claims;
  try {
    header = JSON.parse(Buffer.from(head, 'base64url').toString('utf8'));
    claims = JSON.parse(Buffer.from(body, 'base64url').toString('utf8'));
  } catch { return null; }
  if (header.alg !== 'HS256') return null;
  const expected = crypto.createHmac('sha256', secret).update(`${head}.${body}`).digest();
  const actual = Buffer.from(sig, 'base64url');
  if (actual.length !== expected.length || !crypto.timingSafeEqual(actual, expected)) return null;
  const now = Math.floor(Date.now() / 1000);
  if (!claims.exp || claims.exp <= now) return null;
  return claims;
}
const decodeJwt = (token) => {
  try { return JSON.parse(Buffer.from(String(token).split('.')[1], 'base64url').toString('utf8')); }
  catch { return null; }
};

/* PKCE S256: code_challenge = BASE64URL(SHA256(code_verifier)) */
const pkceChallenge = (verifier) => b64url(sha256(verifier));
function verifyPkce(verifier, challenge) {
  if (!verifier || !challenge) return false;
  const a = Buffer.from(pkceChallenge(verifier));
  const b = Buffer.from(String(challenge));
  return a.length === b.length && crypto.timingSafeEqual(a, b);
}

/* TOTP RFC 4226/6238, SHA-1, 30s step, 6 digits, base32 secret. */
const B32 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
function base32Encode(buf) {
  let bits = 0, value = 0, out = '';
  for (const byte of buf) {
    value = (value << 8) | byte; bits += 8;
    while (bits >= 5) { out += B32[(value >>> (bits - 5)) & 31]; bits -= 5; }
  }
  if (bits > 0) out += B32[(value << (5 - bits)) & 31];
  return out;
}
function base32Decode(str) {
  const clean = String(str).toUpperCase().replace(/[^A-Z2-7]/g, '');
  let bits = 0, value = 0; const bytes = [];
  for (const ch of clean) {
    value = (value << 5) | B32.indexOf(ch); bits += 5;
    if (bits >= 8) { bytes.push((value >>> (bits - 8)) & 255); bits -= 8; }
  }
  return Buffer.from(bytes);
}
const newTotpSecret = () => base32Encode(crypto.randomBytes(20));
function totpCode(secret, atMs = Date.now(), step = 30, digits = 6) {
  const counter = Math.floor(atMs / 1000 / step);
  const msg = Buffer.alloc(8);
  msg.writeBigUInt64BE(BigInt(counter));
  const hmac = crypto.createHmac('sha1', base32Decode(secret)).update(msg).digest();
  const offset = hmac[hmac.length - 1] & 0x0f;
  const binary = ((hmac[offset] & 0x7f) << 24) | ((hmac[offset + 1] & 0xff) << 16) |
    ((hmac[offset + 2] & 0xff) << 8) | (hmac[offset + 3] & 0xff);
  return String(binary % (10 ** digits)).padStart(digits, '0');
}
function verifyTotpStep(secret, code, window = 1, atMs = Date.now()) {
  /* Returns the matching RFC 6238 time-step, or -1. Window ±1 step for
     authenticator clock drift; callers enforce replay protection by
     rejecting steps <= the last consumed step. */
  if (!secret || !/^\d{6}$/.test(String(code || ''))) return -1;
  const step = Math.floor(atMs / 30000);
  for (let i = -window; i <= window; i++) {
    const expected = totpCode(secret, atMs + i * 30000);
    if (crypto.timingSafeEqual(Buffer.from(expected), Buffer.from(String(code)))) return step + i;
  }
  return -1;
}
function verifyTotp(secret, code, window = 1) {
  return verifyTotpStep(secret, code, window) >= 0;
}

module.exports = {
  b64url, sha256hex, randomToken, newId,
  hashSecret, verifySecret,
  signJwt, verifyJwt, decodeJwt,
  pkceChallenge, verifyPkce,
  base32Encode, base32Decode, newTotpSecret, totpCode, verifyTotp, verifyTotpStep,
};
