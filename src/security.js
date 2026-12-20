'use strict';
/* Extra-security primitives shared by the ChainlySSO backend.
 * Demo-grade but real: entropy-based password policy with a common-password
 * blocklist, exponential login lockout, device labels. Recovery codes and
 * session revocation live in src/app.js backed by SQLite. */
const COMMON_PASSWORDS = [
  'password', 'password123', '12345678', '123456789', 'qwerty123', 'admin123',
  'letmein123', 'iloveyou', 'football', 'indonesia', 'jakarta123', 'chainly123',
  'demo1234', 'abc12345', '11111111', 'sunshine', 'princess', 'welcome1',
  'login123', 'passw0rd', 'rahasia123', 'bismillah', 'sayang123',
];

function passwordEntropy(pw) {
  pw = String(pw || '');
  if (!pw) return 0;
  let pool = 0;
  if (/[a-z]/.test(pw)) pool += 26;
  if (/[A-Z]/.test(pw)) pool += 26;
  if (/\d/.test(pw)) pool += 10;
  if (/[^A-Za-z0-9]/.test(pw)) pool += 33;
  let bits = pw.length * Math.log2(pool || 1);
  if (/(.)\1{2,}/.test(pw)) bits -= 10;
  if (/(?:012|123|234|345|456|567|678|789|abc|bcd|cde|qwe|wer|asd)/i.test(pw)) bits -= 8;
  if (/^(19|20)\d\d$/.test(pw.slice(-4))) bits -= 4;
  return Math.max(0, Math.round(bits));
}

function passwordPolicy(pw, user = {}) {
  pw = String(pw || '');
  const bits = passwordEntropy(pw);
  const errors = [];
  let score = bits < 28 ? 1 : bits < 40 ? 2 : bits < 60 ? 3 : bits < 80 ? 4 : 5;
  if (pw.length < 8) { errors.push('at least 8 characters'); score = Math.min(score, 1); }
  if (COMMON_PASSWORDS.includes(pw.toLowerCase())) {
    errors.push('is a common/breached-style password'); score = 1;
  }
  const parts = [String(user.email || '').split('@')[0], String(user.name || '').split(' ')[0]]
    .filter((x) => x && x.length >= 4);
  if (parts.some((x) => pw.toLowerCase().includes(x.toLowerCase()))) {
    errors.push('contains your name/email');
  }
  if (bits < 40 && pw.length >= 8) errors.push(`too guessable (${bits} bits of entropy)`);
  return { ok: errors.length === 0, score, bits, errors };
}

/* Lockout: 5 consecutive failures -> 30s, doubling per level, capped 15 min. */
function nextLockout(state, now = Date.now()) {
  const fails = (state?.fails || 0) + 1;
  const level = state?.level || 0;
  if (fails >= 5) {
    const waitSec = Math.min(900, 30 * 2 ** level);
    return { fails: 0, level: level + 1, lockedUntil: now + waitSec * 1000, waitSec };
  }
  return { fails, level, lockedUntil: 0, waitSec: 0 };
}

function deviceLabel(ua) {
  ua = String(ua || '');
  const os = /Android/i.test(ua) ? 'Android' : /iPhone|iPad/i.test(ua) ? 'iOS'
    : /Windows/i.test(ua) ? 'Windows' : /Macintosh|Mac OS/i.test(ua) ? 'macOS'
    : /Linux/i.test(ua) ? 'Linux' : 'Device';
  const br = /Edg\//i.test(ua) ? 'Edge' : /OPR\//i.test(ua) ? 'Opera'
    : /Firefox\//i.test(ua) ? 'Firefox' : /Chrome\//i.test(ua) ? 'Chrome'
    : /Safari\//i.test(ua) ? 'Safari' : 'Browser';
  const kind = /Mobile|Android|iPhone/i.test(ua) ? 'Phone' : 'Desktop';
  return `${br} · ${os} · ${kind}`;
}

module.exports = { COMMON_PASSWORDS, passwordEntropy, passwordPolicy, nextLockout, deviceLabel };
