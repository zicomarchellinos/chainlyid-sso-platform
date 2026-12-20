'use strict';
const { test, before, after } = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const { createApp } = require('../src/app');
const { passwordPolicy, nextLockout } = require('../src/security');

let server, base, app;
before(async () => {
  app = createApp({ dbPath: ':memory:', jwtSecret: 'test-secret' });
  await new Promise((resolve) => { server = app.listen(0, '127.0.0.1', resolve); });
  base = `http://127.0.0.1:${server.address().port}`;
});
after(() => server.close());

function client(ua) {
  let cookie = '';
  return {
    async json(path, opts = {}) {
      const res = await fetch(base + path, {
        method: opts.method || 'GET',
        headers: { 'Content-Type': 'application/json',
          ...(cookie ? { Cookie: cookie } : {}),
          ...(ua ? { 'User-Agent': ua } : {}) },
        body: opts.body ? JSON.stringify(opts.body) : undefined,
      });
      const setCookie = res.headers.get('set-cookie');
      if (setCookie) cookie = setCookie.split(';')[0];
      return { res, data: await res.json().catch(() => ({})) };
    },
  };
}
const uniqueEmail = () => `sec-${crypto.randomUUID().slice(0, 8)}@example.id`;
async function registerUser(password = 'Tr0pical!River-42', ua) {
  const c = client(ua);
  const email = uniqueEmail();
  const { res, data } = await c.json('/api/auth/register',
    { method: 'POST', body: { name: 'Secure User', email, password } });
  assert.equal(res.status, 201, JSON.stringify(data));
  return { c, email, password };
}

test('password policy: common/short/name passwords rejected, strong accepted', async () => {
  assert.equal(passwordPolicy('password123', {}).ok, false);
  assert.equal(passwordPolicy('short1', {}).ok, false);
  assert.equal(passwordPolicy('SecureUser-99!', { name: 'Secure User' }).ok, false);
  assert.equal(passwordPolicy('Tr0pical!River-42', { name: 'Secure User' }).ok, true);
  const bad = await client().json('/api/auth/register', { method: 'POST',
    body: { name: 'Bad Pw', email: uniqueEmail(), password: 'password123' } });
  assert.equal(bad.res.status, 400);
  assert.equal(bad.data.error, 'weak_password');
});

test('password reuse: previous password cannot be reused', async () => {
  const { c, password } = await registerUser();
  const change = (cur, next) => c.json('/api/me/password', { method: 'POST',
    body: { currentPassword: cur, newPassword: next, confirmPassword: next } });
  assert.equal((await change(password, 'M0untain!Lake-77')).res.status, 200);
  const reuse = await change('M0untain!Lake-77', password);
  assert.equal(reuse.res.status, 400);
  assert.equal(reuse.data.error, 'password_reused');
});

test('recovery codes: step-up required, 10 codes, hashed, single-use, regenerate invalidates', async () => {
  const { c, email, password } = await registerUser();
  const noStep = await c.json('/api/me/recovery-codes', { method: 'POST', body: {} });
  assert.equal(noStep.res.status, 401);
  assert.equal(noStep.data.error, 'step_up_required');
  const gen = await c.json('/api/me/recovery-codes', { method: 'POST', body: { password } });
  assert.equal(gen.res.status, 200, JSON.stringify(gen.data));
  assert.equal(gen.data.recoveryCodes.length, 10);
  const stored = app.locals.db.prepare('SELECT code_hash FROM recovery_codes').all();
  assert.ok(!stored.some((r) => gen.data.recoveryCodes.some(
    (code) => r.code_hash.includes(code.replace(/-/g, '')))), 'hashed at rest');
  const code = gen.data.recoveryCodes[0];
  const login = await client().json('/api/auth/login',
    { method: 'POST', body: { email, recoveryCode: code } });
  assert.equal(login.res.status, 200, JSON.stringify(login.data));
  const reuse = await client().json('/api/auth/login',
    { method: 'POST', body: { email, recoveryCode: code } });
  assert.equal(reuse.res.status, 401, 'single use');
  const regen = await c.json('/api/me/recovery-codes', { method: 'POST', body: { password } });
  assert.equal(regen.res.status, 200);
  const oldCode = await client().json('/api/auth/login',
    { method: 'POST', body: { email, recoveryCode: gen.data.recoveryCodes[1] } });
  assert.equal(oldCode.res.status, 401, 'old codes invalidated');
  const checkup = await c.json('/api/me/security');
  assert.equal(checkup.data.recoveryCodesRemaining, 10);
});

test('lockout: 5 failures lock the account with retryAfter, correct password also blocked', async () => {
  assert.equal(nextLockout({ fails: 4, level: 0 }, 1000).lockedUntil, 31000);
  assert.equal(nextLockout({ fails: 4, level: 2 }, 1000).waitSec, 120);
  const { email, password } = await registerUser();
  let last;
  for (let i = 0; i < 5; i++) {
    last = await client().json('/api/auth/login',
      { method: 'POST', body: { email, password: 'wrong-password-1' } });
  }
  assert.equal(last.res.status, 429);
  assert.equal(last.data.error, 'account_locked');
  assert.ok(last.data.retryAfterSec > 0 && last.data.retryAfterSec <= 30);
  const blocked = await client().json('/api/auth/login',
    { method: 'POST', body: { email, password } });
  assert.equal(blocked.res.status, 429);
});

test('checkup + settings + new-device alert + revoke-all + export + delete', async () => {
  const ua1 = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/126 Safari/537.36';
  const ua2 = 'Mozilla/5.0 (Linux; Android 14) Chrome/126 Mobile Safari/537.36';
  const { c, email, password } = await registerUser('Tr0pical!River-42', ua1);
  const other = client(ua2);
  assert.equal((await other.json('/api/auth/login',
    { method: 'POST', body: { email, password } })).res.status, 200);
  const checkup = await c.json('/api/me/security');
  assert.equal(checkup.res.status, 200);
  assert.ok(checkup.data.score > 0 && checkup.data.score <= 100);
  assert.ok(checkup.data.alerts.some((a) => a.type === 'new-device'), 'new device alert');
  assert.equal(checkup.data.devices.length, 2);
  const settings = await c.json('/api/me/security/settings',
    { method: 'PUT', body: { sessionTimeoutMin: 15, loginAlerts: false } });
  assert.equal(settings.data.settings.sessionTimeoutMin, 15);
  assert.equal(settings.data.settings.loginAlerts, false);
  const badTimeout = await c.json('/api/me/security/settings',
    { method: 'PUT', body: { sessionTimeoutMin: 42 } });
  assert.equal(badTimeout.res.status, 400);
  const sessions = await c.json('/api/sessions');
  assert.equal(sessions.data.sessions.length, 2);
  assert.ok(sessions.data.sessions.every((s) => s.device));
  const exported = await c.json('/api/me/export', { method: 'POST', body: { password } });
  assert.equal(exported.res.status, 200);
  assert.equal(exported.data.account.email, email);
  assert.ok(!JSON.stringify(exported.data).includes('password_hash'));
  const revokeNoStep = await c.json('/api/sessions/revoke-all', { method: 'POST', body: {} });
  assert.equal(revokeNoStep.res.status, 401);
  const revoke = await c.json('/api/sessions/revoke-all', { method: 'POST', body: { password } });
  assert.equal(revoke.res.status, 200);
  assert.equal(revoke.data.revoked, 2);
  assert.equal((await other.json('/api/me')).res.status, 401);
  assert.equal((await c.json('/api/me')).res.status, 401);
  // delete flow on a fresh account
  const victim = await registerUser();
  const noConfirm = await victim.c.json('/api/me',
    { method: 'DELETE', body: { password: victim.password } });
  assert.equal(noConfirm.res.status, 400);
  const deleted = await victim.c.json('/api/me',
    { method: 'DELETE', body: { password: victim.password, confirm: 'DELETE' } });
  assert.equal(deleted.res.status, 200);
  assert.equal((await client().json('/api/auth/login',
    { method: 'POST', body: { email: victim.email, password: victim.password } })).res.status, 401);
});
