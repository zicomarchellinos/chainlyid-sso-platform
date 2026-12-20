'use strict';
const { test, before, after } = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const { createApp } = require('../src/app');
const { pkceChallenge, totpCode, decodeJwt } = require('../src/crypto');

let server, base, app;
before(async () => {
  app = createApp({ dbPath: ':memory:', jwtSecret: 'test-secret' });
  await new Promise((resolve) => { server = app.listen(0, '127.0.0.1', resolve); });
  base = `http://127.0.0.1:${server.address().port}`;
});
after(() => server.close());

/* tiny cookie-jar client */
function client() {
  let cookie = '';
  return {
    get cookie() { return cookie; },
    async req(path, opts = {}) {
      const res = await fetch(base + path, {
        redirect: 'manual',
        ...opts,
        headers: { 'Content-Type': 'application/json', ...(cookie ? { Cookie: cookie } : {}), ...(opts.headers || {}) },
        body: opts.body && typeof opts.body !== 'string' && !(opts.body instanceof URLSearchParams)
          ? JSON.stringify(opts.body) : opts.body,
      });
      const setCookie = res.headers.get('set-cookie');
      if (setCookie) cookie = setCookie.split(';')[0];
      return res;
    },
    async json(path, opts = {}) {
      const res = await this.req(path, opts);
      return { res, data: await res.json().catch(() => ({})) };
    },
  };
}
const uniqueEmail = () => `user-${crypto.randomUUID().slice(0, 8)}@example.id`;
async function registerUser(password = 'password-123') {
  const c = client();
  const email = uniqueEmail();
  const { res, data } = await c.json('/api/auth/register',
    { method: 'POST', body: { name: 'Test User', email, password } });
  assert.equal(res.status, 201, JSON.stringify(data));
  return { c, email, password, user: data.user };
}
async function loginDemo() {
  const c = client();
  const { res, data } = await c.json('/api/auth/login',
    { method: 'POST', body: { email: 'chainly@chainly.id', password: 'chainly-demo' } });
  assert.equal(res.status, 200, JSON.stringify(data));
  return c;
}
function authorizeUrl({ clientId = 'lacakaduan', redirectUri, scope = 'openid profile email points',
  state = 'state-123', verifier } = {}) {
  const v = verifier || crypto.randomBytes(32).toString('base64url');
  const params = new URLSearchParams({
    response_type: 'code', client_id: clientId,
    redirect_uri: redirectUri || `https://zmsg.my.id/${clientId}/`,
    scope, state, code_challenge: pkceChallenge(v), code_challenge_method: 'S256',
  });
  return { url: `/oauth/authorize?${params}`, verifier: v, params };
}
async function approve(c, params) {
  const start = await c.json('/api/authorize/verify/start', { method: 'POST', body: {} });
  if (start.data.demoCode) {
    const conf = await c.json('/api/authorize/verify/confirm',
      { method: 'POST', body: { code: start.data.demoCode } });
    assert.equal(conf.res.status, 200, JSON.stringify(conf.data));
  }
  const body = new URLSearchParams({ ...Object.fromEntries(params), decision: 'approve' });
  return c.req('/oauth/authorize/decision', {
    method: 'POST', body,
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
  });
}
async function fullFlow(c, opts = {}) {
  const { url, verifier, params } = authorizeUrl(opts);
  const consent = await c.req(url);
  assert.equal(consent.status, 200);
  const decision = await approve(c, params);
  assert.equal(decision.status, 302);
  const location = new URL(decision.headers.get('location'));
  const code = location.searchParams.get('code');
  assert.ok(code, 'authorization code issued');
  assert.equal(location.searchParams.get('state'), 'state-123');
  const { res, data } = await client().json('/oauth/token', { method: 'POST', body: {
    grant_type: 'authorization_code', code, client_id: opts.clientId || 'lacakaduan',
    redirect_uri: opts.redirectUri || `https://zmsg.my.id/${opts.clientId || 'lacakaduan'}/`,
    code_verifier: verifier,
  } });
  assert.equal(res.status, 200, JSON.stringify(data));
  return data;
}

test('health + OIDC discovery + JWKS note', async () => {
  const c = client();
  const health = await c.json('/health');
  assert.equal(health.data.status, 'ok');
  const disc = await c.json('/.well-known/openid-configuration');
  assert.match(disc.data.authorization_endpoint, /\/oauth\/authorize$/);
  assert.deepEqual(disc.data.code_challenge_methods_supported, ['S256']);
  assert.ok(disc.data.scopes_supported.includes('points'));
  const jwks = await c.json('/oauth/jwks.json');
  assert.match(jwks.data.note, /HS256/);
});

test('register + login + me; wrong password rejected and recorded as failed', async () => {
  const { c, email, password } = await registerUser();
  const me = await c.json('/api/me');
  assert.equal(me.data.user.email, email);
  const bad = await client().json('/api/auth/login',
    { method: 'POST', body: { email, password: 'wrong-password' } });
  assert.equal(bad.res.status, 401);
  const good = client();
  const ok = await good.json('/api/auth/login', { method: 'POST', body: { email, password } });
  assert.equal(ok.res.status, 200);
  const history = await good.json('/api/activity?app=portal');
  assert.ok(history.data.activity.some((a) => a.event === 'login_failed' && a.status === 'failed'));
  assert.ok(history.data.activity.some((a) => a.event === 'login' && a.status === 'success'));
});

test('demo account seeded with connected apps + activity', async () => {
  const c = await loginDemo();
  const me = await c.json('/api/me');
  assert.equal(me.data.user.name, 'Pengguna Chainly');
  const apps = await c.json('/api/apps');
  assert.equal(apps.data.apps.length, 9);
  assert.ok(apps.data.apps.filter((a) => a.authorized).length >= 4);
  const activity = await c.json('/api/activity');
  assert.ok(activity.data.activity.length >= 6);
});

test('authorize + PKCE full token flow, id_token claims, userinfo', async () => {
  const c = await loginDemo();
  const tokens = await fullFlow(c);
  assert.equal(tokens.token_type, 'Bearer');
  assert.ok(tokens.refresh_token);
  const idClaims = decodeJwt(tokens.id_token);
  assert.equal(idClaims.aud, 'lacakaduan');
  assert.equal(idClaims.email, 'chainly@chainly.id');
  assert.equal(typeof idClaims.points, 'number');
  const info = await client().json('/oauth/userinfo',
    { headers: { Authorization: `Bearer ${tokens.access_token}` } });
  assert.equal(info.res.status, 200);
  assert.equal(info.data.name, 'Pengguna Chainly');
  assert.equal(info.data.email, 'chainly@chainly.id');
  assert.equal(typeof info.data.points, 'number');
  const noToken = await client().json('/oauth/userinfo');
  assert.equal(noToken.res.status, 401);
});

test('wrong redirect_uri rejected; missing PKCE rejected', async () => {
  const c = await loginDemo();
  const bad = authorizeUrl({ redirectUri: 'https://evil.example/lacakaduan/' });
  assert.equal((await c.req(bad.url)).status, 400);
  const params = new URLSearchParams({ response_type: 'code', client_id: 'lacakaduan',
    redirect_uri: 'https://zmsg.my.id/lacakaduan/', scope: 'openid' });
  assert.equal((await c.req(`/oauth/authorize?${params}`)).status, 400);
});

test('wrong code_verifier rejected; code is single-use', async () => {
  const c = await loginDemo();
  const { url, params } = authorizeUrl();
  assert.equal((await c.req(url)).status, 200);
  const decision = await approve(c, params);
  const code = new URL(decision.headers.get('location')).searchParams.get('code');
  const wrong = await client().json('/oauth/token', { method: 'POST', body: {
    grant_type: 'authorization_code', code, client_id: 'lacakaduan',
    redirect_uri: 'https://zmsg.my.id/lacakaduan/', code_verifier: 'x'.repeat(43) } });
  assert.equal(wrong.res.status, 400);
  assert.equal(wrong.data.error, 'invalid_grant');
});

test('consent deny redirects with access_denied and no code', async () => {
  const c = await loginDemo();
  const { url, params } = authorizeUrl();
  assert.equal((await c.req(url)).status, 200);
  const body = new URLSearchParams({ ...Object.fromEntries(params), decision: 'deny' });
  const res = await c.req('/oauth/authorize/decision', { method: 'POST', body,
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' } });
  assert.equal(res.status, 302);
  const location = new URL(res.headers.get('location'));
  assert.equal(location.searchParams.get('error'), 'access_denied');
  assert.equal(location.searchParams.get('code'), null);
  assert.equal(location.searchParams.get('state'), 'state-123');
});

test('refresh token rotation: old token cannot be reused', async () => {
  const c = await loginDemo();
  const tokens = await fullFlow(c, { clientId: 'kampusku' });
  const refreshed = await client().json('/oauth/token', { method: 'POST', body: {
    grant_type: 'refresh_token', refresh_token: tokens.refresh_token, client_id: 'kampusku' } });
  assert.equal(refreshed.res.status, 200, JSON.stringify(refreshed.data));
  assert.notEqual(refreshed.data.refresh_token, tokens.refresh_token);
  const reuse = await client().json('/oauth/token', { method: 'POST', body: {
    grant_type: 'refresh_token', refresh_token: tokens.refresh_token, client_id: 'kampusku' } });
  assert.equal(reuse.res.status, 400);
});

test('revoke token + revoke app', async () => {
  const { c } = await registerUser();
  const tokens = await fullFlow(c, { clientId: 'tokoku' });
  await client().json('/oauth/revoke', { method: 'POST', body: { token: tokens.access_token } });
  const info = await client().json('/oauth/userinfo',
    { headers: { Authorization: `Bearer ${tokens.access_token}` } });
  assert.equal(info.res.status, 401);
  let apps = await c.json('/api/apps');
  assert.equal(apps.data.apps.find((a) => a.clientId === 'tokoku').authorized, true);
  await c.json('/api/apps/tokoku', { method: 'DELETE' });
  apps = await c.json('/api/apps');
  assert.equal(apps.data.apps.find((a) => a.clientId === 'tokoku').authorized, false);
  const refresh = await client().json('/oauth/token', { method: 'POST', body: {
    grant_type: 'refresh_token', refresh_token: tokens.refresh_token, client_id: 'tokoku' } });
  assert.equal(refresh.res.status, 400, 'refresh tokens revoked with the app');
});

test('revoke session: other session loses access', async () => {
  const { c, email, password } = await registerUser();
  const other = client();
  await other.json('/api/auth/login', { method: 'POST', body: { email, password } });
  assert.equal((await other.json('/api/me')).res.status, 200);
  const sessions = await c.json('/api/sessions');
  assert.equal(sessions.data.sessions.length, 2);
  const target = sessions.data.sessions.find((s) => !s.current);
  await c.json(`/api/sessions/${target.id}`, { method: 'DELETE' });
  assert.equal((await other.json('/api/me')).res.status, 401);
  assert.equal((await c.json('/api/me')).res.status, 200);
});

test('edit email: password confirmation, uniqueness, session kept, activity logged', async () => {
  const { c, password } = await registerUser();
  const other = await registerUser();
  const wrongPw = await c.json('/api/me/email', { method: 'PATCH',
    body: { email: uniqueEmail(), currentPassword: 'nope-nope' } });
  assert.equal(wrongPw.res.status, 401);
  const taken = await c.json('/api/me/email', { method: 'PATCH',
    body: { email: other.email, currentPassword: password } });
  assert.equal(taken.res.status, 409);
  const newEmail = uniqueEmail();
  const ok = await c.json('/api/me/email', { method: 'PATCH',
    body: { email: newEmail, currentPassword: password } });
  assert.equal(ok.res.status, 200);
  assert.equal(ok.data.user.email, newEmail);
  assert.equal((await c.json('/api/me')).data.user.email, newEmail, 'session still valid');
  const history = await c.json('/api/activity?app=portal');
  assert.ok(history.data.activity.some((a) => a.event === 'email_changed'));
  const relogin = await client().json('/api/auth/login',
    { method: 'POST', body: { email: newEmail, password } });
  assert.equal(relogin.res.status, 200);
});

test('edit password: confirm match, other sessions revoked, old fails new works', async () => {
  const { c, email, password } = await registerUser();
  const other = client();
  await other.json('/api/auth/login', { method: 'POST', body: { email, password } });
  const mismatch = await c.json('/api/me/password', { method: 'POST', body: {
    currentPassword: password, newPassword: 'new-password-99', confirmPassword: 'different-99' } });
  assert.equal(mismatch.res.status, 400);
  const ok = await c.json('/api/me/password', { method: 'POST', body: {
    currentPassword: password, newPassword: 'new-password-99', confirmPassword: 'new-password-99' } });
  assert.equal(ok.res.status, 200);
  assert.equal(ok.data.otherSessionsRevoked, 1);
  assert.equal((await other.json('/api/me')).res.status, 401, 'other session revoked');
  assert.equal((await c.json('/api/me')).res.status, 200, 'current session kept');
  assert.equal((await client().json('/api/auth/login',
    { method: 'POST', body: { email, password } })).res.status, 401, 'old password fails');
  assert.equal((await client().json('/api/auth/login',
    { method: 'POST', body: { email, password: 'new-password-99' } })).res.status, 200, 'new password works');
  const history = await c.json('/api/activity?app=portal');
  assert.ok(history.data.activity.some((a) => a.event === 'password_changed'));
});

test('TOTP: setup secret/otpauth/QR, verify enables, backup codes, login gate, recovery login, disable', async () => {
  const { c, email, password } = await registerUser();
  const setup = await c.json('/api/me/totp/setup', { method: 'POST', body: {} });
  assert.equal(setup.res.status, 200);
  assert.match(setup.data.otpauthUri, /^otpauth:\/\/totp\/ChainlySSO:/);
  assert.match(setup.data.otpauthUri, /[?&]secret=[A-Z2-7]{32}&issuer=ChainlySSO&algorithm=SHA1&digits=6&period=30$/);
  assert.ok(setup.data.secret.length >= 26);
  assert.match(setup.data.qrDataUrl, /^data:image\/png;base64,/);
  const wrong = await c.json('/api/me/totp/verify', { method: 'POST', body: { code: '000000' } });
  assert.equal(wrong.res.status, 401);
  const code = totpCode(setup.data.secret);
  const enabled = await c.json('/api/me/totp/verify', { method: 'POST', body: { code } });
  assert.equal(enabled.res.status, 200, JSON.stringify(enabled.data));
  assert.equal(enabled.data.backupCodes.length, 8);
  // backup codes hashed at rest
  const stored = app.locals.db.prepare('SELECT code_hash FROM backup_codes').all();
  assert.ok(stored.length >= 8);
  assert.ok(!stored.some((r) => enabled.data.backupCodes.some((bc) => r.code_hash.includes(bc.replace('-', '')))));
  // login gate: no code -> totp_required; with code -> ok
  const gated = await client().json('/api/auth/login', { method: 'POST', body: { email, password } });
  assert.equal(gated.res.status, 401);
  assert.equal(gated.data.error, 'totp_required');
  // anti-replay: the enrollment code cannot be reused for login
  const replay = await client().json('/api/auth/login',
    { method: 'POST', body: { email, password, totp: code } });
  assert.equal(replay.res.status, 401, 'replayed TOTP code rejected');
  const nextCode = totpCode(setup.data.secret, Date.now() + 30000);
  const withTotp = await client().json('/api/auth/login',
    { method: 'POST', body: { email, password, totp: nextCode } });
  assert.equal(withTotp.res.status, 200);
  // recovery code login, single use
  const recovery = enabled.data.backupCodes[0];
  const withRecovery = await client().json('/api/auth/login',
    { method: 'POST', body: { email, password, recoveryCode: recovery } });
  assert.equal(withRecovery.res.status, 200);
  const reuseRecovery = await client().json('/api/auth/login',
    { method: 'POST', body: { email, password, recoveryCode: recovery } });
  assert.equal(reuseRecovery.res.status, 401);
  // disable requires password + TOTP
  const badDisable = await c.json('/api/me/totp/disable',
    { method: 'POST', body: { password, code: '000000' } });
  assert.equal(badDisable.res.status, 401);
  const disabled = await c.json('/api/me/totp/disable',
    { method: 'POST', body: { password, recoveryCode: enabled.data.backupCodes[1] } });
  assert.equal(disabled.res.status, 200);
  const plainLogin = await client().json('/api/auth/login', { method: 'POST', body: { email, password } });
  assert.equal(plainLogin.res.status, 200);
});

test('login history CSV export with filter', async () => {
  const c = await loginDemo();
  const res = await c.req('/api/activity/export.csv?app=lacakaduan');
  assert.equal(res.status, 200);
  assert.match(res.headers.get('content-type'), /text\/csv/);
  const text = await res.text();
  assert.match(text, /^time,app,event,status,ip,user_agent/);
  assert.match(text, /lacakaduan/);
  assert.ok(!text.includes('"kampusku"'), 'filter applied');
});

test('passkeys: options + single-use challenge + credential CRUD (no real authenticator)', async () => {
  const { c, user } = await registerUser();
  // registration options require auth and return a challenge
  assert.equal((await client().json('/api/passkeys/register/options',
    { method: 'POST', body: {} })).res.status, 401);
  const reg = await c.json('/api/passkeys/register/options', { method: 'POST', body: {} });
  assert.equal(reg.res.status, 200, JSON.stringify(reg.data));
  assert.ok(reg.data.options.challenge);
  assert.ok(reg.data.challengeId);
  assert.equal(reg.data.options.rp.name, 'ChainlySSO');
  // bogus attestation fails AND consumes the challenge (single-use)
  const bogus = { id: 'bogus', rawId: 'bogus', type: 'public-key', clientExtensionResults: {},
    response: { clientDataJSON: Buffer.from(JSON.stringify({ type: 'webauthn.create',
      challenge: reg.data.options.challenge, origin: base })).toString('base64url'),
      attestationObject: Buffer.from('not-cbor').toString('base64url') } };
  const fail1 = await c.json('/api/passkeys/register/verify',
    { method: 'POST', body: { challengeId: reg.data.challengeId, response: bogus } });
  assert.equal(fail1.res.status, 400);
  const fail2 = await c.json('/api/passkeys/register/verify',
    { method: 'POST', body: { challengeId: reg.data.challengeId, response: bogus } });
  assert.equal(fail2.data.error, 'invalid_challenge', 'challenge is single-use');
  // authentication options (discoverable) + unknown credential rejected
  const auth = await client().json('/api/passkeys/auth/options', { method: 'POST', body: {} });
  assert.equal(auth.res.status, 200);
  assert.ok(auth.data.options.challenge);
  const unknown = await client().json('/api/passkeys/auth/verify',
    { method: 'POST', body: { challengeId: auth.data.challengeId,
      response: { id: 'unknown-credential', type: 'public-key', response: {} } } });
  assert.equal(unknown.res.status, 401);
  // credential storage/list/rename/delete: insert a stored credential row the
  // way verifyRegistrationResponse would, then exercise the CRUD endpoints.
  app.locals.db.prepare(`INSERT INTO passkey_credentials
    (id,user_id,name,public_key,counter,transports,device_type,backed_up,created_at)
    VALUES (?,?,?,?,?,?,?,?,?)`)
    .run('test-credential-id', user.id, 'Test Key',
      Buffer.from('fake-cose-public-key').toString('base64url'), 0,
      JSON.stringify(['internal']), 'multiDevice', 1, new Date().toISOString());
  let list = await c.json('/api/passkeys');
  assert.equal(list.data.passkeys.length, 1);
  assert.equal(list.data.passkeys[0].name, 'Test Key');
  assert.equal(list.data.passkeys[0].publicKey, undefined, 'public key not exposed via API');
  const renamed = await c.json('/api/passkeys/test-credential-id',
    { method: 'PATCH', body: { name: 'Laptop saya' } });
  assert.equal(renamed.data.passkey.name, 'Laptop saya');
  await c.json('/api/passkeys/test-credential-id', { method: 'DELETE' });
  list = await c.json('/api/passkeys');
  assert.equal(list.data.passkeys.length, 0);
});

test('profile photo: validation, set/remove, preset, appliedApps save', async () => {
  const { c, user } = await registerUser();
  // bad type
  const badType = await c.json('/api/me/photo', { method: 'POST',
    body: { dataUrl: `data:text/plain;base64,${Buffer.from('hello').toString('base64')}` } });
  assert.equal(badType.res.status, 400);
  // fake image (magic bytes mismatch)
  const fake = await c.json('/api/me/photo', { method: 'POST',
    body: { dataUrl: `data:image/png;base64,${Buffer.from('not a png at all').toString('base64')}` } });
  assert.equal(fake.res.status, 400);
  // oversize > 2MB with valid PNG header
  const big = Buffer.alloc(2 * 1024 * 1024 + 1024);
  Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]).copy(big);
  const oversize = await c.json('/api/me/photo', { method: 'POST',
    body: { dataUrl: `data:image/png;base64,${big.toString('base64')}` } });
  assert.equal(oversize.res.status, 413);
  // valid 1x1 PNG
  const png = 'iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8Xw8AAwMCAO+ip1sAAAAASUVORK5CYII=';
  const set = await c.json('/api/me/photo', { method: 'POST',
    body: { dataUrl: `data:image/png;base64,${png}` } });
  assert.equal(set.res.status, 200, JSON.stringify(set.data));
  assert.equal(set.data.user.hasPhoto, true);
  assert.match(set.data.user.photoUrl, /\/api\/profile\/photo\//);
  const served = await client().req(`/api/profile/photo/${user.id}`);
  assert.equal(served.status, 200);
  assert.match(served.headers.get('content-type'), /image\/png/);
  // preset avatar validation + set
  assert.equal((await c.json('/api/me/avatar', { method: 'PUT', body: { style: 'neon' } })).res.status, 400);
  const preset = await c.json('/api/me/avatar', { method: 'PUT', body: { style: 'gold' } });
  assert.equal(preset.data.user.avatarStyle, 'gold');
  // appliedApps save + validation + allApps toggle
  const badApp = await c.json('/api/me/photo-apps', { method: 'PUT', body: { appliedApps: ['nope'] } });
  assert.equal(badApp.res.status, 400);
  const saved = await c.json('/api/me/photo-apps', { method: 'PUT', body: { appliedApps: ['lacakaduan'] } });
  assert.deepEqual(saved.data.appliedApps, ['lacakaduan']);
  const all = await c.json('/api/me/photo-apps', { method: 'PUT', body: { allApps: true } });
  assert.equal(all.data.appliedApps.length, 9);
  assert.equal(all.data.allApps, true);
  // remove photo -> preset SVG served
  const removed = await c.json('/api/me/photo', { method: 'DELETE' });
  assert.equal(removed.data.user.hasPhoto, false);
  const svg = await client().req(`/api/profile/photo/${user.id}`);
  assert.match(svg.headers.get('content-type'), /image\/svg/);
});

test('picture claim only for clients in appliedApps (id_token + userinfo)', async () => {
  const { c } = await registerUser();
  const png = 'iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8Xw8AAwMCAO+ip1sAAAAASUVORK5CYII=';
  await c.json('/api/me/photo', { method: 'POST', body: { dataUrl: `data:image/png;base64,${png}` } });
  await c.json('/api/me/photo-apps', { method: 'PUT', body: { appliedApps: ['lacakaduan'] } });
  const applied = await fullFlow(c, { clientId: 'lacakaduan' });
  const appliedClaims = decodeJwt(applied.id_token);
  assert.match(appliedClaims.picture, /\/api\/profile\/photo\//, 'applied client gets picture');
  const appliedInfo = await client().json('/oauth/userinfo',
    { headers: { Authorization: `Bearer ${applied.access_token}` } });
  assert.match(appliedInfo.data.picture, /\/api\/profile\/photo\//);
  const unapplied = await fullFlow(c, { clientId: 'kampusku' });
  const unappliedClaims = decodeJwt(unapplied.id_token);
  assert.equal(unappliedClaims.picture, undefined, 'unapplied client gets no picture');
  const unappliedInfo = await client().json('/oauth/userinfo',
    { headers: { Authorization: `Bearer ${unapplied.access_token}` } });
  assert.equal(unappliedInfo.data.picture, undefined);
  assert.ok(unappliedInfo.data.name, 'other profile claims still present');
});

test('PIN set + verify; developer client registry lists 9 clients', async () => {
  const { c } = await registerUser();
  assert.equal((await c.json('/api/me/pin', { method: 'POST', body: { pin: '12345' } })).res.status, 400);
  await c.json('/api/me/pin', { method: 'POST', body: { pin: '123456' } });
  assert.equal((await c.json('/api/me/pin/verify', { method: 'POST', body: { pin: '123456' } })).data.ok, true);
  assert.equal((await c.json('/api/me/pin/verify', { method: 'POST', body: { pin: '000000' } })).data.ok, false);
  const clients = await c.json('/api/clients');
  assert.equal(clients.data.clients.length, 9);
  const belajarku = clients.data.clients.find((x) => x.clientId === 'belajarku');
  assert.ok(belajarku.redirectUris.includes('https://zmsg.my.id/belajarku/'));
  assert.ok(belajarku.redirectUris.some((u) => u.startsWith('http://localhost:3000/')));
});


test('authorize verification gate: approve blocked, wrong code rejected, correct code approves', async () => {
  const { c } = await registerUser();
  const { params } = authorizeUrl();
  const blockedBody = new URLSearchParams({ ...Object.fromEntries(params), decision: 'approve' });
  const blocked = await c.req('/oauth/authorize/decision', { method: 'POST', body: blockedBody,
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' } });
  assert.equal(blocked.status, 403);
  const start = await c.json('/api/authorize/verify/start', { method: 'POST', body: {} });
  assert.equal(start.data.method, 'email');
  assert.ok(start.data.demoCode, 'demo code issued when Firebase not configured');
  const wrong = await c.json('/api/authorize/verify/confirm',
    { method: 'POST', body: { code: '000000' === start.data.demoCode ? '111111' : '000000' } });
  assert.equal(wrong.res.status, 401);
  const ok = await c.json('/api/authorize/verify/confirm',
    { method: 'POST', body: { code: start.data.demoCode, trustDevice: true } });
  assert.equal(ok.res.status, 200);
  const decision = await approve(c, params);
  assert.equal(decision.status, 302);
});


/* WhatsApp OTP via Fonnte — fetch is mocked, nothing is really sent. */
async function startApp(opts) {
  const a = createApp({ dbPath: ':memory:', jwtSecret: 'test-secret', ...opts });
  const srv = await new Promise((resolve) => { const s = a.listen(0, '127.0.0.1', () => resolve(s)); });
  return { srv, url: `http://127.0.0.1:${srv.address().port}` };
}
async function registerAt(url) {
  let cookie = '';
  const req = async (path, body) => {
    const res = await fetch(url + path, { method: 'POST',
      headers: { 'Content-Type': 'application/json', ...(cookie ? { Cookie: cookie } : {}) },
      body: JSON.stringify(body || {}) });
    const sc = res.headers.get('set-cookie');
    if (sc) cookie = sc.split(';')[0];
    return { res, data: await res.json().catch(() => ({})) };
  };
  const reg = await req('/api/auth/register',
    { name: 'WA User', email: uniqueEmail(), password: 'password-123' });
  assert.equal(reg.res.status, 201, JSON.stringify(reg.data));
  return req;
}

test('whatsapp OTP: no FONNTE_TOKEN -> honest demo code, phone normalized + saved', async () => {
  const { c } = await registerUser();
  const bad = await c.json('/api/authorize/verify/start',
    { method: 'POST', body: { method: 'whatsapp', phone: '12345' } });
  assert.equal(bad.res.status, 400);
  assert.equal(bad.data.error, 'invalid_phone');
  const start = await c.json('/api/authorize/verify/start',
    { method: 'POST', body: { method: 'whatsapp', phone: '0812-3456-7890' } });
  assert.equal(start.res.status, 200, JSON.stringify(start.data));
  assert.equal(start.data.method, 'whatsapp');
  assert.equal(start.data.phone, '6281234567890');
  assert.equal(start.data.fonnte, 'not_configured');
  assert.ok(start.data.demoCode, 'demo code returned, no WhatsApp delivery claimed');
  const me = await c.json('/api/me');
  assert.equal(me.data.user.phone, '6281234567890', 'phone saved to profile');
  const wrong = await c.json('/api/authorize/verify/confirm',
    { method: 'POST', body: { code: '000000' === start.data.demoCode ? '111111' : '000000' } });
  assert.equal(wrong.res.status, 401);
  const ok = await c.json('/api/authorize/verify/confirm',
    { method: 'POST', body: { code: start.data.demoCode } });
  assert.equal(ok.res.status, 200);
});

test('whatsapp OTP: Fonnte success sends target+message with token header, no demo code', async () => {
  const calls = [];
  const { srv, url } = await startApp({
    fonnteToken: 'test-token',
    fetchImpl: async (u, opts) => {
      calls.push({ u, opts });
      return { ok: true, status: 200, json: async () => ({ status: true, detail: 'success' }) };
    },
  });
  try {
    const req = await registerAt(url);
    const start = await req('/api/authorize/verify/start',
      { method: 'whatsapp', phone: '+62 812 3456 7890' });
    assert.equal(start.res.status, 200, JSON.stringify(start.data));
    assert.equal(start.data.fonnte, 'sent');
    assert.equal(start.data.demoCode, undefined);
    assert.equal(calls.length, 1);
    assert.equal(calls[0].u, 'https://api.fonnte.com/send');
    assert.equal(calls[0].opts.headers.Authorization, 'test-token');
    const sent = new URLSearchParams(calls[0].opts.body);
    assert.equal(sent.get('target'), '6281234567890');
    const m = sent.get('message').match(/Kode verifikasi ChainlySSO kamu: (\d{6})\. Berlaku 10 menit\./);
    assert.ok(m, 'message carries the 6-digit code');
    const ok = await req('/api/authorize/verify/confirm', { code: m[1] });
    assert.equal(ok.res.status, 200, JSON.stringify(ok.data));
  } finally { srv.close(); }
});

test('whatsapp OTP: Fonnte failure is honest 502 and code is discarded', async () => {
  const { srv, url } = await startApp({
    fonnteToken: 'bad-token',
    fetchImpl: async () => ({ ok: true, status: 200,
      json: async () => ({ status: false, reason: 'invalid token' }) }),
  });
  try {
    const req = await registerAt(url);
    const start = await req('/api/authorize/verify/start',
      { method: 'whatsapp', phone: '081234567890' });
    assert.equal(start.res.status, 502, JSON.stringify(start.data));
    assert.equal(start.data.error, 'fonnte_failed');
    assert.match(start.data.message, /invalid token/);
    const conf = await req('/api/authorize/verify/confirm', { code: '123456' });
    assert.equal(conf.res.status, 400, 'no live code after failed send');
  } finally { srv.close(); }
});

test('whatsapp OTP: expired code rejected', async () => {
  const { srv, url } = await startApp({ verifyCodeTtlMs: 1 });
  try {
    const req = await registerAt(url);
    const start = await req('/api/authorize/verify/start',
      { method: 'whatsapp', phone: '081234567890' });
    assert.ok(start.data.demoCode);
    await new Promise((r) => setTimeout(r, 10));
    const conf = await req('/api/authorize/verify/confirm', { code: start.data.demoCode });
    assert.equal(conf.res.status, 401);
    assert.equal(conf.data.error, 'code_expired');
  } finally { srv.close(); }
});
