'use strict';
const path = require('node:path');
const crypto = require('node:crypto');
const express = require('express');
const QRCode = require('qrcode');
const {
  generateRegistrationOptions, verifyRegistrationResponse,
  generateAuthenticationOptions, verifyAuthenticationResponse,
} = require('@simplewebauthn/server');
const { openDb, ALL_SCOPES } = require('./db');
const {
  sha256hex, randomToken, newId, hashSecret, verifySecret,
  signJwt, verifyJwt, decodeJwt, verifyPkce,
  newTotpSecret, verifyTotp, verifyTotpStep,
} = require('./crypto');
const { passwordPolicy, nextLockout, deviceLabel } = require('./security');

const SESSION_COOKIE = 'chainlyid_session';
const SESSION_DAYS = 7;
const CODE_TTL_MS = 5 * 60 * 1000;
const ACCESS_TTL_S = 3600;
const REFRESH_TTL_MS = 30 * 864e5;
const CHALLENGE_TTL_MS = 5 * 60 * 1000;

const nowIso = () => new Date().toISOString();
const esc = (s) => String(s ?? '').replace(/[&<>"']/g, (c) =>
  ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const isEmail = (s) => typeof s === 'string' && /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(s.trim());
const normalizeEmail = (s) => String(s || '').trim().toLowerCase();
/* Indonesian WhatsApp number: 08xx / 8xx / +628xx -> 628xx, else null. */
const normalizeWaPhone = (raw) => {
  let d = String(raw || '').replace(/[^0-9]/g, '');
  if (d.startsWith('620')) d = '62' + d.slice(3);
  else if (d.startsWith('0')) d = '62' + d.slice(1);
  else if (d.startsWith('8')) d = '62' + d;
  return /^628[0-9]{7,12}$/.test(d) ? d : null;
};
const clientIp = (req) => String(req.headers['x-forwarded-for'] || req.ip || '').split(',')[0].trim() || null;

function createApp(options = {}) {
  const db = options.db || openDb(options.dbPath || process.env.DB_PATH ||
    path.join(__dirname, '..', 'data', 'chainlyid.db'));
  const jwtSecret = options.jwtSecret || process.env.JWT_SECRET || 'dev-only-chainlyid-secret-change-me';
  const app = express();
  app.disable('x-powered-by');
  app.set('trust proxy', 1);
  app.locals.db = db;

  /* ---------- middleware: security headers, body, rate limit ---------- */
  app.use((req, res, next) => {
    res.set({
      'X-Content-Type-Options': 'nosniff',
      'X-Frame-Options': 'DENY',
      'Referrer-Policy': 'strict-origin-when-cross-origin',
      'Permissions-Policy': 'publickey-credentials-get=(self), publickey-credentials-create=(self)',
      'Content-Security-Policy':
        "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; " +
        "img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'",
    });
    next();
  });
  app.use('/api/me/photo', express.json({ limit: '3mb' }));
  app.use(express.json({ limit: '64kb' }));
  app.use(express.urlencoded({ extended: false, limit: '64kb' }));

  const buckets = new Map();
  const rateLimit = (max, windowMs = 15 * 60 * 1000) => (req, res, next) => {
    const key = `${req.path}:${clientIp(req)}`;
    const now = Date.now();
    const bucket = buckets.get(key);
    if (!bucket || bucket.resetAt <= now) buckets.set(key, { count: 1, resetAt: now + windowMs });
    else if (++bucket.count > max) {
      return res.status(429).json({ error: 'rate_limited', message: 'Too many requests, try again later.' });
    }
    next();
  };
  const authLimit = rateLimit(Number(process.env.AUTH_RATE_LIMIT || 100));
  const tokenLimit = rateLimit(Number(process.env.TOKEN_RATE_LIMIT || 300));

  /* ---------- helpers ---------- */
  const issuerOf = (req) => process.env.ISSUER || `${req.protocol}://${req.get('host')}`;
  const appliedAppsOf = (u) => { try { return JSON.parse(u.applied_apps || '[]'); } catch { return []; } };
  const AVATAR_STYLES = ['navy', 'gold', 'teal', 'coral', 'violet', 'forest'];
  const pictureUrl = (req, u) => `${issuerOf(req)}/api/profile/photo/${u.id}`;
  const publicUser = (u, req) => ({
    id: u.id, email: u.email, name: u.name, phone: u.phone || null, points: u.points,
    pinSet: Boolean(u.pin_hash), totpEnabled: Boolean(u.totp_enabled),
    hasPhoto: Boolean(u.photo_data),
    photoUrl: u.photo_data && req ? pictureUrl(req, u) : null,
    avatarStyle: u.avatar_style || 'navy',
    appliedApps: appliedAppsOf(u),
    allApps: appliedAppsOf(u).length >= 9,
    createdAt: u.created_at,
  });
  const logActivity = (userId, appName, event, status, req) => {
    try {
      db.prepare('INSERT INTO login_activity (id,user_id,app,event,status,ip,user_agent,created_at) VALUES (?,?,?,?,?,?,?,?)')
        .run(newId('act'), userId, appName, event, status, clientIp(req),
          String(req.headers['user-agent'] || '').slice(0, 300) || null, nowIso());
    } catch { /* activity logging must never break auth */ }
  };
  const parseCookies = (req) => Object.fromEntries(
    String(req.headers.cookie || '').split(';').map((p) => p.trim()).filter(Boolean)
      .map((p) => { const i = p.indexOf('='); return [p.slice(0, i), decodeURIComponent(p.slice(i + 1))]; }));
  function currentSession(req) {
    const token = parseCookies(req)[SESSION_COOKIE];
    if (!token) return null;
    const session = db.prepare('SELECT * FROM sessions WHERE token_hash = ?').get(sha256hex(token));
    if (!session || session.expires_at <= nowIso()) return null;
    const user = db.prepare('SELECT * FROM users WHERE id = ?').get(session.user_id);
    if (!user) return null;
    db.prepare('UPDATE sessions SET last_seen_at = ? WHERE id = ?').run(nowIso(), session.id);
    return { session, user };
  }
  const requireAuth = (req, res, next) => {
    const auth = currentSession(req);
    if (!auth) return res.status(401).json({ error: 'unauthorized', message: 'Login required.' });
    req.auth = auth; next();
  };
  function createSession(req, res, userId) {
    const token = randomToken(32);
    const id = newId('ses');
    db.prepare('INSERT INTO sessions (id,token_hash,user_id,ip,user_agent,created_at,last_seen_at,expires_at) VALUES (?,?,?,?,?,?,?,?)')
      .run(id, sha256hex(token), userId, clientIp(req),
        String(req.headers['user-agent'] || '').slice(0, 300) || null,
        nowIso(), nowIso(),
        new Date(Date.now() + Math.min(SESSION_DAYS * 864e5,
          (getSettings(userId).session_timeout_min || 10080) * 60000)).toISOString());
    const secure = req.secure || process.env.COOKIE_SECURE === '1';
    res.set('Set-Cookie',
      `${SESSION_COOKIE}=${encodeURIComponent(token)}; HttpOnly; Path=/; SameSite=Lax; ` +
      `Max-Age=${SESSION_DAYS * 86400}${secure ? '; Secure' : ''}`);
    return id;
  }
  const getClient = (clientId) => {
    const row = db.prepare('SELECT * FROM clients WHERE client_id = ?').get(String(clientId || ''));
    if (!row) return null;
    return { ...row, redirect_uris: JSON.parse(row.redirect_uris) };
  };
  const fail = (res, status, error, message) => res.status(status).json({ error, message });

  /* Backup / recovery codes: shown once, only SHA-256 hashes stored. */
  function generateBackupCodes(userId) {
    db.prepare('DELETE FROM backup_codes WHERE user_id = ?').run(userId);
    const alphabet = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';
    const codes = [];
    const ins = db.prepare('INSERT INTO backup_codes (id,user_id,code_hash,created_at) VALUES (?,?,?,?)');
    for (let i = 0; i < 8; i++) {
      const raw = Array.from(crypto.randomBytes(8), (b) => alphabet[b % alphabet.length]).join('');
      const code = `${raw.slice(0, 4)}-${raw.slice(4)}`;
      codes.push(code);
      ins.run(newId('bkp'), userId, sha256hex(raw), nowIso());
    }
    return codes;
  }
  function consumeBackupCode(userId, input) {
    const raw = String(input || '').toUpperCase().replace(/[^A-Z0-9]/g, '');
    if (raw.length !== 8) return false;
    const row = db.prepare('SELECT * FROM backup_codes WHERE user_id = ? AND code_hash = ? AND used_at IS NULL')
      .get(userId, sha256hex(raw));
    if (!row) return false;
    db.prepare('UPDATE backup_codes SET used_at = ? WHERE id = ?').run(nowIso(), row.id);
    return true;
  }

  /* ---------- extra security helpers ---------- */
  const getSettings = (userId) => db.prepare(
    'SELECT * FROM security_settings WHERE user_id = ?').get(userId) ||
    { session_timeout_min: 10080, login_alerts: 1, password_changed_at: null, pw_score: null };
  const saveSettings = (userId, patch) => {
    const cur = getSettings(userId);
    const next = { ...cur, ...patch };
    db.prepare(`INSERT INTO security_settings
      (user_id,session_timeout_min,login_alerts,password_changed_at,pw_score)
      VALUES (?,?,?,?,?) ON CONFLICT(user_id) DO UPDATE SET
      session_timeout_min=excluded.session_timeout_min, login_alerts=excluded.login_alerts,
      password_changed_at=excluded.password_changed_at, pw_score=excluded.pw_score`)
      .run(userId, next.session_timeout_min, next.login_alerts,
        next.password_changed_at, next.pw_score);
    return next;
  };
  function generateRecoveryCodes(userId) {
    db.prepare('DELETE FROM recovery_codes WHERE user_id = ?').run(userId);
    const alphabet = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';
    const codes = [];
    const ins = db.prepare('INSERT INTO recovery_codes (id,user_id,code_hash,created_at) VALUES (?,?,?,?)');
    for (let i = 0; i < 10; i++) {
      const raw = Array.from(crypto.randomBytes(12), (b) => alphabet[b % alphabet.length]).join('');
      codes.push(`${raw.slice(0, 4)}-${raw.slice(4, 8)}-${raw.slice(8)}`);
      ins.run(newId('rec'), userId, sha256hex(raw), nowIso());
    }
    return codes;
  }
  function consumeRecoveryCode(userId, input) {
    const raw = String(input || '').toUpperCase().replace(/[^A-Z0-9]/g, '');
    if (raw.length !== 12) return false;
    const row = db.prepare('SELECT * FROM recovery_codes WHERE user_id = ? AND code_hash = ? AND used_at IS NULL')
      .get(userId, sha256hex(raw));
    if (!row) return false;
    db.prepare('UPDATE recovery_codes SET used_at = ? WHERE id = ?').run(nowIso(), row.id);
    return true;
  }
  const lockoutOf = (email) => db.prepare('SELECT * FROM login_lockouts WHERE email = ?').get(email);
  function recordLoginFail(email) {
    const cur = lockoutOf(email);
    const next = nextLockout(cur ? { fails: cur.fails, level: cur.level } : null);
    db.prepare(`INSERT INTO login_lockouts (email,fails,level,locked_until) VALUES (?,?,?,?)
      ON CONFLICT(email) DO UPDATE SET fails=excluded.fails, level=excluded.level,
      locked_until=excluded.locked_until`).run(email, next.fails, next.level, next.lockedUntil);
    return next;
  }
  function noteDevice(user, req) {
    const ua = String(req.headers['user-agent'] || '');
    const fp = sha256hex([ua, clientIp(req) || ''].join('|')).slice(0, 32);
    const known = db.prepare('SELECT * FROM known_devices WHERE user_id = ?').all(user.id);
    const seen = known.find((d) => d.fingerprint === fp);
    const isNew = !seen && known.length > 0;
    if (seen) db.prepare('UPDATE known_devices SET last_seen_at = ? WHERE id = ?').run(nowIso(), seen.id);
    else db.prepare('INSERT INTO known_devices (id,user_id,fingerprint,label,first_seen_at,last_seen_at) VALUES (?,?,?,?,?,?)')
      .run(newId('dev'), user.id, fp, deviceLabel(ua), nowIso(), nowIso());
    if (isNew) {
      logActivity(user.id, 'portal', 'suspicious_new_device', 'success', req);
      if (getSettings(user.id).login_alerts) {
        db.prepare('INSERT INTO security_alerts (id,user_id,type,detail,created_at) VALUES (?,?,?,?,?)')
          .run(newId('al'), user.id, 'new-device',
            `Login from a new device: ${deviceLabel(ua)} (email alert simulated in demo)`, nowIso());
      }
    }
    return isNew;
  }
  /* TOTP anti-replay: a code is single-use; steps <= last consumed are
     rejected even inside the ±1 drift window. */
  const consumeTotp = (user, code) => {
    if (!user.totp_enabled || !user.totp_secret) return false;
    const step = verifyTotpStep(user.totp_secret, String(code || ''));
    if (step < 0 || step <= (user.totp_last_step || 0)) return false;
    db.prepare('UPDATE users SET totp_last_step = ? WHERE id = ?').run(step, user.id);
    user.totp_last_step = step;
    return true;
  };
  const stepUpOk = (req) => {
    const u = req.auth.user;
    if (verifySecret(String(req.body?.password || ''), u.password_hash)) return true;
    if (consumeTotp(u, req.body?.totp || req.body?.code || '')) return true;
    return false;
  };

  /* ---------- health & discovery ---------- */
  app.get('/health', (req, res) => res.json({ status: 'ok', service: 'chainlyid', time: nowIso() }));
  app.get('/.well-known/openid-configuration', (req, res) => {
    const iss = issuerOf(req);
    res.json({
      issuer: iss,
      authorization_endpoint: `${iss}/oauth/authorize`,
      token_endpoint: `${iss}/oauth/token`,
      userinfo_endpoint: `${iss}/oauth/userinfo`,
      revocation_endpoint: `${iss}/oauth/revoke`,
      jwks_uri: `${iss}/oauth/jwks.json`,
      response_types_supported: ['code'],
      grant_types_supported: ['authorization_code', 'refresh_token'],
      subject_types_supported: ['public'],
      id_token_signing_alg_values_supported: ['HS256'],
      scopes_supported: ALL_SCOPES,
      code_challenge_methods_supported: ['S256'],
      token_endpoint_auth_methods_supported: ['none'],
      claims_supported: ['sub', 'name', 'picture', 'email', 'points', 'aud', 'iss', 'exp', 'iat', 'nonce'],
    });
  });
  app.get('/oauth/jwks.json', (req, res) => res.json({
    keys: [],
    note: 'ChainlySSO signs JWTs with HS256 (symmetric secret from JWT_SECRET env). ' +
      'No public keys are published; resource servers validate via /oauth/userinfo or share the secret server-side. ' +
      'Key id: chainlyid-hs256-1.',
  }));

  /* ---------- account auth ---------- */
  app.post('/api/auth/register', authLimit, (req, res) => {
    const name = String(req.body?.name || '').trim();
    const email = normalizeEmail(req.body?.email);
    const password = String(req.body?.password || '');
    if (name.length < 2 || name.length > 80) return fail(res, 400, 'invalid_name', 'Name must be 2-80 characters.');
    if (!isEmail(email)) return fail(res, 400, 'invalid_email', 'A valid email is required.');
    const pol = passwordPolicy(password, { email, name });
    if (!pol.ok) return fail(res, 400, 'weak_password', `Password rejected: ${pol.errors.join(', ')}.`);
    if (db.prepare('SELECT id FROM users WHERE email = ?').get(email)) {
      return fail(res, 409, 'email_taken', 'That email is already registered.');
    }
    const user = { id: newId('usr'), email, name, points: 500, created_at: nowIso() };
    db.prepare('INSERT INTO users (id,email,name,password_hash,points,created_at) VALUES (?,?,?,?,?,?)')
      .run(user.id, email, name, hashSecret(password), user.points, user.created_at);
    saveSettings(user.id, { pw_score: pol.score, password_changed_at: nowIso() });
    noteDevice({ id: user.id }, req);
    createSession(req, res, user.id);
    logActivity(user.id, 'portal', 'register', 'success', req);
    res.status(201).json({ user: publicUser({ ...user, pin_hash: null, totp_enabled: 0, applied_apps: '[]' }, req) });
  });

  app.post('/api/auth/login', authLimit, (req, res) => {
    const email = normalizeEmail(req.body?.email);
    const password = String(req.body?.password || '');
    const lock = lockoutOf(email);
    if (lock && lock.locked_until > Date.now()) {
      return res.status(429).json({ error: 'account_locked',
        message: 'Too many failed attempts. Try again later.',
        retryAfterSec: Math.ceil((lock.locked_until - Date.now()) / 1000) });
    }
    const user = db.prepare('SELECT * FROM users WHERE email = ?').get(email);
    const recoveryOnly = String(req.body?.recoveryCode || '').trim();
    if (user && !password && recoveryOnly) {
      if (!consumeRecoveryCode(user.id, recoveryOnly)) {
        recordLoginFail(email);
        logActivity(user.id, 'portal', 'login_failed', 'failed', req);
        return fail(res, 401, 'invalid_recovery_code', 'Recovery code is wrong or already used.');
      }
      db.prepare('DELETE FROM login_lockouts WHERE email = ?').run(email);
      noteDevice(user, req);
      createSession(req, res, user.id);
      logActivity(user.id, 'portal', 'recovery_code_used', 'success', req);
      return res.json({ user: publicUser(user, req) });
    }
    if (!user || !verifySecret(password, user.password_hash)) {
      const next = recordLoginFail(email);
      if (user) logActivity(user.id, 'portal', 'login_failed', 'failed', req);
      if (next.lockedUntil > Date.now()) {
        return res.status(429).json({ error: 'account_locked',
          message: 'Too many failed attempts. Try again later.',
          retryAfterSec: Math.ceil((next.lockedUntil - Date.now()) / 1000) });
      }
      return fail(res, 401, 'invalid_credentials', 'Email or password is incorrect.');
    }
    if (user.totp_enabled) {
      const code = String(req.body?.totp || req.body?.code || '').trim();
      const recovery = String(req.body?.recoveryCode || '').trim();
      const okTotp = code && consumeTotp(user, code);
      const okRecovery = !okTotp && recovery && (consumeRecoveryCode(user.id, recovery) || consumeBackupCode(user.id, recovery));
      if (!okTotp && !okRecovery) {
        if (code || recovery) logActivity(user.id, 'portal', 'login_failed_2fa', 'failed', req);
        return res.status(401).json({
          error: 'totp_required',
          message: 'Two-factor code required. Enter your authenticator code or a recovery code.',
        });
      }
      if (okRecovery) logActivity(user.id, 'portal', 'recovery_code_used', 'success', req);
    }
    db.prepare('DELETE FROM login_lockouts WHERE email = ?').run(email);
    noteDevice(user, req);
    createSession(req, res, user.id);
    logActivity(user.id, 'portal', 'login', 'success', req);
    res.json({ user: publicUser(user, req) });
  });

  app.post('/api/auth/logout', (req, res) => {
    const auth = currentSession(req);
    if (auth) {
      db.prepare('DELETE FROM sessions WHERE id = ?').run(auth.session.id);
      logActivity(auth.user.id, 'portal', 'logout', 'success', req);
    }
    res.set('Set-Cookie', `${SESSION_COOKIE}=; HttpOnly; Path=/; SameSite=Lax; Max-Age=0`);
    res.json({ ok: true });
  });

  app.get('/api/me', requireAuth, (req, res) => {
    const u = req.auth.user;
    const backupRemaining = db.prepare(
      'SELECT COUNT(*) AS n FROM backup_codes WHERE user_id = ? AND used_at IS NULL').get(u.id).n;
    const passkeyCount = db.prepare(
      'SELECT COUNT(*) AS n FROM passkey_credentials WHERE user_id = ?').get(u.id).n;
    res.json({ user: { ...publicUser(u, req), backupCodesRemaining: backupRemaining, passkeyCount } });
  });

  app.patch('/api/me', requireAuth, (req, res) => {
    const hasName = req.body?.name !== undefined;
    const hasPhone = req.body?.phone !== undefined;
    if (!hasName && !hasPhone) return fail(res, 400, 'invalid_request', 'Provide name and/or phone.');
    if (hasName) {
      const name = String(req.body.name || '').trim();
      if (name.length < 2 || name.length > 80) return fail(res, 400, 'invalid_name', 'Name must be 2-80 characters.');
      db.prepare('UPDATE users SET name = ? WHERE id = ?').run(name, req.auth.user.id);
    }
    if (hasPhone) {
      const raw = String(req.body.phone || '').trim();
      const phone = raw === '' ? null : normalizeWaPhone(raw);
      if (raw !== '' && !phone) {
        return fail(res, 400, 'invalid_phone', 'WhatsApp number must be a valid Indonesian number, e.g. 081234567890.');
      }
      db.prepare('UPDATE users SET phone = ? WHERE id = ?').run(phone, req.auth.user.id);
    }
    logActivity(req.auth.user.id, 'portal', 'profile_updated', 'success', req);
    res.json({ user: publicUser(db.prepare('SELECT * FROM users WHERE id = ?').get(req.auth.user.id), req) });
  });


  /* Profile photo: upload (validated, <=2MB, stored as blob), preset
   * avatar styles, remove, and per-app application selection. The OAuth
   * `picture` claim is only issued to clients in applied_apps. */
  const PHOTO_MAX_BYTES = 2 * 1024 * 1024;
  const PHOTO_TYPES = {
    'image/png': (b) => b.length > 8 && b[0] === 0x89 && b[1] === 0x50 && b[2] === 0x4e && b[3] === 0x47,
    'image/jpeg': (b) => b.length > 3 && b[0] === 0xff && b[1] === 0xd8 && b[2] === 0xff,
    'image/webp': (b) => b.length > 12 && b.toString('ascii', 0, 4) === 'RIFF' && b.toString('ascii', 8, 12) === 'WEBP',
    'image/gif': (b) => b.length > 4 && b.toString('ascii', 0, 4) === 'GIF8',
  };
  app.post('/api/me/photo', requireAuth, (req, res) => {
    const dataUrl = String(req.body?.dataUrl || '');
    const match = /^data:([a-z0-9.+-]+\/[a-z0-9.+-]+);base64,([A-Za-z0-9+/=\s]+)$/i.exec(dataUrl);
    if (!match) return fail(res, 400, 'invalid_image', 'Send the photo as a base64 data URL: { dataUrl: "data:image/png;base64,..." }.');
    const mime = match[1].toLowerCase();
    if (!PHOTO_TYPES[mime]) {
      return fail(res, 400, 'unsupported_image_type', 'Photo must be PNG, JPEG, WebP, or GIF.');
    }
    let buffer;
    try { buffer = Buffer.from(match[2], 'base64'); } catch { buffer = Buffer.alloc(0); }
    if (!buffer.length) return fail(res, 400, 'invalid_image', 'Photo data is empty or not valid base64.');
    if (buffer.length > PHOTO_MAX_BYTES) {
      return fail(res, 413, 'photo_too_large', 'Photo must be at most 2 MB.');
    }
    if (!PHOTO_TYPES[mime](buffer)) {
      return fail(res, 400, 'invalid_image', 'File contents do not match the declared image type.');
    }
    db.prepare('UPDATE users SET photo_data = ?, photo_mime = ?, photo_updated_at = ? WHERE id = ?')
      .run(buffer, mime, nowIso(), req.auth.user.id);
    logActivity(req.auth.user.id, 'portal', 'photo_updated', 'success', req);
    const u = db.prepare('SELECT * FROM users WHERE id = ?').get(req.auth.user.id);
    res.json({ ok: true, user: publicUser(u, req) });
  });
  app.delete('/api/me/photo', requireAuth, (req, res) => {
    db.prepare('UPDATE users SET photo_data = NULL, photo_mime = NULL, photo_updated_at = NULL WHERE id = ?')
      .run(req.auth.user.id);
    logActivity(req.auth.user.id, 'portal', 'photo_removed', 'success', req);
    const u = db.prepare('SELECT * FROM users WHERE id = ?').get(req.auth.user.id);
    res.json({ ok: true, user: publicUser(u, req) });
  });
  app.put('/api/me/avatar', requireAuth, (req, res) => {
    const style = String(req.body?.style || '');
    if (!AVATAR_STYLES.includes(style)) {
      return fail(res, 400, 'invalid_avatar_style', `Style must be one of: ${AVATAR_STYLES.join(', ')}.`);
    }
    db.prepare('UPDATE users SET avatar_style = ? WHERE id = ?').run(style, req.auth.user.id);
    const u = db.prepare('SELECT * FROM users WHERE id = ?').get(req.auth.user.id);
    res.json({ ok: true, user: publicUser(u, req) });
  });
  app.put('/api/me/photo-apps', requireAuth, (req, res) => {
    const allIds = db.prepare('SELECT client_id FROM clients').all().map((r) => r.client_id);
    let applied;
    if (req.body?.allApps === true) {
      applied = allIds;
    } else {
      if (!Array.isArray(req.body?.appliedApps)) {
        return fail(res, 400, 'invalid_applied_apps', 'Send { appliedApps: ["lacakaduan", ...] } or { allApps: true }.');
      }
      applied = [...new Set(req.body.appliedApps.map(String))];
      const unknown = applied.filter((id) => !allIds.includes(id));
      if (unknown.length) {
        return fail(res, 400, 'unknown_app', `Unknown app(s): ${unknown.join(', ')}. Valid: ${allIds.join(', ')}.`);
      }
    }
    db.prepare('UPDATE users SET applied_apps = ? WHERE id = ?')
      .run(JSON.stringify(applied), req.auth.user.id);
    logActivity(req.auth.user.id, 'portal', 'photo_apps_updated', 'success', req);
    const u = db.prepare('SELECT * FROM users WHERE id = ?').get(req.auth.user.id);
    res.json({ ok: true, appliedApps: applied, allApps: applied.length >= allIds.length, user: publicUser(u, req) });
  });
  const AVATAR_COLORS = {
    navy: ['#0B1F4A', '#2450a8'], gold: ['#E3B93E', '#9a7b14'], teal: ['#0f766e', '#2dd4bf'],
    coral: ['#e11d48', '#fb923c'], violet: ['#6d28d9', '#db2777'], forest: ['#166534', '#84cc16'],
  };
  function servePhoto(req, res, user) {
    if (user.photo_data) {
      res.set({ 'Content-Type': user.photo_mime, 'Cache-Control': 'public, max-age=300' });
      return res.send(Buffer.from(user.photo_data));
    }
    const [c1, c2] = AVATAR_COLORS[user.avatar_style] || AVATAR_COLORS.navy;
    const initials = user.name.split(/\s+/).slice(0, 2).map((w) => w[0]?.toUpperCase() || '').join('') || 'C';
    res.set({ 'Content-Type': 'image/svg+xml', 'Cache-Control': 'public, max-age=300' });
    return res.send(`<svg xmlns="http://www.w3.org/2000/svg" width="256" height="256">` +
      `<defs><linearGradient id="g" x1="0" y1="0" x2="1" y2="1">` +
      `<stop offset="0" stop-color="${c1}"/><stop offset="1" stop-color="${c2}"/></linearGradient></defs>` +
      `<rect width="256" height="256" fill="url(#g)"/>` +
      `<text x="50%" y="54%" font-family="sans-serif" font-size="104" font-weight="700" ` +
      `fill="#ffffff" text-anchor="middle" dominant-baseline="middle">${esc(initials)}</text></svg>`);
  }
  app.get('/api/me/photo', requireAuth, (req, res) => servePhoto(req, res, req.auth.user));
  app.get('/api/profile/photo/:userId', (req, res) => {
    const user = db.prepare('SELECT * FROM users WHERE id = ?').get(req.params.userId);
    if (!user) return fail(res, 404, 'user_not_found', 'User not found.');
    return servePhoto(req, res, user);
  });

  /* 1. Edit email — current password + uniqueness; current session stays valid. */
  app.patch('/api/me/email', requireAuth, authLimit, (req, res) => {
    const email = normalizeEmail(req.body?.email);
    const currentPassword = String(req.body?.currentPassword || '');
    if (!isEmail(email)) return fail(res, 400, 'invalid_email', 'A valid email is required.');
    if (!verifySecret(currentPassword, req.auth.user.password_hash)) {
      return fail(res, 401, 'invalid_password', 'Current password is incorrect.');
    }
    const taken = db.prepare('SELECT id FROM users WHERE email = ? AND id != ?').get(email, req.auth.user.id);
    if (taken) return fail(res, 409, 'email_taken', 'That email is already used by another account.');
    db.prepare('UPDATE users SET email = ? WHERE id = ?').run(email, req.auth.user.id);
    logActivity(req.auth.user.id, 'portal', 'email_changed', 'success', req);
    res.json({ user: publicUser(db.prepare('SELECT * FROM users WHERE id = ?').get(req.auth.user.id), req) });
  });

  /* 2. Edit password — current password, confirm match, other sessions revoked. */
  app.post('/api/me/password', requireAuth, authLimit, (req, res) => {
    const current = String(req.body?.currentPassword || '');
    const next = String(req.body?.newPassword || '');
    const confirm = req.body?.confirmPassword;
    if (!verifySecret(current, req.auth.user.password_hash)) {
      return fail(res, 401, 'invalid_password', 'Current password is incorrect.');
    }
    const pol = passwordPolicy(next, req.auth.user);
    if (!pol.ok) return fail(res, 400, 'weak_password', `New password rejected: ${pol.errors.join(', ')}.`);
    if (confirm !== undefined && String(confirm) !== next) {
      return fail(res, 400, 'password_mismatch', 'New password and confirmation do not match.');
    }
    const history = db.prepare('SELECT password_hash FROM password_history WHERE user_id = ? ORDER BY created_at DESC LIMIT 5')
      .all(req.auth.user.id).map((r) => r.password_hash);
    if (verifySecret(next, req.auth.user.password_hash) ||
        history.some((h) => verifySecret(next, h))) {
      return fail(res, 400, 'password_reused', 'New password must differ from your current and previous passwords.');
    }
    db.prepare('INSERT INTO password_history (id,user_id,password_hash,created_at) VALUES (?,?,?,?)')
      .run(newId('pwh'), req.auth.user.id, req.auth.user.password_hash, nowIso());
    db.prepare('UPDATE users SET password_hash = ? WHERE id = ?').run(hashSecret(next), req.auth.user.id);
    saveSettings(req.auth.user.id, { pw_score: pol.score, password_changed_at: nowIso() });
    const revoked = db.prepare('DELETE FROM sessions WHERE user_id = ? AND id != ?')
      .run(req.auth.user.id, req.auth.session.id).changes;
    logActivity(req.auth.user.id, 'portal', 'password_changed', 'success', req);
    res.json({ ok: true, otherSessionsRevoked: Number(revoked) });
  });

  app.post('/api/me/pin', requireAuth, (req, res) => {
    const pin = String(req.body?.pin || '');
    if (!/^\d{6}$/.test(pin)) return fail(res, 400, 'invalid_pin', 'PIN must be exactly 6 digits.');
    db.prepare('UPDATE users SET pin_hash = ? WHERE id = ?').run(hashSecret(pin), req.auth.user.id);
    logActivity(req.auth.user.id, 'portal', 'pin_set', 'success', req);
    res.json({ ok: true, pinSet: true });
  });
  app.post('/api/me/pin/verify', requireAuth, authLimit, (req, res) => {
    const u = req.auth.user;
    if (!u.pin_hash) return fail(res, 400, 'pin_not_set', 'No PIN has been set.');
    res.json({ ok: verifySecret(String(req.body?.pin || ''), u.pin_hash) });
  });

  /* 3. TOTP 2FA — setup (secret + otpauth URI + QR), verify to enable,
   * backup codes shown once, disable needs password + TOTP. */
  app.post('/api/me/totp/setup', requireAuth, async (req, res) => {
    if (req.auth.user.totp_enabled) return fail(res, 409, 'totp_already_enabled', '2FA is already enabled. Disable it first to re-enroll.');
    const secret = newTotpSecret();
    db.prepare('UPDATE users SET totp_secret = ?, totp_enabled = 0 WHERE id = ?').run(secret, req.auth.user.id);
    const otpauthUri = `otpauth://totp/ChainlySSO:${encodeURIComponent(req.auth.user.email)}` +
      `?secret=${secret}&issuer=ChainlySSO&algorithm=SHA1&digits=6&period=30`;
    let qrDataUrl = null;
    try { qrDataUrl = await QRCode.toDataURL(otpauthUri, { width: 240, margin: 1 }); } catch { /* manual key still works */ }
    res.json({ secret, otpauthUri, qrDataUrl });
  });
  app.post('/api/me/totp/verify', requireAuth, authLimit, (req, res) => {
    const u = db.prepare('SELECT * FROM users WHERE id = ?').get(req.auth.user.id);
    if (!u.totp_secret) return fail(res, 400, 'totp_not_started', 'Start 2FA setup first.');
    const enrollStep = verifyTotpStep(u.totp_secret, String(req.body?.code || ''));
    if (enrollStep < 0) {
      return fail(res, 401, 'invalid_totp', 'That code is not valid. Check your authenticator clock (Google Authenticator: Settings, Time correction for codes) and try again.');
    }
    db.prepare('UPDATE users SET totp_enabled = 1, totp_last_step = ?, totp_enrolled_at = ? WHERE id = ?')
      .run(enrollStep, nowIso(), u.id);
    const backupCodes = generateBackupCodes(u.id);
    logActivity(u.id, 'portal', 'totp_enabled', 'success', req);
    res.json({ ok: true, totpEnabled: true, backupCodes });
  });
  app.post('/api/me/totp/backup-codes', requireAuth, authLimit, (req, res) => {
    const u = req.auth.user;
    if (!u.totp_enabled) return fail(res, 400, 'totp_not_enabled', '2FA is not enabled.');
    if (!verifySecret(String(req.body?.password || ''), u.password_hash) ||
        !consumeTotp(u, req.body?.code || '')) {
      return fail(res, 401, 'invalid_credentials', 'Password and a valid TOTP code are required.');
    }
    const backupCodes = generateBackupCodes(u.id);
    logActivity(u.id, 'portal', 'backup_codes_regenerated', 'success', req);
    res.json({ ok: true, backupCodes });
  });
  app.post('/api/me/totp/disable', requireAuth, authLimit, (req, res) => {
    const u = req.auth.user;
    if (!u.totp_enabled) return fail(res, 400, 'totp_not_enabled', '2FA is not enabled.');
    if (!verifySecret(String(req.body?.password || ''), u.password_hash)) {
      return fail(res, 401, 'invalid_password', 'Password is incorrect.');
    }
    const recovery = String(req.body?.recoveryCode || '').trim();
    if (!consumeTotp(u, req.body?.code || '') &&
        !(recovery && (consumeRecoveryCode(u.id, recovery) || consumeBackupCode(u.id, recovery)))) {
      return fail(res, 401, 'invalid_totp', 'A valid TOTP code (or recovery code) is required to disable 2FA.');
    }
    db.prepare('UPDATE users SET totp_secret = NULL, totp_enabled = 0 WHERE id = ?').run(u.id);
    db.prepare('DELETE FROM backup_codes WHERE user_id = ?').run(u.id);
    logActivity(u.id, 'portal', 'totp_disabled', 'success', req);
    res.json({ ok: true, totpEnabled: false });
  });

  /* 4. Login history — filter by app, CSV export. Failed attempts recorded. */
  const activityQuery = (req) => {
    const appFilter = String(req.query.app || '').trim();
    const rows = appFilter
      ? db.prepare('SELECT * FROM login_activity WHERE user_id = ? AND app = ? ORDER BY created_at DESC, rowid DESC LIMIT 500')
          .all(req.auth.user.id, appFilter)
      : db.prepare('SELECT * FROM login_activity WHERE user_id = ? ORDER BY created_at DESC, rowid DESC LIMIT 500')
          .all(req.auth.user.id);
    return rows.map((r) => ({
      id: r.id, app: r.app, event: r.event, status: r.status || 'success',
      ip: r.ip, userAgent: r.user_agent, createdAt: r.created_at,
    }));
  };
  app.get('/api/activity', requireAuth, (req, res) => res.json({ activity: activityQuery(req) }));
  app.get('/api/activity/export.csv', requireAuth, (req, res) => {
    const cell = (v) => `"${String(v ?? '').replace(/"/g, '""')}"`;
    const lines = ['time,app,event,status,ip,user_agent'];
    for (const r of activityQuery(req)) {
      lines.push([r.createdAt, r.app, r.event, r.status, r.ip, r.userAgent].map(cell).join(','));
    }
    res.set({
      'Content-Type': 'text/csv; charset=utf-8',
      'Content-Disposition': 'attachment; filename="chainlyid-login-history.csv"',
    });
    res.send(lines.join('\n') + '\n');
  });

  /* ---------- extra security: checkup, recovery, settings, export ---------- */
  app.get('/api/me/security', requireAuth, (req, res) => {
    const u = req.auth.user;
    const settings = getSettings(u.id);
    const recoveryRemaining = db.prepare(
      'SELECT COUNT(*) AS n FROM recovery_codes WHERE user_id = ? AND used_at IS NULL').get(u.id).n;
    const passkeyCount = db.prepare(
      'SELECT COUNT(*) AS n FROM passkey_credentials WHERE user_id = ?').get(u.id).n;
    const sessionCount = db.prepare(
      'SELECT COUNT(*) AS n FROM sessions WHERE user_id = ? AND expires_at > ?').get(u.id, nowIso()).n;
    const suspicious = db.prepare(
      `SELECT COUNT(*) AS n FROM login_activity WHERE user_id = ? AND
       event IN ('suspicious_new_device','login_failed') AND created_at > ?`)
      .get(u.id, new Date(Date.now() - 7 * 864e5).toISOString()).n;
    const pwAgeDays = settings.password_changed_at
      ? Math.floor((Date.now() - Date.parse(settings.password_changed_at)) / 864e5) : null;
    const items = [
      { key: 'password', ok: (settings.pw_score || 0) >= 3 && pwAgeDays !== null && pwAgeDays <= 180, weight: 20 },
      { key: 'totp', ok: Boolean(u.totp_enabled), weight: 20 },
      { key: 'passkey', ok: passkeyCount > 0, weight: 15 },
      { key: 'recoveryCodes', ok: recoveryRemaining >= 5, weight: 15 },
      { key: 'sessions', ok: sessionCount <= 3, weight: 10 },
      { key: 'suspicious', ok: suspicious === 0, weight: 10 },
      { key: 'loginAlerts', ok: Boolean(settings.login_alerts), weight: 5 },
      { key: 'sessionTimeout', ok: settings.session_timeout_min <= 60, weight: 5 },
    ];
    res.json({
      score: items.reduce((a, i) => a + (i.ok ? i.weight : 0), 0),
      items, recoveryCodesRemaining: recoveryRemaining, passkeyCount, sessionCount,
      settings: { sessionTimeoutMin: settings.session_timeout_min,
        loginAlerts: Boolean(settings.login_alerts) },
      alerts: db.prepare('SELECT id,type,detail,read_at,created_at FROM security_alerts WHERE user_id = ? ORDER BY created_at DESC LIMIT 20')
        .all(u.id).map((a) => ({ id: a.id, type: a.type, detail: a.detail,
          read: Boolean(a.read_at), createdAt: a.created_at })),
      devices: db.prepare('SELECT label,first_seen_at,last_seen_at FROM known_devices WHERE user_id = ? ORDER BY last_seen_at DESC')
        .all(u.id).map((d) => ({ label: d.label, firstSeenAt: d.first_seen_at, lastSeenAt: d.last_seen_at })),
    });
  });
  app.post('/api/me/security/alerts/read', requireAuth, (req, res) => {
    db.prepare('UPDATE security_alerts SET read_at = ? WHERE user_id = ? AND read_at IS NULL')
      .run(nowIso(), req.auth.user.id);
    res.json({ ok: true });
  });
  app.post('/api/me/recovery-codes', requireAuth, authLimit, (req, res) => {
    if (!stepUpOk(req)) {
      return fail(res, 401, 'step_up_required', 'Confirm your password or TOTP code to generate recovery codes.');
    }
    const recoveryCodes = generateRecoveryCodes(req.auth.user.id);
    logActivity(req.auth.user.id, 'portal', 'recovery_codes_generated', 'success', req);
    res.json({ ok: true, recoveryCodes, remaining: recoveryCodes.length });
  });
  app.put('/api/me/security/settings', requireAuth, (req, res) => {
    const patch = {};
    if (req.body?.sessionTimeoutMin !== undefined) {
      const v = Number(req.body.sessionTimeoutMin);
      if (![15, 60, 10080].includes(v)) return fail(res, 400, 'invalid_timeout', 'sessionTimeoutMin must be 15, 60, or 10080.');
      patch.session_timeout_min = v;
    }
    if (req.body?.loginAlerts !== undefined) patch.login_alerts = req.body.loginAlerts ? 1 : 0;
    const next = saveSettings(req.auth.user.id, patch);
    logActivity(req.auth.user.id, 'portal', 'security_settings_changed', 'success', req);
    res.json({ ok: true, settings: { sessionTimeoutMin: next.session_timeout_min,
      loginAlerts: Boolean(next.login_alerts) } });
  });
  app.post('/api/sessions/revoke-all', requireAuth, authLimit, (req, res) => {
    if (!stepUpOk(req)) {
      return fail(res, 401, 'step_up_required', 'Confirm your password or TOTP code to sign out everywhere.');
    }
    const revoked = db.prepare('DELETE FROM sessions WHERE user_id = ?').run(req.auth.user.id).changes;
    db.prepare('UPDATE refresh_tokens SET revoked = 1 WHERE user_id = ?').run(req.auth.user.id);
    logActivity(req.auth.user.id, 'portal', 'sessions_revoked_all', 'success', req);
    res.set('Set-Cookie', `${SESSION_COOKIE}=; HttpOnly; Path=/; SameSite=Lax; Max-Age=0`);
    res.json({ ok: true, revoked });
  });
  app.post('/api/me/export', requireAuth, authLimit, (req, res) => {
    if (!stepUpOk(req)) {
      return fail(res, 401, 'step_up_required', 'Confirm your password or TOTP code to export account data.');
    }
    const u = req.auth.user;
    res.json({
      exportedAt: nowIso(),
      account: { id: u.id, name: u.name, email: u.email, createdAt: u.created_at },
      settings: getSettings(u.id),
      sessions: db.prepare('SELECT id,ip,user_agent,created_at,last_seen_at,expires_at FROM sessions WHERE user_id = ?').all(u.id),
      devices: db.prepare('SELECT label,first_seen_at,last_seen_at FROM known_devices WHERE user_id = ?').all(u.id),
      alerts: db.prepare('SELECT type,detail,created_at FROM security_alerts WHERE user_id = ?').all(u.id),
      activity: activityQuery(req),
    });
  });
  app.delete('/api/me', requireAuth, authLimit, (req, res) => {
    if (String(req.body?.confirm || '') !== 'DELETE') {
      return fail(res, 400, 'confirm_required', 'Type DELETE to confirm account deletion.');
    }
    if (!stepUpOk(req)) {
      return fail(res, 401, 'step_up_required', 'Confirm your password or TOTP code to delete the account.');
    }
    db.prepare('DELETE FROM users WHERE id = ?').run(req.auth.user.id);
    res.set('Set-Cookie', `${SESSION_COOKIE}=; HttpOnly; Path=/; SameSite=Lax; Max-Age=0`);
    res.json({ ok: true, deleted: true });
  });

  /* Sessions */
  app.get('/api/sessions', requireAuth, (req, res) => {
    const rows = db.prepare(
      'SELECT id,ip,user_agent,created_at,last_seen_at,expires_at FROM sessions WHERE user_id = ? ORDER BY last_seen_at DESC')
      .all(req.auth.user.id);
    res.json({
      sessions: rows.map((s) => ({
        id: s.id, ip: s.ip, userAgent: s.user_agent, createdAt: s.created_at,
        lastSeenAt: s.last_seen_at, expiresAt: s.expires_at,
        current: s.id === req.auth.session.id, device: deviceLabel(s.user_agent),
      })),
    });
  });
  app.delete('/api/sessions/:id', requireAuth, (req, res) => {
    const result = db.prepare('DELETE FROM sessions WHERE id = ? AND user_id = ?')
      .run(req.params.id, req.auth.user.id);
    if (!result.changes) return fail(res, 404, 'session_not_found', 'Session not found.');
    logActivity(req.auth.user.id, 'portal', 'session_revoked', 'success', req);
    res.json({ ok: true });
  });

  /* Connected apps + developer registry */
  app.get('/api/apps', requireAuth, (req, res) => {
    const clients = db.prepare('SELECT * FROM clients ORDER BY name').all();
    const auths = db.prepare('SELECT * FROM authorizations WHERE user_id = ?').all(req.auth.user.id);
    const byClient = Object.fromEntries(auths.map((a) => [a.client_id, a]));
    res.json({
      apps: clients.map((c) => {
        const a = byClient[c.client_id];
        return {
          clientId: c.client_id, name: c.name, description: c.description, initials: c.initials,
          authorized: Boolean(a),
          scopes: a ? a.scopes.split(' ') : [],
          firstAccessAt: a?.first_access_at || null,
          lastAccessAt: a?.last_access_at || null,
          redirectUris: JSON.parse(c.redirect_uris),
        };
      }),
    });
  });
  app.delete('/api/apps/:clientId', requireAuth, (req, res) => {
    if (!getClient(req.params.clientId)) return fail(res, 404, 'client_not_found', 'Unknown client.');
    db.prepare('DELETE FROM authorizations WHERE user_id = ? AND client_id = ?')
      .run(req.auth.user.id, req.params.clientId);
    db.prepare('UPDATE refresh_tokens SET revoked = 1 WHERE user_id = ? AND client_id = ?')
      .run(req.auth.user.id, req.params.clientId);
    logActivity(req.auth.user.id, req.params.clientId, 'app_revoked', 'success', req);
    res.json({ ok: true });
  });
  app.get('/api/clients', requireAuth, (req, res) => {
    const rows = db.prepare('SELECT * FROM clients ORDER BY name').all();
    res.json({
      clients: rows.map((c) => ({
        clientId: c.client_id, name: c.name, description: c.description,
        redirectUris: JSON.parse(c.redirect_uris), scopes: c.scopes.split(' '),
      })),
    });
  });

  /* 5. Passkeys (WebAuthn) via @simplewebauthn/server.
   * Challenges are stored server-side, single-use, 5-minute expiry.
   * Credential public keys are stored base64url; counters updated on use. */
  const rpOf = (req) => {
    const origin = process.env.WEBAUTHN_ORIGIN || req.headers.origin ||
      `${req.protocol}://${req.get('host')}`;
    let rpID = process.env.WEBAUTHN_RP_ID;
    if (!rpID) { try { rpID = new URL(origin).hostname; } catch { rpID = 'localhost'; } }
    return { origin, rpID };
  };
  function storeChallenge(userId, purpose, challenge) {
    const id = newId('chl');
    db.prepare('DELETE FROM webauthn_challenges WHERE expires_at <= ?').run(nowIso());
    db.prepare('INSERT INTO webauthn_challenges (id,user_id,purpose,challenge,expires_at,created_at) VALUES (?,?,?,?,?,?)')
      .run(id, userId, purpose, challenge,
        new Date(Date.now() + CHALLENGE_TTL_MS).toISOString(), nowIso());
    return id;
  }
  function consumeChallenge(id, purpose, userId) {
    const row = db.prepare('SELECT * FROM webauthn_challenges WHERE id = ?').get(String(id || ''));
    if (!row) return null;
    db.prepare('DELETE FROM webauthn_challenges WHERE id = ?').run(row.id); // single-use, even on failure
    if (row.purpose !== purpose || row.expires_at <= nowIso()) return null;
    if (userId && row.user_id !== userId) return null;
    return row.challenge;
  }
  const passkeyView = (r) => ({
    id: r.id, name: r.name, createdAt: r.created_at, lastUsedAt: r.last_used_at,
    deviceType: r.device_type, backedUp: Boolean(r.backed_up),
    transports: r.transports ? JSON.parse(r.transports) : [],
  });

  app.get('/api/passkeys', requireAuth, (req, res) => {
    const rows = db.prepare('SELECT * FROM passkey_credentials WHERE user_id = ? ORDER BY created_at')
      .all(req.auth.user.id);
    res.json({ passkeys: rows.map(passkeyView) });
  });
  app.post('/api/passkeys/register/options', requireAuth, async (req, res) => {
    const { rpID } = rpOf(req);
    const existing = db.prepare('SELECT id,transports FROM passkey_credentials WHERE user_id = ?')
      .all(req.auth.user.id);
    const options = await generateRegistrationOptions({
      rpName: 'ChainlySSO',
      rpID,
      userName: req.auth.user.email,
      userID: Buffer.from(req.auth.user.id),
      userDisplayName: req.auth.user.name,
      attestationType: 'none',
      excludeCredentials: existing.map((c) => ({
        id: c.id, transports: c.transports ? JSON.parse(c.transports) : undefined,
      })),
      authenticatorSelection: { residentKey: 'preferred', userVerification: 'preferred' },
    });
    const challengeId = storeChallenge(req.auth.user.id, 'register', options.challenge);
    res.json({ options, challengeId });
  });
  app.post('/api/passkeys/register/verify', requireAuth, authLimit, async (req, res) => {
    const challenge = consumeChallenge(req.body?.challengeId, 'register', req.auth.user.id);
    if (!challenge) return fail(res, 400, 'invalid_challenge', 'Challenge is missing, expired, or already used.');
    const { origin, rpID } = rpOf(req);
    let verification;
    try {
      verification = await verifyRegistrationResponse({
        response: req.body.response,
        expectedChallenge: challenge,
        expectedOrigin: origin,
        expectedRPID: rpID,
        requireUserVerification: false,
      });
    } catch (err) {
      return fail(res, 400, 'passkey_verify_failed', `Passkey registration could not be verified: ${err.message}`);
    }
    if (!verification.verified || !verification.registrationInfo) {
      return fail(res, 400, 'passkey_verify_failed', 'Passkey registration could not be verified.');
    }
    const { credential, credentialDeviceType, credentialBackedUp } = verification.registrationInfo;
    const name = String(req.body?.name || 'Passkey').trim().slice(0, 60) || 'Passkey';
    db.prepare(`INSERT INTO passkey_credentials
      (id,user_id,name,public_key,counter,transports,device_type,backed_up,created_at)
      VALUES (?,?,?,?,?,?,?,?,?)
      ON CONFLICT(id) DO UPDATE SET public_key=excluded.public_key, counter=excluded.counter`)
      .run(credential.id, req.auth.user.id, name,
        Buffer.from(credential.publicKey).toString('base64url'), credential.counter,
        JSON.stringify(credential.transports || req.body.response?.response?.transports || []),
        credentialDeviceType, credentialBackedUp ? 1 : 0, nowIso());
    logActivity(req.auth.user.id, 'portal', 'passkey_added', 'success', req);
    const row = db.prepare('SELECT * FROM passkey_credentials WHERE id = ?').get(credential.id);
    res.status(201).json({ ok: true, passkey: passkeyView(row) });
  });
  app.patch('/api/passkeys/:id', requireAuth, (req, res) => {
    const name = String(req.body?.name || '').trim().slice(0, 60);
    if (!name) return fail(res, 400, 'invalid_name', 'A passkey name is required.');
    const result = db.prepare('UPDATE passkey_credentials SET name = ? WHERE id = ? AND user_id = ?')
      .run(name, req.params.id, req.auth.user.id);
    if (!result.changes) return fail(res, 404, 'passkey_not_found', 'Passkey not found.');
    res.json({ ok: true, passkey: passkeyView(
      db.prepare('SELECT * FROM passkey_credentials WHERE id = ?').get(req.params.id)) });
  });
  app.delete('/api/passkeys/:id', requireAuth, (req, res) => {
    const result = db.prepare('DELETE FROM passkey_credentials WHERE id = ? AND user_id = ?')
      .run(req.params.id, req.auth.user.id);
    if (!result.changes) return fail(res, 404, 'passkey_not_found', 'Passkey not found.');
    logActivity(req.auth.user.id, 'portal', 'passkey_deleted', 'success', req);
    res.json({ ok: true });
  });
  app.post('/api/passkeys/auth/options', authLimit, async (req, res) => {
    const { rpID } = rpOf(req);
    const email = normalizeEmail(req.body?.email);
    let allowCredentials = []; // empty = discoverable credential (usernameless)
    if (email) {
      const user = db.prepare('SELECT id FROM users WHERE email = ?').get(email);
      if (user) {
        allowCredentials = db.prepare('SELECT id,transports FROM passkey_credentials WHERE user_id = ?')
          .all(user.id)
          .map((c) => ({ id: c.id, transports: c.transports ? JSON.parse(c.transports) : undefined }));
      }
    }
    const options = await generateAuthenticationOptions({
      rpID, allowCredentials, userVerification: 'preferred',
    });
    const challengeId = storeChallenge(null, 'authenticate', options.challenge);
    res.json({ options, challengeId });
  });
  app.post('/api/passkeys/auth/verify', authLimit, async (req, res) => {
    const challenge = consumeChallenge(req.body?.challengeId, 'authenticate', null);
    if (!challenge) return fail(res, 400, 'invalid_challenge', 'Challenge is missing, expired, or already used.');
    const credentialId = String(req.body?.response?.id || '');
    const stored = db.prepare('SELECT * FROM passkey_credentials WHERE id = ?').get(credentialId);
    if (!stored) return fail(res, 401, 'passkey_not_found', 'This passkey is not registered with ChainlySSO.');
    const { origin, rpID } = rpOf(req);
    let verification;
    try {
      verification = await verifyAuthenticationResponse({
        response: req.body.response,
        expectedChallenge: challenge,
        expectedOrigin: origin,
        expectedRPID: rpID,
        requireUserVerification: false,
        credential: {
          id: stored.id,
          publicKey: new Uint8Array(Buffer.from(stored.public_key, 'base64url')),
          counter: stored.counter,
          transports: stored.transports ? JSON.parse(stored.transports) : undefined,
        },
      });
    } catch (err) {
      logActivity(stored.user_id, 'portal', 'passkey_login_failed', 'failed', req);
      return fail(res, 401, 'passkey_verify_failed', `Passkey sign-in could not be verified: ${err.message}`);
    }
    if (!verification.verified) {
      logActivity(stored.user_id, 'portal', 'passkey_login_failed', 'failed', req);
      return fail(res, 401, 'passkey_verify_failed', 'Passkey sign-in could not be verified.');
    }
    db.prepare('UPDATE passkey_credentials SET counter = ?, last_used_at = ? WHERE id = ?')
      .run(verification.authenticationInfo.newCounter, nowIso(), stored.id);
    const user = db.prepare('SELECT * FROM users WHERE id = ?').get(stored.user_id);
    createSession(req, res, user.id);
    markVerified(req, res, user.id, Boolean(req.body?.trustDevice));
    logActivity(user.id, 'portal', 'passkey_login', 'success', req);
    res.json({ user: publicUser(user, req) });
  });


  /* ---------- Authorization verification gate (passkey, email code, or WhatsApp OTP via Fonnte) ---------- */
  const verifyCodes = new Map(); // userId -> {hash, exp, attempts, sentAt}
  const verifiedUntil = new Map(); // session token hash -> exp
  const trustedDevices = new Map(); // token hash -> {userId, exp}
  const sessionKey = (req) => {
    const m = String(req.headers.cookie || '').match(/chainlyid_session=([^;]+)/);
    return m ? sha256hex(decodeURIComponent(m[1])) : null;
  };
  const isVerified = (req, userId) => {
    const key = sessionKey(req);
    if (key && (verifiedUntil.get(key) || 0) > Date.now()) return true;
    const tm = String(req.headers.cookie || '').match(/chainlyid_trusted=([^;]+)/);
    if (tm) {
      const t = trustedDevices.get(sha256hex(decodeURIComponent(tm[1])));
      if (t && t.userId === userId && t.exp > Date.now()) return true;
    }
    return false;
  };
  const markVerified = (req, res, userId, trustDevice) => {
    const key = sessionKey(req);
    if (key) verifiedUntil.set(key, Date.now() + 10 * 60 * 1000);
    if (trustDevice) {
      const token = randomToken(32);
      trustedDevices.set(sha256hex(token), { userId, exp: Date.now() + 30 * 864e5 });
      res.append('Set-Cookie',
        `chainlyid_trusted=${encodeURIComponent(token)}; HttpOnly; Path=/; Max-Age=${30 * 86400}; SameSite=Lax`);
    }
  };

  app.post('/api/authorize/verify/start', requireAuth, authLimit, async (req, res) => {
    const u = req.auth.user;
    const requested = String(req.body?.method || '').toLowerCase();
    const passkeyCount = db.prepare(
      'SELECT COUNT(*) AS n FROM passkey_credentials WHERE user_id = ?').get(u.id).n;
    if (requested === 'passkey' || (!requested && passkeyCount > 0)) {
      return res.json({ method: 'passkey', email: u.email,
        message: 'Verify with your registered passkey, or request an email/WhatsApp code fallback.' });
    }
    const method = requested === 'whatsapp' ? 'whatsapp' : 'email';
    let phone = null;
    if (method === 'whatsapp') {
      phone = normalizeWaPhone(req.body?.phone || u.phone || '');
      if (!phone) {
        return fail(res, 400, 'invalid_phone',
          'WhatsApp number must be a valid Indonesian number, e.g. 081234567890.');
      }
      if (phone !== u.phone) db.prepare('UPDATE users SET phone = ? WHERE id = ?').run(phone, u.id);
    }
    const prev = verifyCodes.get(u.id);
    if (prev && Date.now() - prev.sentAt < 60 * 1000) {
      return fail(res, 429, 'resend_cooldown', 'Wait 60 seconds before requesting a new code.');
    }
    const code = String(crypto.randomInt(100000, 1000000));
    const ttlMs = Number(options.verifyCodeTtlMs || 10 * 60 * 1000);
    verifyCodes.set(u.id, { hash: sha256hex(code), exp: Date.now() + ttlMs,
      attempts: 0, sentAt: Date.now(), method });
    if (method === 'whatsapp') {
      const fonnteToken = options.fonnteToken ?? process.env.FONNTE_TOKEN;
      if (!fonnteToken) {
        logActivity(u.id, 'portal', 'authorize_verify_start', 'success', req);
        console.log(`[chainlyid] WhatsApp verification code for ${phone}: ${code} (demo, FONNTE_TOKEN not set)`);
        return res.json({ method: 'whatsapp', phone, expiresInSeconds: 600, fonnte: 'not_configured',
          demoCode: code,
          message: 'Demo mode: WhatsApp code not delivered (FONNTE_TOKEN not configured). Use demoCode.' });
      }
      const doFetch = options.fetchImpl || fetch;
      let fonnte;
      try {
        const r = await doFetch('https://api.fonnte.com/send', {
          method: 'POST',
          headers: { Authorization: fonnteToken,
            'Content-Type': 'application/x-www-form-urlencoded' },
          body: new URLSearchParams({ target: phone,
            message: `Kode verifikasi ChainlySSO kamu: ${code}. Berlaku 10 menit. Jangan berikan kode ini ke siapa pun.` }).toString(),
        });
        const data = await r.json().catch(() => null);
        if (r.ok && data && (data.status === true || data.status === 'true')) {
          fonnte = 'sent';
        } else {
          const reason = (data && (data.reason || data.detail || data.message)) || `HTTP ${r.status}`;
          verifyCodes.delete(u.id);
          logActivity(u.id, 'portal', 'authorize_verify_whatsapp_failed', 'failed', req);
          return fail(res, 502, 'fonnte_failed', `Fonnte failed to send the WhatsApp code: ${reason}`);
        }
      } catch (err) {
        verifyCodes.delete(u.id);
        logActivity(u.id, 'portal', 'authorize_verify_whatsapp_failed', 'failed', req);
        return fail(res, 502, 'fonnte_failed',
          `Fonnte failed to send the WhatsApp code: ${err.message || 'network unreachable'}`);
      }
      logActivity(u.id, 'portal', 'authorize_verify_start', 'success', req);
      return res.json({ method: 'whatsapp', phone, expiresInSeconds: 600, fonnte });
    }
    let firebase = 'not_configured';
    if (process.env.FIREBASE_API_KEY) {
      try {
        const r = await fetch(
          `https://identitytoolkit.googleapis.com/v1/accounts:sendOobCode?key=${process.env.FIREBASE_API_KEY}`,
          { method: 'POST', headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ requestType: 'EMAIL_SIGNIN', email: u.email,
              continueUrl: `${issuerOf(req)}/` }) });
        firebase = r.ok ? 'sent' : `rejected_${r.status}`;
      } catch { firebase = 'unreachable'; }
    }
    logActivity(u.id, 'portal', 'authorize_verify_start', 'success', req);
    const body = { method: 'email', email: u.email, expiresInSeconds: 600, firebase };
    if (firebase !== 'sent') {
      // Honest demo mode: no real email was delivered.
      body.demoCode = code;
      body.message = 'Demo mode: email not delivered (Firebase Email Link not configured/enabled). Use demoCode.';
      console.log(`[chainlyid] authorize verification code for ${u.email}: ${code} (demo)`);
    }
    res.json(body);
  });

  app.post('/api/authorize/verify/confirm', requireAuth, authLimit, (req, res) => {
    const u = req.auth.user;
    const entry = verifyCodes.get(u.id);
    if (!entry) return fail(res, 400, 'no_code', 'Request a verification code first.');
    if (Date.now() > entry.exp) { verifyCodes.delete(u.id);
      return fail(res, 401, 'code_expired', 'Code expired (10 minutes). Request a new one.'); }
    if (entry.attempts >= 5) return fail(res, 429, 'too_many_attempts', 'Too many attempts. Request a new code.');
    if (sha256hex(String(req.body?.code || '').trim()) !== entry.hash) {
      entry.attempts += 1;
      logActivity(u.id, 'portal', 'authorize_verify_failed', 'failed', req);
      return fail(res, 401, 'invalid_code', `Wrong code. ${5 - entry.attempts} attempts left.`);
    }
    verifyCodes.delete(u.id);
    markVerified(req, res, u.id, Boolean(req.body?.trustDevice));
    logActivity(u.id, 'portal', 'authorize_verified', 'success', req);
    res.json({ ok: true, verified: true });
  });

  /* ---------- OAuth2 / OIDC ---------- */
  function validateAuthorizeParams(q) {
    const client = getClient(q.client_id);
    if (!client) return { error: 'invalid_client', message: 'Unknown client_id.' };
    if (q.response_type !== 'code') return { error: 'unsupported_response_type', message: 'Only response_type=code is supported.' };
    if (!q.redirect_uri || !client.redirect_uris.includes(q.redirect_uri)) {
      return { error: 'invalid_redirect_uri', message: 'redirect_uri does not exactly match a registered URI.' };
    }
    const scopes = String(q.scope || 'openid').split(/\s+/).filter(Boolean);
    const allowed = client.scopes.split(' ');
    if (!scopes.length || scopes.some((s) => !allowed.includes(s))) {
      return { error: 'invalid_scope', message: `Scopes must be a subset of: ${allowed.join(' ')}` };
    }
    if (!q.code_challenge || q.code_challenge_method !== 'S256') {
      return { error: 'invalid_request', message: 'PKCE is required: code_challenge with code_challenge_method=S256.' };
    }
    if (!/^[A-Za-z0-9_-]{43,128}$/.test(String(q.code_challenge))) {
      return { error: 'invalid_request', message: 'code_challenge must be a base64url S256 challenge.' };
    }
    return { client, scopes };
  }
  const SCOPE_LABELS = {
    openid: ['Verify your identity (OpenID)', 'Memverifikasi identitas Anda (OpenID)'],
    profile: ['Your name and profile', 'Nama dan profil Anda'],
    email: ['Your email address', 'Alamat email Anda'],
    points: ['Your Chainly points balance', 'Saldo poin Chainly Anda'],
  };

  app.get('/oauth/authorize', (req, res) => {
    const check = validateAuthorizeParams(req.query);
    if (check.error) {
      return res.status(400).type('html').send(errorPage(check.error, check.message));
    }
    const auth = currentSession(req);
    if (!auth) {
      const returnTo = `/oauth/authorize?${new URLSearchParams(req.query).toString()}`;
      return res.redirect(`/?return_to=${encodeURIComponent(returnTo)}`);
    }
    const { client, scopes } = check;
    const hidden = Object.entries({
      client_id: req.query.client_id, redirect_uri: req.query.redirect_uri,
      scope: scopes.join(' '), state: req.query.state || '',
      code_challenge: req.query.code_challenge, code_challenge_method: 'S256',
      nonce: req.query.nonce || '', response_type: 'code',
    }).map(([k, v]) => `<input type="hidden" name="${esc(k)}" value="${esc(v)}">`).join('');
    const scopeItems = scopes.map((s) =>
      `<li><strong>${esc(s)}</strong> — <span data-en="${esc(SCOPE_LABELS[s][0])}" data-id="${esc(SCOPE_LABELS[s][1])}">${esc(SCOPE_LABELS[s][1])}</span></li>`).join('');
    res.type('html').send(`<!DOCTYPE html>
<html lang="id"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>ChainlySSO — ${esc(client.name)}</title><link rel="stylesheet" href="/styles.css"></head>
<body class="consent-body"><main class="consent-card">
  <div class="brand-row"><span class="brand-mark">ID</span><div>
    <h1>ChainlySSO</h1><p data-en="Single sign-on for the Chainly ecosystem" data-id="Single sign-on untuk ekosistem Chainly">Single sign-on untuk ekosistem Chainly</p></div>
    <button type="button" class="lang-toggle" id="langToggle">ID | EN</button></div>
  <div class="consent-app"><span class="app-avatar">${esc(client.initials)}</span>
    <div><h2>${esc(client.name)}</h2><p>${esc(client.description)}</p></div></div>
  <p><strong>${esc(auth.user.name)}</strong> (${esc(auth.user.email)})</p>
  <p data-en="This app is requesting access to:" data-id="Aplikasi ini meminta akses ke:">Aplikasi ini meminta akses ke:</p>
  <ul class="scope-list">${scopeItems}</ul>
  <form method="post" action="/oauth/authorize/decision">${hidden}
    <div class="consent-actions">
      <button class="btn btn-ghost" name="decision" value="deny" type="submit"
        data-en="Deny" data-id="Tolak">Tolak</button>
      <button class="btn btn-gold" name="decision" value="approve" type="submit"
        data-en="Approve &amp; continue" data-id="Setujui &amp; lanjut">Setujui &amp; lanjut</button>
    </div>
  </form>
  <p class="muted small">client_id: <code>${esc(client.client_id)}</code> · redirect_uri: <code>${esc(req.query.redirect_uri)}</code></p>
</main><script src="/authorize.js"></script></body></html>`);
  });

  app.post('/oauth/authorize/decision', (req, res) => {
    const auth = currentSession(req);
    if (!auth) return res.redirect('/');
    const check = validateAuthorizeParams(req.body);
    if (check.error) return res.status(400).type('html').send(errorPage(check.error, check.message));
    const { client, scopes } = check;
    const redirect = new URL(req.body.redirect_uri);
    if (req.body.state) redirect.searchParams.set('state', req.body.state);
    if (req.body.decision === 'approve' && !isVerified(req, auth.user.id)) {
      logActivity(auth.user.id, client.client_id, 'authorize_verify_required', 'denied', req);
      return res.status(403).type('html').send(errorPage('verification_required',
        'Verifikasi diperlukan sebelum menyetujui: gunakan passkey terdaftar atau kode email ' +
        'via POST /api/authorize/verify/start lalu /api/authorize/verify/confirm, kemudian setujui lagi.'));
    }
    if (req.body.decision !== 'approve') {
      redirect.searchParams.set('error', 'access_denied');
      redirect.searchParams.set('error_description', 'The user denied the request.');
      logActivity(auth.user.id, client.client_id, 'consent_denied', 'denied', req);
      return res.redirect(redirect.toString());
    }
    const code = randomToken(32);
    db.prepare(`INSERT INTO auth_codes
      (code_hash,user_id,client_id,redirect_uri,scopes,code_challenge,nonce,expires_at,used)
      VALUES (?,?,?,?,?,?,?,?,0)`)
      .run(sha256hex(code), auth.user.id, client.client_id, req.body.redirect_uri,
        scopes.join(' '), req.body.code_challenge, req.body.nonce || null,
        new Date(Date.now() + CODE_TTL_MS).toISOString());
    db.prepare(`INSERT INTO authorizations (user_id,client_id,scopes,first_access_at,last_access_at)
      VALUES (?,?,?,?,?)
      ON CONFLICT(user_id,client_id) DO UPDATE SET scopes=excluded.scopes, last_access_at=excluded.last_access_at`)
      .run(auth.user.id, client.client_id, scopes.join(' '), nowIso(), nowIso());
    logActivity(auth.user.id, client.client_id, 'oauth_login', 'success', req);
    redirect.searchParams.set('code', code);
    res.redirect(redirect.toString());
  });

  function issueTokens(req, user, clientId, scopes, nonce) {
    const iss = issuerOf(req);
    const now = Math.floor(Date.now() / 1000);
    const scopeStr = scopes.join(' ');
    const claims = {
      iss, sub: user.id, aud: clientId, iat: now, exp: now + ACCESS_TTL_S,
      jti: newId('jti'), scope: scopeStr, client_id: clientId,
    };
    if (scopes.includes('profile')) {
      claims.name = user.name;
      if (appliedAppsOf(user).includes(clientId)) claims.picture = pictureUrl(req, user);
    }
    if (scopes.includes('email')) claims.email = user.email;
    if (scopes.includes('points')) claims.points = user.points;
    const accessToken = signJwt(claims, jwtSecret);
    const refreshToken = randomToken(32);
    db.prepare(`INSERT INTO refresh_tokens (token_hash,user_id,client_id,scopes,created_at,expires_at,revoked)
      VALUES (?,?,?,?,?,?,0)`)
      .run(sha256hex(refreshToken), user.id, clientId, scopeStr, nowIso(),
        new Date(Date.now() + REFRESH_TTL_MS).toISOString());
    const body = {
      access_token: accessToken, token_type: 'Bearer', expires_in: ACCESS_TTL_S,
      refresh_token: refreshToken, scope: scopeStr,
    };
    if (scopes.includes('openid')) {
      const idClaims = { ...claims, auth_time: now };
      if (nonce) idClaims.nonce = nonce;
      body.id_token = signJwt(idClaims, jwtSecret);
    }
    return body;
  }

  app.post('/oauth/token', tokenLimit, (req, res) => {
    const grant = String(req.body?.grant_type || '');
    if (grant === 'authorization_code') {
      const codeHash = sha256hex(String(req.body?.code || ''));
      const row = db.prepare('SELECT * FROM auth_codes WHERE code_hash = ?').get(codeHash);
      if (!row || row.used || row.expires_at <= nowIso()) {
        return fail(res, 400, 'invalid_grant', 'Authorization code is invalid, expired, or already used.');
      }
      db.prepare('UPDATE auth_codes SET used = 1 WHERE code_hash = ?').run(codeHash); // single-use
      if (req.body?.client_id !== row.client_id) return fail(res, 400, 'invalid_client', 'client_id does not match the code.');
      if (req.body?.redirect_uri !== row.redirect_uri) return fail(res, 400, 'invalid_grant', 'redirect_uri does not match the code.');
      if (!verifyPkce(String(req.body?.code_verifier || ''), row.code_challenge)) {
        return fail(res, 400, 'invalid_grant', 'code_verifier does not match the PKCE challenge.');
      }
      const user = db.prepare('SELECT * FROM users WHERE id = ?').get(row.user_id);
      return res.json(issueTokens(req, user, row.client_id, row.scopes.split(' '), row.nonce));
    }
    if (grant === 'refresh_token') {
      const tokenHash = sha256hex(String(req.body?.refresh_token || ''));
      const row = db.prepare('SELECT * FROM refresh_tokens WHERE token_hash = ?').get(tokenHash);
      if (!row || row.revoked || row.expires_at <= nowIso()) {
        return fail(res, 400, 'invalid_grant', 'Refresh token is invalid, expired, or revoked.');
      }
      if (req.body?.client_id && req.body.client_id !== row.client_id) {
        return fail(res, 400, 'invalid_client', 'client_id does not match the refresh token.');
      }
      db.prepare('UPDATE refresh_tokens SET revoked = 1 WHERE token_hash = ?').run(tokenHash); // rotation
      const user = db.prepare('SELECT * FROM users WHERE id = ?').get(row.user_id);
      logActivity(user.id, row.client_id, 'token_refreshed', 'success', req);
      return res.json(issueTokens(req, user, row.client_id, row.scopes.split(' '), null));
    }
    return fail(res, 400, 'unsupported_grant_type', 'grant_type must be authorization_code or refresh_token.');
  });

  app.get('/oauth/userinfo', (req, res) => {
    const match = /^Bearer\s+(.+)$/i.exec(String(req.headers.authorization || ''));
    const claims = match && verifyJwt(match[1], jwtSecret);
    if (!claims) {
      res.set('WWW-Authenticate', 'Bearer error="invalid_token"');
      return fail(res, 401, 'invalid_token', 'A valid Bearer access token is required.');
    }
    if (db.prepare('SELECT jti FROM revoked_jti WHERE jti = ?').get(claims.jti)) {
      return fail(res, 401, 'invalid_token', 'This token has been revoked.');
    }
    const user = db.prepare('SELECT * FROM users WHERE id = ?').get(claims.sub);
    if (!user) return fail(res, 401, 'invalid_token', 'Token subject no longer exists.');
    const scopes = String(claims.scope || '').split(' ');
    const out = { sub: user.id };
    if (scopes.includes('profile')) {
      out.name = user.name;
      if (appliedAppsOf(user).includes(claims.aud || claims.client_id)) out.picture = pictureUrl(req, user);
    }
    if (scopes.includes('email')) { out.email = user.email; out.email_verified = true; }
    if (scopes.includes('points')) out.points = user.points;
    res.json(out);
  });

  app.post('/oauth/revoke', tokenLimit, (req, res) => {
    const token = String(req.body?.token || '');
    if (token) {
      db.prepare('UPDATE refresh_tokens SET revoked = 1 WHERE token_hash = ?').run(sha256hex(token));
      const claims = decodeJwt(token);
      if (claims?.jti && verifyJwt(token, jwtSecret)) {
        db.prepare('INSERT OR IGNORE INTO revoked_jti (jti,expires_at) VALUES (?,?)')
          .run(claims.jti, new Date(claims.exp * 1000).toISOString());
      }
    }
    res.json({ ok: true }); // RFC 7009: always 200, even for unknown tokens
  });

  function errorPage(error, message) {
    return `<!DOCTYPE html><html lang="id"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>ChainlySSO — Error</title>
<link rel="stylesheet" href="/styles.css"></head><body class="consent-body"><main class="consent-card">
<div class="brand-row"><span class="brand-mark">ID</span><h1>ChainlySSO</h1></div>
<h2>${esc(error)}</h2><p>${esc(message)}</p><p><a href="/">← ChainlySSO Portal</a></p>
</main></body></html>`;
  }

  /* Local demo callbacks: on localhost the registered redirect paths land
   * here so the code/state can be inspected. In production those paths are
   * the real apps on zmsg.my.id. */
  const clientPaths = db.prepare('SELECT client_id FROM clients').all().map((r) => r.client_id);
  for (const clientId of clientPaths) {
    app.get(`/${clientId}/`, (req, res) => {
      res.sendFile(path.join(__dirname, '..', 'public', 'callback.html'));
    });
  }

  app.use(express.static(path.join(__dirname, '..', 'public'), { index: 'index.html', maxAge: '1h' }));
  app.use('/api', (req, res) => fail(res, 404, 'not_found', 'Endpoint not found.'));
  app.use((err, req, res, next) => { // eslint-disable-line no-unused-vars
    if (err.type === 'entity.parse.failed') return fail(res, 400, 'invalid_json', 'Request body is not valid JSON.');
    console.error(err);
    return fail(res, 500, 'server_error', 'Unexpected server error.');
  });

  return app;
}

module.exports = { createApp, SESSION_COOKIE };
