'use strict';
const fs = require('node:fs');
const path = require('node:path');
const { DatabaseSync } = require('node:sqlite');
const { hashSecret, newId } = require('./crypto');

const ALL_SCOPES = ['openid', 'profile', 'email', 'points'];

/* The 9 registered Chainly ecosystem clients. Redirect URIs are matched
 * exactly; localhost variants exist for local development only. */
const CLIENTS = [
  ['lacakaduan', 'LacakAduan', 'Transparent public reporting platform', 'LA'],
  ['chainly-superapp', 'Chainly SuperApp', 'Ride, food, delivery and ChainlyPay wallet', 'CS'],
  ['chainlyverify', 'ChainlyVerify', 'Document verification with hash anchoring', 'CV'],
  ['kampusku', 'KampusKu', 'University academic platform', 'KK'],
  ['layananpublik', 'LayananPublik', 'E-government public services portal', 'LP'],
  ['tokoku', 'Tokoku', 'E-commerce storefront platform', 'TK'],
  ['social-feed', 'Social Feed', 'Social feed platform', 'SF'],
  ['solpump', 'SolPump', 'Solana coin creator', 'SP'],
  ['belajarku', 'BelajarKu', 'Indonesian online course platform (LMS)', 'BK'],
].map(([client_id, name, description, initials]) => ({
  client_id,
  name,
  description,
  initials,
  scopes: ALL_SCOPES.join(' '),
  redirect_uris: [
    `https://zmsg.my.id/${client_id}/`,
    `http://localhost:3000/${client_id}/`,
    `http://127.0.0.1:3000/${client_id}/`,
  ],
}));

const DEMO_EMAIL = 'chainly@chainly.id';
const DEMO_PASSWORD = 'chainly-demo';

function openDb(dbPath) {
  if (dbPath && dbPath !== ':memory:') fs.mkdirSync(path.dirname(dbPath), { recursive: true });
  const db = new DatabaseSync(dbPath || ':memory:');
  db.exec(`
    PRAGMA journal_mode = WAL;
    PRAGMA foreign_keys = ON;
    CREATE TABLE IF NOT EXISTS users (
      id TEXT PRIMARY KEY,
      email TEXT NOT NULL UNIQUE,
      name TEXT NOT NULL,
      phone TEXT,
      password_hash TEXT NOT NULL,
      pin_hash TEXT,
      totp_secret TEXT,
      totp_enabled INTEGER NOT NULL DEFAULT 0,
      points INTEGER NOT NULL DEFAULT 0,
      photo_data BLOB, photo_mime TEXT, photo_updated_at TEXT,
      avatar_style TEXT NOT NULL DEFAULT 'navy',
      applied_apps TEXT NOT NULL DEFAULT '[]',
      created_at TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS sessions (
      id TEXT PRIMARY KEY,
      token_hash TEXT NOT NULL UNIQUE,
      user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      ip TEXT, user_agent TEXT,
      created_at TEXT NOT NULL, last_seen_at TEXT NOT NULL, expires_at TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS clients (
      client_id TEXT PRIMARY KEY,
      name TEXT NOT NULL, description TEXT NOT NULL, initials TEXT NOT NULL,
      redirect_uris TEXT NOT NULL, scopes TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS authorizations (
      user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      client_id TEXT NOT NULL REFERENCES clients(client_id),
      scopes TEXT NOT NULL,
      first_access_at TEXT NOT NULL, last_access_at TEXT NOT NULL,
      PRIMARY KEY (user_id, client_id)
    );
    CREATE TABLE IF NOT EXISTS auth_codes (
      code_hash TEXT PRIMARY KEY,
      user_id TEXT NOT NULL, client_id TEXT NOT NULL,
      redirect_uri TEXT NOT NULL, scopes TEXT NOT NULL,
      code_challenge TEXT NOT NULL, nonce TEXT,
      expires_at TEXT NOT NULL, used INTEGER NOT NULL DEFAULT 0
    );
    CREATE TABLE IF NOT EXISTS refresh_tokens (
      token_hash TEXT PRIMARY KEY,
      user_id TEXT NOT NULL, client_id TEXT NOT NULL, scopes TEXT NOT NULL,
      created_at TEXT NOT NULL, expires_at TEXT NOT NULL,
      revoked INTEGER NOT NULL DEFAULT 0
    );
    CREATE TABLE IF NOT EXISTS revoked_jti (
      jti TEXT PRIMARY KEY, expires_at TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS login_activity (
      id TEXT PRIMARY KEY,
      user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      app TEXT NOT NULL, event TEXT NOT NULL,
      status TEXT NOT NULL DEFAULT 'success',
      ip TEXT, user_agent TEXT, created_at TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS backup_codes (
      id TEXT PRIMARY KEY,
      user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      code_hash TEXT NOT NULL, created_at TEXT NOT NULL, used_at TEXT
    );
    CREATE TABLE IF NOT EXISTS passkey_credentials (
      id TEXT PRIMARY KEY,
      user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      name TEXT NOT NULL DEFAULT 'Passkey',
      public_key TEXT NOT NULL,
      counter INTEGER NOT NULL DEFAULT 0,
      transports TEXT, device_type TEXT, backed_up INTEGER NOT NULL DEFAULT 0,
      created_at TEXT NOT NULL, last_used_at TEXT
    );
    CREATE TABLE IF NOT EXISTS webauthn_challenges (
      id TEXT PRIMARY KEY,
      user_id TEXT, purpose TEXT NOT NULL, challenge TEXT NOT NULL,
      expires_at TEXT NOT NULL, created_at TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS recovery_codes (
      id TEXT PRIMARY KEY,
      user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      code_hash TEXT NOT NULL, created_at TEXT NOT NULL, used_at TEXT
    );
    CREATE TABLE IF NOT EXISTS password_history (
      id TEXT PRIMARY KEY,
      user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      password_hash TEXT NOT NULL, created_at TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS security_settings (
      user_id TEXT PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
      session_timeout_min INTEGER NOT NULL DEFAULT 10080,
      login_alerts INTEGER NOT NULL DEFAULT 1,
      password_changed_at TEXT, pw_score INTEGER
    );
    CREATE TABLE IF NOT EXISTS known_devices (
      id TEXT PRIMARY KEY,
      user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      fingerprint TEXT NOT NULL, label TEXT NOT NULL,
      first_seen_at TEXT NOT NULL, last_seen_at TEXT NOT NULL,
      UNIQUE(user_id, fingerprint)
    );
    CREATE TABLE IF NOT EXISTS security_alerts (
      id TEXT PRIMARY KEY,
      user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      type TEXT NOT NULL, detail TEXT NOT NULL,
      read_at TEXT, created_at TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS login_lockouts (
      email TEXT PRIMARY KEY,
      fails INTEGER NOT NULL DEFAULT 0, level INTEGER NOT NULL DEFAULT 0,
      locked_until INTEGER NOT NULL DEFAULT 0
    );
    CREATE INDEX IF NOT EXISTS idx_sessions_user ON sessions(user_id);
    CREATE INDEX IF NOT EXISTS idx_activity_user ON login_activity(user_id, created_at DESC);
    CREATE INDEX IF NOT EXISTS idx_refresh_user_client ON refresh_tokens(user_id, client_id);
    CREATE INDEX IF NOT EXISTS idx_passkey_user ON passkey_credentials(user_id);
    CREATE INDEX IF NOT EXISTS idx_backup_user ON backup_codes(user_id);
  `);
  const cols = db.prepare('PRAGMA table_info(users)').all().map((c) => c.name);
  for (const [col, ddl] of [
    ['photo_data', 'ALTER TABLE users ADD COLUMN photo_data BLOB'],
    ['photo_mime', 'ALTER TABLE users ADD COLUMN photo_mime TEXT'],
    ['photo_updated_at', 'ALTER TABLE users ADD COLUMN photo_updated_at TEXT'],
    ['avatar_style', "ALTER TABLE users ADD COLUMN avatar_style TEXT NOT NULL DEFAULT 'navy'"],
    ['applied_apps', "ALTER TABLE users ADD COLUMN applied_apps TEXT NOT NULL DEFAULT '[]'"],
    ['phone', 'ALTER TABLE users ADD COLUMN phone TEXT'],
    ['totp_last_step', 'ALTER TABLE users ADD COLUMN totp_last_step INTEGER NOT NULL DEFAULT 0'],
    ['totp_enrolled_at', 'ALTER TABLE users ADD COLUMN totp_enrolled_at TEXT'],
  ]) if (!cols.includes(col)) db.exec(ddl);
  seed(db);
  return db;
}

function seed(db) {
  const insertClient = db.prepare(
    'INSERT OR IGNORE INTO clients (client_id,name,description,initials,redirect_uris,scopes) VALUES (?,?,?,?,?,?)');
  for (const c of CLIENTS) {
    insertClient.run(c.client_id, c.name, c.description, c.initials, JSON.stringify(c.redirect_uris), c.scopes);
  }

  const existing = db.prepare('SELECT id FROM users WHERE email = ?').get(DEMO_EMAIL);
  if (existing) return;

  const now = Date.now();
  const iso = (ms) => new Date(ms).toISOString();
  const demoId = 'usr_demo_chainly';
  db.prepare(`INSERT INTO users (id,email,name,password_hash,points,applied_apps,created_at) VALUES (?,?,?,?,?,?,?)`)
    .run(demoId, DEMO_EMAIL, 'Pengguna Chainly', hashSecret(DEMO_PASSWORD), 2450,
      JSON.stringify(['lacakaduan', 'chainly-superapp', 'chainlyverify', 'kampusku']),
      iso(now - 90 * 864e5));

  const connected = [
    ['lacakaduan', 'openid profile email', 62, 2],
    ['chainly-superapp', 'openid profile email points', 58, 1],
    ['chainlyverify', 'openid profile email', 41, 6],
    ['kampusku', 'openid profile email', 35, 3],
  ];
  const insAuth = db.prepare(
    'INSERT INTO authorizations (user_id,client_id,scopes,first_access_at,last_access_at) VALUES (?,?,?,?,?)');
  for (const [clientId, scopes, firstDays, lastDays] of connected) {
    insAuth.run(demoId, clientId, scopes, iso(now - firstDays * 864e5), iso(now - lastDays * 864e5));
  }

  const activity = [
    ['chainly-superapp', 'oauth_login', 1, 'Mozilla/5.0 (Linux; Android 14) Chrome/126 Mobile Safari/537.36'],
    ['lacakaduan', 'oauth_login', 2, 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/126 Safari/537.36'],
    ['kampusku', 'oauth_login', 3, 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/126 Safari/537.36'],
    ['portal', 'login', 4, 'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) Safari/605.1.15'],
    ['chainlyverify', 'oauth_login', 6, 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/126 Safari/537.36'],
    ['portal', 'login', 9, 'Mozilla/5.0 (Linux; Android 14) Chrome/126 Mobile Safari/537.36'],
  ];
  const insAct = db.prepare(
    'INSERT INTO login_activity (id,user_id,app,event,ip,user_agent,created_at) VALUES (?,?,?,?,?,?,?)');
  for (const [app, event, days, ua] of activity) {
    insAct.run(newId('act'), demoId, app, event, '203.0.113.10', ua, iso(now - days * 864e5));
  }
}

module.exports = { openDb, CLIENTS, ALL_SCOPES, DEMO_EMAIL, DEMO_PASSWORD };
