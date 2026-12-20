# ChainlySSO — SSO Portal

> Branding disamakan menjadi **ChainlySSO** (2026-12-20). Nama repo (`chainlyid-sso-platform`) dan path portal (`zmsg.my.id/chainlyid/`) sengaja tidak diubah agar link lama tetap jalan; alias `zmsg.my.id/chainlysso/` mengalihkan ke portal yang sama.

OAuth2 / OpenID Connect–style identity provider and account portal for the Chainly
ecosystem. One ChainlySSO account signs in to 9 registered apps — LacakAduan,
Chainly SuperApp, ChainlyVerify, KampusKu, LayananPublik, Tokoku, Social Feed,
SolPump and BelajarKu — with authorization-code + PKCE, scope consent, TOTP 2FA,
recovery codes, passkeys (WebAuthn), and a per-app profile-photo choice.

> 🇮🇩 Versi Bahasa Indonesia ada di bawah — [lompat ke Bahasa Indonesia](#bahasa-indonesia).

## Demo account

| Email | Password |
|---|---|
| `chainly@chainly.id` | `chainly-demo` |

Fictional seeded account ("Pengguna Chainly", 2,450 points) with 4 connected
apps and login activity, so the dashboard is alive on first run.

## Features

**Identity provider (OAuth2/OIDC)**
- Client registry of 9 public clients with exact-match redirect URIs
  (`https://zmsg.my.id/<app>/` plus `localhost:3000` variants for development).
- `GET /oauth/authorize` — validates `client_id`, exact `redirect_uri`, scopes
  (`openid profile email points`), `state`, mandatory PKCE S256; bilingual
  consent screen (approve / deny → `error=access_denied`).
- **Verification gate before approval** — approving requires a fresh verification:
  registered passkey (WebAuthn assertion) or a 6-digit email code
  (`POST /api/authorize/verify/start` → `/confirm`; 10-minute expiry,
  5 attempts, 60-second resend cooldown). Email delivery uses Firebase Auth
  when `FIREBASE_API_KEY` is configured; without it, the code is
  logged/returned as a clearly-labeled demo code (no delivery is claimed).
  Optional "trust this device" cookie skips
  verification for 30 days.
- Authorization codes: single-use, 5-minute expiry, stored hashed.
- `POST /oauth/token` — `authorization_code` + `code_verifier` exchange and
  `refresh_token` grant with **rotation** (old refresh token is revoked).
  Issues HS256 JWT `access_token` and `id_token` (when `openid` is granted).
- `GET /oauth/userinfo` (Bearer), `POST /oauth/revoke` (RFC 7009, always 200;
  refresh tokens revoked, access-token `jti` blacklisted).
- Discovery at `/.well-known/openid-configuration`; `/oauth/jwks.json` documents
  the HS256 symmetric signing model (no public keys published).
- **`picture` claim scoping:** the profile-photo URL is included in the
  `id_token`/`userinfo` only when the requesting client is in the user's
  applied-apps selection (and `profile` scope is granted).

**Portal dashboard** (Grab-style super app UI: Grab green `#00B14F` on white, greeting + security-score wallet card, rounded search, colorful service tiles for the 11 ecosystem apps, promo carousel, bottom nav on mobile / rail on desktop, animations with reduced-motion support, responsive 320px+, ID|EN toggle; original ChainlySSO branding and assets, no Grab assets)
- Overview: profile, points, security status, edit name.
- **Profile photo:** upload PNG/JPEG/WebP/GIF (max 2 MB, magic-byte validated,
  stored as a SQLite blob), client-side square-crop/resize to 512×512 before
  upload, live preview, preset initials-avatar styles (6 colors), remove photo.
  Checklist of the 9 apps + "All apps" toggle to choose where the photo applies.
- Apps: connected-apps grid (authorized or not, scopes granted, first/last
  access, revoke per app, Connect runs a real browser PKCE flow).
- **Security center**, grouped:
  - *Email* — change email with current-password confirmation + uniqueness check.
  - *Password* — strength meter, confirm match, other sessions revoked on change.
  - *PIN* — 6-digit PIN, scrypt-hashed.
  - *2FA TOTP asli (RFC 4226/6238)* — QR `otpauth://` sungguhan yang bisa
    dipindai Google Authenticator, Microsoft Authenticator, Authy, dan
    1Password (HMAC-SHA1, 6 digit, periode 30 detik, secret Base32 160-bit),
    kunci manual tergrup + tombol salin, verify-to-enable, anti-replay
    (satu kode hanya sekali pakai, jendela ±1 step untuk selisih jam),
    enroll ulang mengganti secret, nonaktif perlu kata sandi + kode TOTP
    atau kode pemulihan. Cara pakai: portal → Keamanan Akun → Siapkan 2FA →
    di Google Authenticator ketuk **+** → **Pindai kode QR** → arahkan ke QR
    → masukkan kode 6 digit dari aplikasi → simpan kode pemulihan.
    8 backup/recovery codes shown once and hashed at rest, regenerate, disable
    requires password + TOTP; login is gated by TOTP or a recovery code.
  - *Passkeys (WebAuthn)* — register/list/rename/delete, "Sign in with Passkey"
    (discoverable credentials), via `@simplewebauthn/server`; challenges are
    server-side, single-use, 5-minute expiry; credential public keys and
    counters stored server-side.
  - *Sessions* — active sessions list with device labels, revoke any session,
    step-up-confirmed "sign out everywhere".
  - *Extra security (Keamanan Ekstra)* — security checkup score with guided
    fixes; 10 one-time recovery codes (SHA-256 hashed, shown once, copy/
    download, regenerate invalidates old, usable at login without 2FA);
    failed-login lockout (5 fails → 30s, doubling to 15 min) + demo human
    check in the static portal; new-device login detection with in-portal
    alerts (email alert simulated — no real mail from the static portal);
    step-up confirmation (password or TOTP) for recovery codes, revoke-all,
    data export, and account deletion; entropy-based password policy with
    common-password blocklist and reuse history; session timeout choice
    (15m/1h/7d) enforced by the shared client; connected-app consent
    revocation; JSON account export; typed-confirmation account deletion.
    The static portal at zmsg.my.id/chainlyid/ mirrors this suite in
    localStorage (demo-grade, same-browser); the backend enforces it in
    SQLite. Shared client `chainlysso.js` v1.1.0 enforces expiry, idle
    timeout, revoked-session and logout-all epoch checks in every demo.
  - *Login history* — time, app/client, event, success/failed (failed attempts
    recorded), IP, user agent; filter by app; CSV export download.
- Developers: client registry view (client_id, redirect URIs, scopes).

**Platform**
- Node ≥ 22.5, Express 4, SQLite via built-in `node:sqlite` (no native deps),
  vanilla frontend. Passwords/PINs scrypt-hashed; session cookie `HttpOnly`,
  `SameSite=Lax`; rate limiting on auth/token/passkey endpoints; security
  headers (CSP, `X-Frame-Options: DENY`, …); parameterized queries; input
  validation throughout. No personal data — all seed data is fictional.

## Architecture

```
chainlyid/
├── server.js              # entry point (PORT env, default 3000)
├── src/
│   ├── app.js             # Express app factory: portal API + OAuth/OIDC + passkeys
│   ├── db.js              # node:sqlite schema, 9-client registry, demo seed
│   └── crypto.js          # scrypt, HS256 JWT, PKCE S256, TOTP RFC 6238, base32
├── public/                # vanilla frontend (index, styles, app, consent, callback)
│   ├── index.html  styles.css  app.js
│   ├── authorize.js       # consent-screen language toggle
│   └── callback.html/.js  # local demo landing for registered redirect paths
├── test/chainlyid.test.js # node:test suite (18 tests)
└── data/                  # SQLite database file (created at runtime, gitignored)
```

## OAuth flow

```
 App (browser)              ChainlySSO                          App (server)
      │  1. GET /oauth/authorize?response_type=code&client_id=lacakaduan
      │     &redirect_uri=https://zmsg.my.id/lacakaduan/
      │     &scope=openid profile email points&state=xyz
      │     &code_challenge=BASE64URL(SHA256(verifier))&code_challenge_method=S256
      │ ───────────────────────▶│
      │  2. login (if needed) + consent screen (approve / deny)
      │ ◀───────────────────────│  302 redirect_uri?code=…&state=xyz
      │  3. POST /oauth/token { grant_type: authorization_code, code,
      │     client_id, redirect_uri, code_verifier } ──────────▶│
      │                         │  verify PKCE, single-use code  │
      │                         │ ──▶ { access_token, id_token,  │
      │                         │      refresh_token, expires_in }
      │  4. GET /oauth/userinfo  Authorization: Bearer <access_token>
      │                         │ ──▶ { sub, name, picture?, email, points }
      │  5. POST /oauth/token { grant_type: refresh_token, … }  (rotates)
      │  6. POST /oauth/revoke  { token }                        (logout)
```

`picture` appears in step 3/4 only if that app is in the user's applied-apps list.

## API reference

### OAuth / OIDC
| Method | Path | Description |
|---|---|---|
| GET | `/.well-known/openid-configuration` | OIDC discovery document |
| GET | `/oauth/jwks.json` | HS256 signing note (no public keys) |
| GET | `/oauth/authorize` | Authorization endpoint + consent screen |
| POST | `/oauth/authorize/decision` | Consent approve/deny (form) |
| POST | `/oauth/token` | `authorization_code` (PKCE) and `refresh_token` (rotation) grants |
| GET | `/oauth/userinfo` | Claims for a Bearer access token |
| POST | `/oauth/revoke` | Revoke refresh/access token (RFC 7009) |
| GET | `/health` | Health check |

### Account & portal (session cookie)
| Method | Path | Description |
|---|---|---|
| POST | `/api/auth/register` · `/api/auth/login` · `/api/auth/logout` | Account auth (login accepts `totp` / `recoveryCode`) |
| GET | `/api/me` | Current user (photo, avatar style, appliedApps, 2FA/passkey status) |
| PATCH | `/api/me` | Edit display name and/or WhatsApp `phone` (Indonesian format, normalized to `628…`) |
| PATCH | `/api/me/email` | Change email (`email`, `currentPassword`) |
| POST | `/api/me/password` | Change password (revokes other sessions) |
| POST | `/api/me/pin` · `/api/me/pin/verify` | Set / verify 6-digit PIN |
| POST | `/api/me/photo` | Upload photo `{ dataUrl }` (≤ 2 MB, image magic-byte checked) |
| DELETE | `/api/me/photo` | Remove photo (back to preset avatar) |
| GET | `/api/me/photo` | Own photo / preset avatar SVG |
| GET | `/api/profile/photo/:userId` | Public photo URL used by the `picture` claim |
| PUT | `/api/me/avatar` | Preset avatar style (`navy gold teal coral violet forest`) |
| PUT | `/api/me/photo-apps` | `{ appliedApps: [...] }` or `{ allApps: true }` |
| POST | `/api/me/totp/setup` | Start 2FA → `{ secret, otpauthUri, qrDataUrl }` |
| POST | `/api/me/totp/verify` | Verify code, enable 2FA → `{ backupCodes }` (once) |
| POST | `/api/me/totp/backup-codes` | Regenerate recovery codes (password + TOTP) |
| POST | `/api/me/totp/disable` | Disable 2FA (password + TOTP) |
| GET | `/api/apps` · DELETE `/api/apps/:clientId` | Connected apps / revoke app |
| GET | `/api/activity?app=` | Login history (filter by app) |
| GET | `/api/activity/export.csv?app=` | Login history CSV download |
| GET | `/api/sessions` · DELETE `/api/sessions/:id` | Active sessions (device labels) / revoke |
| GET | `/api/me/security` | Security checkup score, settings, alerts, devices |
| POST | `/api/me/recovery-codes` | Generate 10 recovery codes (step-up password/TOTP) |
| PUT | `/api/me/security/settings` | Session timeout (15/60/10080) + login alerts |
| POST | `/api/me/security/alerts/read` | Mark security alerts read |
| POST | `/api/sessions/revoke-all` | Sign out everywhere (step-up) |
| POST | `/api/me/export` | Export account data JSON (step-up, no hashes/secrets) |
| DELETE | `/api/me` | Delete account (`confirm: "DELETE"` + step-up) |
| GET | `/api/clients` | Developer client registry |
| GET | `/api/passkeys` | List passkeys |
| POST | `/api/passkeys/register/options` · `/verify` | WebAuthn registration |
| PATCH · DELETE | `/api/passkeys/:id` | Rename / delete passkey |
| POST | `/api/passkeys/auth/options` · `/verify` | WebAuthn sign-in (creates session) |

## Getting started

```bash
npm install
npm start          # http://localhost:3000  (demo: chainly@chainly.id / chainly-demo)
npm test           # 28 node:test tests, in-memory DB
npm run dev        # watch mode
```

Environment (see `.env.example`): `PORT`, `DB_PATH`, `JWT_SECRET` (**required in
production**), `ISSUER`, `COOKIE_SECURE`, `WEBAUTHN_RP_ID`, `WEBAUTHN_ORIGIN`,
`FIREBASE_API_KEY` (email codes), `FONNTE_TOKEN` (WhatsApp OTP).

> Note: a dormant WhatsApp OTP endpoint remains in the backend code but is **not used in the portal** (verification is passkey + email only). No Fonnte setup is needed.

On localhost, the registered redirect paths (e.g. `http://localhost:3000/lacakaduan/`)
land on a built-in demo callback page that shows the returned `code`/`state`;
in production those paths are the real apps.

## Security notes

- **HS256 JWTs:** signing uses a symmetric secret (`JWT_SECRET`). Resource
  servers either call `/oauth/userinfo` or share the secret server-side; never
  ship it to browsers. For multi-party federation, migrate to RS256 + real JWKS.
- Public clients only (no client secret) — PKCE S256 is mandatory, redirect
  URIs are exact-match, codes/refresh tokens/session tokens are stored hashed.
- Passwords and PINs: scrypt (N=16384). Backup codes: SHA-256 hashes, shown once.
- Passkey sign-in bypasses TOTP by design (possession + user verification);
  disable that in `src/app.js` if your policy requires both.
- **Passkey verification limits:** registration/authentication verification is
  implemented with the maintained `@simplewebauthn/server` library and covered
  by unit tests for options generation, single-use expiring challenges,
  rejection of bogus attestation/unknown credentials, and credential
  storage/list/rename/delete. It was **not** exercised end-to-end with a real
  authenticator (headless environment has none), so test on a real device /
  browser with a platform passkey before production use. WebAuthn requires a
  secure context (HTTPS or localhost) and the RP ID must match the domain.
- The `picture` URL itself is public (standard for OIDC profile photos);
  scoping controls whether the claim is *issued* to an app, not URL access.

## License

MIT — see [LICENSE](LICENSE).

---

<a id="bahasa-indonesia"></a>
# Bahasa Indonesia

**ChainlySSO — SSO Portal**: penyedia identitas OAuth2/OpenID Connect dan portal
akun untuk ekosistem Chainly. Satu akun ChainlySSO untuk masuk ke 9 aplikasi
terdaftar — LacakAduan, Chainly SuperApp, ChainlyVerify, KampusKu,
LayananPublik, Tokoku, Social Feed, SolPump, dan BelajarKu — dengan
authorization code + PKCE, persetujuan scope, 2FA TOTP, kode pemulihan,
passkey (WebAuthn), dan pilihan foto profil per aplikasi.

## Akun demo

| Email | Kata sandi |
|---|---|
| `chainly@chainly.id` | `chainly-demo` |

Akun fiktif ("Pengguna Chainly", 2.450 poin) dengan 4 aplikasi terhubung dan
riwayat login, agar dashboard langsung hidup saat pertama dijalankan.

## Fitur

**Penyedia identitas (OAuth2/OIDC)**
- Registri 9 client publik dengan redirect URI exact-match
  (`https://zmsg.my.id/<app>/` plus varian `localhost:3000` untuk pengembangan).
- `GET /oauth/authorize` — validasi `client_id`, `redirect_uri` persis, scope
  (`openid profile email points`), `state`, PKCE S256 wajib; layar persetujuan
  dwibahasa (setujui / tolak → `error=access_denied`).
- Kode otorisasi sekali pakai, kedaluwarsa 5 menit, disimpan ter-hash.
- `POST /oauth/token` — tukar `authorization_code` + `code_verifier` dan grant
  `refresh_token` dengan **rotasi**; menerbitkan JWT HS256 `access_token` dan
  `id_token` (bila scope `openid` diberikan).
- `GET /oauth/userinfo` (Bearer), `POST /oauth/revoke` (RFC 7009),
  discovery `/.well-known/openid-configuration`, catatan HS256 di `/oauth/jwks.json`.
- **Pembatasan klaim `picture`:** URL foto profil hanya disertakan di
  `id_token`/`userinfo` bila aplikasi peminta ada di daftar aplikasi pilihan
  pengguna (dan scope `profile` diberikan).

**Dashboard portal** (navy `#0B1F4A` + emas, responsif, toggle ID|EN)
- Ringkasan: profil, poin, status keamanan, edit nama.
- **Foto profil:** unggah PNG/JPEG/WebP/GIF (maks 2 MB, divalidasi magic-byte,
  disimpan sebagai blob SQLite), potong persegi/resize 512×512 di sisi klien
  sebelum unggah, pratinjau langsung, gaya avatar preset inisial (6 warna),
  hapus foto. Checklist 9 aplikasi + toggle "Semua aplikasi".
- Aplikasi: grid aplikasi terhubung (status, scope, akses pertama/terakhir,
  cabut per aplikasi, tombol Hubungkan menjalankan flow PKCE sungguhan).
- **Pusat keamanan**: ubah email (konfirmasi kata sandi + cek unik); ubah kata
  sandi (meter kekuatan, konfirmasi cocok, sesi lain dicabut); PIN 6 digit;
  2FA TOTP (QR + kunci manual + URI `otpauth://`, verifikasi untuk mengaktifkan,
  8 kode pemulihan ditampilkan sekali dan ter-hash, nonaktifkan butuh kata
  sandi + TOTP, login digerbangi TOTP/kode pemulihan); passkey WebAuthn
  (tambah/daftar/ganti nama/hapus, "Masuk dengan Passkey", challenge sekali
  pakai kedaluwarsa 5 menit); sesi aktif + cabut sesi; riwayat login
  (waktu, aplikasi, peristiwa, sukses/gagal termasuk percobaan gagal, IP,
  user agent, filter aplikasi, unduh CSV).
- Developer: tampilan registri client (client_id, redirect URI, scope).

**Platform**: Node ≥ 22.5, Express 4, SQLite bawaan `node:sqlite` (tanpa
dependensi native), frontend vanilla. Kata sandi/PIN di-hash scrypt; cookie
sesi `HttpOnly` + `SameSite=Lax`; rate limiting; header keamanan; query
terparameterisasi; tanpa data pribadi — semua data seed fiktif.

## Menjalankan

```bash
npm install
npm start          # http://localhost:3000  (demo: chainly@chainly.id / chainly-demo)
npm test           # 18 tes node:test, database in-memory
```

Variabel lingkungan lihat `.env.example` (`PORT`, `DB_PATH`, `JWT_SECRET`
**wajib di produksi**, `ISSUER`, `COOKIE_SECURE`, `WEBAUTHN_RP_ID`,
`WEBAUTHN_ORIGIN`). Diagram flow OAuth dan tabel API lengkap ada di bagian
Inggris di atas (nama endpoint sama).

## Catatan keamanan

- JWT HS256 memakai secret simetris (`JWT_SECRET`); server resource memanggil
  `/oauth/userinfo` atau berbagi secret di sisi server — jangan pernah kirim
  ke browser. Untuk federasi multi-pihak, migrasi ke RS256 + JWKS sungguhan.
- Client publik tanpa client secret — PKCE S256 wajib, redirect URI
  exact-match, kode/token disimpan ter-hash.
- **Batasan verifikasi passkey:** verifikasi registrasi/autentikasi memakai
  library terpelihara `@simplewebauthn/server` dan diuji unit untuk pembuatan
  options, challenge sekali pakai, penolakan attestation palsu/kredensial tak
  dikenal, serta CRUD kredensial. Belum diuji end-to-end dengan authenticator
  sungguhan (lingkungan headless tidak memilikinya) — uji di perangkat/browser
  nyata sebelum produksi. WebAuthn butuh konteks aman (HTTPS/localhost) dan
  RP ID harus sesuai domain.
- URL `picture` bersifat publik (standar foto profil OIDC); pembatasan
  mengatur apakah klaim *diterbitkan* ke aplikasi, bukan akses URL.

## Lisensi

MIT — lihat [LICENSE](LICENSE).

## Sinkronisasi ChainlySSO antar-project (demo zmsg.my.id)

Semua demo Chainly di zmsg.my.id memakai client bersama
[`public/chainlysso.js`](public/chainlysso.js) (juga live di
`https://zmsg.my.id/chainlyid/chainlysso.js`): login sekali di portal
ChainlySSO dikenali di semua project, perubahan nama/foto profil menyebar
live antar-tab, dan keluar dari satu aplikasi mengeluarkan dari semuanya.

Project baru cukup memasang satu baris:

```html
<script src="/chainlyid/chainlysso.js" data-app="slug-app" data-app-name="Nama App" defer></script>
```

API: `ChainlySSO.user()`, `ChainlySSO.login()` (redirect ke portal +
consent), `ChainlySSO.logout()` / `logoutAll()`,
`ChainlySSO.updateProfile({name, photo})`, `ChainlySSO.onChange(fn)`,
event DOM `chainlysso:change`, dan elemen `[data-sso-name]`,
`[data-sso-email]`, `[data-sso-photo]` terisi otomatis. Sesi bersama
`chainlysso.session.v1` (kedaluwarsa 7 hari) dicerminkan ke kunci lama
`chainlyid_session`; akses terakhir tiap app tercatat di
`chainlysso.access.v1` dan tampil di portal. Batasan: hosting statis satu
origin, jadi sinkron hanya di browser yang sama; akun demo lokal, verifikasi
email memakai Firebase Auth (passkey + email).
