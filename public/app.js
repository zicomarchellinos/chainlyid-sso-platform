'use strict';
/* ChainlySSO portal frontend — vanilla JS, ID|EN toggle. */
const $ = (id) => document.getElementById(id);
const esc = (s) => String(s ?? '').replace(/[&<>"']/g, (c) =>
  ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));

const I18N = {
  id: {
    tagline: 'SSO Portal', logout: 'Keluar',
    heroTitle: 'Satu akun untuk seluruh ekosistem Chainly.',
    heroSub: 'Masuk sekali, terhubung ke LacakAduan, Chainly SuperApp, KampusKu, dan aplikasi Chainly lainnya — dengan persetujuan scope, 2FA, dan passkey.',
    heroP1: 'Authorization code + PKCE S256 untuk 9 aplikasi terdaftar',
    heroP2: 'Kelola aplikasi terhubung, sesi, dan riwayat login',
    heroP3: '2FA TOTP, kode pemulihan, PIN, dan passkey WebAuthn',
    demoTitle: 'Akun demo', demoFill: 'Isi otomatis',
    login: 'Masuk', register: 'Daftar', email: 'Email', password: 'Kata sandi',
    totpCode: 'Kode 2FA (authenticator)', recoveryCode: 'atau kode pemulihan',
    passkeyLogin: 'Masuk dengan Passkey', fullName: 'Nama lengkap',
    createAccount: 'Buat akun ChainlySSO',
    tabOverview: 'Ringkasan', tabApps: 'Aplikasi', tabSecurity: 'Keamanan', tabDev: 'Developer',
    editProfile: 'Edit profil', save: 'Simpan', points: 'poin',
    photoTitle: 'Foto profil',
    photoSub: 'Unggah foto (PNG/JPEG/WebP/GIF, maks 2 MB) — dipotong persegi otomatis — atau pilih gaya avatar inisial. Lalu tentukan aplikasi mana yang boleh menampilkan foto Anda (klaim picture).',
    choosePhoto: 'Pilih foto', uploadPhoto: 'Unggah foto', removePhoto: 'Hapus foto',
    presetAvatar: 'Avatar preset', photoAppsTitle: 'Terapkan foto ke aplikasi',
    photoAppsSub: 'Hanya aplikasi terpilih yang menerima klaim picture di id_token/userinfo.',
    savePhotoApps: 'Simpan pilihan aplikasi', allAppsToggle: 'Semua aplikasi',
    photoActive: 'Foto terunggah aktif', photoPreset: 'Memakai avatar preset',
    photoSaved: 'Foto profil tersimpan.', photoRemoved: 'Foto dihapus, kembali ke avatar preset.',
    photoAppsSaved: 'Pilihan aplikasi untuk foto tersimpan.', avatarSaved: 'Gaya avatar tersimpan.',
    appsTitle: 'Aplikasi ekosistem Chainly',
    appsSub: 'Aplikasi yang terhubung dapat mengakses data sesuai scope yang Anda setujui. Cabut akses kapan saja.',
    connected: 'Terhubung', notConnected: 'Belum terhubung', connect: 'Hubungkan', revoke: 'Cabut akses',
    firstAccess: 'Pertama', lastAccess: 'Terakhir', scopes: 'Scope',
    securityTitle: 'Pusat keamanan akun', emailTitle: 'Alamat email', currentEmail: 'Email saat ini',
    newEmail: 'Email baru', confirmPassword: 'Konfirmasi kata sandi saat ini', changeEmail: 'Ubah email',
    passwordTitle: 'Kata sandi',
    passwordNote: 'Mengubah kata sandi akan mengeluarkan (revoke) semua sesi lain. Sesi ini tetap aktif.',
    currentPassword: 'Kata sandi saat ini', newPassword: 'Kata sandi baru',
    confirmNewPassword: 'Ulangi kata sandi baru', changePassword: 'Ubah kata sandi',
    pinLabel: 'PIN 6 digit', setPin: 'Atur PIN', pinSet: 'PIN sudah diatur.', pinNotSet: 'PIN belum diatur.',
    totpTitle: 'Verifikasi dua langkah (2FA TOTP)', enable2fa: 'Aktifkan 2FA',
    totpScan: 'Pindai QR dengan aplikasi authenticator, atau masukkan kunci manual:',
    manualKey: 'Kunci manual', verifyEnable: 'Verifikasi & aktifkan',
    backupRemaining: 'Kode pemulihan tersisa', regenBackup: 'Buat ulang kode pemulihan',
    disable2fa: 'Nonaktifkan 2FA', backupTitle: 'Kode pemulihan — simpan sekarang',
    backupNote: 'Kode ini hanya ditampilkan sekali. Setiap kode hanya bisa dipakai satu kali untuk masuk jika authenticator tidak tersedia.',
    copy: 'Salin', totpOn: '2FA aktif — login memerlukan kode authenticator atau kode pemulihan.',
    totpOff: '2FA belum aktif. Aktifkan untuk lapisan keamanan tambahan.',
    passkeySub: 'Masuk tanpa kata sandi memakai sidik jari, wajah, atau kunci keamanan perangkat Anda.',
    passkeyName: 'Nama passkey', addPasskey: 'Tambah passkey', rename: 'Ganti nama', del: 'Hapus',
    noPasskeys: 'Belum ada passkey.', passkeyUnsupported: 'Browser ini tidak mendukung WebAuthn/passkey.',
    passkeySupported: 'Browser ini mendukung passkey (WebAuthn).',
    sessionsTitle: 'Sesi aktif', currentSession: 'Sesi ini', revokeSession: 'Cabut',
    historyTitle: 'Riwayat login', filterApp: 'Filter aplikasi', allApps: 'Semua aplikasi',
    exportCsv: 'Unduh CSV', colTime: 'Waktu', colApp: 'Aplikasi', colEvent: 'Peristiwa', colStatus: 'Status',
    devTitle: 'Registri client OAuth',
    devSub: 'Client publik (tanpa client secret) dengan PKCE S256 wajib. Discovery: ',
    footerNote: 'Satu identitas untuk ekosistem Chainly',
    saved: 'Tersimpan.', profileSaved: 'Profil tersimpan.', emailSaved: 'Email berhasil diubah.',
    passwordSaved: 'Kata sandi diubah. Sesi lain telah dikeluarkan: ',
    passwordMismatch: 'Kata sandi baru dan ulangannya tidak sama.',
    strength: ['Sangat lemah', 'Lemah', 'Cukup', 'Kuat', 'Sangat kuat'],
    connectedApps: 'Aplikasi terhubung', activeSessions: 'Sesi aktif',
    securityScore: 'Keamanan', memberSince: 'Terdaftar sejak',
    revokedApp: 'Akses aplikasi dicabut.', revokedSession: 'Sesi dicabut.',
    totpEnabledMsg: '2FA aktif. Simpan kode pemulihan Anda sekarang.',
    totpDisabledMsg: '2FA dinonaktifkan.', pinSaved: 'PIN tersimpan.',
    passkeyAdded: 'Passkey ditambahkan.', passkeyDeleted: 'Passkey dihapus.',
    copied: 'Disalin.', genericError: 'Terjadi kesalahan. Coba lagi.',
    redirectUris: 'Redirect URI', clientId: 'client_id',
  },
  en: {
    tagline: 'SSO Portal', logout: 'Log out',
    heroTitle: 'One account for the whole Chainly ecosystem.',
    heroSub: 'Sign in once and connect to LacakAduan, Chainly SuperApp, KampusKu and the other Chainly apps — with scope consent, 2FA and passkeys.',
    heroP1: 'Authorization code + PKCE S256 for 9 registered apps',
    heroP2: 'Manage connected apps, sessions and login history',
    heroP3: 'TOTP 2FA, recovery codes, PIN and WebAuthn passkeys',
    demoTitle: 'Demo account', demoFill: 'Autofill',
    login: 'Sign in', register: 'Register', email: 'Email', password: 'Password',
    totpCode: '2FA code (authenticator)', recoveryCode: 'or a recovery code',
    passkeyLogin: 'Sign in with Passkey', fullName: 'Full name',
    createAccount: 'Create ChainlySSO account',
    tabOverview: 'Overview', tabApps: 'Apps', tabSecurity: 'Security', tabDev: 'Developers',
    editProfile: 'Edit profile', save: 'Save', points: 'points',
    photoTitle: 'Profile photo',
    photoSub: 'Upload a photo (PNG/JPEG/WebP/GIF, max 2 MB) — square-cropped automatically — or pick a preset initials avatar. Then choose which apps may show your photo (picture claim).',
    choosePhoto: 'Choose photo', uploadPhoto: 'Upload photo', removePhoto: 'Remove photo',
    presetAvatar: 'Preset avatar', photoAppsTitle: 'Apply photo to apps',
    photoAppsSub: 'Only selected apps receive the picture claim in id_token/userinfo.',
    savePhotoApps: 'Save app selection', allAppsToggle: 'All apps',
    photoActive: 'Uploaded photo is active', photoPreset: 'Using preset avatar',
    photoSaved: 'Profile photo saved.', photoRemoved: 'Photo removed, back to preset avatar.',
    photoAppsSaved: 'Photo app selection saved.', avatarSaved: 'Avatar style saved.',
    appsTitle: 'Chainly ecosystem apps',
    appsSub: 'Connected apps can access data according to the scopes you approved. Revoke access anytime.',
    connected: 'Connected', notConnected: 'Not connected', connect: 'Connect', revoke: 'Revoke access',
    firstAccess: 'First', lastAccess: 'Last', scopes: 'Scopes',
    securityTitle: 'Account security center', emailTitle: 'Email address', currentEmail: 'Current email',
    newEmail: 'New email', confirmPassword: 'Confirm current password', changeEmail: 'Change email',
    passwordTitle: 'Password',
    passwordNote: 'Changing your password revokes all other sessions. This session stays active.',
    currentPassword: 'Current password', newPassword: 'New password',
    confirmNewPassword: 'Repeat new password', changePassword: 'Change password',
    pinLabel: '6-digit PIN', setPin: 'Set PIN', pinSet: 'PIN is set.', pinNotSet: 'PIN is not set yet.',
    totpTitle: 'Two-step verification (TOTP 2FA)', enable2fa: 'Enable 2FA',
    totpScan: 'Scan the QR with your authenticator app, or enter the manual key:',
    manualKey: 'Manual key', verifyEnable: 'Verify & enable',
    backupRemaining: 'Recovery codes remaining', regenBackup: 'Regenerate recovery codes',
    disable2fa: 'Disable 2FA', backupTitle: 'Recovery codes — save them now',
    backupNote: 'These codes are shown only once. Each code works once if your authenticator is unavailable.',
    copy: 'Copy', totpOn: '2FA is on — sign-in requires an authenticator or recovery code.',
    totpOff: '2FA is off. Enable it for an extra layer of security.',
    passkeySub: 'Sign in without a password using your fingerprint, face, or device security key.',
    passkeyName: 'Passkey name', addPasskey: 'Add passkey', rename: 'Rename', del: 'Delete',
    noPasskeys: 'No passkeys yet.', passkeyUnsupported: 'This browser does not support WebAuthn/passkeys.',
    passkeySupported: 'This browser supports passkeys (WebAuthn).',
    sessionsTitle: 'Active sessions', currentSession: 'This session', revokeSession: 'Revoke',
    historyTitle: 'Login history', filterApp: 'Filter by app', allApps: 'All apps',
    exportCsv: 'Download CSV', colTime: 'Time', colApp: 'App', colEvent: 'Event', colStatus: 'Status',
    devTitle: 'OAuth client registry',
    devSub: 'Public clients (no client secret) with mandatory PKCE S256. Discovery: ',
    footerNote: 'One identity for the Chainly ecosystem',
    saved: 'Saved.', profileSaved: 'Profile saved.', emailSaved: 'Email changed successfully.',
    passwordSaved: 'Password changed. Other sessions revoked: ',
    passwordMismatch: 'New password and confirmation do not match.',
    strength: ['Very weak', 'Weak', 'Fair', 'Strong', 'Very strong'],
    connectedApps: 'Connected apps', activeSessions: 'Active sessions',
    securityScore: 'Security', memberSince: 'Member since',
    revokedApp: 'App access revoked.', revokedSession: 'Session revoked.',
    totpEnabledMsg: '2FA enabled. Save your recovery codes now.',
    totpDisabledMsg: '2FA disabled.', pinSaved: 'PIN saved.',
    passkeyAdded: 'Passkey added.', passkeyDeleted: 'Passkey deleted.',
    copied: 'Copied.', genericError: 'Something went wrong. Try again.',
    redirectUris: 'Redirect URIs', clientId: 'client_id',
  },
};
let lang = localStorage.getItem('chainlyid-lang') || 'id';
const t = (k) => (I18N[lang] && I18N[lang][k]) || I18N.id[k] || k;
let me = null;
let appsCache = [];
let pendingPhotoDataUrl = null;

async function api(path, opts = {}) {
  const res = await fetch(path, {
    headers: { 'Content-Type': 'application/json', ...(opts.headers || {}) },
    credentials: 'same-origin',
    ...opts,
    body: opts.body ? JSON.stringify(opts.body) : undefined,
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) { const e = new Error(data.message || t('genericError')); e.data = data; e.status = res.status; throw e; }
  return data;
}
function toast(msg, isError) {
  const el = $('toast');
  el.textContent = msg; el.hidden = false; el.classList.toggle('error', Boolean(isError));
  clearTimeout(toast._timer);
  toast._timer = setTimeout(() => { el.hidden = true; }, 5000);
  el.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
}
const fmtDate = (iso) => iso ? new Date(iso).toLocaleString(lang === 'id' ? 'id-ID' : 'en-GB',
  { dateStyle: 'medium', timeStyle: 'short' }) : '—';
const initials = (name) => (name || 'C').split(/\s+/).slice(0, 2).map((w) => w[0]?.toUpperCase() || '').join('') || 'C';

function applyLang() {
  document.documentElement.lang = lang;
  document.querySelectorAll('[data-i18n]').forEach((el) => { el.textContent = t(el.dataset.i18n); });
  $('langId').classList.toggle('active', lang === 'id');
  $('langEn').classList.toggle('active', lang === 'en');
  if (me) renderAll(false);
}
$('langId').addEventListener('click', () => { lang = 'id'; localStorage.setItem('chainlyid-lang', lang); applyLang(); });
$('langEn').addEventListener('click', () => { lang = 'en'; localStorage.setItem('chainlyid-lang', lang); applyLang(); });

/* ---------- auth view ---------- */
$('tabLogin').addEventListener('click', () => {
  $('tabLogin').classList.add('active'); $('tabRegister').classList.remove('active');
  $('loginForm').hidden = false; $('registerForm').hidden = true;
});
$('tabRegister').addEventListener('click', () => {
  $('tabRegister').classList.add('active'); $('tabLogin').classList.remove('active');
  $('registerForm').hidden = false; $('loginForm').hidden = true;
});
$('demoFill').addEventListener('click', () => {
  $('tabLogin').click();
  $('loginEmail').value = 'chainly@chainly.id';
  $('loginPassword').value = 'chainly-demo';
});
function afterAuth() {
  const returnTo = new URLSearchParams(location.search).get('return_to');
  if (returnTo && returnTo.startsWith('/oauth/authorize')) { location.href = returnTo; return; }
  showDashboard();
}
$('loginForm').addEventListener('submit', async (e) => {
  e.preventDefault();
  $('loginError').hidden = true;
  try {
    const data = await api('/api/auth/login', { method: 'POST', body: {
      email: $('loginEmail').value, password: $('loginPassword').value,
      totp: $('loginTotp').value.trim() || undefined,
      recoveryCode: $('loginRecovery').value.trim() || undefined,
    } });
    me = data.user; afterAuth();
  } catch (err) {
    if (err.data?.error === 'totp_required') $('totpStep').hidden = false;
    $('loginError').textContent = err.message; $('loginError').hidden = false;
  }
});
$('registerForm').addEventListener('submit', async (e) => {
  e.preventDefault();
  $('registerError').hidden = true;
  try {
    const data = await api('/api/auth/register', { method: 'POST', body: {
      name: $('regName').value, email: $('regEmail').value, password: $('regPassword').value,
    } });
    me = data.user; afterAuth();
  } catch (err) { $('registerError').textContent = err.message; $('registerError').hidden = false; }
});
$('logoutBtn').addEventListener('click', async () => {
  await api('/api/auth/logout', { method: 'POST' }).catch(() => {});
  me = null; location.href = '/';
});

/* ---------- passkey browser helpers (base64url <-> ArrayBuffer) ---------- */
const b64urlToBuf = (s) => {
  const pad = '='.repeat((4 - (s.length % 4)) % 4);
  const bin = atob((s + pad).replace(/-/g, '+').replace(/_/g, '/'));
  return Uint8Array.from(bin, (c) => c.charCodeAt(0)).buffer;
};
const bufToB64url = (buf) => btoa(String.fromCharCode(...new Uint8Array(buf)))
  .replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
function prepareCreateOptions(options) {
  return { ...options,
    challenge: b64urlToBuf(options.challenge),
    user: { ...options.user, id: b64urlToBuf(options.user.id) },
    excludeCredentials: (options.excludeCredentials || []).map((c) => ({ ...c, id: b64urlToBuf(c.id) })),
  };
}
function prepareGetOptions(options) {
  return { ...options,
    challenge: b64urlToBuf(options.challenge),
    allowCredentials: (options.allowCredentials || []).map((c) => ({ ...c, id: b64urlToBuf(c.id) })),
  };
}
function credentialToJSON(cred) {
  const r = cred.response;
  const out = { id: cred.id, rawId: bufToB64url(cred.rawId), type: cred.type,
    clientExtensionResults: cred.getClientExtensionResults ? cred.getClientExtensionResults() : {},
    response: { clientDataJSON: bufToB64url(r.clientDataJSON) } };
  if (r.attestationObject) out.response.attestationObject = bufToB64url(r.attestationObject);
  if (r.getTransports) out.response.transports = r.getTransports();
  if (r.authenticatorData) out.response.authenticatorData = bufToB64url(r.authenticatorData);
  if (r.signature) out.response.signature = bufToB64url(r.signature);
  if (r.userHandle) out.response.userHandle = bufToB64url(r.userHandle);
  return out;
}
$('passkeyLoginBtn').addEventListener('click', async () => {
  $('loginError').hidden = true;
  try {
    if (!window.PublicKeyCredential) throw new Error(t('passkeyUnsupported'));
    const { options, challengeId } = await api('/api/passkeys/auth/options', {
      method: 'POST', body: { email: $('loginEmail').value || undefined } });
    const cred = await navigator.credentials.get({ publicKey: prepareGetOptions(options) });
    const data = await api('/api/passkeys/auth/verify', { method: 'POST',
      body: { challengeId, response: credentialToJSON(cred) } });
    me = data.user; afterAuth();
  } catch (err) { $('loginError').textContent = err.message; $('loginError').hidden = false; }
});

/* ---------- dashboard ---------- */
document.querySelectorAll('.dash-tab').forEach((btn) => btn.addEventListener('click', () => {
  document.querySelectorAll('.dash-tab').forEach((b) => b.classList.toggle('active', b === btn));
  ['overview', 'apps', 'security', 'developers'].forEach((name) => {
    $(`panel-${name}`).hidden = name !== btn.dataset.tab;
  });
}));
async function showDashboard() {
  const data = await api('/api/me');
  me = data.user;
  $('viewAuth').hidden = true; $('viewDash').hidden = false;
  $('logoutBtn').hidden = false;
  $('headerUser').hidden = false; $('headerUser').textContent = me.email;
  $('discoveryUrl').textContent = `${location.origin}/.well-known/openid-configuration`;
  await renderAll(true);
}
async function renderAll(fetchData) {
  if (!me) return;
  if (fetchData) {
    const [apps, sessions, clients] = await Promise.all([
      api('/api/apps'), api('/api/sessions'), api('/api/clients')]);
    appsCache = apps.apps;
    renderApps(); renderSessions(sessions.sessions); renderClients(clients.clients);
    await renderHistory(); await renderPasskeys();
  }
  renderProfile(); renderPhoto(); renderSecurityState();
}
function renderProfile() {
  $('profileName').textContent = me.name;
  $('profileEmail').textContent = me.email;
  $('editName').value = me.name;
  $('currentEmail').textContent = me.email;
  const avatar = $('profileAvatar');
  if (me.hasPhoto && me.photoUrl) avatar.innerHTML = `<img src="${esc(me.photoUrl)}?v=${Date.now()}" alt="">`;
  else { avatar.textContent = initials(me.name); avatar.className = `profile-avatar avatar-${me.avatarStyle || 'navy'}`; }
  $('pointsBadge').textContent = `${me.points.toLocaleString()} ${t('points')}`;
  $('totpBadge').textContent = me.totpEnabled ? '2FA ✓' : '2FA —';
  $('passkeyBadge').textContent = `Passkey: ${me.passkeyCount ?? 0}`;
  const connected = appsCache.filter((a) => a.authorized).length;
  $('statGrid').innerHTML = [
    [connected, t('connectedApps')],
    [me.points.toLocaleString(), t('points')],
    [(me.totpEnabled ? '2FA ✓' : '2FA —') + ` · PIN ${me.pinSet ? '✓' : '—'}`, t('securityScore')],
    [fmtDate(me.createdAt), t('memberSince')],
  ].map(([v, label]) => `<div class="stat"><strong>${esc(v)}</strong><span class="muted">${esc(label)}</span></div>`).join('');
}
$('profileForm').addEventListener('submit', async (e) => {
  e.preventDefault();
  try {
    const data = await api('/api/me', { method: 'PATCH', body: { name: $('editName').value } });
    me = { ...me, ...data.user }; renderProfile(); renderPhoto(); toast(t('profileSaved'));
  } catch (err) { toast(err.message, true); }
});

/* ---------- profile photo + per-app application ---------- */
const PRESETS = ['navy', 'gold', 'teal', 'coral', 'violet', 'forest'];
function renderPhoto() {
  const preview = $('photoPreview');
  if (pendingPhotoDataUrl) {
    preview.innerHTML = `<img src="${pendingPhotoDataUrl}" alt="">`;
  } else if (me.hasPhoto && me.photoUrl) {
    preview.innerHTML = `<img src="${esc(me.photoUrl)}?v=${Date.now()}" alt="">`;
  } else {
    preview.textContent = initials(me.name);
    preview.className = `photo-preview avatar-${me.avatarStyle || 'navy'}`;
  }
  if (me.hasPhoto || pendingPhotoDataUrl) preview.className = 'photo-preview';
  $('photoStatus').textContent = me.hasPhoto ? t('photoActive') : t('photoPreset');
  $('presetRow').innerHTML = PRESETS.map((style) =>
    `<button type="button" class="preset avatar-${style} ${me.avatarStyle === style && !me.hasPhoto ? 'selected' : ''}"
      data-style="${style}" title="${style}">${esc(initials(me.name))}</button>`).join('');
  $('presetRow').querySelectorAll('.preset').forEach((btn) => btn.addEventListener('click', async () => {
    try {
      const data = await api('/api/me/avatar', { method: 'PUT', body: { style: btn.dataset.style } });
      me = { ...me, ...data.user }; renderProfile(); renderPhoto(); toast(t('avatarSaved'));
    } catch (err) { toast(err.message, true); }
  }));
  const applied = new Set(me.appliedApps || []);
  const allChecked = appsCache.length > 0 && appsCache.every((a) => applied.has(a.clientId));
  $('photoAppsGrid').innerHTML =
    `<label class="check-item all"><input type="checkbox" id="photoAllApps" ${allChecked ? 'checked' : ''}>
       ${esc(t('allAppsToggle'))}</label>` +
    appsCache.map((a) =>
      `<label class="check-item"><input type="checkbox" class="photo-app-check" value="${esc(a.clientId)}"
        ${applied.has(a.clientId) ? 'checked' : ''}> ${esc(a.name)}</label>`).join('');
  const allBox = $('photoAllApps');
  if (allBox) allBox.addEventListener('change', () => {
    document.querySelectorAll('.photo-app-check').forEach((c) => { c.checked = allBox.checked; });
  });
  document.querySelectorAll('.photo-app-check').forEach((c) => c.addEventListener('change', () => {
    const checks = [...document.querySelectorAll('.photo-app-check')];
    if (allBox) allBox.checked = checks.every((x) => x.checked);
  }));
}
$('photoFile').addEventListener('change', () => {
  const file = $('photoFile').files[0];
  if (!file) return;
  if (!['image/png', 'image/jpeg', 'image/webp', 'image/gif'].includes(file.type)) {
    toast('PNG/JPEG/WebP/GIF', true); return;
  }
  if (file.size > 2 * 1024 * 1024) { toast('Max 2 MB', true); return; }
  const img = new Image();
  img.onload = () => {
    /* Client-side square crop + resize to 512x512 before upload. */
    const size = Math.min(img.naturalWidth, img.naturalHeight);
    const canvas = document.createElement('canvas');
    canvas.width = 512; canvas.height = 512;
    canvas.getContext('2d').drawImage(img,
      (img.naturalWidth - size) / 2, (img.naturalHeight - size) / 2, size, size, 0, 0, 512, 512);
    pendingPhotoDataUrl = canvas.toDataURL('image/jpeg', 0.9);
    $('photoUploadBtn').disabled = false;
    renderPhoto();
    URL.revokeObjectURL(img.src);
  };
  img.src = URL.createObjectURL(file);
});
$('photoForm').addEventListener('submit', async (e) => {
  e.preventDefault();
  if (!pendingPhotoDataUrl) return;
  try {
    const data = await api('/api/me/photo', { method: 'POST', body: { dataUrl: pendingPhotoDataUrl } });
    me = { ...me, ...data.user }; pendingPhotoDataUrl = null; $('photoUploadBtn').disabled = true;
    renderProfile(); renderPhoto(); toast(t('photoSaved'));
  } catch (err) { toast(err.message, true); }
});
$('photoRemoveBtn').addEventListener('click', async () => {
  try {
    const data = await api('/api/me/photo', { method: 'DELETE' });
    me = { ...me, ...data.user }; pendingPhotoDataUrl = null;
    renderProfile(); renderPhoto(); toast(t('photoRemoved'));
  } catch (err) { toast(err.message, true); }
});
$('photoAppsSave').addEventListener('click', async () => {
  const allApps = $('photoAllApps')?.checked;
  const appliedApps = [...document.querySelectorAll('.photo-app-check:checked')].map((c) => c.value);
  try {
    const data = await api('/api/me/photo-apps', { method: 'PUT',
      body: allApps ? { allApps: true } : { appliedApps } });
    me = { ...me, ...data.user }; renderPhoto(); toast(t('photoAppsSaved'));
  } catch (err) { toast(err.message, true); }
});

/* ---------- apps ---------- */
async function connectApp(clientId) {
  /* Browser-side PKCE S256, then redirect to the consent screen. The
   * registered localhost redirect URI lands on the local demo callback;
   * in production it is the real app on zmsg.my.id. */
  const verifier = bufToB64url(crypto.getRandomValues(new Uint8Array(32)).buffer);
  const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(verifier));
  const challenge = bufToB64url(digest);
  sessionStorage.setItem(`pkce:${clientId}`, verifier);
  const params = new URLSearchParams({
    response_type: 'code', client_id: clientId,
    redirect_uri: `http://localhost:3000/${clientId}/`,
    scope: 'openid profile email points', state: bufToB64url(crypto.getRandomValues(new Uint8Array(12)).buffer),
    code_challenge: challenge, code_challenge_method: 'S256',
  });
  location.href = `/oauth/authorize?${params}`;
}
function renderApps() {
  $('appsGrid').innerHTML = appsCache.map((a) => `
    <article class="app-card">
      <div class="app-head"><span class="app-avatar">${esc(a.initials)}</span>
        <div><h3>${esc(a.name)}</h3><p>${esc(a.description)}</p></div></div>
      <p class="${a.authorized ? 'status-on' : 'status-off'}">
        ${a.authorized ? '● ' + t('connected') : '○ ' + t('notConnected')}</p>
      ${a.authorized ? `<div class="scope-chips">${a.scopes.map((s) => `<span class="chip">${esc(s)}</span>`).join('')}</div>
      <p class="muted small">${t('firstAccess')}: ${fmtDate(a.firstAccessAt)}<br>${t('lastAccess')}: ${fmtDate(a.lastAccessAt)}</p>` : ''}
      <div class="app-actions">
        <button class="btn btn-gold btn-sm" data-connect="${esc(a.clientId)}">${t('connect')}</button>
        ${a.authorized ? `<button class="btn btn-danger btn-sm" data-revoke-app="${esc(a.clientId)}">${t('revoke')}</button>` : ''}
      </div>
    </article>`).join('');
  $('appsGrid').querySelectorAll('[data-connect]').forEach((b) =>
    b.addEventListener('click', () => connectApp(b.dataset.connect)));
  $('appsGrid').querySelectorAll('[data-revoke-app]').forEach((b) =>
    b.addEventListener('click', async () => {
      try {
        await api(`/api/apps/${b.dataset.revokeApp}`, { method: 'DELETE' });
        const data = await api('/api/apps'); appsCache = data.apps;
        renderApps(); renderProfile(); renderPhoto(); toast(t('revokedApp'));
      } catch (err) { toast(err.message, true); }
    }));
}

/* ---------- security center ---------- */
function renderSecurityState() {
  $('pinStatus').textContent = me.pinSet ? t('pinSet') : t('pinNotSet');
  $('totpStatus').textContent = me.totpEnabled ? t('totpOn') : t('totpOff');
  $('totpOff').hidden = me.totpEnabled;
  $('totpOn').hidden = !me.totpEnabled;
  $('backupRemaining').textContent = me.backupCodesRemaining ?? 0;
  $('passkeySupport').textContent = window.PublicKeyCredential ? t('passkeySupported') : t('passkeyUnsupported');
}
$('emailForm').addEventListener('submit', async (e) => {
  e.preventDefault();
  try {
    const data = await api('/api/me/email', { method: 'PATCH', body: {
      email: $('newEmail').value, currentPassword: $('emailPassword').value } });
    me = { ...me, ...data.user }; $('headerUser').textContent = me.email;
    renderProfile(); e.target.reset(); toast(t('emailSaved'));
  } catch (err) { toast(err.message, true); }
});
function passwordStrength(pw) {
  let score = 0;
  if (pw.length >= 8) score++;
  if (pw.length >= 12) score++;
  if (/[a-z]/.test(pw) && /[A-Z]/.test(pw)) score++;
  if (/\d/.test(pw)) score++;
  if (/[^A-Za-z0-9]/.test(pw)) score++;
  return Math.min(score, 4);
}
$('newPassword').addEventListener('input', () => {
  const score = passwordStrength($('newPassword').value);
  const colors = ['#b3261e', '#e8710a', '#C9A227', '#137333', '#0B1F4A'];
  $('strengthBar').style.width = `${(score + 1) * 20}%`;
  $('strengthBar').style.background = colors[score];
  $('strengthLabel').textContent = $('newPassword').value ? t('strength')[score] : '';
});
$('passwordForm').addEventListener('submit', async (e) => {
  e.preventDefault();
  $('passwordError').hidden = true;
  if ($('newPassword').value !== $('confirmPassword').value) {
    $('passwordError').textContent = t('passwordMismatch'); $('passwordError').hidden = false; return;
  }
  try {
    const data = await api('/api/me/password', { method: 'POST', body: {
      currentPassword: $('curPassword').value, newPassword: $('newPassword').value,
      confirmPassword: $('confirmPassword').value } });
    e.target.reset(); $('strengthBar').style.width = '0'; $('strengthLabel').textContent = '';
    toast(t('passwordSaved') + data.otherSessionsRevoked);
    const sessions = await api('/api/sessions'); renderSessions(sessions.sessions);
  } catch (err) { $('passwordError').textContent = err.message; $('passwordError').hidden = false; }
});
$('pinForm').addEventListener('submit', async (e) => {
  e.preventDefault();
  try {
    await api('/api/me/pin', { method: 'POST', body: { pin: $('pinInput').value } });
    me.pinSet = true; renderSecurityState(); renderProfile(); e.target.reset(); toast(t('pinSaved'));
  } catch (err) { toast(err.message, true); }
});
function showBackupCodes(codes) {
  $('backupCodesBox').hidden = false;
  $('backupCodes').innerHTML = codes.map((c) => `<code>${esc(c)}</code>`).join('');
  $('copyBackupBtn').onclick = () => navigator.clipboard?.writeText(codes.join('\n')).then(() => toast(t('copied')));
}
$('totpSetupBtn').addEventListener('click', async () => {
  try {
    const data = await api('/api/me/totp/setup', { method: 'POST', body: {} });
    $('totpSetupBox').hidden = false;
    $('totpSecret').textContent = data.secret;
    $('totpUri').textContent = data.otpauthUri;
    if (data.qrDataUrl) $('totpQr').src = data.qrDataUrl;
  } catch (err) { toast(err.message, true); }
});
$('totpVerifyForm').addEventListener('submit', async (e) => {
  e.preventDefault();
  try {
    const data = await api('/api/me/totp/verify', { method: 'POST', body: { code: $('totpVerifyCode').value } });
    me.totpEnabled = true; me.backupCodesRemaining = data.backupCodes.length;
    $('totpSetupBox').hidden = true;
    renderSecurityState(); renderProfile(); showBackupCodes(data.backupCodes); toast(t('totpEnabledMsg'));
  } catch (err) { toast(err.message, true); }
});
$('backupRegenForm').addEventListener('submit', async (e) => {
  e.preventDefault();
  try {
    const data = await api('/api/me/totp/backup-codes', { method: 'POST', body: {
      password: $('backupPassword').value, code: $('backupTotp').value } });
    me.backupCodesRemaining = data.backupCodes.length;
    renderSecurityState(); showBackupCodes(data.backupCodes); e.target.reset(); toast(t('saved'));
  } catch (err) { toast(err.message, true); }
});
$('totpDisableForm').addEventListener('submit', async (e) => {
  e.preventDefault();
  try {
    await api('/api/me/totp/disable', { method: 'POST', body: {
      password: $('disablePassword').value, code: $('disableTotp').value } });
    me.totpEnabled = false; me.backupCodesRemaining = 0;
    $('backupCodesBox').hidden = true;
    renderSecurityState(); renderProfile(); e.target.reset(); toast(t('totpDisabledMsg'));
  } catch (err) { toast(err.message, true); }
});

/* passkeys list/add/rename/delete */
async function renderPasskeys() {
  const data = await api('/api/passkeys');
  me.passkeyCount = data.passkeys.length;
  $('passkeyList').innerHTML = data.passkeys.length ? data.passkeys.map((p) => `
    <div class="list-row"><div><strong>🔑 ${esc(p.name)}</strong>
      <div class="muted small">${fmtDate(p.createdAt)}${p.deviceType ? ` · ${esc(p.deviceType)}` : ''}
      ${p.lastUsedAt ? ` · ${t('lastAccess')}: ${fmtDate(p.lastUsedAt)}` : ''}</div></div>
      <div class="app-actions">
        <button class="btn btn-ghost btn-sm" data-rename-passkey="${esc(p.id)}">${t('rename')}</button>
        <button class="btn btn-danger btn-sm" data-delete-passkey="${esc(p.id)}">${t('del')}</button>
      </div></div>`).join('')
    : `<p class="muted">${t('noPasskeys')}</p>`;
  $('passkeyList').querySelectorAll('[data-delete-passkey]').forEach((b) =>
    b.addEventListener('click', async () => {
      try { await api(`/api/passkeys/${encodeURIComponent(b.dataset.deletePasskey)}`, { method: 'DELETE' });
        await renderPasskeys(); renderProfile(); toast(t('passkeyDeleted')); }
      catch (err) { toast(err.message, true); }
    }));
  $('passkeyList').querySelectorAll('[data-rename-passkey]').forEach((b) =>
    b.addEventListener('click', async () => {
      const name = prompt(t('passkeyName'));
      if (!name) return;
      try { await api(`/api/passkeys/${encodeURIComponent(b.dataset.renamePasskey)}`,
          { method: 'PATCH', body: { name } });
        await renderPasskeys(); toast(t('saved')); }
      catch (err) { toast(err.message, true); }
    }));
}
$('passkeyAddForm').addEventListener('submit', async (e) => {
  e.preventDefault();
  try {
    if (!window.PublicKeyCredential) throw new Error(t('passkeyUnsupported'));
    const { options, challengeId } = await api('/api/passkeys/register/options', { method: 'POST', body: {} });
    const cred = await navigator.credentials.create({ publicKey: prepareCreateOptions(options) });
    await api('/api/passkeys/register/verify', { method: 'POST', body: {
      challengeId, name: $('passkeyName').value || 'Passkey', response: credentialToJSON(cred) } });
    e.target.reset(); await renderPasskeys(); renderProfile(); toast(t('passkeyAdded'));
  } catch (err) { toast(err.message, true); }
});

/* sessions */
function renderSessions(sessions) {
  $('sessionsList').innerHTML = sessions.map((s) => `
    <div class="list-row"><div>
      <strong>${s.current ? '● ' + t('currentSession') : esc(s.ip || '—')}</strong>
      <div class="muted small">${esc(s.ip || '')} · ${fmtDate(s.lastSeenAt)}<br>${esc((s.userAgent || '').slice(0, 110))}</div>
    </div>
    ${s.current ? '' : `<button class="btn btn-danger btn-sm" data-revoke-session="${esc(s.id)}">${t('revokeSession')}</button>`}
    </div>`).join('');
  $('sessionsList').querySelectorAll('[data-revoke-session]').forEach((b) =>
    b.addEventListener('click', async () => {
      try { await api(`/api/sessions/${b.dataset.revokeSession}`, { method: 'DELETE' });
        const data = await api('/api/sessions'); renderSessions(data.sessions); toast(t('revokedSession')); }
      catch (err) { toast(err.message, true); }
    }));
}

/* login history */
async function renderHistory() {
  const filter = $('historyFilter');
  const current = filter.value;
  const appNames = ['portal', ...appsCache.map((a) => a.clientId)];
  filter.innerHTML = `<option value="">${esc(t('allApps'))}</option>` +
    appNames.map((a) => `<option value="${esc(a)}" ${a === current ? 'selected' : ''}>${esc(a)}</option>`).join('');
  const query = current ? `?app=${encodeURIComponent(current)}` : '';
  $('historyExport').href = `/api/activity/export.csv${query}`;
  const data = await api(`/api/activity${query}`);
  document.querySelector('#historyTable tbody').innerHTML = data.activity.map((r) => `
    <tr><td>${fmtDate(r.createdAt)}</td><td>${esc(r.app)}</td><td>${esc(r.event)}</td>
    <td><span class="pill pill-${esc(r.status)}">${esc(r.status)}</span></td>
    <td>${esc(r.ip || '—')}</td><td class="muted">${esc((r.userAgent || '').slice(0, 90))}</td></tr>`).join('');
}
$('historyFilter').addEventListener('change', () => renderHistory().catch((e) => toast(e.message, true)));

/* developers */
function renderClients(clients) {
  $('clientsList').innerHTML = clients.map((c) => `
    <article class="client-card">
      <h3>${esc(c.name)}</h3>
      <p>${t('clientId')}: <code>${esc(c.clientId)}</code></p>
      <p>${t('scopes')}: ${c.scopes.map((s) => `<span class="chip">${esc(s)}</span>`).join(' ')}</p>
      <p class="muted">${t('redirectUris')}:</p>
      <ul>${c.redirectUris.map((u) => `<li><code>${esc(u)}</code></li>`).join('')}</ul>
    </article>`).join('');
}

/* ---------- boot ---------- */
applyLang();
api('/api/me').then((data) => { me = data.user; return showDashboard(); })
  .catch(() => { $('viewAuth').hidden = false; });
