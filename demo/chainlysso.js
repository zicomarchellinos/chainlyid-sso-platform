/* ChainlySSO client v1 — satu akun untuk semua project Chainly di zmsg.my.id.
   Pasang: <script src="/chainlyid/chainlysso.js" data-app="slug-app" defer></script>
   API: window.ChainlySSO = {version, user(), login(), logout(), logoutAll(),
        onChange(fn), updateProfile({name,photo}), renderChip(el)}
   Sesi bersama: localStorage "chainlysso.session.v1" (dicerminkan ke kunci lama
   "chainlyid_session" agar demo lama tetap jalan). Profil: "chainlysso.profile.v1"
   dicerminkan ke "chainlyid_profile". Semua app satu origin, jadi login sekali
   dikenali di mana-mana; perubahan profil & logout menyebar via event "storage". */
(function () {
  "use strict";
  var VERSION = "1.2.0";
  var K_SESS = "chainlysso.session.v1", K_PROF = "chainlysso.profile.v1",
      K_ACCESS = "chainlysso.access.v1", K_LOGOUT = "chainlysso.logout.v1";
  var L_SESS = "chainlyid_session", L_PROF = "chainlyid_profile",
      L_ACC = "chainlyid_account", L_ACT = "chainlyid_activity";
  var TTL = 7 * 24 * 3600 * 1000;
  var K_EPOCH = "chainlysso.epoch.v1", K_SEC = "chainlyid_security";
  var script = document.currentScript;
  var APP = (script && script.getAttribute("data-app")) ||
            (location.pathname.split("/").filter(Boolean)[0] || "portal");
  var APP_NAME = (script && script.getAttribute("data-app-name")) || APP;
  var listeners = [];

  function read(k) { try { return JSON.parse(localStorage.getItem(k) || "null"); } catch (e) { return null; } }
  function write(k, v) { try { v == null ? localStorage.removeItem(k) : localStorage.setItem(k, JSON.stringify(v)); } catch (e) {} }

  function legacySession() { var s = read(L_SESS); return s && s.email ? s : null; }
  function account() { var a = read(L_ACC); return a && a.email ? a : null; }
  function profile() { return read(K_PROF) || read(L_PROF) || {}; }

  function djb2(str){var h=5381;for(var i=0;i<str.length;i++)h=((h<<5)+h+str.charCodeAt(i))>>>0;return "djb2-"+h.toString(16)}
  function security(){ return read(K_SEC) || {}; }
  function sessionValid(s) {
    if (!s || !s.email) return false;
    var now = Date.now();
    if (s.expiresAt && now > s.expiresAt) return false;
    var epoch = read(K_EPOCH);
    if (epoch && s.epoch && s.epoch !== epoch) return false; // logout-all merotasi epoch
    var sec = security();
    if (s.sid && Array.isArray(sec.revokedSids) && sec.revokedSids.indexOf(s.sid) >= 0) return false;
    if (s.integrity && s.sid && s.expiresAt &&
        s.integrity !== djb2([s.email, s.sid, s.expiresAt, s.epoch].join("|"))) return false;
    var timeoutMin = sec.settings && sec.settings.timeoutMin;
    if (timeoutMin && timeoutMin < 10080 && s.lastActivity &&
        now - s.lastActivity > timeoutMin * 60000) return false; // idle timeout
    return true;
  }
  function currentUser() {
    var s = read(K_SESS);
    if (s && s.email && !sessionValid(s)) { expire(); return null; }
    if (!s || !s.email) { // adopsi sesi lama dari portal/demo lama
      var l = legacySession();
      if (l) { s = adopt(l); }
    }
    if (!s || !s.email) return null;
    var p = profile(), a = account();
    return {
      id: s.id || s.email, email: s.email,
      name: p.name || (a && a.email === s.email && a.name) || s.name || s.email,
      photo: p.photoDataUrl || p.photo || s.photo || null,
      provider: s.provider || s.via || "ChainlySSO",
      issuedAt: s.issuedAt || s.loginAt || null,
      expiresAt: s.expiresAt || null
    };
  }
  function adopt(l) {
    var now = Date.now();
    var sec = security();
    var timeoutMs = ((sec.settings && sec.settings.timeoutMin) || 10080) * 60000;
    var s = { id: l.email, sid: l.sid || null, epoch: l.epoch || read(K_EPOCH) || null,
      email: l.email, name: l.name || l.email, photo: l.photo || null,
      provider: l.via || "ChainlySSO", issuedAt: l.loginAt || new Date(now).toISOString(),
      expiresAt: l.expiresAt || now + Math.min(TTL, timeoutMs), lastActivity: now };
    if (s.sid && s.expiresAt)
      s.integrity = djb2([s.email, s.sid, s.expiresAt, s.epoch].join("|"));
    if (!sessionValid(s)) { expire(); return null; }
    write(K_SESS, s); return s;
  }
  function mirror(s) { // tulis balik ke kunci lama supaya demo lama sinkron
    if (!s) { write(L_SESS, null); return; }
    write(L_SESS, { email: s.email, name: s.name, loginAt: s.issuedAt, via: "ChainlySSO",
      sid: s.sid || null, epoch: s.epoch || null, expiresAt: s.expiresAt || null });
  }
  function expire() {
    write(K_SESS, null); write(L_SESS, null);
    toast("Sesi ChainlySSO kamu sudah kedaluwarsa. Silakan masuk lagi.");
    emit();
  }
  function login() {
    var back = location.pathname + location.search + location.hash;
    location.href = "/chainlyid/?authorize=" + encodeURIComponent(APP) +
      "&redirect=" + encodeURIComponent(back) + "&scope=openid%20profile%20email";
  }
  function logout() {
    var s = read(K_SESS);
    if (s && s.sid) { var sec = security();
      sec.revokedSids = (Array.isArray(sec.revokedSids) ? sec.revokedSids : []).concat([s.sid]).slice(-100);
      sec.sessions = (Array.isArray(sec.sessions) ? sec.sessions : []).filter(function (x) { return x.sid !== s.sid; });
      write(K_SEC, sec); }
    write(K_EPOCH, "ep_" + Date.now().toString(36) + Math.random().toString(36).slice(2, 10));
    write(K_SESS, null); write(L_SESS, null);
    write(K_LOGOUT, { at: Date.now(), from: APP }); // tab/app lain ikut keluar
    emit(); renderChip();
  }
  function updateProfile(patch) {
    var p = profile();
    if (patch.name) p.name = patch.name;
    if (patch.photo !== undefined) p.photoDataUrl = patch.photo;
    p.updatedAt = new Date().toISOString();
    write(K_PROF, p); write(L_PROF, p);
    var a = account(), u = currentUser();
    if (a && u && a.email === u.email && patch.name) { a.name = patch.name; write(L_ACC, a); }
    emit(); renderChip();
    return currentUser();
  }
  function reportAccess() {
    var u = currentUser(); if (!u) return;
    var log = read(K_ACCESS) || {}; if (typeof log !== "object" || Array.isArray(log)) log = {};
    log[APP] = { app: APP_NAME, path: location.pathname, email: u.email, lastAccess: new Date().toISOString() };
    write(K_ACCESS, log);
    var act = read(L_ACT) || []; if (!Array.isArray(act)) act = [];
    var now = Date.now();
    var dup = act.some(function (e) { return e && e.app === APP_NAME && e.email === u.email &&
      e.type === "visit" && now - Date.parse(e.at) < 60000 && now - Date.parse(e.at) >= 0; });
    if (!dup) { act.push({ app: APP_NAME, path: location.pathname, at: new Date(now).toISOString(), email: u.email, type: "visit" });
      write(L_ACT, act.slice(-100)); }
  }
  function emit() { var u = currentUser(); listeners.forEach(function (f) { try { f(u); } catch (e) {} });
    try { document.dispatchEvent(new CustomEvent("chainlysso:change", { detail: u })); } catch (e) {}
    syncDom(u); }
  function syncDom(u) {
    document.documentElement.setAttribute("data-chainlysso", u ? "in" : "out");
    document.querySelectorAll("[data-sso-name]").forEach(function (el) { el.textContent = u ? u.name : ""; });
    document.querySelectorAll("[data-sso-email]").forEach(function (el) { el.textContent = u ? u.email : ""; });
    document.querySelectorAll("[data-sso-photo]").forEach(function (el) {
      if (u && u.photo) { el.src = u.photo; el.style.display = ""; } else el.style.display = "none"; });
  }
  function toast(msg) {
    var t = document.createElement("div");
    t.textContent = msg;
    t.style.cssText = "position:fixed;left:50%;bottom:24px;transform:translateX(-50%);background:#0B4FD6;color:#fff;" +
      "border:1px solid #0B6BFF;border-radius:999px;padding:12px 20px;font:700 14px system-ui;z-index:10002;max-width:92vw;text-align:center";
    document.body.appendChild(t); setTimeout(function () { t.remove(); }, 4200);
  }
  function esc(s) { return String(s == null ? "" : s).replace(/[&<>"']/g, function (c) {
    return { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]; }); }
  var chipEl = null;
  function renderChip(host) {
    if (host) chipEl = host;
    if (!chipEl) {
      chipEl = document.getElementById("chainlysso-chip");
      if (!chipEl) {
        chipEl = document.createElement("span"); chipEl.id = "chainlysso-chip";
        var h = document.querySelector("header .nav-in") || document.querySelector("header .wrap") ||
                document.querySelector("header") || document.body;
        h.appendChild(chipEl);
      }
    }
    // sembunyikan chip lama agar tidak dobel
    var old = document.getElementById("cidWrap"); if (old) old.style.display = "none";
    var u = currentUser();
    var btn = "display:inline-flex;align-items:center;gap:8px;background:#0B4FD6;color:#fff;border:1px solid #0B6BFF;" +
      "border-radius:999px;padding:6px 14px 6px 6px;font:700 13px system-ui;cursor:pointer;min-height:36px;max-width:min(72vw,320px)";
    if (!u) {
      chipEl.innerHTML = '<button type="button" id="csso-login" style="' + btn + 'padding:6px 16px">' +
        '<span style="width:8px;height:8px;border-radius:50%;background:#0B6BFF;display:inline-block"></span>' +
        "Masuk dengan ChainlySSO</button>";
      chipEl.querySelector("#csso-login").onclick = login;
      return;
    }
    var ava = u.photo
      ? '<img src="' + esc(u.photo) + '" alt="" style="width:26px;height:26px;border-radius:50%;object-fit:cover">'
      : '<span style="width:26px;height:26px;border-radius:50%;background:#0B6BFF;color:#fff;display:inline-flex;' +
        'align-items:center;justify-content:center;font-weight:800">' + esc((u.name || "C").trim().charAt(0).toUpperCase()) + "</span>";
    chipEl.innerHTML =
      '<span style="position:relative;display:inline-block"><button type="button" id="csso-chip" aria-haspopup="true" style="' + btn + '">' +
      ava + '<span data-sso-name style="overflow:hidden;text-overflow:ellipsis;white-space:nowrap;min-width:0">' + esc(u.name) + '</span>' +
      '<span style="background:#0B6BFF;color:#fff;border-radius:999px;padding:1px 8px;font-size:11px">ChainlySSO</span></button>' +
      '<span id="csso-menu" style="display:none;position:absolute;right:0;top:calc(100% + 8px);background:#fff;color:#0B4FD6;' +
      'border:1px solid #DCE9E0;border-radius:14px;box-shadow:0 18px 44px rgba(0,60,30,.25);padding:14px;min-width:230px;z-index:10001;text-align:left">' +
      '<span style="display:block;font-weight:800" data-sso-name>' + esc(u.name) + "</span>" +
      '<span style="display:block;font-size:12px;color:#5A5A5A;margin-bottom:10px" data-sso-email>' + esc(u.email) + "</span>" +
      '<a href="/chainlyid/" style="display:block;padding:8px 0;color:#0B4FD6;font-weight:700;text-decoration:none">Portal ChainlySSO</a>' +
      '<a href="/ecosystem/" style="display:block;padding:8px 0;color:#0B4FD6;font-weight:700;text-decoration:none">Ekosistem Chainly</a>' +
      '<button type="button" id="csso-out" style="margin-top:8px;width:100%;background:#7a1f1a;color:#fff;border:0;' +
      'border-radius:10px;padding:10px;font:700 13px system-ui;cursor:pointer;min-height:40px">Keluar dari semua aplikasi</button>' +
      "</span></span>";
    var menu = chipEl.querySelector("#csso-menu");
    chipEl.querySelector("#csso-chip").onclick = function (e) {
      e.stopPropagation(); menu.style.display = menu.style.display === "none" ? "block" : "none"; };
    chipEl.querySelector("#csso-out").onclick = function () { logout(); toast("Sudah keluar dari ChainlySSO di semua aplikasi."); };
    document.addEventListener("click", function (e) { if (!chipEl.contains(e.target)) menu.style.display = "none"; });
  }

  window.addEventListener("storage", function (e) {
    if ([K_SESS, K_PROF, K_LOGOUT, K_EPOCH, K_SEC, L_SESS, L_PROF, L_ACC].indexOf(e.key) >= 0) {
      // sesi lama berubah (login/logout di portal atau demo lama) -> cerminkan
      if (e.key === L_SESS) { var l = legacySession(); if (l) adopt(l); else write(K_SESS, null); }
      if (e.key === L_PROF && e.newValue) write(K_PROF, read(L_PROF));
      emit(); renderChip();
    }
  });

  window.ChainlySSO = {
    version: VERSION, app: APP, user: currentUser, login: login,
    logout: logout, logoutAll: logout, updateProfile: updateProfile,
    renderChip: renderChip,
    onChange: function (fn) { listeners.push(fn); fn(currentUser()); }
  };

  var lastTouch = 0;
  function touch() {
    var now = Date.now(); if (now - lastTouch < 30000) return; lastTouch = now;
    var s = read(K_SESS); if (!s || !s.email) return;
    if (!sessionValid(s)) { expire(); renderChip(); return; }
    s.lastActivity = now; write(K_SESS, s);
    var sec = security();
    if (s.sid && Array.isArray(sec.sessions)) {
      var changed = false;
      sec.sessions.forEach(function (x) { if (x.sid === s.sid) { x.lastActive = new Date(now).toISOString(); changed = true; } });
      if (changed) write(K_SEC, sec);
    }
  }
  ["click", "keydown", "touchstart"].forEach(function (ev) {
    document.addEventListener(ev, touch, { passive: true }); });
  setInterval(function () {
    var s = read(K_SESS);
    if (s && s.email && !sessionValid(s)) { expire(); renderChip(); }
  }, 30000);
  function init() {
    var u = currentUser();
    if (u) { var s = read(K_SESS); mirror(s); reportAccess(); }
    if(!(script&&script.getAttribute("data-chip")==="off"))renderChip(); emit();
    // chip lama mungkin dirender belakangan oleh snippet lama
    setTimeout(function () { var old = document.getElementById("cidWrap"); if (old) old.style.display = "none"; }, 600);
  }
  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", init); else init();
})();
