'use strict';
(function () {
  var lang = localStorage.getItem('chainlyid-lang') || 'id';
  function apply() {
    document.documentElement.lang = lang;
    document.querySelectorAll('[data-en]').forEach(function (el) {
      el.textContent = lang === 'en' ? el.dataset.en : el.dataset.id;
    });
  }
  var btn = document.getElementById('langToggle');
  if (btn) btn.addEventListener('click', function () {
    lang = lang === 'id' ? 'en' : 'id';
    localStorage.setItem('chainlyid-lang', lang);
    apply();
  });
  apply();
})();
