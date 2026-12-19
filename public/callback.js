'use strict';
(function () {
  var params = new URLSearchParams(location.search);
  var lines = [];
  params.forEach(function (value, key) { lines.push(key + ' = ' + value); });
  document.getElementById('params').textContent =
    lines.length ? lines.join('\n') : '(tidak ada parameter / no parameters)';
})();
