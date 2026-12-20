(function () {
  'use strict';
  var p = document.getElementById('pairing');
  if (p && window.qrcode) {
    var qr = qrcode(0, 'M');
    qr.addData(p.dataset.payload);
    qr.make();
    document.getElementById('qr').innerHTML = qr.createSvgTag({ cellSize: 6, margin: 2, scalable: true });
    var t = document.getElementById('pairTimer');
    var end = Date.now() + parseInt(t.dataset.seconds, 10) * 1000;
    var iv = setInterval(function () {
      var s = Math.max(0, Math.round((end - Date.now()) / 1000));
      t.textContent = Math.floor(s / 60) + ':' + ('0' + (s % 60)).slice(-2);
      if (s === 0) {
        clearInterval(iv);
        document.getElementById('qr').style.opacity = '.15';
        t.textContent = 'vencido — gere outro';
      }
    }, 500);
  }
  document.querySelectorAll('form.confirm').forEach(function (f) {
    f.addEventListener('submit', function (e) {
      if (!window.confirm(f.dataset.confirm)) e.preventDefault();
    });
  });
})();
