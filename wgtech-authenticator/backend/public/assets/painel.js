(function () {
  'use strict';
  var ul = document.getElementById('clientes');
  if (!ul) return;
  fetch('api/painel/clientes.php', { credentials: 'same-origin' })
    .then(function (r) { return r.json(); })
    .then(function (d) {
      ul.innerHTML = '';
      (d.clientes || []).forEach(function (c) {
        var li = document.createElement('li');
        li.textContent = c.nome + ' — ' + c.status + ' — ' + c.permissao;
        ul.appendChild(li);
      });
    })
    .catch(function () { ul.textContent = 'Falha ao carregar.'; });
})();
