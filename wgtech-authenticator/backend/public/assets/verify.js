(function () {
  'use strict';
  var root = document.getElementById('verify');
  if (!root) return;
  var csrf = root.dataset.csrf, next = root.dataset.next, login = root.dataset.login;
  var $ = function (id) { return document.getElementById(id); };
  var codeExpiresAt = 0, resendAt = 0, finishing = false, closed = false, pollTimer = null;

  function api(path, method, body) {
    var opt = { method: method, credentials: 'same-origin', headers: { 'Accept': 'application/json' } };
    if (method === 'POST') {
      opt.headers['Content-Type'] = 'application/json';
      opt.headers['X-CSRF-Token'] = csrf;
      opt.body = JSON.stringify(body || {});
    }
    return fetch(path, opt).then(function (r) {
      return r.json().catch(function () { return { ok: false, message: 'Resposta inválida do servidor.' }; });
    }).catch(function () { return { ok: false, error: 'network', message: 'Sem conexão com o servidor. Tentando novamente…' }; });
  }

  function showMsg(text, kind) {
    var m = $('msg');
    if (!text) { m.hidden = true; return; }
    m.hidden = false; m.className = 'alert alert-' + (kind || 'error'); m.textContent = text;
  }

  function done(redirect) {
    closed = true;
    showMsg('Acesso liberado. Abrindo o painel…', 'ok');
    window.location.replace(redirect || next);
  }

  function endFlow(message) {
    closed = true;
    clearInterval(pollTimer);
    showMsg(message + ' ', 'error');
    $('codeForm').querySelectorAll('input,button').forEach(function (e) { e.disabled = true; });
    $('btnResend').disabled = true;
    var a = document.createElement('a'); a.href = login; a.textContent = 'Fazer login novamente'; $('msg').appendChild(a);
  }

  function apply(st) {
    if (!st || !st.ok) {
      if (st && st.error === 'no_pre_session') { window.location.replace(login); }
      if (st && st.error === 'not_found') { endFlow(st.message); }
      return;
    }
    $('ref').textContent = st.ref;
    $('phone').textContent = st.phone_masked;
    var d = $('delivery');
    d.textContent = st.delivery_message;
    d.className = 'alert ' + (st.delivery_status === 'accepted' ? 'alert-info' : (st.delivery_status === 'none' ? 'alert-info' : 'alert-error'));
    codeExpiresAt = Date.now() + st.code_expires_in * 1000;
    resendAt = Date.now() + st.resend_in * 1000;
    $('attempts').textContent = st.attempts_left + ' tentativa(s) restante(s)';
    if (st.delivery_status === 'failed' || st.delivery_status === 'not_configured') {
      $('btnResend').textContent = 'Tentar enviar novamente';
    } else {
      $('btnResend').textContent = 'Reenviar código';
    }
    if (st.sends_left <= 0) $('btnResend').dataset.limit = '1';
    if (st.status === 'approved' && !finishing) {
      finishing = true;
      showMsg('Aprovado no aplicativo. Concluindo…', 'ok');
      api('api/2fa/complete.php', 'POST').then(function (r) {
        if (r.ok) done(r.redirect); else { finishing = false; endFlow(r.message || 'Não foi possível concluir.'); }
      });
    } else if (['consumed', 'denied', 'expired', 'locked', 'cancelled'].indexOf(st.status) >= 0) {
      var msgs = {
        denied: 'Acesso recusado no aplicativo.',
        expired: 'Solicitação expirada.',
        locked: 'Limite de tentativas atingido.',
        cancelled: 'Solicitação cancelada.',
        consumed: 'Solicitação já concluída.'
      };
      endFlow(msgs[st.status]);
    }
  }

  function tick() {
    if (closed) return;
    var left = Math.max(0, Math.round((codeExpiresAt - Date.now()) / 1000));
    $('timer').textContent = Math.floor(left / 60) + ':' + ('0' + (left % 60)).slice(-2);
    $('timer').style.color = left === 0 ? '#ff8a8a' : '';
    var r = Math.max(0, Math.ceil((resendAt - Date.now()) / 1000));
    var btn = $('btnResend');
    btn.disabled = r > 0 || btn.dataset.limit === '1' || btn.dataset.busy === '1';
    btn.dataset.wait = r;
    if (r > 0) btn.textContent = btn.textContent.replace(/ \(\d+ s\)$/, '') + ' (' + r + ' s)';
    else btn.textContent = btn.textContent.replace(/ \(\d+ s\)$/, '');
  }

  function poll() {
    if (closed || finishing || document.hidden) return;
    api('api/2fa/status.php', 'GET').then(apply);
  }

  $('codeForm').addEventListener('submit', function (ev) {
    ev.preventDefault();
    var code = $('code').value.replace(/\D/g, '');
    if (code.length !== 6) { showMsg('Digite os 6 dígitos do código.'); return; }
    $('btnVerify').disabled = true;
    api('api/2fa/verify.php', 'POST', { code: code }).then(function (r) {
      $('btnVerify').disabled = false;
      if (r.ok) return done(r.redirect);
      $('code').value = ''; $('code').focus();
      if (r.error === 'closed' || r.error === 'locked' || r.error === 'not_found') return endFlow(r.message);
      showMsg(r.message);
      poll();
    });
  });

  $('code').addEventListener('input', function () {
    this.value = this.value.replace(/\D/g, '').slice(0, 6);
  });

  $('btnResend').addEventListener('click', function () {
    var btn = this; btn.dataset.busy = '1'; btn.disabled = true;
    showMsg('');
    api('api/2fa/resend.php', 'POST').then(function (r) {
      btn.dataset.busy = '';
      if (r.ok) { apply(r); $('code').value = ''; $('code').focus(); }
      else if (r.error === 'closed') endFlow(r.message);
      else { showMsg(r.message); if (r.resend_in) resendAt = Date.now() + r.resend_in * 1000; }
    });
  });

  $('recoveryForm').addEventListener('submit', function (ev) {
    ev.preventDefault();
    api('api/2fa/recovery.php', 'POST', { code: $('rcode').value }).then(function (r) {
      if (r.ok) return done(r.redirect);
      if (r.error === 'closed' || r.error === 'locked') return endFlow(r.message);
      showMsg(r.message);
    });
  });

  document.addEventListener('visibilitychange', poll);
  poll();
  pollTimer = setInterval(poll, 2500);
  setInterval(tick, 500);
})();
