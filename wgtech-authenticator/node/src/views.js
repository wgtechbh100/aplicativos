'use strict';
/** Páginas HTML (mesmo visual da versão PHP). */
const { U, localTime } = require('./core');
const { Devices } = require('./services');

const e = U.e;

function header(title, bodyClass = '') {
  return `<!doctype html>
<html lang="pt-BR">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex">
<title>${e(title)} · WG TECH Remote Pro</title>
<link rel="icon" href="assets/favicon.png">
<link rel="stylesheet" href="assets/app.css">
</head>
<body class="${e(bodyClass)}">
<header class="topbar">
  <img src="assets/shield.png" alt="" width="36" height="36">
  <div class="brand"><strong>WG TECH</strong> <span>Remote Pro</span></div>
</header>
<main>
`;
}

function footer(scripts = []) {
  return scripts.map((s) => `<script src="${e(s)}"></script>\n`).join('')
    + '</main>\n<footer class="foot">Protegido por WG TECH Authenticator</footer>\n</body>\n</html>\n';
}

function alert(msg, kind = 'error') {
  return msg ? `<div class="alert alert-${e(kind)}">${e(msg)}</div>` : '';
}

function loginPage({ csrf, error, username }) {
  return header('Entrar', 'page-login') + `<section class="card narrow">
  <h1>Entrar no painel</h1>
  <p class="muted">Após a senha, você receberá um código no WhatsApp.</p>
  ${alert(error)}
  <form method="post" action="login.php" autocomplete="on">
    <input type="hidden" name="csrf" value="${e(csrf)}">
    <label for="username">Usuário</label>
    <input id="username" name="username" required maxlength="64" autocomplete="username" value="${e(username)}">
    <label for="password">Senha</label>
    <input id="password" name="password" type="password" required autocomplete="current-password">
    <button class="btn btn-primary" type="submit">Continuar</button>
  </form>
</section>
` + footer();
}

function verifyPage({ st, csrf, next, login }) {
  return header('Verificação', 'page-verify') + `<section class="card narrow" id="verify"
  data-csrf="${e(csrf)}"
  data-next="${e(next)}"
  data-login="${e(login)}">
  <h1>Verificação em duas etapas</h1>
  <div class="ref-box">
    <span>Solicitação</span>
    <strong id="ref">${e(st.ref)}</strong>
  </div>
  <p>Enviamos um código de 6 dígitos para o WhatsApp <strong id="phone">${e(st.phone_masked)}</strong>.</p>
  <p class="muted">Digite-o abaixo <em>ou</em> confirme no aplicativo WG TECH Authenticator. Esta tela libera o acesso sozinha quando o aplicativo aprovar.</p>

  <div id="delivery" class="alert alert-info" role="status">${e(st.delivery_message)}</div>
  <div id="msg" class="alert" hidden role="alert"></div>

  <form id="codeForm" autocomplete="off">
    <label for="code">Código de acesso</label>
    <input id="code" name="code" class="code-input" inputmode="numeric" pattern="[0-9]{6}" maxlength="6" autocomplete="one-time-code" required autofocus>
    <div class="timer-row">
      <span>Código vale por <strong id="timer">--:--</strong></span>
      <span id="attempts" class="muted"></span>
    </div>
    <button class="btn btn-primary" type="submit" id="btnVerify">Confirmar</button>
  </form>

  <button class="btn btn-ghost" type="button" id="btnResend" disabled>Reenviar código</button>

  <details class="recovery">
    <summary>Perdi o celular ou o WhatsApp está fora do ar</summary>
    <form id="recoveryForm" autocomplete="off">
      <label for="rcode">Código de recuperação</label>
      <input id="rcode" maxlength="11" placeholder="ABCDE-FGHJK" autocapitalize="characters">
      <button class="btn btn-ghost" type="submit">Usar código de recuperação</button>
    </form>
  </details>

  <p class="center"><a href="logout.php" id="cancel">Cancelar e voltar ao login</a></p>
</section>
` + footer(['assets/verify.js']);
}

function painelPage({ auth }) {
  return header('Painel') + `<section class="card">
  <div class="row-between">
    <h1>Painel de suporte <small class="badge">demonstração</small></h1>
    <a class="btn btn-ghost btn-sm" href="logout.php">Sair</a>
  </div>
  <p>Olá, <strong>${e(auth.name)}</strong>. Acesso liberado pela solicitação <strong>${e(auth.ref)}</strong>.</p>
  <p class="muted">Esta página representa o WG TECH Remote Pro. As permissões de cada cliente e a autorização para iniciar uma conexão remota continuam sendo do sistema existente.</p>
  <h2>Clientes (via API protegida)</h2>
  <ul id="clientes" class="list"><li class="muted">Carregando…</li></ul>
  ${auth.is_owner ? '<p><a class="btn btn-primary" href="admin.php">Segurança e celulares vinculados</a></p>' : ''}
</section>
` + footer(['assets/painel.js']);
}

const DEVICE_LABEL = { pending: 'Aguardando ativação', active: 'Ativo', revoked: 'Revogado' };

function adminPage({ user, flash, error, pairing, newCodes, remaining, total, devices, history, csrf, tz, maskPhone }) {
  const hidden = (action, deviceId) => `<input type="hidden" name="csrf" value="${e(csrf)}"><input type="hidden" name="action" value="${action}">`
    + (deviceId ? `<input type="hidden" name="device_id" value="${Number(deviceId)}">` : '');

  const pairingHtml = pairing ? `<div class="pairing" id="pairing" data-payload="${e(pairing.qr_payload)}">
      <div id="qr" class="qr" aria-label="QR Code de vinculação"></div>
      <div>
        <p>No app WG TECH Authenticator, toque em <strong>Ler QR Code</strong>.</p>
        <p class="muted">Ou use a vinculação manual:</p>
        <p>Servidor: <code>${e(pairing.server)}</code></p>
        <p>Código: <code class="big">${e(pairing.code)}</code></p>
        <p class="muted">Uso único. Vence em <span id="pairTimer" data-seconds="${Number(pairing.expires_in)}">5:00</span>.</p>
        <p class="muted">Depois de ler, o celular aparece abaixo como “Aguardando ativação”. Confira se a impressão digital é igual à mostrada no celular e toque em <strong>Ativar</strong>.</p>
      </div>
    </div>` : `<form method="post">${hidden('pair_new')}<button class="btn btn-primary">Gerar QR Code de vinculação</button></form>`;

  const devicesHtml = devices.map((d) => `<li>
      <div>
        <strong>${e(d.name)}</strong>
        <span class="badge badge-${e(d.status)}">${e(DEVICE_LABEL[d.status] || d.status)}</span><br>
        <span class="muted">Impressão digital <code>${e(Devices.shortFingerprint(d.key_fingerprint))}</code> · vinculado em ${e(localTime(d.created_at, tz))}${d.last_seen_at ? ' · último uso ' + e(localTime(d.last_seen_at, tz)) : ''}${d.revoked_reason ? ' · ' + e(d.revoked_reason) : ''}</span>
      </div>
      <div class="actions">
        ${d.status === 'pending' ? `<form method="post">${hidden('activate', d.id)}<button class="btn btn-primary btn-sm">Ativar</button></form>` : ''}
        ${d.status !== 'revoked' ? `<form method="post" class="confirm" data-confirm="Revogar este celular? Ele deixará de aprovar acessos.">${hidden('revoke', d.id)}<button class="btn btn-danger btn-sm">Revogar</button></form>` : ''}
      </div>
    </li>`).join('\n');

  const recoveryHtml = newCodes
    ? `<div class="alert alert-warn">Anote ou imprima agora. Eles <strong>não serão mostrados de novo</strong>. Cada um funciona uma única vez.</div>
    <ol class="codes">${newCodes.map((c) => `<li><code>${e(c)}</code></li>`).join('')}</ol>`
    : `<p>Disponíveis: <strong>${remaining}</strong> de ${total}.</p>
    <form method="post" class="confirm" data-confirm="Gerar novos códigos? Os códigos antigos não usados deixarão de funcionar.">${hidden('recovery_new')}<button class="btn btn-ghost">Gerar novos códigos de recuperação</button></form>`;

  const histHtml = history.map((h) => `<tr>
        <td>${e(localTime(h.created_at.slice(0, 19).replace('T', ' '), tz))}</td>
        <td><code>${e(h.ref)}</code></td>
        <td>${e(h.status_label)}</td>
        <td>${e(h.via_label || '—')}</td>
        <td>${e(h.browser)}</td>
        <td>${e(h.ip)}</td>
        <td>${e(h.phone_masked)}</td>
      </tr>`).join('\n');

  return header('Segurança') + `<section class="card">
  <div class="row-between">
    <h1>Segurança da conta</h1>
    <a class="btn btn-ghost btn-sm" href="painel.php">Voltar ao painel</a>
  </div>
  ${alert(flash, 'ok')}${alert(error)}
  <p>Técnico: <strong>${e(user.display_name)}</strong> · WhatsApp verificado: <strong>${e(maskPhone(user.phone_e164))}</strong></p>
</section>

<section class="card">
  <h2>Vincular celular</h2>
  ${pairingHtml}
  <h3>Celulares</h3>
  ${devices.length ? '' : '<p class="muted">Nenhum celular vinculado.</p>'}
  <ul class="list">
  ${devicesHtml}
  </ul>
</section>

<section class="card">
  <h2>Códigos de recuperação</h2>
  ${recoveryHtml}
</section>

<section class="card">
  <h2>Histórico recente</h2>
  <div class="table-wrap">
  <table>
    <thead><tr><th>Data</th><th>Ref.</th><th>Resultado</th><th>Como</th><th>Navegador</th><th>IP</th><th>WhatsApp</th></tr></thead>
    <tbody>
    ${histHtml}
    </tbody>
  </table>
  </div>
</section>
` + footer(['assets/qrcode.js', 'assets/admin.js']);
}

module.exports = { loginPage, verifyPage, painelPage, adminPage };
