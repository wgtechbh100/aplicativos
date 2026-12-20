// Teste de integração estilo ZentexNode (precisa de: npm i express@4 --no-save).
// Uso: WGA_NODE_CONFIG=/caminho/config-teste.js node tests/zentex_integration_test.js (após rodar o e2e)
// Simula a ZentexNode: Express com a WhatsApp API interna (modo "function") e o Authenticator montado em /2fa.
const express = require('express');
const http = require('node:http');
const crypto = require('node:crypto');
const { createWgAuth } = require('..');
const cfg = require(process.env.WGA_NODE_CONFIG);
const sent = [];
cfg.whatsapp = { mode: 'function', contract_confirmed: true, send: async (phone, text) => { sent.push({ phone, text }); return { ok: true, id: 'ZX1' }; } };
cfg.app.base_url = 'http://127.0.0.1:8090/2fa';
cfg.integration = { ...cfg.integration, after_login_url: '/remote/painel', verify_url: '/2fa/verificar.php', login_url: '/2fa/login.php',
  on_complete: (user, req) => { req.remoteUser = user.external_user_id; } };
const wga = createWgAuth(cfg);
const app = express();
app.use('/2fa', wga.handler);
app.get('/remote/painel', wga.requireFullAuth(), (req, res) => res.send('REMOTE PRO OK ' + req.wgaAuth.name));
app.get('/remote/api', wga.requireFullAuth({ api: true }), (req, res) => res.json({ ok: true }));
app.use(express.json());
const srv = app.listen(8090, '127.0.0.1', async () => {
  const jar = {}; let csrf;
  const call = async (method, path, body, headers = {}) => {
    const cookie = Object.entries(jar).map(([k, v]) => `${k}=${v}`).join('; ');
    const r = await fetch('http://127.0.0.1:8090' + path, { method, body, redirect: 'manual', headers: { cookie, ...headers } });
    const sc = r.headers.get('set-cookie'); if (sc) { const [kv] = sc.split(';'); const [k, v] = kv.split('='); jar[k] = v; }
    const t = await r.text(); const m = t.match(/(?:name="csrf" value|data-csrf)="([^"]+)"/); if (m) csrf = m[1];
    return { status: r.status, loc: r.headers.get('location'), text: t };
  };
  const ok = (c, n) => console.log((c ? '  ✔ ' : '  ✘ ') + n);
  await call('GET', '/2fa/login.php');
  let r = await call('POST', '/2fa/login.php', new URLSearchParams({ csrf, username: 'tecnico', password: 'SenhaForte#2026' }), { 'content-type': 'application/x-www-form-urlencoded' });
  ok(r.status === 303 && r.loc === '/2fa/verificar.php', 'login montado em /2fa leva à verificação');
  ok(sent.length === 1 && /Código de acesso: \d{6}/.test(sent[0].text), 'mensagem enviada pela função interna da WhatsApp API (sem HTTP)');
  ok((await call('GET', '/remote/painel')).loc === '/2fa/verificar.php', 'rota do Remote Pro bloqueada na pré-sessão');
  ok((await call('GET', '/remote/api')).status === 401, 'API do Remote Pro bloqueada na pré-sessão');
  await call('GET', '/2fa/verificar.php');
  const code = sent[0].text.match(/acesso: (\d{6})/)[1];
  r = await call('POST', '/2fa/api/2fa/verify.php', JSON.stringify({ code }), { 'content-type': 'application/json', 'x-csrf-token': csrf });
  ok(JSON.parse(r.text).redirect === '/remote/painel', 'código correto libera e redireciona ao Remote Pro');
  r = await call('GET', '/remote/painel');
  ok(r.status === 200 && r.text.startsWith('REMOTE PRO OK'), 'rota do Remote Pro liberada após a 2ª etapa');
  // APK com servidor em subpasta: assinatura usa o caminho completo /2fa/api/device/...
  const { privateKey, publicKey } = crypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
  const pc = await wga.app.devices.createPairingCode(1);
  const pr = await fetch('http://127.0.0.1:8090/2fa/api/device/pair.php', { method: 'POST', body: JSON.stringify({ code: pc.code, public_key: publicKey.export({ type: 'spki', format: 'der' }).toString('base64'), device_name: 'ZX' }) }).then((x) => x.json());
  const p = '/2fa/api/device/status.php'; const ts = String(Math.floor(Date.now() / 1000)); const nonce = crypto.randomBytes(18).toString('base64url');
  const canon = `WGTA1\nGET\n${p}\n${ts}\n${nonce}\n${crypto.createHash('sha256').update('').digest('hex')}`;
  const sig = crypto.sign('sha256', Buffer.from(canon), privateKey).toString('base64');
  const st = await fetch('http://127.0.0.1:8090' + p, { headers: { 'x-wga-device': pr.device_id, 'x-wga-timestamp': ts, 'x-wga-nonce': nonce, 'x-wga-signature': sig } }).then((x) => x.json());
  ok(pr.status === 'pending' && st.ok && st.status === 'pending', 'APK vincula e assina corretamente com o servidor em subpasta (/2fa)');
  ok(pc.qr_payload.includes(encodeURIComponent('http://127.0.0.1:8090/2fa')), 'QR Code leva o endereço com a subpasta');
  srv.close(); await wga.close();
});
