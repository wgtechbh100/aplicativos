'use strict';
/**
 * Teste: motor principal (bar) + reserva (casa) e status do servidor para o APK.
 * Precisa de duas WhatsApp API falsas (backend/tests/mock_whatsapp.php):
 *   MOCK_DIR=/tmp/wga-mock      php -S 127.0.0.1:8099 mock_whatsapp.php   (bar)
 *   MOCK_DIR=/tmp/wga-mock-casa php -S 127.0.0.1:8098 mock_whatsapp.php   (casa)
 * Uso: WGA_NODE_CONFIG=/caminho/config-teste.js node tests/failover_health_test.js
 * (depois do e2e, que cria o usuário "tecnico")
 */
const fs = require('node:fs');
const http = require('node:http');
const crypto = require('node:crypto');
const { createWgAuth } = require('..');

const cfg = require(process.env.WGA_NODE_CONFIG);
const BAR = process.env.MOCK_BAR || '/tmp/wga-mock';
const CASA = process.env.MOCK_CASA || '/tmp/wga-mock-casa';
const motors = (barUrl) => ([
  { name: 'Bar (principal)', base_url: barUrl, token: 'token-de-teste' },
  { name: 'Casa (reserva)', base_url: 'http://127.0.0.1:8098', token: 'token-de-teste' },
]);
let pass = 0; let fail = 0;
const ok = (c, n) => { if (c) pass++; else fail++; console.log((c ? '  ✔ ' : '  ✘ ') + n); };
const mode = (dir, m) => { fs.mkdirSync(dir, { recursive: true }); fs.writeFileSync(`${dir}/mode`, m); };

(async () => {
  cfg.whatsapp = { ...cfg.whatsapp, timeout: 3, motors: motors('http://127.0.0.1:8099') };
  let wga = createWgAuth(cfg);
  const user = await wga.app.users.findByUsername('tecnico');
  await wga.app.db.q.run('DELETE FROM wga_rate_limits');
  const start = (w) => w.app.tf.start(user, crypto.randomBytes(16).toString('hex'), 'Mozilla/5.0 (Windows NT 10.0) Chrome/131.0', '10.0.0.9');

  console.log('\n▶ Motor principal (bar) e reserva (casa)');
  mode(BAR, 'ok'); mode(CASA, 'ok');
  let r = await start(wga);
  ok(r.delivery_status === 'accepted' && r.delivery_via === 'Bar (principal)', 'bar ligado: código sai pelo bar');
  mode(BAR, '503');
  r = await start(wga);
  ok(r.delivery_status === 'accepted' && r.delivery_via === 'Casa (reserva)', 'bar com erro (HTTP 503): código sai pela casa');
  mode(BAR, 'nack');
  r = await start(wga);
  ok(r.delivery_via === 'Casa (reserva)', 'bar responde sem confirmar o aceite: código sai pela casa');
  await wga.close();
  cfg.whatsapp.motors = motors('http://127.0.0.1:8097'); // porta fechada = PC do bar desligado
  wga = createWgAuth(cfg);
  await wga.app.db.q.run('DELETE FROM wga_rate_limits');
  r = await start(wga);
  ok(r.delivery_via === 'Casa (reserva)', 'PC do bar desligado: código sai pela casa');
  const pv = await wga.app.tf.statusForBrowser(r.public_id, 'outra-sessao').catch(() => null);
  ok(pv === null, 'outra sessão não consulta a solicitação');
  mode(CASA, '503');
  r = await start(wga);
  ok(r.delivery_status === 'failed' && r.status === 'pending', 'os dois motores fora: acesso continua bloqueado (pendente)');
  ok(!String(r.delivery_error).includes('token-de-teste'), 'erro registrado sem o token');
  mode(BAR, 'ok'); mode(CASA, 'ok');

  console.log('\n▶ Status do servidor para o APK');
  const srv = http.createServer(wga.handler).listen(8091, '127.0.0.1');
  const { privateKey, publicKey } = crypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
  const pc = await wga.app.devices.createPairingCode(user.id);
  const pr = await fetch('http://127.0.0.1:8091/api/device/pair.php', {
    method: 'POST',
    body: JSON.stringify({ code: pc.code, public_key: publicKey.export({ type: 'spki', format: 'der' }).toString('base64'), device_name: 'Teste status' }),
  }).then((x) => x.json());
  const dev = await wga.app.db.q.one('SELECT id FROM wga_devices WHERE public_id = ?', [pr.device_id]);
  await wga.app.devices.activate(dev.id, user.id);
  const signedGet = async (p) => {
    const t = String(Math.floor(Date.now() / 1000)); const n = crypto.randomBytes(18).toString('base64url');
    const canon = `WGTA1\nGET\n${p}\n${t}\n${n}\n${crypto.createHash('sha256').update('').digest('hex')}`;
    const sig = crypto.sign('sha256', Buffer.from(canon), privateKey).toString('base64');
    return fetch('http://127.0.0.1:8091' + p, { headers: { 'x-wga-device': pr.device_id, 'x-wga-timestamp': t, 'x-wga-nonce': n, 'x-wga-signature': sig } }).then((x) => x.json());
  };
  const h = await signedGet('/api/device/health.php');
  ok(h.ok && h.server === 'online' && h.database === 'ok', 'APK vê servidor online e banco ok');
  const bar = (h.motors || []).find((m) => m.name.startsWith('Bar'));
  const casa = (h.motors || []).find((m) => m.name.startsWith('Casa'));
  ok(bar && bar.state === 'offline' && casa && casa.state === 'online', 'APK vê o motor do bar desligado e o da casa ligado');
  ok(h.whatsapp && h.whatsapp.last_delivery_status === 'failed' && h.whatsapp.last_delivery_at, 'APK vê o resultado do último envio');
  const pub = await fetch('http://127.0.0.1:8091/api/health').then((x) => x.json());
  ok(pub.ok && !('motors' in pub), 'status público não expõe detalhes');
  const anon = await fetch('http://127.0.0.1:8091/api/device/health').then((x) => x.status);
  ok(anon === 401, 'status detalhado exige o celular vinculado');
  srv.close();
  await wga.close();
  console.log(`\nAprovados: ${pass}   Falhas: ${fail}`);
  process.exit(fail ? 1 : 0);
})().catch((e) => { console.error(e); process.exit(1); });
