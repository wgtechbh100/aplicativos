'use strict';
/**
 * WG TECH Authenticator — servidor Node.js para a ZentexNode.
 *
 *   const { createWgAuth } = require('./wgtech-authenticator/node');
 *   const wga = createWgAuth(require('./wgtech-authenticator/node/config/config.js'));
 *   app.use(wga.handler);                       // Express/Connect (ou http.createServer(wga.handler))
 *
 * As rotas mantêm os mesmos nomes da versão PHP (login.php, api/device/pair.php...) para que
 * o APK e as páginas funcionem iguais. Também respondem sem ".php".
 */
const fs = require('node:fs');
const path = require('node:path');
const { ApiError, Db, C, U, now, nowSql, isoUtc } = require('./core');
const { audit, RateLimiter, Users, RecoveryCodes, Devices, createSender } = require('./services');
const { TwoFactor } = require('./twofactor');
const { SessionStore } = require('./session');
const views = require('./views');

const ROOT = path.resolve(__dirname, '..');
const ASSETS = path.join(ROOT, 'public', 'assets');
const MIME = { '.css': 'text/css; charset=utf-8', '.js': 'text/javascript; charset=utf-8', '.png': 'image/png', '.svg': 'image/svg+xml' };

function createWgAuth(cfg) {
  const keyRaw = Buffer.from(String(cfg.secrets?.hmac_key || ''), 'base64');
  if (keyRaw.length < 32) throw new Error('secrets.hmac_key ausente ou curta. Rode: node bin/wgtech.js key:generate');

  const app = { cfg, key: keyRaw, intSource: null };
  app.db = new Db(cfg.db);
  app.rl = new RateLimiter(app.db);
  app.users = new Users(app.db);
  app.recovery = new RecoveryCodes(app);
  app.devices = new Devices(app);
  app.sender = createSender(cfg, ROOT);
  app.tf = new TwoFactor(app);
  app.sessions = new SessionStore(app);

  const isProd = cfg.app?.env === 'production';
  const tz = cfg.app?.timezone || 'America/Sao_Paulo';
  const integ = cfg.integration || {};
  const loginUrl = integ.login_url || 'login.php';
  const verifyUrl = integ.verify_url || 'verificar.php';
  const afterUrl = integ.after_login_url || 'painel.php';
  const trusted = cfg.app?.trusted_proxies || [];

  /* ------------------------------------------------------------ utilitários */
  const remoteAddr = (req) => String(req.socket?.remoteAddress || '0.0.0.0').replace(/^::ffff:/, '');
  function clientIp(req) {
    const remote = remoteAddr(req);
    if (trusted.includes(remote)) {
      const fwd = String(req.headers['cf-connecting-ip'] || req.headers['x-forwarded-for'] || '').split(',')[0].trim();
      if (/^[0-9a-fA-F:.]{3,45}$/.test(fwd)) return fwd;
    }
    return remote;
  }
  const isLoopback = (a) => a === '127.0.0.1' || a === '::1';
  /** Acesso direto no próprio computador (http://localhost), sem passar por proxy/túnel. */
  const isLocalDirect = (req) => isLoopback(remoteAddr(req)) && !req.headers['x-forwarded-for'] && !req.headers['cf-connecting-ip'];
  const isHttps = (req) => Boolean(req.socket?.encrypted)
    || (trusted.includes(remoteAddr(req)) && (req.headers['x-forwarded-proto'] === 'https' || (cfg.app?.proxy_is_https === true && !isLocalDirect(req))));

  function readBody(req, limit = 16384) {
    if (typeof req.rawBody === 'string') return Promise.resolve(req.rawBody);
    if (req.body !== undefined && req.readableEnded) {
      // Corpo já consumido por outro middleware (ex.: express.json()): reconstruir não é seguro para assinatura.
      return Promise.resolve(typeof req.body === 'string' ? req.body : JSON.stringify(req.body || {}));
    }
    return new Promise((resolve, reject) => {
      let size = 0; const chunks = [];
      req.on('data', (c) => { size += c.length; if (size > limit) { reject(new ApiError(413, 'too_large', 'Requisição grande demais.')); req.destroy(); } else chunks.push(c); });
      req.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')));
      req.on('error', reject);
    });
  }
  const parseJson = (raw) => {
    if (!raw) return {};
    try { const d = JSON.parse(raw); if (d && typeof d === 'object' && !Array.isArray(d)) return d; } catch (e) { /* abaixo */ }
    throw new ApiError(400, 'bad_json', 'JSON inválido.');
  };
  const parseForm = (raw) => Object.fromEntries(new URLSearchParams(raw));

  const SEC_HEADERS = {
    'X-Content-Type-Options': 'nosniff',
    'X-Frame-Options': 'DENY',
    'Referrer-Policy': 'no-referrer',
    'Content-Security-Policy': "default-src 'self'; img-src 'self' data:; style-src 'self'; script-src 'self'; frame-ancestors 'none'; form-action 'self'; base-uri 'none'",
    'Cache-Control': 'no-store',
    ...(isProd ? { 'Strict-Transport-Security': 'max-age=31536000' } : {}),
  };
  const html = (body, status = 200) => ({ status, headers: { ...SEC_HEADERS, 'Content-Type': 'text/html; charset=utf-8' }, body });
  const json = (data, status = 200) => ({ status, headers: { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store', 'X-Content-Type-Options': 'nosniff' }, body: JSON.stringify(data) });
  const redirect = (url) => ({ status: 303, headers: { Location: url, 'Cache-Control': 'no-store' }, body: '' });

  /* ---------------------------------------------------------- sessão / guarda */
  const csrfToken = (s) => (s.data.wga_csrf ||= C.token(32));
  function checkCsrf(s, token) {
    const expected = s.data.wga_csrf || '';
    if (typeof token !== 'string' || !expected || !C.safeEqual(expected, token)) {
      throw new ApiError(403, 'csrf', 'Sessão expirada ou formulário inválido. Recarregue a página.');
    }
  }
  function beginPre(s, userId, publicId, preToken) {
    s.regenerate();
    delete s.data.wga_auth;
    s.data.wga_pre = { user_id: userId, request_id: publicId, token: preToken, created: now() };
    s.data.wga_csrf = C.token(32);
  }
  async function completeLogin(s, user, request, req, res) {
    s.regenerate();
    delete s.data.wga_pre;
    s.data.wga_auth = {
      user_id: Number(user.id), username: user.username, name: user.display_name, is_owner: Boolean(user.is_owner),
      ref: request.ref, at: now(), last: now(),
    };
    s.data.wga_csrf = C.token(32);
    if (typeof integ.on_complete === 'function') await integ.on_complete(user, req, res);
  }
  function fullAuth(s) {
    const a = s.data.wga_auth;
    if (!a) return null;
    if (now() - Number(a.last) > Number(cfg.app?.session_idle || 28800)) { s.destroy(); return null; }
    a.last = now();
    return a;
  }
  function requirePre(s) {
    if (!s.data.wga_pre) throw new ApiError(401, 'no_pre_session', 'Faça login novamente.');
    return s.data.wga_pre;
  }

  /** Converte o resultado de um endpoint JSON no formato padrão {ok, ...}. */
  async function api(fn) {
    try {
      return json({ ok: true, ...(await fn()) });
    } catch (e) {
      if (e instanceof ApiError) return json({ ok: false, error: e.errorCode, message: e.message, ...e.extra }, e.httpStatus);
      console.error('[wgtech-auth]', e && e.message);
      return json({ ok: false, error: 'server_error', message: 'Erro interno. Tente novamente.' }, 500);
    }
  }

  /* ------------------------------------------------------------------ rotas */
  const routes = {};
  const route = (method, p, fn) => { routes[`${method} ${p}`] = fn; };

  route('GET', '/', async ({ s }) => redirect(fullAuth(s) ? afterUrl : loginUrl));

  async function loginHandler({ s, req, method, raw }) {
    if (fullAuth(s)) return redirect(afterUrl);
    let error = null; let username = '';
    if (method === 'POST') {
      const f = parseForm(raw);
      username = String(f.username || '').trim();
      const password = String(f.password || '');
      const ip = clientIp(req);
      try {
        checkCsrf(s, f.csrf);
        await app.rl.enforce(`login:ip:${ip}`, 20, 900, 'Muitas tentativas de login deste IP. Aguarde 15 minutos.');
        await app.rl.enforce(`login:user:${username.toLowerCase()}`, 10, 900, 'Muitas tentativas para este usuário. Aguarde 15 minutos.');
        const user = username && password ? await app.users.checkPassword(username, password) : null;
        if (!user) {
          const known = username ? await app.users.findByUsername(username) : null;
          await audit(app.db.q, { event: 'login_password', result: 'invalid', userId: known ? known.id : null, via: 'password', ip });
          throw new ApiError(401, 'invalid', 'Usuário ou senha inválidos.');
        }
        const preToken = C.token(32);
        const reqRow = await app.tf.start(user, preToken, String(req.headers['user-agent'] || ''), ip);
        beginPre(s, Number(user.id), reqRow.public_id, preToken);
        return redirect(verifyUrl);
      } catch (e) {
        if (!(e instanceof ApiError)) throw e;
        error = e.message;
      }
    }
    return html(views.loginPage({ csrf: csrfToken(s), error, username }));
  }
  route('GET', '/login', loginHandler);
  route('POST', '/login', loginHandler);

  route('GET', '/verificar', async ({ s }) => {
    if (fullAuth(s)) return redirect(afterUrl);
    const pre = s.data.wga_pre;
    if (!pre) return redirect(loginUrl);
    let st;
    try {
      st = await app.tf.statusForBrowser(pre.request_id, pre.token);
    } catch (e) {
      if (!(e instanceof ApiError)) throw e;
      s.destroy();
      return redirect(loginUrl);
    }
    return html(views.verifyPage({ st, csrf: csrfToken(s), next: afterUrl, login: loginUrl }));
  });

  route('GET', '/logout', async ({ s }) => {
    const pre = s.data.wga_pre;
    if (pre) { try { await app.tf.cancel(pre.request_id, pre.token); } catch (e) { /* ignora */ } }
    s.destroy();
    return redirect(loginUrl);
  });

  route('GET', '/painel', async ({ s }) => {
    const auth = fullAuth(s);
    if (!auth) return redirect(s.data.wga_pre ? verifyUrl : loginUrl);
    return html(views.painelPage({ auth }));
  });

  route('GET', '/api/painel/clientes', async ({ s }) => {
    const auth = fullAuth(s);
    if (!auth) return json({ ok: false, error: 'second_factor_required', message: 'Login com verificação em duas etapas necessário.' }, 401);
    return json({
      ok: true, tecnico: auth.name, clientes: [
        { nome: 'Cliente Demonstração A', status: 'online', permissao: 'Solicitar autorização' },
        { nome: 'Cliente Demonstração B', status: 'offline', permissao: 'Solicitar autorização' },
      ],
    });
  });

  async function adminHandler({ s, method, raw }) {
    const auth = fullAuth(s);
    if (!auth) return redirect(s.data.wga_pre ? verifyUrl : loginUrl);
    if (!auth.is_owner) return html('Acesso restrito ao proprietário.', 403);
    const uid = auth.user_id;
    const flash = s.data.wga_flash || null; delete s.data.wga_flash;
    let pairing = null; let newCodes = null; let error = null;
    if (method === 'POST') {
      const f = parseForm(raw);
      try {
        checkCsrf(s, f.csrf);
        const deviceId = Number(f.device_id || 0);
        switch (f.action) {
          case 'pair_new': pairing = await app.devices.createPairingCode(uid); break;
          case 'activate': await app.devices.activate(deviceId, uid); s.data.wga_flash = 'Celular ativado.'; return redirect('admin.php');
          case 'revoke': await app.devices.revoke(deviceId, uid, 'revogado pelo proprietário'); s.data.wga_flash = 'Celular revogado. Ele não consegue mais aprovar acessos.'; return redirect('admin.php');
          case 'recovery_new': newCodes = await app.recovery.regenerate(uid); break;
          default: throw new ApiError(400, 'bad_action', 'Ação inválida.');
        }
      } catch (e) {
        if (!(e instanceof ApiError)) throw e;
        error = e.message;
      }
    }
    const user = await app.users.find(uid);
    return html(views.adminPage({
      user, flash, error, pairing, newCodes, tz,
      remaining: await app.recovery.remaining(uid), total: RecoveryCodes.COUNT,
      devices: await app.devices.listForUser(uid), history: await app.tf.history(uid, 30),
      csrf: csrfToken(s), maskPhone: U.maskPhone,
    }));
  }
  route('GET', '/admin', adminHandler);
  route('POST', '/admin', adminHandler);

  /* --------------------------------------------------- API do navegador (2FA) */
  route('GET', '/api/2fa/status', ({ s }) => api(async () => {
    const pre = requirePre(s);
    return app.tf.statusForBrowser(pre.request_id, pre.token);
  }));
  route('POST', '/api/2fa/verify', ({ s, req, res, raw }) => api(async () => {
    checkCsrf(s, req.headers['x-csrf-token']);
    const pre = requirePre(s);
    const body = parseJson(raw);
    const row = await app.tf.verifyFromBrowser(pre.request_id, pre.token, String(body.code ?? ''), clientIp(req));
    await completeLogin(s, await app.users.find(row.user_id), row, req, res);
    return { redirect: afterUrl };
  }));
  route('POST', '/api/2fa/complete', ({ s, req, res }) => api(async () => {
    checkCsrf(s, req.headers['x-csrf-token']);
    const pre = requirePre(s);
    const row = await app.tf.completeAfterApproval(pre.request_id, pre.token);
    await completeLogin(s, await app.users.find(row.user_id), row, req, res);
    return { redirect: afterUrl };
  }));
  route('POST', '/api/2fa/resend', ({ s, req }) => api(async () => {
    checkCsrf(s, req.headers['x-csrf-token']);
    const pre = requirePre(s);
    return app.tf.resend(pre.request_id, pre.token, clientIp(req));
  }));
  route('POST', '/api/2fa/recovery', ({ s, req, res, raw }) => api(async () => {
    checkCsrf(s, req.headers['x-csrf-token']);
    const pre = requirePre(s);
    const body = parseJson(raw);
    const row = await app.tf.useRecoveryCode(pre.request_id, pre.token, String(body.code ?? ''), clientIp(req));
    await completeLogin(s, await app.users.find(row.user_id), row, req, res);
    return { redirect: afterUrl };
  }));

  /* ------------------------------------------------------ API do aparelho (APK) */
  route('POST', '/api/device/pair', ({ req, raw }) => api(async () => {
    const b = parseJson(raw);
    return app.devices.pair(String(b.code || ''), String(b.public_key || ''), String(b.device_name || ''), clientIp(req));
  }));
  route('GET', '/api/device/status', ({ req, signedPath }) => api(async () => {
    const d = await app.devices.authenticate(req, signedPath, '', true);
    const u = await app.users.find(d.user_id);
    return {
      status: d.status, device_name: d.name, technician: u?.display_name || '', phone_masked: U.maskPhone(u?.phone_e164),
      fingerprint: Devices.shortFingerprint(d.key_fingerprint), server_time: now(),
    };
  }));
  route('GET', '/api/device/requests', ({ req, signedPath }) => api(async () => {
    const d = await app.devices.authenticate(req, signedPath, '');
    return { requests: await app.tf.pendingForUser(d.user_id), server_time: now() };
  }));
  route('POST', '/api/device/respond', ({ req, raw, signedPath }) => api(async () => {
    const d = await app.devices.authenticate(req, signedPath, raw);
    const b = parseJson(raw);
    return { request: await app.tf.respondFromDevice(d, String(b.request_id || ''), String(b.action || ''), String(b.code || '')) };
  }));
  route('GET', '/api/device/history', ({ req, signedPath }) => api(async () => {
    const d = await app.devices.authenticate(req, signedPath, '');
    return { history: await app.tf.history(d.user_id, 30) };
  }));
  route('POST', '/api/device/unlink', ({ req, raw, signedPath }) => api(async () => {
    const d = await app.devices.authenticate(req, signedPath, raw, true);
    await app.devices.revoke(d.id, d.user_id, 'desvinculado no aparelho');
    return { status: 'revoked' };
  }));

  /* ------------------------------------------------------- status / saúde */
  const startedAt = now();
  let motorCache = { at: 0, value: null };
  /** Verifica se cada motor da WhatsApp API responde (qualquer resposta HTTP = ligado). Cache de 30 s. */
  async function motorStatus() {
    if (motorCache.value && now() - motorCache.at < 30) return motorCache.value;
    const w = cfg.whatsapp || {};
    let list;
    if (Array.isArray(w.motors) && w.motors.length) list = w.motors;
    else if (w.mode === 'http') list = [{ name: w.name || 'principal', base_url: w.base_url, health_url: w.health_url }];
    else list = [];
    const value = await Promise.all(list.map(async (m) => {
      const url = m.health_url || (String(m.base_url || '').replace(/\/+$/, '') + '/');
      try {
        const r = await fetch(url, { method: 'GET', redirect: 'manual', signal: AbortSignal.timeout(3000) });
        await r.arrayBuffer().catch(() => null);
        return { name: String(m.name || 'motor'), state: 'online', label: 'Ligado' };
      } catch (e) {
        return { name: String(m.name || 'motor'), state: 'offline', label: 'Sem resposta' };
      }
    }));
    if (!value.length) value.push({ name: w.mode === 'simulated' ? 'Simulado (teste)' : 'Envio interno', state: 'unknown', label: 'Sem verificação' });
    motorCache = { at: now(), value };
    return value;
  }

  /** Público e mínimo: só diz que o servidor está no ar (sem dados). */
  route('GET', '/api/health', async () => json({ ok: true, service: 'wgtech-authenticator', time: now() }));

  /** Status completo, só para o celular vinculado (assinado). */
  route('GET', '/api/device/health', ({ req, signedPath }) => api(async () => {
    await app.devices.authenticate(req, signedPath, '');
    let dbOk = true;
    try { await app.db.q.one('SELECT 1 AS ok'); } catch (e) { dbOk = false; }
    const last = dbOk ? await app.db.q.one(
      "SELECT delivery_status, delivery_via, last_sent_at FROM wga_auth_requests WHERE delivery_status <> 'none' ORDER BY last_sent_at DESC, id DESC LIMIT 1",
    ) : null;
    const motors = await motorStatus();
    return {
      server: 'online',
      server_time: now(),
      uptime_seconds: now() - startedAt,
      database: dbOk ? 'ok' : 'erro',
      motors,
      whatsapp: {
        contract_confirmed: Boolean(cfg.whatsapp?.contract_confirmed) || cfg.whatsapp?.mode === 'simulated',
        last_delivery_status: last?.delivery_status || null,
        last_delivery_via: last?.delivery_via || null,
        last_delivery_at: last ? isoUtc(last.last_sent_at) : null,
      },
    };
  }));

  /* ---------------------------------------------------------------- despacho */
  function send(res, out, setCookie) {
    const headers = { ...out.headers };
    if (setCookie) headers['Set-Cookie'] = setCookie;
    res.writeHead(out.status, headers);
    res.end(out.body);
  }

  function serveAsset(res, rel) {
    const file = path.join(ASSETS, path.basename(rel));
    const ext = path.extname(file);
    if (!MIME[ext] || !fs.existsSync(file)) return false;
    res.writeHead(200, { 'Content-Type': MIME[ext], 'Cache-Control': 'public, max-age=3600', 'X-Content-Type-Options': 'nosniff' });
    fs.createReadStream(file).pipe(res);
    return true;
  }

  /** Handler compatível com http.createServer e com Express/Connect (app.use). */
  async function handler(req, res, next) {
    const url = new URL(req.url || '/', 'http://local');
    // Caminho completo (com prefixo de montagem do Express), usado na assinatura do APK.
    const fullPath = new URL(req.originalUrl || req.url || '/', 'http://local').pathname;
    let p = url.pathname.replace(/\/+$/, '') || '/';
    if (p.startsWith('/assets/') && req.method === 'GET') {
      if (serveAsset(res, p.slice(8))) return;
    }
    p = p.replace(/\.php$/, '').replace(/\/index$/, '/') || '/';
    if (p === '') p = '/';
    const fn = routes[`${req.method} ${p}`];
    if (!fn) {
      if (typeof next === 'function') return next();
      res.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8' });
      return res.end('Não encontrado');
    }
    try {
      const https = isHttps(req);
      // Em produção exige HTTPS, exceto no próprio computador (http://localhost), onde nada sai da máquina.
      if (isProd && !https && !(cfg.app?.allow_localhost_http !== false && isLocalDirect(req))) {
        res.writeHead(403, { 'Content-Type': 'text/plain; charset=utf-8' });
        return res.end('HTTPS obrigatório em produção.');
      }
      const raw = req.method === 'POST' ? await readBody(req) : '';
      const s = await app.sessions.start(req, https);
      const out = await fn({ req, res, s, method: req.method, raw, signedPath: fullPath });
      const cookie = await s.save();
      send(res, out, cookie);
    } catch (e) {
      if (e instanceof ApiError) return send(res, json({ ok: false, error: e.errorCode, message: e.message }, e.httpStatus));
      console.error('[wgtech-auth]', e && e.message);
      if (!res.headersSent) send(res, { status: 500, headers: { 'Content-Type': 'text/plain; charset=utf-8' }, body: 'Erro interno.' });
    }
  }

  /* -------------------------------------------------- integração Remote Pro */
  /** Middleware: exige a 2ª etapa concluída (use antes das rotas do Remote Pro). */
  function requireFullAuth({ api: isApi = false } = {}) {
    return async (req, res, next) => {
      try {
        const s = await app.sessions.start(req, isHttps(req));
        const auth = fullAuth(s);
        const cookie = await s.save();
        if (cookie) res.setHeader('Set-Cookie', cookie);
        if (auth) { req.wgaAuth = auth; return next(); }
        if (isApi) {
          res.writeHead(401, { 'Content-Type': 'application/json; charset=utf-8' });
          return res.end(JSON.stringify({ ok: false, error: 'second_factor_required', message: 'Login com verificação em duas etapas necessário.' }));
        }
        res.writeHead(303, { Location: s.data.wga_pre ? verifyUrl : loginUrl });
        return res.end();
      } catch (e) {
        return next(e);
      }
    };
  }

  /** No login do Remote Pro, depois de conferir a senha: inicia a 2ª etapa e redireciona. */
  async function beginSecondFactor(req, res, remoteUserId) {
    const s = await app.sessions.start(req, isHttps(req));
    const user = await app.users.findByExternal(remoteUserId);
    if (!user) {
      res.writeHead(403, { 'Content-Type': 'text/plain; charset=utf-8' });
      return res.end('Este técnico ainda não tem verificação em duas etapas configurada.');
    }
    try {
      const preToken = C.token(32);
      const ip = clientIp(req);
      const row = await app.tf.start(user, preToken, String(req.headers['user-agent'] || ''), ip);
      beginPre(s, Number(user.id), row.public_id, preToken);
      const cookie = await s.save();
      const h = { Location: verifyUrl };
      if (cookie) h['Set-Cookie'] = cookie;
      res.writeHead(303, h);
      return res.end();
    } catch (e) {
      if (!(e instanceof ApiError)) throw e;
      res.writeHead(e.httpStatus, { 'Content-Type': 'text/plain; charset=utf-8' });
      return res.end(e.message);
    }
  }

  async function logout(req, res) {
    const s = await app.sessions.start(req, isHttps(req));
    s.destroy();
    const cookie = await s.save();
    if (cookie) res.setHeader('Set-Cookie', cookie);
  }

  return { handler, requireFullAuth, beginSecondFactor, logout, app, close: () => app.db.close() };
}

function loadConfig(file) {
  const p = path.resolve(file || process.env.WGA_NODE_CONFIG || path.join(ROOT, 'config', 'config.js'));
  if (!fs.existsSync(p)) throw new Error(`Configuração ausente: ${p}. Copie config/config.example.js para config/config.js.`);
  return require(p);
}

module.exports = { createWgAuth, loadConfig, ROOT };
