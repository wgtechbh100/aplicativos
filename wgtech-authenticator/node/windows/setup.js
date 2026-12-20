'use strict';
/**
 * WG TECH Authenticator — assistente de configuração (Windows).
 *
 * Roda depois do instalador .exe (como administrador) e também pelo atalho
 * "Configurar WG TECH Authenticator". Pode ser repetido: pula o que já está feito.
 *
 *   setup.js              configuração completa
 *   setup.js --motores    só os endereços dos motores da WhatsApp API
 *   setup.js --whatsapp   só verificar/trocar o número do WhatsApp
 *   setup.js --inicio     só (re)instalar o início automático
 */
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const net = require('node:net');
const readline = require('node:readline');
const { spawnSync } = require('node:child_process');

const APP = path.resolve(__dirname, '..');            // ...\app
const BASE = path.resolve(APP, '..');                 // pasta de instalação
const CONFIG = path.join(APP, 'config', 'config.js');
const MARIADB_BIN = path.join(BASE, 'mariadb', 'bin');
const DATA = path.join(BASE, 'data', 'db');
const IS_WIN = process.platform === 'win32';
const DB_SERVICE = 'WGTechAuthDB';
const DB_PORT = 3417; // padrão; o assistente escolhe outra se estiver ocupada
const TASK = 'WG TECH Authenticator';
const ONLY = process.argv[2] || '';

const out = (s = '') => process.stdout.write(s + '\n');
const title = (s) => out(`\n━━━ ${s} ━━━`);

let rl = null; let closed = false; let muted = false; let curPrompt = '';
const queue = []; const waiters = [];
function getRl() {
  if (rl) return rl;
  rl = readline.createInterface({ input: process.stdin, output: process.stdout, terminal: Boolean(process.stdin.isTTY) });
  // Senhas: mostra * no lugar das letras.
  rl._writeToOutput = (s) => {
    if (!muted) return rl.output.write(s);
    if (s.includes(curPrompt)) return rl.output.write(curPrompt);
    return rl.output.write(s === '\r\n' || s === '\n' ? s : '*');
  };
  rl.on('line', (l) => (waiters.length ? waiters.shift()(l) : queue.push(l)));
  rl.on('close', () => { closed = true; while (waiters.length) waiters.shift()(''); });
  return rl;
}
function ask(question, { def = '', hidden = false } = {}) {
  const r = getRl();
  curPrompt = `${question}${def ? ` [${def}]` : ''}: `;
  muted = hidden && Boolean(process.stdin.isTTY);
  r.setPrompt(curPrompt);
  r.prompt();
  const done = (a) => { muted = false; if (!process.stdin.isTTY) process.stdout.write('\n'); return String(a).trim() || def; };
  if (queue.length) return Promise.resolve(done(queue.shift()));
  if (closed) return Promise.resolve(done(''));
  return new Promise((res) => waiters.push((l) => res(done(l))));
}
const yes = async (q, def = 's') => /^s/i.test(await ask(`${q} (s/n)`, { def }));

function defaults() {
  return {
    app: {
      env: 'production', base_url: 'http://localhost:8088', purpose: 'Acesso ao painel de suporte', timezone: 'America/Sao_Paulo',
      session_idle: 8 * 3600, trusted_proxies: ['127.0.0.1'], proxy_is_https: true, allow_localhost_http: true,
    },
    server: { host: '127.0.0.1', port: 8088 },
    db: { host: '127.0.0.1', port: DB_PORT, user: 'wgauth', password: '', database: 'wgtech_auth' },
    secrets: { hmac_key: crypto.randomBytes(32).toString('base64') },
    session: { name: 'WGTECHSESS', secure: true },
    whatsapp: {
      mode: 'http', endpoint: '/api/send', timeout: 8, contract_confirmed: false, motors: [],
      request: { phone_field: 'number', message_field: 'message', phone_format: 'digits', extra: {} },
      response: { success_path: 'success', success_value: true, id_path: 'id' },
    },
    integration: { after_login_url: 'painel.php', login_url: 'login.php', verify_url: 'verificar.php', on_complete: null },
  };
}

function loadConfig() {
  if (!fs.existsSync(CONFIG)) return defaults();
  delete require.cache[require.resolve(CONFIG)];
  const cur = require(CONFIG);
  const d = defaults();
  return { ...d, ...cur, db_admin: cur.db_admin, app: { ...d.app, ...cur.app }, whatsapp: { ...d.whatsapp, ...cur.whatsapp }, secrets: { ...d.secrets, ...cur.secrets } };
}

function saveConfig(cfg) {
  fs.mkdirSync(path.dirname(CONFIG), { recursive: true });
  const body = '/**\n * WG TECH Authenticator — configuração PRIVADA (gerada pelo assistente).\n'
    + ' * Para alterar com segurança, use o atalho "Configurar WG TECH Authenticator".\n */\n'
    + `module.exports = ${JSON.stringify(cfg, null, 2)};\n`;
  fs.writeFileSync(CONFIG, body, { mode: 0o600 });
  if (IS_WIN) {
    // Só o sistema (SYSTEM) e administradores leem a configuração (SIDs funcionam em Windows em português).
    spawnSync('icacls', [path.dirname(CONFIG), '/inheritance:r', '/grant:r', '*S-1-5-18:(OI)(CI)F', '*S-1-5-32-544:(OI)(CI)F'], { stdio: 'ignore' });
  }
}

/** true se ninguém está usando a porta (para o banco interno não brigar com outro MySQL). */
function portFree(port) {
  return new Promise((resolve) => {
    const srv = net.createServer();
    srv.once('error', () => resolve(false));
    srv.listen(port, '127.0.0.1', () => srv.close(() => resolve(true)));
  });
}

function waitPort(port, seconds) {
  const until = Date.now() + seconds * 1000;
  return new Promise((resolve) => {
    const tryOnce = () => {
      const s = net.connect(port, '127.0.0.1');
      s.once('connect', () => { s.destroy(); resolve(true); });
      s.once('error', () => { s.destroy(); if (Date.now() > until) resolve(false); else setTimeout(tryOnce, 1000); });
    };
    tryOnce();
  });
}

/* ----------------------------------------------------------------- banco */
async function setupDatabase(cfg) {
  const mysql = require('mysql2/promise');
  const canConnect = async (c) => {
    try { const conn = await mysql.createConnection({ ...c }); await conn.query('SELECT 1'); await conn.end(); return true; } catch (e) { return false; }
  };
  if (cfg.db.password && await canConnect(cfg.db)) { out('Banco de dados: OK.'); return; }

  title('Banco de dados');
  // 64 bits: mariadb-install-db.exe | 32 bits (MariaDB 10.3): mysql_install_db.exe
  const installDb = ['mariadb-install-db.exe', 'mysql_install_db.exe'].map((f) => path.join(MARIADB_BIN, f)).find((f) => fs.existsSync(f));
  const bundled = IS_WIN && Boolean(installDb);
  const svc = (...a) => spawnSync('sc', a, { stdio: 'ignore' });
  /** Porta do banco interno: a gravada no my.ini dele (ou a escolhida na criação). */
  const iniPort = () => {
    try { const m = fs.readFileSync(path.join(DATA, 'my.ini'), 'utf8').match(/^\s*port\s*=\s*(\d+)/m); return m ? Number(m[1]) : null; } catch (e) { return null; }
  };
  let port = cfg.db_admin?.port || iniPort() || DB_PORT;

  /** Cria (ou recria) o usuário do programa usando a senha de administrador do banco. */
  const createAppUser = async () => {
    const root = await mysql.createConnection({ host: '127.0.0.1', port, user: 'root', password: cfg.db_admin.password });
    const appPw = crypto.randomBytes(18).toString('base64url');
    await root.query('CREATE DATABASE IF NOT EXISTS wgtech_auth CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci');
    for (const host of ['127.0.0.1', 'localhost']) {
      await root.query('CREATE USER IF NOT EXISTS ?@? IDENTIFIED BY ?', ['wgauth', host, appPw]);
      await root.query('ALTER USER ?@? IDENTIFIED BY ?', ['wgauth', host, appPw]);
      await root.query('GRANT ALL PRIVILEGES ON wgtech_auth.* TO ?@?', ['wgauth', host]);
    }
    await root.query('FLUSH PRIVILEGES');
    await root.end();
    cfg.db = { host: '127.0.0.1', port, user: 'wgauth', password: appPw, database: 'wgtech_auth' };
    saveConfig(cfg);
  };

  const freshInstall = async () => {
    // A senha de administrador é gravada ANTES de tudo: se algo falhar, dá para continuar depois.
    // Escolhe uma porta que NENHUM outro programa (ex.: MySQL do motor) esteja usando.
    port = null;
    for (const p of [3417, 3418, 3419, 3427, 3437, 3447, 3457, 3467, 3477, 3487]) {
      if (await portFree(p)) { port = p; break; }
    }
    if (!port) throw new Error('Não achei uma porta livre para o banco interno.');
    out(`Porta do banco interno: ${port}`);
    cfg.db_admin = { user: 'root', password: crypto.randomBytes(18).toString('base64url'), port };
    saveConfig(cfg);
    out('Criando o banco de dados interno (MariaDB) como serviço do Windows...');
    fs.mkdirSync(path.dirname(DATA), { recursive: true });
    const r = spawnSync(installDb, [`--datadir=${DATA}`, `--service=${DB_SERVICE}`, `--port=${port}`, `--password=${cfg.db_admin.password}`], { stdio: 'inherit' });
    if (r.status !== 0) throw new Error('Não foi possível criar o banco interno.');
  };

  const startAndWait = async () => {
    svc('config', DB_SERVICE, 'start=', 'auto');
    svc('start', DB_SERVICE);
    out('Aguardando o banco ligar (pode levar até 2 minutos)...');
    if (!(await waitPort(port, 120))) throw new Error('O serviço do banco (WGTechAuthDB) não ligou. Reinicie o computador e rode o assistente de novo.');
  };

  const resetBundled = async () => {
    out('Recriando o banco interno do zero...');
    svc('stop', DB_SERVICE);
    await new Promise((r) => setTimeout(r, 4000));
    svc('delete', DB_SERVICE);
    // Espera o Windows remover o serviço antigo de verdade (senão não dá para criar outro com o mesmo nome).
    for (let i = 0; i < 30; i++) {
      if (spawnSync('sc', ['query', DB_SERVICE], { stdio: 'ignore' }).status === 1060) break;
      await new Promise((r) => setTimeout(r, 1000));
    }
    fs.rmSync(DATA, { recursive: true, force: true });
    delete cfg.db_admin;
  };

  if (bundled) {
    if (!fs.existsSync(path.join(DATA, 'my.ini'))) {
      await freshInstall();
      await startAndWait();
      await createAppUser();
      out('Banco interno criado e ligado (serviço "WGTechAuthDB", inicia com o Windows).');
      return;
    }
    await startAndWait();
    if (await canConnect(cfg.db)) { out('Banco de dados: OK.'); return; }
    if (cfg.db_admin?.password) {
      try { await createAppUser(); out('Usuário do banco recriado.'); return; } catch (e) { out(`Não consegui com a senha de administrador guardada (${e.code || e.message}).`); }
    }
    out('O banco interno ficou pela metade numa instalação anterior.');
    if (await yes('Recriar o banco interno agora? (é o recomendado na primeira instalação)', 's')) {
      await resetBundled();
      await freshInstall();
      await startAndWait();
      await createAppUser();
      out('Banco interno recriado e ligado.');
      return;
    }
  }
  out('Informe um MySQL/MariaDB já instalado:');
  cfg.db.host = await ask('Servidor', { def: cfg.db.host || '127.0.0.1' });
  cfg.db.port = Number(await ask('Porta', { def: String(cfg.db.port || 3306) }));
  cfg.db.database = await ask('Banco', { def: cfg.db.database || 'wgtech_auth' });
  cfg.db.user = await ask('Usuário', { def: cfg.db.user || 'wgauth' });
  cfg.db.password = await ask('Senha', { hidden: true });
  if (!(await canConnect(cfg.db))) throw new Error('Não consegui conectar com esses dados.');
  saveConfig(cfg);
}

function migrate() {
  const r = spawnSync(process.execPath, [path.join(APP, 'bin', 'wgtech.js'), 'migrate'], { stdio: 'inherit', env: { ...process.env, WGA_NODE_CONFIG: CONFIG } });
  if (r.status !== 0) throw new Error('Falha ao criar as tabelas.');
}

/* ---------------------------------------------------------------- motores */
async function setupMotors(cfg, force) {
  if (!force && cfg.whatsapp.motors.length) return;
  title('Motores da WG TECH WhatsApp API');
  out('Informe o endereço do motor como ESTE computador alcança (ex.: http://192.168.0.20:3000).');
  out('Se o motor roda neste mesmo computador, use http://127.0.0.1:PORTA');
  const old = cfg.whatsapp.motors;
  const bar = await ask('Motor PRINCIPAL (bar) - endereço', { def: old[0]?.base_url || '' });
  const barToken = await ask('Motor PRINCIPAL - token X-API-Token', { def: old[0]?.token ? '(manter)' : '', hidden: true });
  const casa = await ask('Motor RESERVA (casa) - endereço (Enter para nenhum)', { def: old[1]?.base_url || '' });
  const casaToken = casa ? await ask('Motor RESERVA - token X-API-Token (Enter = mesmo do principal)', { hidden: true }) : '';
  const keep = (v, o) => (v === '(manter)' ? o : v);
  cfg.whatsapp.motors = [{ name: 'Bar (principal)', base_url: bar.replace(/\/+$/, ''), token: keep(barToken, old[0]?.token), health_url: '' }];
  if (casa) cfg.whatsapp.motors.push({ name: 'Casa (reserva)', base_url: casa.replace(/\/+$/, ''), token: casaToken || keep(barToken, old[0]?.token), health_url: '' });
  cfg.whatsapp.endpoint = await ask('Rota de envio do motor', { def: cfg.whatsapp.endpoint || '/api/send' });
  saveConfig(cfg);
}

async function setupApiFormat(cfg) {
  out('\nFormato do JSON da sua API (Enter mantém o valor entre colchetes):');
  const rq = cfg.whatsapp.request; const rs = cfg.whatsapp.response;
  rq.phone_field = await ask('  Campo do número', { def: rq.phone_field });
  rq.message_field = await ask('  Campo do texto', { def: rq.message_field });
  rq.phone_format = (await ask('  Formato do número: digits (5531999998888) ou e164 (+5531999998888)', { def: rq.phone_format })) === 'e164' ? 'e164' : 'digits';
  rs.success_path = await ask('  Campo da resposta que indica sucesso', { def: rs.success_path });
  const v = await ask('  Valor desse campo quando dá certo', { def: String(rs.success_value) });
  rs.success_value = v === 'true' ? true : v === 'false' ? false : /^-?\d+$/.test(v) ? Number(v) : v;
  rs.id_path = await ask('  Campo do ID da mensagem (Enter = nenhum)', { def: rs.id_path || '' });
  saveConfig(cfg);
}

/* ------------------------------------------------------------ proprietário */
async function setupOwner(wga) {
  const users = await wga.app.db.q.all('SELECT * FROM wga_users WHERE is_owner = 1');
  if (users.length) { out(`Proprietário: ${users[0].username} (já cadastrado).`); return users[0]; }
  title('Seu usuário do painel');
  const username = await ask('Usuário (ex.: wagner)');
  const name = await ask('Seu nome', { def: username });
  let pw;
  for (;;) {
    pw = await ask('Senha (mín. 10 caracteres)', { hidden: true });
    if (pw.length < 10) { out('Senha curta demais.'); continue; }
    if (pw !== await ask('Repita a senha', { hidden: true })) { out('As senhas não conferem.'); continue; }
    break;
  }
  const id = await wga.app.users.create(username, pw, name, true, null);
  const codes = await wga.app.recovery.regenerate(id);
  out('\n==== CÓDIGOS DE RECUPERAÇÃO (uso único) ====');
  out('Servem para entrar se você perder o celular ou o WhatsApp cair.');
  out('ANOTE EM PAPEL AGORA. Eles não serão mostrados de novo.');
  codes.forEach((c, i) => out(`  ${String(i + 1).padStart(2, ' ')}. ${c}`));
  out('============================================');
  await ask('Depois de anotar, pressione Enter');
  return wga.app.users.find(id);
}

/* ---------------------------------------------- WhatsApp (testa o contrato) */
async function setupWhatsapp(wga, cfg, owner, force) {
  const { createSender } = require('../src/services');
  const { C, U } = require('../src/core');
  if (!force && owner.phone_verified_at && cfg.whatsapp.contract_confirmed) { out(`WhatsApp verificado: ${U.maskPhone(owner.phone_e164)}.`); return; }
  title('Seu WhatsApp');
  out('Vou mandar um código de teste pelo seu motor. Se chegar, o envio está configurado.');
  const phone = U.normalizePhone(await ask('Seu WhatsApp com DDD (ex.: 31999998888)', { def: owner.phone_e164 || '' }));
  if (!phone) { out('Número inválido.'); return; }
  for (;;) {
    cfg.whatsapp.contract_confirmed = true; // teste real: só fica true se o código chegar
    wga.app.sender = createSender(cfg, APP);
    const code = C.sixDigitCode();
    const res = await wga.app.sender(phone, `WG TECH Remote Pro\nCódigo de verificação do número: ${code}\nSe você não pediu, ignore.`);
    if (res.status === 'accepted') {
      out(`A API aceitou o envio${res.via ? ` (motor: ${res.via})` : ''}. Confira seu WhatsApp.`);
      const typed = C.normalizeDigits(await ask('Código que chegou (Enter se NÃO chegou)'));
      if (typed && C.safeEqual(typed, code)) {
        await wga.app.users.setVerifiedPhone(owner.id, phone);
        saveConfig(cfg);
        out(`WhatsApp verificado: ${U.maskPhone(phone)}. Envio confirmado.`);
        return;
      }
      out(typed ? 'Código diferente.' : 'A API aceitou, mas a mensagem não chegou: provavelmente os nomes dos campos são outros.');
    } else {
      out(`Envio não aceito: ${res.error}`);
    }
    cfg.whatsapp.contract_confirmed = false;
    saveConfig(cfg);
    const opt = await ask('1 = tentar de novo, 2 = ajustar formato do JSON, 3 = trocar endereços dos motores, 0 = deixar para depois', { def: '2' });
    if (opt === '0') { out('Sem WhatsApp verificado ainda não é possível entrar no painel. Rode o atalho "Verificar WhatsApp" depois.'); return; }
    if (opt === '2') await setupApiFormat(cfg);
    if (opt === '3') await setupMotors(cfg, true);
  }
}

/* ------------------------------------------------------- início automático */
async function setupAutostart(cfg) {
  if (!IS_WIN) { out('(Início automático só no Windows.)'); return; }
  title('Início automático');
  const start = path.join(__dirname, 'iniciar-servidor.cmd');
  const clean = path.join(__dirname, 'limpeza.cmd');
  spawnSync('schtasks', ['/End', '/TN', TASK], { stdio: 'ignore' });
  let r = spawnSync('schtasks', ['/Create', '/TN', TASK, '/TR', `"${start}"`, '/SC', 'ONSTART', '/RU', 'SYSTEM', '/RL', 'HIGHEST', '/F'], { stdio: 'inherit' });
  spawnSync('schtasks', ['/Create', '/TN', `${TASK} - Limpeza`, '/TR', `"${clean}"`, '/SC', 'HOURLY', '/RU', 'SYSTEM', '/F'], { stdio: 'ignore' });
  if (r.status !== 0) { out('Não consegui criar a tarefa. Rode este assistente como administrador.'); return; }
  spawnSync('powercfg', ['/change', 'standby-timeout-ac', '0'], { stdio: 'ignore' });
  spawnSync('powercfg', ['/change', 'hibernate-timeout-ac', '0'], { stdio: 'ignore' });
  r = spawnSync('schtasks', ['/Run', '/TN', TASK], { stdio: 'ignore' });
  const port = cfg.server?.port || 8088;
  if (await waitPort(port, 25)) {
    out(`Servidor ligado. Ele inicia sozinho com o Windows e reinicia se cair.`);
    out(`Painel neste computador: http://localhost:${port}/login.php`);
    spawnSync('cmd', ['/c', 'start', '', `http://localhost:${port}/login.php`], { stdio: 'ignore' });
  } else {
    out('O servidor não respondeu ainda. Veja o arquivo logs\\servidor.log na pasta do programa.');
  }
}

/* -------------------------------------------------------------------- main */
(async () => {
  out('WG TECH Authenticator — assistente de configuração');
  const cfg = loadConfig();
  if (!fs.existsSync(CONFIG)) saveConfig(cfg);
  try {
    if (ONLY === '--inicio') { await setupAutostart(cfg); return; }
    await setupDatabase(cfg);
    migrate();
    if (ONLY === '--wgapi') {
      // WG TECH WhatsApp API PRO: POST api.php?action=send, X-API-Token, JSON {instance_id, phone, message}
      title('WG TECH WhatsApp API PRO');
      out('Cole o TOKEN DA EMPRESA (painel da API → Integração API). Use o botão direito do mouse para colar.');
      out('Atenção: é o token da EMPRESA, não a chave do motor.');
      const tok = await ask('Token da empresa', { hidden: true });
      if (!tok) throw new Error('Token vazio.');
      const base = 'https://wgapi20.wginvestim634.web.zentexnode.com';
      const inst = (id) => ({ ...cfg.whatsapp.request, phone_field: 'phone', message_field: 'message', phone_format: 'digits', extra: { instance_id: id } });
      cfg.whatsapp.endpoint = '/api.php?action=send';
      cfg.whatsapp.request = inst(9);
      cfg.whatsapp.response = { success_path: 'auto', success_value: true, id_path: '' };
      cfg.whatsapp.motors = [
        { name: 'WhatsApp #9 (principal)', base_url: base, endpoint: '/api.php?action=send', token: tok, health_url: base + '/', request: inst(9) },
        { name: 'WhatsApp #5 (reserva)', base_url: base, endpoint: '/api.php?action=send', token: tok, health_url: base + '/', request: inst(5) },
      ];
      saveConfig(cfg);
      out('API configurada: instância 9 (principal) e 5 (reserva).');
    }
    if (ONLY === '--motores') { await setupMotors(cfg, true); }
    else await setupMotors(cfg, false);
    if (ONLY !== '--motores' && ONLY !== '--whatsapp' && ONLY !== '--wgapi') {
      title('Endereço para o celular');
      out('É o endereço HTTPS pelo qual o app acessa este computador de fora (ex.: Tailscale ou Cloudflare).');
      out('Se ainda não tem, deixe como está e ajuste depois pelo atalho "Configurar".');
      cfg.app.base_url = (await ask('Endereço', { def: cfg.app.base_url })).replace(/\/+$/, '');
      saveConfig(cfg);
    }
    const { createWgAuth } = require('../src');
    const wga = createWgAuth(cfg);
    try {
      const owner = await setupOwner(wga);
      await setupWhatsapp(wga, cfg, owner, ONLY === '--whatsapp' || ONLY === '--motores' || ONLY === '--wgapi');
    } finally {
      await wga.close();
    }
    if (!ONLY || ONLY === '--wgapi') await setupAutostart(cfg);
    out('\nTudo pronto. Para vincular o celular: entre no painel → Segurança → Gerar QR Code.');
  } catch (e) {
    out(`\nERRO: ${e.message}`);
    process.exitCode = 1;
  } finally {
    if (rl) rl.close();
  }
})();
