#!/usr/bin/env node
'use strict';
/**
 * WG TECH Authenticator — comandos do proprietário (versão Node.js / ZentexNode).
 * Uso: node bin/wgtech.js <comando> [argumentos]
 */
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const readline = require('node:readline');

const [, , cmd = 'help', ...args] = process.argv;
const out = (s = '') => process.stdout.write(s + '\n');
const fail = (s) => { process.stderr.write(`ERRO: ${s}\n`); process.exit(1); };

if (cmd === 'key:generate') { out(crypto.randomBytes(32).toString('base64')); process.exit(0); }

const { createWgAuth, loadConfig, ROOT } = require('../src');
const { C, U, nowSql, localTime } = require('../src/core');
const { audit, Devices, RecoveryCodes } = require('../src/services');

let rl;
function lines() {
  if (!rl) {
    rl = readline.createInterface({ input: process.stdin, terminal: false });
    rl.buffer = []; rl.waiters = [];
    rl.on('line', (l) => (rl.waiters.length ? rl.waiters.shift()(l) : rl.buffer.push(l)));
    rl.on('close', () => { while (rl.waiters.length) rl.waiters.shift()(''); rl.closed = true; });
  }
  return rl;
}
function ask(q) {
  process.stdout.write(q);
  const r = lines();
  if (r.buffer.length) return Promise.resolve(r.buffer.shift().trim());
  if (r.closed) return Promise.resolve('');
  return new Promise((res) => r.waiters.push((l) => res(String(l).trim())));
}

(async () => {
  const cfg = loadConfig();
  const wga = createWgAuth(cfg);
  const app = wga.app;
  const q = app.db.q;
  const userArg = async (u) => {
    if (!u) fail('Informe o usuário.');
    const row = await app.users.findByUsername(u);
    if (!row) fail(`Usuário '${u}' não encontrado.`);
    return row;
  };
  const printRecovery = (codes) => {
    out(''); out('==== CÓDIGOS DE RECUPERAÇÃO (uso único) ====');
    out('Guarde em local seguro, fora do celular. Não serão mostrados novamente.');
    codes.forEach((c, i) => out(`  ${String(i + 1).padStart(2, ' ')}. ${c}`));
    out('============================================');
  };

  try {
    switch (cmd) {
      case 'migrate': {
        await q.run('CREATE TABLE IF NOT EXISTS wga_schema_migrations (version VARCHAR(100) PRIMARY KEY, applied_at DATETIME NOT NULL)');
        const dir = path.join(ROOT, 'migrations');
        for (const f of fs.readdirSync(dir).filter((x) => x.endsWith('.sql')).sort()) {
          if (await q.one('SELECT version FROM wga_schema_migrations WHERE version = ?', [f])) { out(`= ${f} (já aplicada)`); continue; }
          const sql = fs.readFileSync(path.join(dir, f), 'utf8').replace(/^--.*$/gm, '');
          for (const stmt of sql.split(';').map((s) => s.trim()).filter(Boolean)) await q.run(stmt);
          await q.run('INSERT INTO wga_schema_migrations (version, applied_at) VALUES (?, ?)', [f, nowSql()]);
          out(`+ ${f} aplicada`);
        }
        break;
      }
      case 'user:create': {
        const owner = args.includes('--owner');
        const ext = (args.find((a) => a.startsWith('--external=')) || '').slice(11) || null;
        const [username, name] = args.filter((a) => !a.startsWith('--'));
        if (!username || !name) fail('Uso: user:create <usuario> "<Nome>" [--owner] [--external=ID_REMOTE_PRO]');
        if (await app.users.findByUsername(username)) fail('Usuário já existe.');
        const pw = process.env.WGA_PASSWORD || await ask('Senha (mín. 10 caracteres): ');
        if (pw.length < 10) fail('Senha muito curta.');
        if (!process.env.WGA_PASSWORD && pw !== await ask('Repita a senha: ')) fail('As senhas não conferem.');
        const id = await app.users.create(username, pw, name, owner, ext);
        await audit(q, { event: 'user_created', result: 'ok', userId: id, via: 'cli', ip: 'cli' });
        out(`Usuário criado (id ${id})${owner ? ' como PROPRIETÁRIO.' : '.'}`);
        if (owner) printRecovery(await app.recovery.regenerate(id));
        out(`Próximo passo: node bin/wgtech.js phone:verify ${username} +55DDDNUMERO`);
        break;
      }
      case 'phone:verify': {
        const u = await userArg(args[0]);
        const phone = U.normalizePhone(args[1] || '');
        if (!phone) fail('Telefone inválido. Use +55DDDNUMERO.');
        let code = C.sixDigitCode();
        const res = await app.sender(phone, `WG TECH Remote Pro\nCódigo de verificação do número: ${code}\nSe você não pediu, ignore.`);
        if (res.status !== 'accepted') fail('Envio não aceito: ' + res.error);
        out(`Mensagem aceita pela WhatsApp API para ${U.maskPhone(phone)}.`);
        let ok = false;
        for (let i = 0; i < 3 && !ok; i++) {
          ok = C.safeEqual(code, C.normalizeDigits(await ask('Código recebido no WhatsApp: ')));
          if (!ok) out('Código incorreto.');
        }
        code = null;
        if (!ok) { await audit(q, { event: 'phone_verify', result: 'failed', userId: u.id, via: 'cli', ip: 'cli' }); fail('Número NÃO verificado.'); }
        await app.users.setVerifiedPhone(u.id, phone);
        await audit(q, { event: 'phone_verify', result: 'ok', userId: u.id, via: 'cli', detail: U.maskPhone(phone), ip: 'cli' });
        out('Número verificado e gravado: ' + U.maskPhone(phone));
        break;
      }
      case 'recovery:generate': {
        const u = await userArg(args[0]);
        printRecovery(await app.recovery.regenerate(u.id));
        break;
      }
      case 'pair:code': {
        const u = await userArg(args[0]);
        const p = await app.devices.createPairingCode(u.id);
        out(`Servidor: ${p.server}`);
        out(`Código de vinculação: ${p.code} (vale 5 minutos, uso único)`);
        break;
      }
      case 'device:list': {
        const u = await userArg(args[0]);
        for (const d of await app.devices.listForUser(u.id)) {
          out(`#${d.id}  ${d.status.padEnd(10)} ${d.name.padEnd(24)} impressão ${Devices.shortFingerprint(d.key_fingerprint)}  criado ${localTime(d.created_at)}`);
        }
        break;
      }
      case 'device:activate': {
        const u = await userArg(args[0]);
        await app.devices.activate(Number(args[1] || 0), u.id);
        out('Aparelho ativado.');
        break;
      }
      case 'device:revoke': {
        const u = await userArg(args[0]);
        await app.devices.revoke(Number(args[1] || 0), u.id, 'revogado pela linha de comando');
        out('Aparelho revogado.');
        break;
      }
      case 'whatsapp:test': {
        const phone = U.normalizePhone(args[0] || '');
        if (!phone) fail('Uso: whatsapp:test +55DDDNUMERO');
        const res = await app.sender(phone, 'WG TECH Remote Pro\nMensagem de teste da integração. Nenhuma ação necessária.');
        out(`Status: ${res.status}${res.messageId ? ` (id ${res.messageId})` : ''}${res.error ? ` — ${res.error}` : ''}`);
        out('Observação: "accepted" significa que a API aceitou o pedido; confirme no WhatsApp se a mensagem chegou.');
        process.exitCode = res.status === 'accepted' ? 0 : 1;
        break;
      }
      case 'cleanup': {
        await q.run("UPDATE wga_auth_requests SET status = 'expired', closed_at = ?, code_hmac = NULL WHERE status IN ('pending','approved') AND expires_at < ?", [nowSql(), nowSql(-300)]);
        await q.run('DELETE FROM wga_rate_limits WHERE window_start < ?', [nowSql(-86400)]);
        await q.run('DELETE FROM wga_device_nonces WHERE created_at < ?', [nowSql(-3600)]);
        await q.run("UPDATE wga_devices SET status = 'revoked', revoked_at = ?, revoked_reason = 'ativação expirada' WHERE status = 'pending' AND created_at < ?", [nowSql(), nowSql(-Devices.ACTIVATION_TTL)]);
        await app.sessions.cleanup();
        out('Limpeza concluída.');
        break;
      }
      default:
        out('WG TECH Authenticator — comandos:');
        out('  key:generate                         gera a chave secreta (secrets.hmac_key)');
        out('  migrate                              cria/atualiza as tabelas');
        out('  user:create <usuario> "<Nome>" --owner [--external=ID]   cria o técnico/proprietário');
        out('  phone:verify <usuario> +55DDDNUMERO  verifica o WhatsApp do técnico');
        out('  recovery:generate <usuario>          gera novos códigos de recuperação');
        out('  pair:code <usuario>                  código de vinculação manual (alternativa ao QR)');
        out('  device:list|device:activate|device:revoke <usuario> [id]');
        out('  whatsapp:test +55DDDNUMERO           testa o envio pela WhatsApp API');
        out('  cleanup                              manutenção (a cada hora)');
    }
  } catch (e) {
    process.stderr.write(`ERRO: ${e.message}\n`);
    process.exitCode = 1;
  } finally {
    if (rl) rl.close();
    await wga.close();
  }
})();
