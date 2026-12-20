'use strict';
/**
 * Histórico, limites, usuários, códigos de recuperação, celulares e envio pelo WhatsApp.
 */
const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');
const bcrypt = require('bcryptjs');
const { ApiError, C, U, nowSql, ts, now } = require('./core');

/* ---------------------------------------------------------------- histórico */
/** NUNCA grava códigos, tokens, chaves ou o texto da mensagem. */
async function audit(q, { event, result, userId = null, request = null, via = null, deviceId = null, detail = null, ip = null }) {
  await q.run(
    `INSERT INTO wga_audit (created_at, user_id, request_id, request_ref, device_id, event, result, via, ip, phone_masked, detail)
     VALUES (?,?,?,?,?,?,?,?,?,?,?)`,
    [nowSql(), userId ?? request?.user_id ?? null, request?.id ?? null, request?.ref ?? null, deviceId, event, result, via,
      ip, request?.phone_masked ?? null, detail != null ? String(detail).slice(0, 255) : null],
  );
}

/* ------------------------------------------------------------------ limites */
class RateLimiter {
  constructor(db) { this.db = db; }
  bucket(b) { return C.sha256(b).slice(0, 40) + ':' + b.slice(0, 120); }
  async hit(b, max, windowSeconds) {
    const bucket = this.bucket(b);
    const n = nowSql(); const cutoff = nowSql(-windowSeconds);
    await this.db.q.run(
      `INSERT INTO wga_rate_limits (bucket, window_start, hits) VALUES (?, ?, 1)
       ON DUPLICATE KEY UPDATE hits = IF(window_start < ?, 1, hits + 1), window_start = IF(window_start < ?, ?, window_start)`,
      [bucket, n, cutoff, cutoff, n],
    );
    const row = await this.db.q.one('SELECT hits FROM wga_rate_limits WHERE bucket = ?', [bucket]);
    return Number(row?.hits || 0) <= max;
  }
  async enforce(b, max, windowSeconds, message = 'Muitas tentativas. Aguarde alguns minutos.') {
    if (!(await this.hit(b, max, windowSeconds))) throw new ApiError(429, 'rate_limited', message);
  }
}

/* ----------------------------------------------------------------- usuários */
const DUMMY_HASH = '$2b$10$ZTY4z6rNydC/O.zsyD3nyeWbk9rF/vfYzLYZnX9E6UOAuQlq9tqy.';
class Users {
  constructor(db) { this.db = db; }
  find(id) { return this.db.q.one('SELECT * FROM wga_users WHERE id = ?', [id]); }
  findByUsername(u) { return this.db.q.one('SELECT * FROM wga_users WHERE username = ?', [u]); }
  findByExternal(x) { return this.db.q.one('SELECT * FROM wga_users WHERE external_user_id = ?', [String(x)]); }
  /** Compatível com senhas criadas pela versão PHP ($2y$). Tempo constante para usuário inexistente. */
  async checkPassword(username, password) {
    const user = await this.findByUsername(username);
    const hash = String(user?.password_hash || DUMMY_HASH).replace(/^\$2y\$/, '$2b$');
    const ok = await bcrypt.compare(password, hash);
    return user && ok ? user : null;
  }
  async create(username, password, displayName, owner, externalId = null) {
    const hash = await bcrypt.hash(password, 11);
    return this.db.q.insert(
      'INSERT INTO wga_users (username, password_hash, display_name, is_owner, external_user_id, created_at) VALUES (?,?,?,?,?,?)',
      [username, hash, displayName, owner ? 1 : 0, externalId, nowSql()],
    );
  }
  setVerifiedPhone(id, e164) {
    return this.db.q.run('UPDATE wga_users SET phone_e164 = ?, phone_verified_at = ? WHERE id = ?', [e164, nowSql(), id]);
  }
}

/* ------------------------------------------------------- códigos de recuperação */
class RecoveryCodes {
  constructor(app) { this.app = app; }
  static COUNT = 10;
  hmac(userId, normalized) { return C.hmac(this.app.key, 'recovery', String(userId), normalized); }
  /** Gera um novo conjunto (invalida o anterior) e devolve os códigos UMA única vez. */
  regenerate(userId) {
    return this.app.db.tx(async (q) => {
      await q.run('DELETE FROM wga_recovery_codes WHERE user_id = ? AND used_at IS NULL', [userId]);
      const codes = [];
      for (let i = 0; i < RecoveryCodes.COUNT; i++) {
        const raw = C.randomString(10, C.CODE_ALPHABET);
        await q.run('INSERT INTO wga_recovery_codes (user_id, code_hmac, created_at) VALUES (?,?,?)', [userId, this.hmac(userId, raw), nowSql()]);
        codes.push(raw.slice(0, 5) + '-' + raw.slice(5));
      }
      await audit(q, { event: 'recovery_generated', result: 'ok', userId, detail: `${RecoveryCodes.COUNT} códigos` });
      return codes;
    });
  }
  async remaining(userId) {
    return Number((await this.app.db.q.one('SELECT COUNT(*) c FROM wga_recovery_codes WHERE user_id = ? AND used_at IS NULL', [userId])).c);
  }
}

/* ----------------------------------------------------------------- celulares */
const PAIR_TTL = 300; const ACTIVATION_TTL = 1800; const CLOCK_SKEW = 300;

class Devices {
  constructor(app) { this.app = app; }
  static PAIR_TTL = PAIR_TTL;
  static ACTIVATION_TTL = ACTIVATION_TTL;

  static canonical(method, p, tsStr, nonce, body) {
    return `WGTA1\n${method.toUpperCase()}\n${p}\n${tsStr}\n${nonce}\n${C.sha256(body)}`;
  }
  static shortFingerprint(fpr) {
    const f = String(fpr).slice(0, 8).toUpperCase();
    return f.slice(0, 4) + '-' + f.slice(4, 8);
  }

  async createPairingCode(userId) {
    const code = C.randomString(10, C.CODE_ALPHABET);
    await this.app.db.tx(async (q) => {
      await q.run('UPDATE wga_pairing_codes SET expires_at = ? WHERE user_id = ? AND used_at IS NULL AND expires_at > ?', [nowSql(), userId, nowSql()]);
      await q.run('INSERT INTO wga_pairing_codes (user_id, code_hmac, expires_at, created_at) VALUES (?,?,?,?)', [userId, C.hmac(this.app.key, 'pair', code), nowSql(PAIR_TTL), nowSql()]);
    });
    await audit(this.app.db.q, { event: 'pairing_code_created', result: 'ok', userId });
    const base = String(this.app.cfg.app.base_url || '').replace(/\/+$/, '');
    return {
      code: code.slice(0, 5) + '-' + code.slice(5),
      server: base,
      qr_payload: `wgtechauth://pair?s=${encodeURIComponent(base)}&c=${code}`,
      expires_in: PAIR_TTL,
    };
  }

  async pair(codeInput, publicKeyB64, name, ip) {
    await this.app.rl.enforce(`pair:ip:${ip}`, 10, 900, 'Muitas tentativas de vinculação. Aguarde 15 minutos.');
    const code = C.normalizeAlnum(codeInput);
    const der = /^[A-Za-z0-9+/=]+$/.test(publicKeyB64 || '') ? Buffer.from(publicKeyB64, 'base64') : null;
    if (code.length !== 10 || !der || der.length < 60 || der.length > 200) throw new ApiError(422, 'bad_request', 'Dados de vinculação inválidos.');
    let pem;
    try {
      const key = crypto.createPublicKey({ key: der, format: 'der', type: 'spki' });
      if (key.asymmetricKeyType !== 'ec' || key.asymmetricKeyDetails?.namedCurve !== 'prime256v1') throw new Error('curve');
      pem = key.export({ format: 'pem', type: 'spki' });
    } catch (e) {
      throw new ApiError(422, 'bad_key', 'Chave do aparelho inválida (esperado EC P-256).');
    }
    name = String(name || '').replace(/[\x00-\x1F\x7F]/g, '').trim().slice(0, 80) || 'Celular Android';
    const fpr = C.sha256(der);
    const out = await this.app.db.tx(async (q) => {
      const pc = await q.one('SELECT * FROM wga_pairing_codes WHERE code_hmac = ? FOR UPDATE', [C.hmac(this.app.key, 'pair', code)]);
      if (!pc || pc.used_at !== null || ts(pc.expires_at) <= now()) {
        return { error: new ApiError(410, 'pairing_invalid', 'Código de vinculação inválido, vencido ou já usado. Gere outro no painel.') };
      }
      if (await q.one('SELECT id FROM wga_devices WHERE key_fingerprint = ?', [fpr])) return { error: new ApiError(409, 'key_exists', 'Esta chave já está cadastrada.') };
      const publicId = C.token(16);
      const deviceId = await q.insert(
        'INSERT INTO wga_devices (public_id, user_id, name, public_key_pem, key_fingerprint, status, created_at) VALUES (?,?,?,?,?,?,?)',
        [publicId, pc.user_id, name, pem, fpr, 'pending', nowSql()],
      );
      await q.run('UPDATE wga_pairing_codes SET used_at = ?, device_id = ? WHERE id = ?', [nowSql(), deviceId, pc.id]);
      return { deviceId, publicId, userId: pc.user_id };
    });
    if (out.error) {
      await audit(this.app.db.q, { event: 'device_pair', result: 'rejected', via: 'app', detail: out.error.errorCode, ip });
      throw out.error;
    }
    await audit(this.app.db.q, { event: 'device_pair', result: 'pending_activation', userId: out.userId, via: 'app', deviceId: out.deviceId, detail: name, ip });
    const user = await this.app.users.find(out.userId);
    return { device_id: out.publicId, status: 'pending', fingerprint: Devices.shortFingerprint(fpr), technician: user?.display_name || '' };
  }

  listForUser(userId) {
    return this.app.db.q.all('SELECT id, public_id, name, key_fingerprint, status, created_at, activated_at, revoked_at, revoked_reason, last_seen_at FROM wga_devices WHERE user_id = ? ORDER BY created_at DESC, id DESC', [userId]);
  }

  async activate(deviceId, ownerUserId) {
    const res = await this.app.db.tx(async (q) => {
      const d = await q.one('SELECT * FROM wga_devices WHERE id = ? AND user_id = ? FOR UPDATE', [deviceId, ownerUserId]);
      if (!d || d.status !== 'pending') return 'Aparelho não está aguardando ativação.';
      if (ts(d.created_at) + ACTIVATION_TTL <= now()) {
        await q.run("UPDATE wga_devices SET status = 'revoked', revoked_at = ?, revoked_reason = 'ativação expirada' WHERE id = ?", [nowSql(), deviceId]);
        return 'Prazo de ativação expirado. Vincule novamente.';
      }
      await q.run("UPDATE wga_devices SET status = 'active', activated_at = ? WHERE id = ?", [nowSql(), deviceId]);
      return null;
    });
    if (res !== null) throw new ApiError(409, 'activation_failed', res);
    await audit(this.app.db.q, { event: 'device_activated', result: 'ok', userId: ownerUserId, via: 'owner', deviceId });
  }

  async revoke(deviceId, userId, reason) {
    const r = await this.app.db.q.run(
      "UPDATE wga_devices SET status = 'revoked', revoked_at = ?, revoked_reason = ? WHERE id = ? AND user_id = ? AND status <> 'revoked'",
      [nowSql(), String(reason).slice(0, 80), deviceId, userId],
    );
    if (r.affectedRows === 1) await audit(this.app.db.q, { event: 'device_revoked', result: 'ok', userId, deviceId, detail: reason });
  }

  /** Valida a assinatura do APK. `signedPath` é o caminho completo da URL chamada. */
  async authenticate(req, signedPath, body, allowPending = false) {
    const h = req.headers;
    const publicId = String(h['x-wga-device'] || '');
    const tsStr = String(h['x-wga-timestamp'] || '');
    const nonce = String(h['x-wga-nonce'] || '');
    const sigB64 = String(h['x-wga-signature'] || '');
    const signature = /^[A-Za-z0-9+/]+=*$/.test(sigB64) ? Buffer.from(sigB64, 'base64') : null;
    if (!/^[A-Za-z0-9_-]{22}$/.test(publicId) || !/^\d+$/.test(tsStr) || !/^[A-Za-z0-9_-]{16,48}$/.test(nonce) || !signature || !signature.length) {
      throw new ApiError(401, 'device_auth', 'Requisição do aplicativo sem assinatura válida.');
    }
    if (Math.abs(now() - Number(tsStr)) > CLOCK_SKEW) throw new ApiError(401, 'clock_skew', 'Relógio do celular fora do horário. Ative a data/hora automática.');
    const q = this.app.db.q;
    const device = await q.one('SELECT * FROM wga_devices WHERE public_id = ?', [publicId]);
    if (!device) throw new ApiError(401, 'device_unknown', 'Aparelho não reconhecido. Vincule novamente.');
    const canonical = Devices.canonical(req.method, signedPath, tsStr, nonce, body);
    let valid = false;
    try { valid = crypto.verify('sha256', Buffer.from(canonical), device.public_key_pem, signature); } catch (e) { valid = false; }
    if (!valid) {
      await audit(q, { event: 'device_auth', result: 'bad_signature', userId: device.user_id, via: 'app', deviceId: device.id });
      throw new ApiError(401, 'device_auth', 'Assinatura inválida.');
    }
    if (device.status === 'revoked') throw new ApiError(403, 'device_revoked', 'Este celular foi revogado. Vincule novamente pelo painel.');
    if (device.status === 'pending' && !allowPending) throw new ApiError(403, 'device_pending', 'Aguardando ativação pelo proprietário no painel.');
    try {
      await q.run('INSERT INTO wga_device_nonces (device_id, nonce, created_at) VALUES (?,?,?)', [device.id, nonce, nowSql()]);
    } catch (e) {
      throw new ApiError(401, 'replay', 'Requisição repetida.');
    }
    await q.run('DELETE FROM wga_device_nonces WHERE device_id = ? AND created_at < ?', [device.id, nowSql(-2 * CLOCK_SKEW - 60)]);
    await q.run('UPDATE wga_devices SET last_seen_at = ? WHERE id = ?', [nowSql(), device.id]);
    return device;
  }
}

/* ------------------------------------------------------------ envio WhatsApp */
/**
 * Resultado: accepted (a API ACEITOU — não comprova entrega), failed ou not_configured.
 */
const SendResult = {
  accepted: (id) => ({ status: 'accepted', messageId: id != null ? String(id).slice(0, 128) : null, error: null }),
  failed: (e) => ({ status: 'failed', messageId: null, error: String(e).slice(0, 160) }),
  notConfigured: (e) => ({ status: 'not_configured', messageId: null, error: String(e).slice(0, 160) }),
};

function pathGet(obj, p) {
  if (!p) return undefined;
  let cur = obj;
  for (const part of String(p).split('.')) {
    if (cur === null || typeof cur !== 'object' || !(part in cur)) return undefined;
    cur = cur[part];
  }
  return cur;
}

/**
 * Modos:
 *  - "function":  função da própria ZentexNode, injetada em whatsapp.send(phoneE164, text)
 *  - "http":      POST {base_url}{endpoint} com cabeçalho X-API-Token
 *  - "simulated": somente desenvolvimento (grava em storage/dev-outbox/outbox.jsonl)
 */
function createSender(cfg, rootDir) {
  const w = cfg.whatsapp || {};
  const mode = w.mode || 'http';

  if (mode === 'simulated') {
    return async (phone, text) => {
      if (cfg.app.env !== 'development') return SendResult.notConfigured('Modo simulado bloqueado fora de desenvolvimento.');
      const dir = path.join(rootDir, 'storage', 'dev-outbox');
      fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
      fs.appendFileSync(path.join(dir, 'outbox.jsonl'), JSON.stringify({ at: new Date().toISOString(), to: phone, text }) + '\n');
      return SendResult.accepted('sim-' + crypto.randomBytes(6).toString('hex'));
    };
  }

  const confirmed = () => (w.contract_confirmed ? null : SendResult.notConfigured('Contrato da WhatsApp API ainda não confirmado (whatsapp.contract_confirmed).'));

  if (mode === 'function') {
    return async (phone, text) => {
      const nc = confirmed(); if (nc) return nc;
      if (typeof w.send !== 'function') return SendResult.notConfigured('whatsapp.send não é uma função.');
      try {
        const r = await w.send(phone, text);
        const ok = typeof w.isAccepted === 'function' ? w.isAccepted(r) : r && r.ok === true;
        return ok ? SendResult.accepted(r?.id ?? r?.messageId ?? null) : SendResult.failed('WhatsApp API interna não confirmou o aceite.');
      } catch (e) {
        return SendResult.failed('WhatsApp API interna falhou.');
      }
    };
  }

  // Vários motores (ex.: bar = principal, casa = reserva): tenta em ordem até um aceitar.
  if (Array.isArray(w.motors) && w.motors.length) {
    const senders = w.motors.map((m) => ({
      name: String(m.name || m.base_url || 'motor').slice(0, 40),
      send: httpSender({ ...w, ...m, request: m.request || w.request, response: m.response || w.response }),
    }));
    return async (phone, text) => {
      const nc = confirmed(); if (nc) return nc;
      const errors = [];
      for (const s of senders) {
        const r = await s.send(phone, text);
        if (r.status === 'accepted') return { ...r, via: s.name };
        errors.push(`${s.name}: ${r.error}`);
      }
      return SendResult.failed(errors.join(' | '));
    };
  }

  const single = httpSender(w);
  return async (phone, text) => {
    const nc = confirmed(); if (nc) return nc;
    const r = await single(phone, text);
    return r.status === 'accepted' ? { ...r, via: String(w.name || 'principal').slice(0, 40) } : r;
  };
}

/** Envio HTTP para UM motor: POST {base_url}{endpoint} com X-API-Token. */
function httpSender(w) {
  return async (phoneE164, text) => {
    const base = String(w.base_url || '').replace(/\/+$/, '');
    if (!base || !w.token) return SendResult.notConfigured('URL ou token da WhatsApp API não configurados.');
    const reqCfg = w.request || {};
    const digits = String(phoneE164).replace(/\D/g, '');
    const payload = { ...(reqCfg.extra || {}) };
    payload[reqCfg.phone_field || 'number'] = reqCfg.phone_format === 'e164' ? '+' + digits : digits;
    payload[reqCfg.message_field || 'message'] = text;
    let res; let body;
    try {
      res = await fetch(base + (w.endpoint || '/api/send'), {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Accept: 'application/json', 'X-API-Token': w.token },
        body: JSON.stringify(payload),
        redirect: 'manual',
        signal: AbortSignal.timeout((w.timeout || 10) * 1000),
      });
      body = await res.text();
    } catch (e) {
      return SendResult.failed('WhatsApp API indisponível (erro de conexão).');
    }
    if (res.status < 200 || res.status >= 300) return SendResult.failed(`WhatsApp API respondeu HTTP ${res.status}.`);
    let json;
    try { json = JSON.parse(body); } catch (e) { return SendResult.failed('Resposta da WhatsApp API não é JSON.'); }
    const r = w.response || {};
    if (r.success_path === 'auto') {
      // Formato desconhecido: aceita, a menos que a resposta diga claramente que falhou.
      // (A entrega de verdade é confirmada no assistente, quando você digita o código recebido.)
      const st = String(json.status ?? '').toLowerCase();
      const failed = json.success === false || json.ok === false || (json.error && json.error !== false)
        || ['error', 'erro', 'fail', 'failed', 'falha'].includes(st);
      if (failed) return SendResult.failed(`WhatsApp API recusou: ${String(json.error || json.message || json.status || 'erro').slice(0, 100)}`);
      const id = json.id ?? json.message_id ?? json.messageId ?? json.data?.id ?? null;
      return SendResult.accepted(id != null && typeof id !== 'object' ? id : null);
    }
    const successPath = r.success_path || 'success';
    const expected = 'success_value' in r ? r.success_value : true;
    if (pathGet(json, successPath) !== expected) return SendResult.failed(`WhatsApp API não confirmou o aceite (campo ${successPath}).`);
    const id = pathGet(json, r.id_path || '');
    return SendResult.accepted(id != null && typeof id !== 'object' ? id : null);
  };
}

module.exports = { audit, RateLimiter, Users, RecoveryCodes, Devices, createSender, SendResult };
