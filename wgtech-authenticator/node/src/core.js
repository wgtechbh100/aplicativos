'use strict';
/**
 * Utilidades básicas: banco (MySQL), criptografia, formatação e erros HTTP.
 */
const crypto = require('node:crypto');
const mysql = require('mysql2/promise');

/* ------------------------------------------------------------------ erros */

class ApiError extends Error {
  constructor(httpStatus, errorCode, message, extra = {}) {
    super(message);
    this.httpStatus = httpStatus;
    this.errorCode = errorCode;
    this.extra = extra;
  }
}

/* ------------------------------------------------------------------- tempo */

/** Data UTC no formato do MySQL ('YYYY-MM-DD HH:MM:SS'), com deslocamento em segundos. */
function nowSql(plusSeconds = 0) {
  return new Date(Date.now() + plusSeconds * 1000).toISOString().slice(0, 19).replace('T', ' ');
}
/** Converte 'YYYY-MM-DD HH:MM:SS' (UTC) em segundos Unix. */
function ts(sql) {
  return sql ? Math.floor(Date.parse(String(sql).replace(' ', 'T') + 'Z') / 1000) : 0;
}
function now() {
  return Math.floor(Date.now() / 1000);
}
function isoUtc(sql) {
  return sql ? String(sql).replace(' ', 'T') + '+00:00' : null;
}
function localTime(sql, tz = 'America/Sao_Paulo') {
  if (!sql) return '—';
  const d = new Date(String(sql).replace(' ', 'T') + 'Z');
  const p = Object.fromEntries(new Intl.DateTimeFormat('pt-BR', {
    timeZone: tz, day: '2-digit', month: '2-digit', year: 'numeric',
    hour: '2-digit', minute: '2-digit', second: '2-digit', hour12: false,
  }).formatToParts(d).map((x) => [x.type, x.value]));
  return `${p.day}/${p.month}/${p.year} ${p.hour}:${p.minute}:${p.second}`;
}

/* --------------------------------------------------------------- criptografia */

const REF_ALPHABET = 'ACDEFGHJKMNPQRTUVWXY2346789';
const CODE_ALPHABET = 'ACDEFGHJKMNPQRTUVWXY2346789';

const C = {
  /** Código de 6 dígitos com zeros à esquerda preservados. */
  sixDigitCode: (intSource = null) => String(intSource ? intSource() : crypto.randomInt(0, 1000000)).padStart(6, '0'),
  token: (bytes = 32) => crypto.randomBytes(bytes).toString('base64url'),
  randomString(length, alphabet) {
    let out = '';
    for (let i = 0; i < length; i++) out += alphabet[crypto.randomInt(0, alphabet.length)];
    return out;
  },
  ref: () => C.randomString(4, REF_ALPHABET),
  sha256: (s) => crypto.createHash('sha256').update(s).digest('hex'),
  /** Mesmo formato do PHP: HMAC-SHA256(purpose \x1f parte1 \x1f parte2 ...). */
  hmac: (key, purpose, ...parts) => crypto.createHmac('sha256', key).update([purpose, ...parts].join('\x1f')).digest('hex'),
  codeHmac: (key, publicId, gen, code) => C.hmac(key, 'otp', publicId, String(gen), code),
  normalizeAlnum: (s) => String(s || '').replace(/[^A-Za-z0-9]/g, '').toUpperCase(),
  normalizeDigits: (s) => String(s || '').replace(/\D/g, ''),
  safeEqual(a, b) {
    const x = Buffer.from(String(a)); const y = Buffer.from(String(b));
    return x.length === y.length && crypto.timingSafeEqual(x, y);
  },
  REF_ALPHABET, CODE_ALPHABET,
};

/* ------------------------------------------------------------------ textos */

const U = {
  maskPhone(e164) {
    const d = String(e164 || '').replace(/\D/g, '');
    if (d.length < 8) return '••••';
    const last = d.slice(-4);
    if (d.startsWith('55') && d.length >= 12) return `+55 (${d.slice(2, 4)}) •••••-${last}`;
    return `+${d.slice(0, 2)} ••••••-${last}`;
  },
  normalizePhone(input) {
    let d = String(input || '').replace(/\D/g, '');
    if (d.length === 10 || d.length === 11) d = '55' + d;
    return d.length >= 12 && d.length <= 15 ? '+' + d : null;
  },
  browserSummary(ua = '') {
    let browser = 'Navegador desconhecido';
    const map = [
      [/Edg\/(\d+)/, 'Edge'], [/OPR\/(\d+)/, 'Opera'], [/Firefox\/(\d+)/, 'Firefox'],
      [/SamsungBrowser\/(\d+)/, 'Samsung Internet'], [/Chrome\/(\d+)/, 'Chrome'],
      [/Version\/(\d+).*Safari/, 'Safari'], [/curl\/(\d+)/, 'curl'],
    ];
    for (const [re, name] of map) {
      const m = ua.match(re);
      if (m) { browser = `${name} ${m[1]}`; break; }
    }
    let os = 'sistema desconhecido';
    if (ua.includes('Windows')) os = 'Windows';
    else if (ua.includes('Android')) os = 'Android';
    else if (ua.includes('iPhone') || ua.includes('iPad')) os = 'iOS';
    else if (ua.includes('Mac OS X')) os = 'macOS';
    else if (ua.includes('Linux')) os = 'Linux';
    return `${browser} · ${os}`.slice(0, 120);
  },
  e: (s) => String(s ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#039;' }[c])),
};

/* ------------------------------------------------------------------- banco */

class Q {
  constructor(exec) { this.exec = exec; }
  async run(sql, params = []) { const [r] = await this.exec.query(sql, params); return r; }
  async one(sql, params = []) { const r = await this.run(sql, params); return r[0] || null; }
  async all(sql, params = []) { return this.run(sql, params); }
  async insert(sql, params = []) { return (await this.run(sql, params)).insertId; }
}

class Db {
  constructor(cfg) {
    this.pool = mysql.createPool({
      host: cfg.host || '127.0.0.1',
      port: cfg.port || 3306,
      user: cfg.user,
      password: cfg.password,
      database: cfg.database,
      charset: 'utf8mb4',
      timezone: 'Z',
      dateStrings: true,
      connectionLimit: cfg.connectionLimit || 10,
      supportBigNumbers: true,
      bigNumberStrings: false,
    });
    this.pool.pool.on('connection', (conn) => conn.query("SET time_zone = '+00:00'"));
    this.q = new Q(this.pool);
  }

  /** Transação com nova tentativa em caso de deadlock. fn recebe um Q ligado à conexão. */
  async tx(fn) {
    for (let attempt = 1; ; attempt++) {
      const conn = await this.pool.getConnection();
      try {
        await conn.beginTransaction();
        const result = await fn(new Q(conn));
        await conn.commit();
        return result;
      } catch (e) {
        try { await conn.rollback(); } catch (_) { /* ignora */ }
        const deadlock = e && (e.errno === 1213 || e.errno === 1205);
        if (!deadlock || attempt >= 3) throw e;
        await new Promise((r) => setTimeout(r, 50 * attempt));
      } finally {
        conn.release();
      }
    }
  }

  close() { return this.pool.end(); }
}

module.exports = { ApiError, Db, Q, C, U, nowSql, ts, now, isoUtc, localTime };
