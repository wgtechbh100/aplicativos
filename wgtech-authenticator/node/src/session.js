'use strict';
/**
 * Sessão do navegador guardada no MySQL (tabela wga_sessions).
 * O cookie leva um token aleatório; o banco guarda só o SHA-256 dele.
 *  - data.wga_pre : pré-sessão (só operações de verificação)
 *  - data.wga_auth: sessão completa (painel liberado)
 */
const { C, nowSql, ts, now } = require('./core');

const MAX_AGE = 24 * 3600;

function parseCookies(req) {
  const out = {};
  for (const part of String(req.headers.cookie || '').split(';')) {
    const i = part.indexOf('=');
    if (i > 0) out[part.slice(0, i).trim()] = decodeURIComponent(part.slice(i + 1).trim());
  }
  return out;
}

class Session {
  constructor(store, token, data, https) {
    this.store = store;
    this.token = token;
    this.oldToken = null;
    this.data = data;
    this.https = https;
    this.destroyed = false;
    this.initialJson = JSON.stringify(data);
  }

  /** Novo identificador de sessão (contra fixação de sessão). */
  regenerate() {
    if (this.token && !this.oldToken) this.oldToken = this.token;
    this.token = null;
  }

  destroy() {
    this.destroyed = true;
    this.data = {};
  }

  /** Grava e devolve o cabeçalho Set-Cookie (ou null). Chamar ANTES de responder. */
  async save() {
    const { db, cfg } = this.store.app;
    const name = cfg.session?.name || 'WGTECHSESS';
    const secure = cfg.session?.secure !== false && this.https;
    const attrs = `Path=/; HttpOnly; SameSite=Lax${secure ? '; Secure' : ''}`;
    if (this.destroyed) {
      for (const t of [this.token, this.oldToken]) if (t) await db.q.run('DELETE FROM wga_sessions WHERE id = ?', [C.sha256(t)]);
      return `${name}=; ${attrs}; Max-Age=0`;
    }
    if (this.oldToken) {
      await db.q.run('DELETE FROM wga_sessions WHERE id = ?', [C.sha256(this.oldToken)]);
    }
    if (Object.keys(this.data).length === 0 && !this.token) return null;
    // Nada mudou (ex.: consulta de status): não regrava.
    if (this.token && !this.oldToken && JSON.stringify(this.data) === this.initialJson) return null;
    let setCookie = null;
    if (!this.token) {
      this.token = C.token(32);
      setCookie = `${name}=${this.token}; ${attrs}`;
    }
    await db.q.run(
      'INSERT INTO wga_sessions (id, data, updated_at) VALUES (?,?,?) ON DUPLICATE KEY UPDATE data = VALUES(data), updated_at = VALUES(updated_at)',
      [C.sha256(this.token), JSON.stringify(this.data), nowSql()],
    );
    return setCookie;
  }
}

class SessionStore {
  constructor(app) { this.app = app; }

  async start(req, https) {
    const name = this.app.cfg.session?.name || 'WGTECHSESS';
    const cookie = parseCookies(req)[name];
    if (cookie && /^[A-Za-z0-9_-]{30,100}$/.test(cookie)) {
      const row = await this.app.db.q.one('SELECT data, updated_at FROM wga_sessions WHERE id = ?', [C.sha256(cookie)]);
      if (row && ts(row.updated_at) > now() - MAX_AGE) {
        let data = {};
        try { data = JSON.parse(row.data) || {}; } catch (e) { data = {}; }
        return new Session(this, cookie, data, https);
      }
    }
    // Identificador desconhecido: sessão nova (modo estrito).
    return new Session(this, null, {}, https);
  }

  cleanup() {
    return this.app.db.q.run('DELETE FROM wga_sessions WHERE updated_at < ?', [nowSql(-MAX_AGE)]);
  }
}

module.exports = { SessionStore, parseCookies };
