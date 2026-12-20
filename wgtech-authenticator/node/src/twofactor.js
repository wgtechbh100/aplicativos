'use strict';
/**
 * Núcleo da verificação em duas etapas (mesmas regras da versão PHP).
 *
 * pending → approved (APK) → consumed (navegador original conclui)
 * pending → consumed (código no navegador ou recuperação)
 * pending → denied | expired | locked | cancelled   (encerrados para sempre)
 *
 * Toda transição roda em transação com SELECT ... FOR UPDATE.
 */
const { ApiError, C, U, nowSql, ts, now, isoUtc } = require('./core');
const { audit, SendResult } = require('./services');

const CODE_TTL = 180;
const REQUEST_TTL = 900;
const APPROVAL_TTL = 120;
const MAX_ATTEMPTS = 5;
const RESEND_GAP = 60;
const RETRY_GAP_FAILED = 10;
const MAX_SENDS = 6;

const STATUS_LABEL = {
  pending: 'Pendente', approved: 'Aprovada (aguardando navegador)', consumed: 'Acesso liberado', denied: 'Recusada',
  expired: 'Expirada', locked: 'Bloqueada (tentativas)', cancelled: 'Cancelada',
};
const VIA_LABEL = { browser_code: 'Código no painel', app_code: 'Código no aplicativo', recovery: 'Código de recuperação' };
const DELIVERY_MSG = {
  accepted: 'Código enviado para a WhatsApp API.',
  failed: 'A WhatsApp API não respondeu. O acesso continua bloqueado; tente novamente.',
  not_configured: 'Envio pelo WhatsApp ainda não configurado no servidor. O acesso continua bloqueado.',
};

class TwoFactor {
  constructor(app) { this.app = app; }
  get db() { return this.app.db; }

  /* ------------------------------------------------------------- início */
  async start(user, preToken, userAgent, ip) {
    if (!user.phone_e164 || !user.phone_verified_at) {
      throw new ApiError(409, 'phone_not_verified', 'O telefone deste técnico ainda não foi verificado. Rode: node bin/wgtech.js phone:verify');
    }
    await this.app.rl.enforce(`send:user:${user.id}`, 10, 3600, 'Limite de envios de código atingido para esta conta. Aguarde.');
    await this.app.rl.enforce(`send:ip:${ip}`, 20, 3600, 'Limite de envios de código atingido para este IP. Aguarde.');
    const publicId = C.token(32);
    await this.db.q.insert(
      `INSERT INTO wga_auth_requests (public_id, user_id, pre_session_hash, purpose, ref, browser, ip, phone_masked, expires_at, created_at)
       VALUES (?,?,?,?,?,?,?,?,?,?)`,
      [publicId, user.id, C.sha256(preToken), this.app.cfg.app.purpose || 'Acesso ao painel de suporte', C.ref(),
        U.browserSummary(userAgent), ip, U.maskPhone(user.phone_e164), nowSql(REQUEST_TTL), nowSql()],
    );
    const { row, gen, code } = await this.db.tx(async (q) => {
      const r = await this.lock(q, publicId);
      const [g, c] = await this.issueCode(q, r);
      return { row: r, gen: g, code: c };
    });
    await audit(this.db.q, { event: 'login_started', result: 'pending', userId: user.id, request: row, via: 'password', ip });
    await this.deliver(row, user, gen, code);
    return this.load(publicId);
  }

  /* ---------------------------------------------------------- navegador */
  async statusForBrowser(publicId, preToken) {
    const row = await this.db.tx(async (q) => {
      const r = await this.lockOwned(q, publicId, preToken);
      await this.closeIfDue(q, r);
      return r;
    });
    return this.publicView(row);
  }

  async resend(publicId, preToken, ip) {
    let user = null;
    const out = await this.db.tx(async (q) => {
      const row = await this.lockOwned(q, publicId, preToken);
      await this.closeIfDue(q, row);
      if (row.status !== 'pending') return { error: this.closedError(row) };
      const wait = this.resendWait(row);
      if (wait > 0) return { error: new ApiError(429, 'resend_wait', `Aguarde ${wait} s para reenviar.`, { resend_in: wait }) };
      if (Number(row.send_count) >= MAX_SENDS) return { error: new ApiError(429, 'resend_limit', 'Limite de reenvios atingido. Faça login novamente.') };
      if (!(await this.app.rl.hit(`send:user:${row.user_id}`, 10, 3600)) || !(await this.app.rl.hit(`send:ip:${ip}`, 20, 3600))) {
        return { error: new ApiError(429, 'rate_limited', 'Limite de envios atingido. Aguarde alguns minutos.') };
      }
      const [gen, code] = await this.issueCode(q, row);
      user = await q.one('SELECT * FROM wga_users WHERE id = ?', [row.user_id]);
      return { row, gen, code };
    });
    if (out.error) throw out.error;
    await audit(this.db.q, { event: 'code_resent', result: 'pending', request: out.row, detail: `geração ${out.gen}`, ip });
    await this.deliver(out.row, user, out.gen, out.code);
    return this.publicView(await this.load(publicId));
  }

  async verifyFromBrowser(publicId, preToken, codeInput, ip) {
    await this.app.rl.enforce(`verify:ip:${ip}`, 30, 900);
    const code = C.normalizeDigits(codeInput);
    if (code.length !== 6) throw new ApiError(422, 'code_format', 'Digite os 6 dígitos do código.');
    const out = await this.db.tx(async (q) => {
      const row = await this.lockOwned(q, publicId, preToken);
      await this.closeIfDue(q, row);
      if (row.status === 'approved') return { row: await this.consume(q, row, row.approved_via) };
      if (row.status !== 'pending') return { error: this.closedError(row) };
      const err = await this.checkCode(q, row, code, null, ip);
      if (err) return { error: err };
      await this.markApproved(q, row, 'browser_code', null);
      return { row: await this.consume(q, row, 'browser_code', ip) };
    });
    if (out.error) throw out.error;
    return out.row;
  }

  async completeAfterApproval(publicId, preToken) {
    const out = await this.db.tx(async (q) => {
      const row = await this.lockOwned(q, publicId, preToken);
      await this.closeIfDue(q, row);
      if (row.status === 'approved') return { row: await this.consume(q, row, row.approved_via) };
      if (row.status === 'pending') return { error: new ApiError(409, 'not_approved', 'Ainda aguardando confirmação.') };
      return { error: this.closedError(row) };
    });
    if (out.error) throw out.error;
    return out.row;
  }

  async useRecoveryCode(publicId, preToken, input, ip) {
    await this.app.rl.enforce(`verify:ip:${ip}`, 30, 900);
    const norm = C.normalizeAlnum(input);
    if (norm.length !== 10) throw new ApiError(422, 'code_format', 'O código de recuperação tem 10 caracteres (ex.: ABCDE-FGHJK).');
    const out = await this.db.tx(async (q) => {
      let row = await this.lockOwned(q, publicId, preToken);
      await this.closeIfDue(q, row);
      if (row.status !== 'pending') return { error: this.closedError(row) };
      row.attempts = Number(row.attempts) + 1;
      await q.run('UPDATE wga_auth_requests SET attempts = ? WHERE id = ?', [row.attempts, row.id]);
      const used = await q.run(
        'UPDATE wga_recovery_codes SET used_at = ?, used_request_id = ? WHERE user_id = ? AND code_hmac = ? AND used_at IS NULL',
        [nowSql(), row.id, row.user_id, this.app.recovery.hmac(row.user_id, norm)],
      );
      if (used.affectedRows === 1) {
        await this.markApproved(q, row, 'recovery', null);
        row = await this.consume(q, row, 'recovery', ip);
        const left = Number((await q.one('SELECT COUNT(*) c FROM wga_recovery_codes WHERE user_id = ? AND used_at IS NULL', [row.user_id])).c);
        await audit(q, { event: 'recovery_used', result: 'ok', request: row, via: 'recovery', detail: `restam ${left} códigos`, ip });
        return { row };
      }
      return { error: await this.wrongAttempt(q, row, 'recovery_invalid', null, ip) };
    });
    if (out.error) throw out.error;
    return out.row;
  }

  async cancel(publicId, preToken) {
    await this.db.tx(async (q) => {
      const row = await this.lockOwned(q, publicId, preToken);
      if (row.status === 'pending' || row.status === 'approved') {
        await this.close(q, row, 'cancelled');
        await audit(q, { event: 'cancelled', result: 'cancelled', request: row, via: 'browser' });
      }
    });
  }

  /* --------------------------------------------------------------- APK */
  async pendingForUser(userId) {
    const rows = await this.db.q.all(
      "SELECT * FROM wga_auth_requests WHERE user_id = ? AND status = 'pending' AND expires_at > ? ORDER BY created_at DESC, id DESC LIMIT 10",
      [userId, nowSql()],
    );
    return rows.map((r) => this.deviceView(r));
  }

  async respondFromDevice(device, publicId, action, codeInput) {
    await this.app.rl.enforce(`verify:device:${device.id}`, 30, 900);
    if (action !== 'confirm' && action !== 'deny') throw new ApiError(422, 'bad_action', 'Ação inválida.');
    const code = C.normalizeDigits(codeInput);
    if (action === 'confirm' && code.length !== 6) throw new ApiError(422, 'code_format', 'Digite os 6 dígitos do código.');
    const out = await this.db.tx(async (q) => {
      const row = await this.lock(q, String(publicId || ''));
      if (!row || Number(row.user_id) !== Number(device.user_id)) return { error: new ApiError(404, 'not_found', 'Solicitação não encontrada.') };
      await this.closeIfDue(q, row);
      if (row.status !== 'pending') return { error: this.closedError(row) };
      if (action === 'deny') {
        await this.close(q, row, 'denied');
        await audit(q, { event: 'denied', result: 'denied', request: row, via: 'app', deviceId: device.id });
        return { row };
      }
      const err = await this.checkCode(q, row, code, device.id);
      if (err) return { error: err };
      await this.markApproved(q, row, 'app_code', device.id);
      await audit(q, { event: 'approved', result: 'approved', request: row, via: 'app', deviceId: device.id });
      return { row };
    });
    if (out.error) throw out.error;
    return this.deviceView(out.row);
  }

  async history(userId, limit = 20) {
    const n = Math.max(1, Math.min(100, Number(limit) || 20));
    const rows = await this.db.q.all(`SELECT * FROM wga_auth_requests WHERE user_id = ? ORDER BY created_at DESC, id DESC LIMIT ${n}`, [userId]);
    return rows.map((r) => {
      const status = this.effectiveStatus(r);
      return {
        ref: r.ref, created_at: isoUtc(r.created_at), status, status_label: STATUS_LABEL[status] || status,
        via: r.approved_via, via_label: VIA_LABEL[r.approved_via] || null,
        browser: r.browser, ip: r.ip, phone_masked: r.phone_masked,
      };
    });
  }

  /* ---------------------------------------------------------- internos */
  async load(publicId) {
    const row = await this.db.q.one('SELECT * FROM wga_auth_requests WHERE public_id = ?', [publicId]);
    if (!row) throw new ApiError(404, 'not_found', 'Solicitação não encontrada.');
    return row;
  }

  lock(q, publicId) {
    return q.one('SELECT * FROM wga_auth_requests WHERE public_id = ? FOR UPDATE', [publicId]);
  }

  /** Só a pré-sessão que criou a solicitação pode vê-la ou concluí-la. */
  async lockOwned(q, publicId, preToken) {
    const row = await this.lock(q, String(publicId || ''));
    if (!row || !C.safeEqual(row.pre_session_hash, C.sha256(String(preToken || '')))) {
      throw new ApiError(404, 'not_found', 'Solicitação não encontrada. Faça login novamente.');
    }
    return row;
  }

  async issueCode(q, row) {
    const gen = Number(row.code_generation) + 1;
    const code = C.sixDigitCode(this.app.intSource);
    await q.run(
      `UPDATE wga_auth_requests SET code_hmac = ?, code_generation = ?, code_expires_at = ?, last_sent_at = ?, send_count = send_count + 1,
         delivery_status = 'none', delivery_message_id = NULL, delivery_error = NULL, delivery_via = NULL WHERE id = ?`,
      [C.codeHmac(this.app.key, row.public_id, gen, code), gen, nowSql(CODE_TTL), nowSql(), row.id],
    );
    row.code_generation = gen;
    row.send_count = Number(row.send_count) + 1;
    return [gen, code];
  }

  async deliver(row, user, gen, code) {
    const text = 'WG TECH Remote Pro\n'
      + `Código de acesso: ${code}\n`
      + `Solicitação: ${row.ref}\n`
      + 'Validade: 3 minutos.\n'
      + 'Digite o código somente no painel ou aplicativo WG TECH. Se você não iniciou esse acesso, recuse a solicitação no aplicativo.';
    let res;
    try {
      res = await this.app.sender(String(user?.phone_e164 || ''), text);
    } catch (e) {
      res = SendResult.failed('Erro inesperado no adaptador de envio.');
    }
    await this.db.q.run(
      'UPDATE wga_auth_requests SET delivery_status = ?, delivery_message_id = ?, delivery_error = ?, delivery_via = ? WHERE id = ? AND code_generation = ?',
      [res.status, res.messageId, res.error, res.via || null, row.id, gen],
    );
    await audit(this.db.q, { event: 'code_sent', result: res.status, request: row, via: 'whatsapp', detail: res.via ? `motor: ${res.via}` : res.error });
  }

  async checkCode(q, row, code, deviceId = null, ip = null) {
    if (!row.code_hmac || Number(row.code_generation) === 0) return new ApiError(409, 'no_code', 'Nenhum código ativo. Toque em "Reenviar código".');
    if (Number(row.attempts) >= MAX_ATTEMPTS) {
      await this.close(q, row, 'locked');
      return this.closedError(row);
    }
    if (ts(row.code_expires_at) <= now()) return new ApiError(410, 'code_expired', 'Código vencido. Toque em "Reenviar código" para receber outro.');
    row.attempts = Number(row.attempts) + 1;
    await q.run('UPDATE wga_auth_requests SET attempts = ? WHERE id = ?', [row.attempts, row.id]);
    const expected = C.codeHmac(this.app.key, row.public_id, Number(row.code_generation), code);
    if (C.safeEqual(row.code_hmac, expected)) return null;
    return this.wrongAttempt(q, row, 'code_invalid', deviceId, ip);
  }

  async wrongAttempt(q, row, errorCode, deviceId = null, ip = null) {
    const left = MAX_ATTEMPTS - Number(row.attempts);
    const via = deviceId ? 'app' : 'browser';
    if (left <= 0) {
      await this.close(q, row, 'locked');
      await audit(q, { event: 'locked', result: 'locked', request: row, via, deviceId, ip });
      return new ApiError(423, 'locked', 'Limite de 5 tentativas atingido. Esta solicitação foi encerrada; faça login novamente.');
    }
    await audit(q, { event: 'code_wrong', result: errorCode, request: row, via, deviceId, ip });
    const msg = errorCode === 'recovery_invalid' ? 'Código de recuperação inválido ou já usado.' : 'Código incorreto.';
    return new ApiError(422, errorCode, `${msg} ${left === 1 ? 'Resta 1 tentativa.' : `Restam ${left} tentativas.`}`, { attempts_left: left });
  }

  async markApproved(q, row, via, deviceId) {
    await q.run(
      "UPDATE wga_auth_requests SET status = 'approved', approved_at = ?, approved_via = ?, approved_device_id = ?, code_hmac = NULL WHERE id = ? AND status = 'pending'",
      [nowSql(), via, deviceId, row.id],
    );
    row.status = 'approved'; row.approved_at = nowSql(); row.approved_via = via;
  }

  async consume(q, row, via, ip = null) {
    const r = await q.run(
      "UPDATE wga_auth_requests SET status = 'consumed', closed_at = ?, code_hmac = NULL WHERE id = ? AND status = 'approved'",
      [nowSql(), row.id],
    );
    if (r.affectedRows !== 1) throw new Error('Transição inválida para consumed.');
    row.status = 'consumed';
    await audit(q, { event: 'login_completed', result: 'ok', request: row, via, ip });
    return row;
  }

  async close(q, row, status) {
    await q.run('UPDATE wga_auth_requests SET status = ?, closed_at = ?, code_hmac = NULL WHERE id = ?', [status, nowSql(), row.id]);
    row.status = status;
  }

  async closeIfDue(q, row) {
    const t = now();
    let due = row.status === 'pending' && ts(row.expires_at) <= t;
    if (row.status === 'approved' && (ts(row.approved_at) + APPROVAL_TTL <= t || ts(row.expires_at) + APPROVAL_TTL <= t)) due = true;
    if (due) {
      await this.close(q, row, 'expired');
      await audit(q, { event: 'expired', result: 'expired', request: row });
    }
  }

  closedError(row) {
    const msg = {
      consumed: 'Esta solicitação já foi concluída.',
      denied: 'Acesso recusado no aplicativo. Faça login novamente se foi você.',
      expired: 'Solicitação expirada. Faça login novamente.',
      locked: 'Limite de tentativas atingido. Faça login novamente.',
      cancelled: 'Solicitação cancelada.',
    }[row.status] || 'Solicitação encerrada.';
    return new ApiError(409, 'closed', msg, { status: row.status });
  }

  resendWait(row) {
    if (!row.last_sent_at) return 0;
    const gap = row.delivery_status === 'failed' || row.delivery_status === 'not_configured' ? RETRY_GAP_FAILED : RESEND_GAP;
    return Math.max(0, ts(row.last_sent_at) + gap - now());
  }

  effectiveStatus(r) {
    return r.status === 'pending' && ts(r.expires_at) <= now() ? 'expired' : r.status;
  }

  publicView(r) {
    const t = now();
    const status = this.effectiveStatus(r);
    return {
      status,
      ref: r.ref,
      purpose: r.purpose,
      phone_masked: r.phone_masked,
      code_expires_in: r.code_expires_at ? Math.max(0, ts(r.code_expires_at) - t) : 0,
      request_expires_in: Math.max(0, ts(r.expires_at) - t),
      resend_in: status === 'pending' ? this.resendWait(r) : 0,
      sends_left: Math.max(0, MAX_SENDS - Number(r.send_count)),
      attempts_left: Math.max(0, MAX_ATTEMPTS - Number(r.attempts)),
      delivery_status: r.delivery_status,
      delivery_message: (DELIVERY_MSG[r.delivery_status] || 'Enviando código…') + (r.delivery_status === 'accepted' && r.delivery_via ? ` (motor: ${r.delivery_via})` : ''),
      delivery_via: r.delivery_via || null,
    };
  }

  deviceView(r) {
    return {
      id: r.public_id, ref: r.ref, purpose: r.purpose, browser: r.browser, ip: r.ip,
      created_at: isoUtc(r.created_at), status: this.effectiveStatus(r),
      code_expires_in: r.code_expires_at ? Math.max(0, ts(r.code_expires_at) - now()) : 0,
      attempts_left: Math.max(0, MAX_ATTEMPTS - Number(r.attempts)),
      phone_masked: r.phone_masked,
    };
  }
}

module.exports = { TwoFactor, STATUS_LABEL, VIA_LABEL };
