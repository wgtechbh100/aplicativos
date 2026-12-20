'use strict';
/**
 * WG TECH Authenticator — cliente para o WG TECH Remote Pro (Node.js).
 * Protocolo WGSSO1: redirecionamento assinado com HMAC-SHA256 (chave compartilhada).
 *
 * Variáveis de ambiente (NUNCA no código nem no Git):
 *   WGAUTH_URL         ex.: https://wgauth.wginvestim634.web.zentexnode.com
 *   WGAUTH_SECRET      chave gerada no painel do Authenticator (Segurança → Integração com o Remote)
 *   WGAUTH_RETURN_URL  rota de retorno deste Remote, ex.: https://remote.seudominio.com.br/auth/wgauth/retorno
 */
const crypto = require('node:crypto');

const SKEW = 120; // segundos

function cfg() {
  const url = String(process.env.WGAUTH_URL || '').replace(/\/+$/, '');
  const secret = String(process.env.WGAUTH_SECRET || '');
  const ret = String(process.env.WGAUTH_RETURN_URL || '');
  if (!url || !secret || !ret) throw new Error('WGAUTH_URL, WGAUTH_SECRET e WGAUTH_RETURN_URL são obrigatórios');
  return { url, secret, ret };
}
const hmac = (secret, s) => crypto.createHmac('sha256', secret).update(s).digest('hex');
function safeEqual(a, b) {
  const x = Buffer.from(String(a)); const y = Buffer.from(String(b));
  return x.length === y.length && crypto.timingSafeEqual(x, y);
}

/**
 * Depois de conferir usuário e senha (SEM criar a sessão definitiva ainda):
 * guarda o pendente na sessão e devolve a URL para redirecionar o navegador.
 * @param {string} username  usuário do técnico no Remote
 * @param {object} session   objeto de sessão do Remote (ex.: request.session)
 */
function startUrl(username, session) {
  const { url, secret, ret } = cfg();
  const n = crypto.randomBytes(24).toString('base64url');
  const t = String(Math.floor(Date.now() / 1000));
  session.wgauthPending = { u: String(username), n, at: Number(t) };
  const s = hmac(secret, `WGSSO1\nstart\n${username}\n${ret}\n${n}\n${t}`);
  return `${url}/sso/iniciar.php?` + new URLSearchParams({ u: String(username), ret, n, t, s }).toString();
}

/**
 * Na rota de retorno (WGAUTH_RETURN_URL): confere a assinatura e o pendente da sessão.
 * Devolve { username, ref } se estiver tudo certo; senão lança erro. Só então crie a sessão definitiva.
 * @param {object} query    parâmetros da URL (u, n, t, ref, s)
 * @param {object} session  a MESMA sessão usada em startUrl
 */
function verifyReturn(query, session) {
  const { secret } = cfg();
  const p = session.wgauthPending;
  delete session.wgauthPending; // uso único
  const { u = '', n = '', t = '', ref = '', s = '' } = query || {};
  if (!p) throw new Error('Nenhum login pendente nesta sessão');
  if (!safeEqual(n, p.n) || !safeEqual(u, p.u)) throw new Error('Retorno não corresponde a este login');
  if (!/^\d+$/.test(String(t)) || Math.abs(Math.floor(Date.now() / 1000) - Number(t)) > SKEW) throw new Error('Retorno vencido');
  if (Math.floor(Date.now() / 1000) - p.at > 15 * 60) throw new Error('Login pendente expirou');
  if (!safeEqual(String(s).toLowerCase(), hmac(secret, `WGSSO1\nok\n${u}\n${n}\n${t}\n${ref}`))) throw new Error('Assinatura inválida');
  return { username: String(u), ref: String(ref) };
}

module.exports = { startUrl, verifyReturn };
