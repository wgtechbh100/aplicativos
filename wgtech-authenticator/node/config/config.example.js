/**
 * WG TECH Authenticator (Node.js / ZentexNode) — configuração PRIVADA.
 * Copie para config/config.js. Nunca publique este arquivo.
 * Gere a chave com:  node bin/wgtech.js key:generate
 */
module.exports = {
  app: {
    env: 'production',                       // 'development' habilita o modo simulado do WhatsApp
    base_url: 'https://painel.seudominio.com.br', // URL pública (vai no QR Code de vinculação)
    purpose: 'Acesso ao painel de suporte',
    timezone: 'America/Sao_Paulo',
    session_idle: 8 * 3600,
    // IPs do proxy reverso confiável (Nginx/Cloudflare Tunnel) que informa X-Forwarded-For/Proto.
    trusted_proxies: ['127.0.0.1'],
    // O túnel (Tailscale "serve" / Cloudflare Tunnel) entrega HTTPS e repassa para cá em http local.
    proxy_is_https: true,
    // No próprio computador, http://localhost:8088 funciona sem HTTPS (nada sai da máquina).
    allow_localhost_http: true,
  },

  // Servidor no seu Windows. 127.0.0.1 = só o próprio PC e o túnel enxergam (mais seguro).
  server: { host: '127.0.0.1', port: 8088 },

  db: { host: '127.0.0.1', port: 3306, user: 'wgauth', password: '', database: 'wgtech_auth' },

  secrets: {
    hmac_key: '', // 32 bytes em base64 — node bin/wgtech.js key:generate
  },

  session: { name: 'WGTECHSESS', secure: true },

  whatsapp: {
    /**
     * 'http'      → POST {base_url}{endpoint} com X-API-Token no SEU MOTOR (ex.: http://127.0.0.1:3000/api/send).
     * 'function'  → uso avançado: função de envio injetada (quando embutido no mesmo processo Node).
     * 'simulated' → somente desenvolvimento.
     */
    mode: 'http',
    endpoint: '/api/send',
    // Motores da WG TECH WhatsApp API, em ordem de preferência. Se o primeiro não aceitar,
    // o código sai pelo próximo. Use o endereço que ESTE computador alcança (IP da rede ou túnel).
    motors: [
      { name: 'Bar (principal)', base_url: 'http://IP-DO-PC-DO-BAR:3000', token: '', health_url: '' },
      { name: 'Casa (reserva)', base_url: 'http://127.0.0.1:3000', token: '', health_url: '' },
    ],
    timeout: 8,   // segundos de espera por motor antes de tentar o reserva
    // Só mude para true depois de conferir o contrato real da sua API (MANUAL.md).
    contract_confirmed: false,
    request: { phone_field: 'number', message_field: 'message', phone_format: 'digits', extra: {} },
    response: { success_path: 'success', success_value: true, id_path: 'id' },
    // health_url de cada motor: endereço só para saber se está ligado (qualquer resposta = ligado).
    // Se vazio, usa o base_url.

    // Modo 'function': exemplo (ajuste para a função real da sua WG TECH WhatsApp API).
    // send: async (phoneE164, text) => {
    //   const r = await minhaApi.sendText(phoneE164.replace(/\D/g, ''), text);
    //   return { ok: r.success === true, id: r.id };
    // },
  },

  integration: {
    after_login_url: 'painel.php',
    login_url: 'login.php',
    verify_url: 'verificar.php',
    // Chamada ao liberar o painel. Ex.: on_complete: (user, req) => { req.session.userId = user.external_user_id; }
    on_complete: null,
  },
};
