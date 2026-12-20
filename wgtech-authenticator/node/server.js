'use strict';
/**
 * Execução independente (fora da ZentexNode):  node server.js
 * Porta/host: config.server.port / config.server.host (padrão 127.0.0.1:8088).
 * Em produção, publique atrás de um proxy HTTPS (Nginx, Caddy ou Cloudflare Tunnel).
 */
const http = require('node:http');
const { createWgAuth, loadConfig } = require('./src');

const cfg = loadConfig();
const wga = createWgAuth(cfg);
const port = Number(process.env.PORT || cfg.server?.port || 8088);
const host = process.env.HOST || cfg.server?.host || '127.0.0.1';

http.createServer(wga.handler).listen(port, host, () => {
  console.log(`WG TECH Authenticator ouvindo em http://${host}:${port}`);
});
for (const sig of ['SIGINT', 'SIGTERM']) process.on(sig, () => wga.close().finally(() => process.exit(0)));
