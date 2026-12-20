/**
 * EXEMPLO — como ligar o WG TECH Authenticator dentro da sua ZentexNode (Express).
 * Copie os trechos para o arquivo principal da ZentexNode e ajuste os nomes.
 */
const express = require('express');
const { createWgAuth, loadConfig } = require('./wgtech-authenticator/node'); // caminho da pasta "node" deste projeto

const app = express();

// 1) Configuração. No modo "function" o código sai pela função de envio que a
//    WG TECH WhatsApp API já tem dentro da ZentexNode — sem HTTP e sem expor o token.
const cfg = loadConfig(__dirname + '/wgtech-authenticator/node/config/config.js');
cfg.whatsapp.mode = 'function';
cfg.whatsapp.send = async (phoneE164, text) => {
  // TROQUE pela função real do seu motor, ex.: whatsapp.sendText(numero, texto)
  const r = await minhaWhatsappApi.sendText(phoneE164.replace(/\D/g, ''), text);
  return { ok: r && r.success === true, id: r && r.id };   // ok = a API ACEITOU (não é prova de entrega)
};
const wga = createWgAuth(cfg);

// 2) Monte ANTES de express.json()/urlencoded(): o APK assina o corpo bruto da requisição.
app.use('/2fa', wga.handler);          // páginas: /2fa/login.php, /2fa/verificar.php, /2fa/admin.php; APIs do APK
app.use(express.json());

// 3) WG TECH WhatsApp API existente (continua igual)
// app.post('/api/send', ...);

// 4) Remote Pro: proteja as páginas e APIs do painel
// app.use('/painel', wga.requireFullAuth(), painelRouter);
// app.use('/api/painel', wga.requireFullAuth({ api: true }), painelApiRouter);

// 5) Se o login do Remote Pro já existe na ZentexNode, troque a criação da sessão definitiva por:
// app.post('/login', async (req, res) => {
//   const user = await conferirUsuarioESenha(req.body);          // seu código atual
//   if (!user) return res.status(401).send('Usuário ou senha inválidos');
//   return wga.beginSecondFactor(req, res, user.id);             // envia o WhatsApp e vai para a verificação
// });

app.listen(3000);
