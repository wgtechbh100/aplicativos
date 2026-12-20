# WG TECH Authenticator — Manual

Verificação em duas etapas do **WG TECH Remote Pro**: após usuário e senha, o servidor envia um código de 6 dígitos para o seu WhatsApp. Você confirma digitando o código **no painel** ou **no app WG TECH Authenticator** (Android).

## 1. Conteúdo do ZIP

```
node/           servidor Node.js para a ZentexNode (MySQL) — recomendado no seu caso
backend/        mesma coisa em PHP 8+ (alternativa para hospedagem PHP)
  config/       config.example.php  ← copie para config.php (PRIVADO)
  migrations/   001_schema.sql
  public/       pasta pública (login, verificação, painel demo, APIs)
  src/          código privado (fora da pasta pública)
  bin/          wgtech.php (comandos do proprietário)
  integration/  ponte para o Remote Pro + INTEGRACAO.md
  tests/        testes de ponta a ponta + WhatsApp API falsa
android/        projeto Android Studio (Kotlin + Gradle Wrapper)
MANUAL.md
```

## 2. Instalar o servidor

Requisitos: PHP 8.1+ com `pdo_mysql`, `openssl`, `curl`, `mbstring`; MySQL 8 ou MariaDB 10.5+; **HTTPS**.

1. Envie a pasta `backend/` para o servidor. A **raiz do site** deve apontar para `backend/public/`.
   *Hospedagem compartilhada:* copie o conteúdo de `public/` para `public_html/` e o resto para uma pasta acima (ex.: `/home/usuario/wgtech-auth/`). Depois edite `public_html/_boot.php` e troque `dirname(__DIR__)` pelo caminho dessa pasta.
2. Crie o banco e um usuário MySQL só para ele.
3. Copie `config/config.example.php` para `config/config.php` e preencha `db`, `app.base_url` (https) e:
   ```
   php bin/wgtech.php key:generate     → cole em secrets.hmac_key
   ```
4. Crie as tabelas: `php bin/wgtech.php migrate`
5. Crie o proprietário (você). **Anote os 10 códigos de recuperação** que aparecem — eles não são mostrados de novo:
   ```
   php bin/wgtech.php user:create wagner "Wagner" --owner --external=ID_NO_REMOTE_PRO
   ```
6. Verifique o seu WhatsApp (o número só é gravado se você digitar o código recebido):
   ```
   php bin/wgtech.php phone:verify wagner +5511999998888
   ```
7. Agende a manutenção (cron, a cada hora): `php /caminho/backend/bin/wgtech.php cleanup`

Sem acesso SSH? Rode os comandos pelo “Terminal” do cPanel, ou me peça uma versão com instalador web protegido.

## 3. Ativar a WG TECH WhatsApp API

O envio sai **somente do servidor PHP** (`POST /api/send` com cabeçalho `X-API-Token`). URL e token ficam em `config/config.php`; o app e o navegador nunca recebem o token.

**Falta o contrato real da sua API.** O adaptador (`src/Messaging/WgTechApiSender.php`) está isolado e **não envia nada** enquanto `whatsapp.contract_confirmed = false`. Para eu ativar o envio real, me envie (com o token apagado):

1. **Um exemplo de requisição que funciona hoje**: o JSON do corpo, com os nomes exatos dos campos do número e do texto, o formato do número (`5511999998888`, `+55…` ou `…@s.whatsapp.net`) e campos extras obrigatórios (instância/sessão).
2. **A resposta de sucesso** (JSON completo) e **uma resposta de erro** (ex.: instância desconectada), com os códigos HTTP.
3. Se a resposta diferencia “na fila” de “enviado/entregue”, e qual campo indica isso.

Se o formato for simples, você mesmo pode mapear em `whatsapp.request` / `whatsapp.response`, mudar `contract_confirmed` para `true` e testar:
```
php bin/wgtech.php whatsapp:test +5511999998888
```
Uma resposta HTTP 200 só significa que a API **aceitou** o pedido; o sistema registra “aceito”, nunca “entregue”. Se a API falhar, o login fica pendente com o botão “Tentar enviar novamente” — **falha de envio nunca libera o acesso**.

*Modo simulado (só desenvolvimento):* `app.env = development` e `whatsapp.mode = simulated` gravam a mensagem em `storage/dev-outbox/outbox.jsonl`. Em produção esse modo é bloqueado.

## 4. Gerar o APK no Windows

1. Instale o **Android Studio** (já inclui o JDK 17). Abra a pasta `android/` e aguarde a sincronização do Gradle (baixa as dependências na primeira vez).
2. **APK de teste** — no Terminal do Android Studio:
   ```
   gradlew.bat assembleDebug
   ```
   Arquivo: `android\app\build\outputs\apk\debug\app-debug.apk` (instala como “WG TECH Auth (teste)” e aceita `http://` da rede local).
3. **APK de produção assinado com a SUA chave** (crie uma vez e guarde a chave e as senhas com segurança — sem ela você não consegue atualizar o app):
   ```
   keytool -genkeypair -v -keystore C:\Users\SEU_USUARIO\chaves\wgtech-authenticator.jks -alias wgtech -keyalg RSA -keysize 4096 -validity 10000
   ```
   Copie `android\keystore.properties.example` para `android\keystore.properties`, preencha caminho e senhas, e rode:
   ```
   gradlew.bat assembleRelease
   ```
   Arquivo: `android\app\build\outputs\apk\release\app-release.apk` (só aceita servidor HTTPS).
4. Instale no celular (permita “instalar apps desconhecidos” para o gerenciador de arquivos).

O app pede apenas Internet e, ao ler o QR, a câmera. Não acessa contatos, SMS, notificações ou acessibilidade. Ele bloqueia capturas de tela para proteger as solicitações.

## 5. Primeiro login com código no WhatsApp

1. Acesse `https://seu-painel/login.php` e entre com usuário e senha.
2. A tela “Verificação em duas etapas” mostra a **referência** (ex.: `R7K2`), o telefone mascarado e o tempo restante.
3. No WhatsApp chega: código de acesso, a mesma referência e a validade de 3 minutos.
4. Digite o código no painel → o painel é liberado (a sessão é renovada).

## 6. Vincular o celular

1. Já logado, abra **Segurança e celulares vinculados** (`admin.php`) → **Gerar QR Code de vinculação** (uso único, vale 5 minutos).
2. No app: **Ler QR Code** (ou “Digitar código manualmente”: endereço do painel + código).
3. O app mostra uma **impressão digital** (ex.: `443D-02E5`). Confira se o painel mostra a mesma e toque em **Ativar**.
4. A partir daí, em cada login: abra o app (ou toque em Atualizar), confira a referência, o horário e o navegador, toque em **Confirmar com código** e digite o código do WhatsApp. O navegador que iniciou aquela tentativa libera sozinho. **Recusar acesso** encerra a tentativa definitivamente.

**Celular perdido:** entre com um código de recuperação (link “Perdi o celular…” na verificação), vá em Segurança → **Revogar** e vincule o novo celular. Gere novos códigos de recuperação se usar vários.

## 7. Regras de segurança aplicadas

- Código de 6 dígitos gerado com `random_int` (zeros à esquerda preservados); validade 3 min; só o **HMAC** fica no banco, com chave fora do banco.
- 5 tentativas por solicitação (compartilhadas entre painel e app); reenvio só após 60 s, invalida o código anterior e mantém a contagem; limites por conta e IP para login, envio e verificação.
- Pré-sessão só acessa a verificação; somente a pré-sessão que iniciou a tentativa pode concluí-la; a sessão é renovada ao liberar o painel. CSRF em todas as ações do navegador.
- Transições atômicas (`SELECT … FOR UPDATE`): confirmação simultânea gera uma única conclusão; recusada, consumida, expirada ou bloqueada fica encerrada.
- App: chave EC P-256 no Android Keystore (StrongBox quando houver); toda chamada é assinada, com carimbo de tempo e nonce contra repetição. Celular revogado é bloqueado na hora.
- Histórico com data, técnico, referência, resultado, navegador, IP e telefone mascarado. Nada de códigos, tokens ou texto da mensagem em logs.

## 8. Rodar os testes (opcional)

Com um banco **exclusivo de teste** (ele é apagado), crie um config de teste apontando para a WhatsApp API falsa (`http://127.0.0.1:8099`, token `token-de-teste`, `contract_confirmed => true`, `app.env => development`) e rode:
```
WGA_CONFIG=/caminho/config-teste.php php bin/wgtech.php migrate
WGA_CONFIG=/caminho/config-teste.php php tests/e2e_test.php
```

## 9. Gerar o APK no GitHub (sem Android Studio)

1. Envie para o repositório a pasta `wgtech-authenticator/` **e** a pasta `.github/` (na raiz do repositório).
2. Abra a aba **Actions** → **WG TECH Authenticator - APK** → **Run workflow** (também roda a cada alteração em `android/`).
3. Ao terminar (≈5–8 min), baixe o artefato **wgtech-authenticator-apk-teste** no fim da página do job (um .zip com o APK).
4. APK de produção assinado com a sua chave: crie o `.jks` (seção 4), converta para Base64 no PowerShell
   `[Convert]::ToBase64String([IO.File]::ReadAllBytes("C:\caminho\wgtech-authenticator.jks")) | Set-Clipboard`
   e cadastre em **Settings → Secrets and variables → Actions**: `KEYSTORE_BASE64`, `KEYSTORE_PASSWORD`, `KEY_ALIAS` (wgtech), `KEY_PASSWORD`.
   Nunca envie o `.jks` nem `keystore.properties` para o repositório.

## 10. Rodar na ZentexNode (Node.js)

A pasta `node/` é o servidor completo em Node.js 18+, com as mesmas regras, o mesmo banco MySQL e o mesmo protocolo do APK (o app não muda). Passou nos mesmos 82 testes da versão PHP.

1. Copie a pasta `node/` para dentro do projeto da ZentexNode (ex.: `zentexnode/wgtech-authenticator/node`) e rode lá dentro `npm install --omit=dev`.
2. `cp config/config.example.js config/config.js` e preencha banco, `app.base_url` (endereço HTTPS público, incluindo a subpasta, ex.: `https://zentex.seudominio.com.br/2fa`) e a chave (`node bin/wgtech.js key:generate`).
3. `node bin/wgtech.js migrate` → `user:create … --owner --external=ID` → `phone:verify …` (mesmos passos da seção 2, trocando `php bin/wgtech.php` por `node bin/wgtech.js`).
4. No arquivo principal da ZentexNode (Express), siga `examples/zentexnode.js`:
   - `app.use('/2fa', wga.handler)` **antes** de `express.json()`;
   - envio do código pela WhatsApp API **interna** (`whatsapp.mode = 'function'`), sem HTTP e sem expor o token. Também funciona em `mode: 'http'` apontando para `http://127.0.0.1:PORTA/api/send`;
   - `wga.requireFullAuth()` nas rotas do Remote Pro e `wga.beginSecondFactor(req, res, idDoUsuario)` no login dele.
5. Reinicie a ZentexNode e acesse `https://…/2fa/login.php`. No app, o endereço do servidor é o mesmo `app.base_url`.
6. Agende `node bin/wgtech.js cleanup` a cada hora (cron ou `setInterval` na própria ZentexNode).

Sem a ZentexNode, rode sozinho com `node server.js` (porta em `config.server`) atrás de um proxy HTTPS.

**O que ainda depende do seu sistema:** o nome real da função de envio da sua WG TECH WhatsApp API (ou o contrato do `POST /api/send`) e o ponto de login do Remote Pro. Me envie esses trechos que eu deixo ligado.

## 11. Instalador .exe para Windows 10 (recomendado)

O GitHub gera um instalador único `WGTECH-Authenticator-Servidor-Setup-1.0.0.exe`, que já leva o Node.js e um banco de dados (MariaDB) embutidos. Você não precisa instalar mais nada.

**Gerar o .exe:** com as pastas `.github/` e `wgtech-authenticator/` no repositório, abra **Actions → WG TECH Authenticator - Instalador Windows (.exe) → Run workflow**. Ao terminar, baixe o artefato **WGTECH-Authenticator-Servidor-Setup** (um .zip com o .exe dentro). O próprio workflow testa o banco, o servidor e a instalação num Windows antes de entregar.

**Instalar:**
1. Rode o .exe como administrador (pasta padrão `C:\WGTech\Authenticator`).
2. No fim, deixe marcado **“Abrir o assistente de configuração”**. Ele:
   - cria o banco interno (serviço “WGTechAuthDB”, liga com o Windows);
   - pede o endereço e o token do motor **do bar (principal)** e **de casa (reserva)**;
   - cria o seu usuário e mostra os **10 códigos de recuperação** (anote em papel);
   - manda um código de teste no seu WhatsApp; se chegar e você digitar, o envio fica confirmado. Se não chegar, ele deixa ajustar os nomes dos campos do JSON da sua API ali mesmo;
   - liga o servidor junto com o Windows (reinicia sozinho se cair) e desativa a suspensão do PC.
3. Abra o atalho **WG TECH Painel** (http://localhost:8088/login.php).

**Atalhos no menu Iniciar:** Configurar · Verificar WhatsApp · Trocar endereços dos motores · Ver status do servidor · Pasta de logs.

**Atualizar:** rode o .exe novo por cima. Configuração, usuários e histórico são mantidos.
**Desinstalar:** pelo Windows. Os dados ficam em `C:\WGTech\Authenticator\data` (apague à mão se quiser).

**Celular fora de casa:** o servidor só atende o próprio PC (mais seguro). Para o app alcançar de fora, instale o **Tailscale** no PC e no celular e rode no PC (como administrador) `tailscale serve --bg 8088`. Use o endereço https://NOME-DO-PC.xxxx.ts.net que ele mostrar no atalho “Configurar” (Endereço para o celular) e gere o QR Code no painel.
