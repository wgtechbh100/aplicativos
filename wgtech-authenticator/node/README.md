# WG TECH Authenticator — servidor Node.js (ZentexNode)

Mesmas regras, mesmo banco e mesmo protocolo do APK da versão PHP. Veja a seção 10 do `MANUAL.md` e `examples/zentexnode.js`.

```
npm install --omit=dev
cp config/config.example.js config/config.js     # preencha
node bin/wgtech.js key:generate                  # cole em secrets.hmac_key
node bin/wgtech.js migrate
node bin/wgtech.js user:create wagner "Wagner" --owner --external=ID_REMOTE_PRO
node bin/wgtech.js phone:verify wagner +5511999998888
```
