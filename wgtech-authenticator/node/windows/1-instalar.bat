@echo off
chcp 65001 >nul
title WG TECH Authenticator - Instalacao
cd /d "%~dp0.."
echo.
echo === WG TECH Authenticator - instalacao no Windows ===
echo.
where node >nul 2>nul
if errorlevel 1 (
  echo [ERRO] Node.js nao encontrado. Instale a versao LTS em https://nodejs.org e rode este arquivo de novo.
  pause & exit /b 1
)
for /f "delims=" %%v in ('node -v') do echo Node.js encontrado: %%v
echo.
echo Instalando dependencias...
call npm install --omit=dev --no-audit --no-fund
if errorlevel 1 ( echo [ERRO] Falha no npm install. & pause & exit /b 1 )
if not exist logs mkdir logs
if not exist config\config.js (
  copy config\config.example.js config\config.js >nul
  echo.
  echo Arquivo config\config.js criado.
)
echo.
echo Sua chave secreta (cole em secrets.hmac_key no config.js):
node bin\wgtech.js key:generate
echo.
echo Agora o Bloco de Notas vai abrir o config.js. Preencha: banco (db), chave (hmac_key),
echo endereco do seu motor da WhatsApp API (whatsapp.base_url e token) e app.base_url.
echo Salve, feche o Bloco de Notas e rode 2-configurar.bat
echo.
pause
notepad config\config.js
