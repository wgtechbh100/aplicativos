@echo off
chcp 65001 >nul
title WG TECH Authenticator - Configuracao
cd /d "%~dp0.."
echo === Criando as tabelas no banco ===
node bin\wgtech.js migrate
if errorlevel 1 ( echo [ERRO] Confira os dados do banco em config\config.js & pause & exit /b 1 )
echo.
set /p WUSER=Usuario de login do painel (ex.: wagner): 
set /p WNAME=Seu nome (ex.: Wagner): 
echo.
echo === Criando o proprietario. ANOTE os 10 codigos de recuperacao que vao aparecer! ===
node bin\wgtech.js user:create %WUSER% "%WNAME%" --owner
echo.
set /p WPHONE=Seu WhatsApp com DDD (ex.: +5531999998888): 
echo === Enviando um codigo para confirmar o seu WhatsApp ===
node bin\wgtech.js phone:verify %WUSER% %WPHONE%
echo.
echo Pronto. Agora rode 3-iniciar-com-o-windows.bat como Administrador.
pause
