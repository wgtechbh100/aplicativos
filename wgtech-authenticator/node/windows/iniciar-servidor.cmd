@echo off
rem Mantem o servidor rodando: se cair, reinicia em 5 segundos.
cd /d "%~dp0.."
set "NODE=node"
if exist "%~dp0..\..\runtime\node.exe" set "NODE=%~dp0..\..\runtime\node.exe"
if not exist logs mkdir logs
:loop
echo [%date% %time%] iniciando servidor >> logs\servidor.log
"%NODE%" server.js >> logs\servidor.log 2>&1
echo [%date% %time%] servidor parou, reiniciando em 5 s >> logs\servidor.log
rem (ping em vez de timeout: funciona tambem sem janela, como tarefa do sistema)
ping -n 6 127.0.0.1 >nul
goto loop
