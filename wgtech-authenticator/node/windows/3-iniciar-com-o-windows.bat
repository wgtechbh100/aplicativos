@echo off
chcp 65001 >nul
title WG TECH Authenticator - Inicio automatico
net session >nul 2>&1
if errorlevel 1 (
  echo Clique com o botao direito neste arquivo e escolha "Executar como administrador".
  pause & exit /b 1
)
set DIR=%~dp0
echo Criando tarefa que liga o servidor junto com o Windows (mesmo sem ninguem logado)...
schtasks /Create /TN "WG TECH Authenticator" /TR "\"%DIR%iniciar-servidor.cmd\"" /SC ONSTART /RU SYSTEM /RL HIGHEST /F
schtasks /Create /TN "WG TECH Authenticator - Limpeza" /TR "\"%DIR%limpeza.cmd\"" /SC HOURLY /RU SYSTEM /F
echo.
echo Evitando que o computador durma (para ficar ligado 24 horas na tomada)...
powercfg /change standby-timeout-ac 0
powercfg /change hibernate-timeout-ac 0
echo.
echo Ligando o servidor agora...
schtasks /Run /TN "WG TECH Authenticator"
timeout /t 4 /nobreak >nul
echo.
echo Abra no navegador deste computador:  http://localhost:8088/login.php
echo (Ative tambem "Reiniciar automaticamente apos queda de energia" na BIOS, se existir.)
pause
