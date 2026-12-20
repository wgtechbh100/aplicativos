@echo off
chcp 65001 >nul
rem Pede permissao de administrador se ainda nao tiver (precisa para configurar o servico).
net session >nul 2>&1
if errorlevel 1 (
  if "%~1"=="" (
    powershell -NoProfile -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
  ) else (
    powershell -NoProfile -Command "Start-Process -FilePath '%~f0' -ArgumentList '%~1' -Verb RunAs"
  )
  exit /b
)
title WG TECH Authenticator - Assistente de configuracao
cd /d "%~dp0.."
set "NODE=node"
if exist "%~dp0..\..\runtime\node.exe" set "NODE=%~dp0..\..\runtime\node.exe"
"%NODE%" windows\setup.js %*
echo.
pause
