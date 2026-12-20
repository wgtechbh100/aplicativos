@echo off
chcp 65001 >nul
net session >nul 2>&1
if errorlevel 1 ( echo Execute como administrador. & pause & exit /b 1 )
schtasks /End /TN "WG TECH Authenticator" >nul 2>&1
schtasks /Delete /TN "WG TECH Authenticator" /F
schtasks /Delete /TN "WG TECH Authenticator - Limpeza" /F
rem Fecha so o processo que usa a porta 8088 (nao mexe no motor da WhatsApp API).
powershell -NoProfile -Command "Get-NetTCPConnection -LocalPort 8088 -State Listen -ErrorAction SilentlyContinue | ForEach-Object { Stop-Process -Id $_.OwningProcess -Force }"
echo Servidor parado e inicio automatico removido.
pause
