@echo off
chcp 65001 >nul
schtasks /Query /TN "WG TECH Authenticator" /V /FO LIST | findstr /I "Status Ultimo Last"
echo.
powershell -NoProfile -Command "try { (Invoke-WebRequest -UseBasicParsing http://127.0.0.1:8088/api/health).Content } catch { 'Servidor NAO respondeu em http://127.0.0.1:8088' }"
echo.
echo Ultimas linhas do log:
powershell -NoProfile -Command "Get-Content -Tail 15 '%~dp0..\logs\servidor.log'"
pause
