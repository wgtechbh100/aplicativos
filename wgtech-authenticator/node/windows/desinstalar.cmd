@echo off
rem Chamado pelo desinstalador: para o servidor e remove tarefas e o servico do banco.
rem Os dados (pasta data) e a configuracao NAO sao apagados.
schtasks /End /TN "WG TECH Authenticator" >nul 2>&1
schtasks /Delete /TN "WG TECH Authenticator" /F >nul 2>&1
schtasks /Delete /TN "WG TECH Authenticator - Limpeza" /F >nul 2>&1
powershell -NoProfile -Command "Get-NetTCPConnection -LocalPort 8088 -State Listen -ErrorAction SilentlyContinue | ForEach-Object { Stop-Process -Id $_.OwningProcess -Force }"
sc stop WGTechAuthDB >nul 2>&1
ping -n 4 127.0.0.1 >nul
sc delete WGTechAuthDB >nul 2>&1
exit /b 0
