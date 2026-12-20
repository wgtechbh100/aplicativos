@echo off
cd /d "%~dp0.."
set "NODE=node"
if exist "%~dp0..\..\runtime\node.exe" set "NODE=%~dp0..\..\runtime\node.exe"
if not exist logs mkdir logs
"%NODE%" bin\wgtech.js cleanup >> logs\limpeza.log 2>&1
