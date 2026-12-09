@echo off
setlocal
cd /d "%~dp0"
start "" "%~dp0code-sbx.exe" diagnose %*
exit /b 0
