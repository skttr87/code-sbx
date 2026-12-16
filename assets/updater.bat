@echo off
setlocal
cd /d "%~dp0"
"%~dp0code-sbx.exe" update %*
set CODESBX_RC=%ERRORLEVEL%
echo.
if not %CODESBX_RC%==0 echo Update did not finish. Exit code: %CODESBX_RC%. Read the message above. If setup failed, run setup.bat again.
pause
exit /b %CODESBX_RC%
