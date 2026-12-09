@echo off
setlocal
cd /d "%~dp0"
"%~dp0code-sbx.exe" setup %*
set CODESBX_RC=%ERRORLEVEL%
echo.
if not %CODESBX_RC%==0 echo Setup did not finish. Exit code: %CODESBX_RC%. Read the message above, fix it and run setup.bat again.
pause
exit /b %CODESBX_RC%
