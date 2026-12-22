@echo off
setlocal
powershell.exe -NoLogo -NoProfile -ExecutionPolicy Bypass -File "%~dp0scripts\first-login.ps1" %*
exit /b %ERRORLEVEL%
