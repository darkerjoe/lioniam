@echo off
setlocal
powershell.exe -NoLogo -NoProfile -ExecutionPolicy Bypass -File "%~dp0scripts\dev-up.ps1" %*
exit /b %ERRORLEVEL%
