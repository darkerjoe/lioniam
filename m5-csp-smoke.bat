@echo off
setlocal
powershell.exe -NoLogo -NoProfile -ExecutionPolicy Bypass -File "%~dp0scripts\m5-csp-smoke.ps1" %*
exit /b %ERRORLEVEL%
