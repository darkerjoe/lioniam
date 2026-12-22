@echo off
setlocal
powershell.exe -NoLogo -NoProfile -ExecutionPolicy Bypass -File "%~dp0scripts\stop-local-db.ps1" %*
exit /b %ERRORLEVEL%
