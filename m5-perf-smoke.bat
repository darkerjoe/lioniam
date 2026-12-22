@echo off
setlocal
powershell.exe -NoLogo -NoProfile -ExecutionPolicy Bypass -File "%~dp0scripts\m5-perf-smoke.ps1" %*
exit /b %ERRORLEVEL%
