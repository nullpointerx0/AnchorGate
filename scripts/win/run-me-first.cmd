@echo off
setlocal
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0setup-device.ps1"
set "setupCode=%ERRORLEVEL%"
pause
exit /b %setupCode%
