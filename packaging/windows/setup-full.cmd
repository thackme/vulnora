@echo off
setlocal
title Vulnora Full Installation - Dependencies
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0setup-full.ps1"
set "RESULT=%ERRORLEVEL%"
echo.
if not "%RESULT%"=="0" echo Full dependency provisioning did not finish successfully. Review the errors above.
if "%RESULT%"=="0" echo Vulnora full installation dependency checks passed.
echo.
pause
exit /b %RESULT%
