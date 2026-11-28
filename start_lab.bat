@echo off
setlocal
cd /d "%~dp0"
set "PHP_BIN="
if defined PHP_EXE set "PHP_BIN=%PHP_EXE%"
if not defined PHP_BIN (
  where php.exe >nul 2>nul
  if not errorlevel 1 set "PHP_BIN=php"
)
if not defined PHP_BIN if exist "C:\php\php.exe" set "PHP_BIN=C:\php\php.exe"
if not defined PHP_BIN (
  echo PHP CLI not found. Add PHP to PATH, install PHP in C:\php\php.exe, or set PHP_EXE.
  exit /b 1
)
echo Starting intentionally vulnerable lab on http://127.0.0.1:8080/
echo Lab is for authorized loopback testing only. Stop with Ctrl+C.
"%PHP_BIN%" -S 127.0.0.1:8080 -t lab
