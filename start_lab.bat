@echo off
setlocal
cd /d "%~dp0"
where php >nul 2>nul || (echo PHP CLI must be on PATH. & exit /b 1)
echo Starting intentionally vulnerable lab on http://127.0.0.1:8080/
php -S 127.0.0.1:8080 -t lab
