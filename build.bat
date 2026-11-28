@echo off
setlocal
cd /d "%~dp0"
where go >nul 2>nul || (echo Go toolchain is required. & exit /b 1)
go build -o vulnora.exe ./cmd/vulnora
if errorlevel 1 exit /b 1
echo Built vulnora.exe
