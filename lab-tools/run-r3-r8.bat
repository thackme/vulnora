@echo off
setlocal EnableExtensions
for %%I in ("%~dp0..") do set "ROOT=%%~fI"
if exist "%ROOT%\lab\upload-vulnerable\received\vulnora-r3-allowed.txt" goto stale
if exist "%ROOT%\lab\upload-vulnerable\received\vulnora-r3-exec.php" goto stale
pushd "%ROOT%" || exit /b 1
powershell.exe -NoProfile -ExecutionPolicy Bypass -File ".\lab-tools\Check-R3Lab.ps1"
if errorlevel 1 (
  popd
  exit /b 2
)
call ".\build.bat"
if errorlevel 1 (
  popd
  exit /b 1
)
if not exist "demo-results" mkdir "demo-results"
set "VULNORA_R8_AUTHZ_APPROVED=YES"
set "VULNORA_R8_LIFECYCLE_APPROVED=YES"
echo Running approved loopback R3 upload and R8 authorization workflows...
".\vulnora.exe" scan ^
  -u http://127.0.0.1:8080/ ^
  -scope path ^
  -r3-control-file ".\lab-tools\r3-approval-8080.json" ^
  -fi-canary r1-fi-canary.txt ^
  -fi-marker VULNORA_R1_PAIRED_CANARY_2026_65 ^
  -active -authorize-lab ^
  -max-pages 60 -max-requests 240 -max-active-requests 80 ^
  -timeout 10s ^
  -output ".\demo-results\lab-r3-r8.json"
set "rc=%ERRORLEVEL%"
popd
exit /b %rc%
:stale
echo R3 preflight blocked: an earlier upload proof is present.
echo Remove ONLY the disposable lab proof files if you own this lab:
echo   %ROOT%\lab\upload-vulnerable\received\vulnora-r3-allowed.txt
echo   %ROOT%\lab\upload-vulnerable\received\vulnora-r3-exec.php
echo After stopping PHP: powershell.exe -NoProfile -ExecutionPolicy Bypass -File ".\lab-tools\Reset-R3Lab.ps1" -LabRoot ".\lab"
echo Then restart PHP and rerun. No files have been deleted.
exit /b 2
