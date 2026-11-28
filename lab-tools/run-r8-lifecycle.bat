@echo off
setlocal EnableExtensions
for %%I in ("%~dp0..") do set "ROOT=%%~fI"
if not exist "%ROOT%\vulnora.exe" (
  call "%ROOT%\build.bat"
  if errorlevel 1 exit /b 1
)
pushd "%ROOT%" || exit /b 1
if not exist "demo-results" mkdir "demo-results"
set "VULNORA_R8_LIFECYCLE_APPROVED=YES"
echo Running exact loopback R8 session lifecycle fixture...
".\vulnora.exe" scan ^
  -u http://127.0.0.1:8080/r8-session-fixture.php ^
  -scope path ^
  -active -authorize-lab -auto-probes=false ^
  -max-pages 4 -max-requests 50 -max-active-requests 20 ^
  -timeout 10s ^
  -output ".\demo-results\lab-r8-lifecycle.json"
set "rc=%ERRORLEVEL%"
popd
exit /b %rc%
