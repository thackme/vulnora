@echo off
setlocal EnableExtensions
for %%I in ("%~dp0..") do set "ROOT=%%~fI"
set "PHP_BIN=%~1"
if not defined PHP_BIN (
  if exist "C:\php\php.exe" (set "PHP_BIN=C:\php\php.exe") else (set "PHP_BIN=php")
)
if not exist "%ROOT%\vulnora.exe" (
  call "%ROOT%\build.bat"
  if errorlevel 1 exit /b 1
)
pushd "%ROOT%" || exit /b 1
if not exist "demo-results\python" mkdir "demo-results\python"
echo Running disposable PHP lab positive and negative controls...
py -3 ".\lab\vulnora-validation\verify_lab.py" --php "%PHP_BIN%" --output ".\demo-results\python\fixture-controls.json"
if errorlevel 1 goto failed
echo Running automatic scanner against a disposable PHP lab...
py -3 ".\lab\vulnora-validation\scan_lab.py" --php "%PHP_BIN%" --vulnora ".\vulnora.exe" --output-dir ".\demo-results\python" --max-requests 240 --max-active-requests 80
if errorlevel 1 goto failed
echo Running Python report comparison unit tests...
py -3 -m unittest discover -s ".\lab\vulnora-validation" -p "test_compare_reports.py" -v
if errorlevel 1 goto failed
echo All Python verification commands completed successfully.
popd
exit /b 0
:failed
echo One of the Python verification commands failed; review the output above.
popd
exit /b 1
