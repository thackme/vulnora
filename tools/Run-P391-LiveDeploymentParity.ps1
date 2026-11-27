param(
  [Parameter(Mandatory=$true)][string]$Target,
  [string]$GateDirectory = '.\release\p391-engineering-20261127-122644'
)
$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
$root=(Resolve-Path (Join-Path $PSScriptRoot '..')).Path
Push-Location $root
try {
  $uri=[uri]$Target
  if ($uri.Scheme -ne 'http' -or $uri.UserInfo -or $uri.Query -or $uri.Fragment) {throw 'Use a plain HTTP authorized lab URL without credentials or query strings.'}
  $hostName=$uri.Host
  $private=($hostName -eq 'localhost' -or $hostName -eq '127.0.0.1' -or $hostName -match '^10\.' -or $hostName -match '^192\.168\.' -or $hostName -match '^172\.(1[6-9]|2[0-9]|3[01])\.')
  if (-not $private) {throw 'Target must be private RFC1918 or loopback, in an authorized lab.'}
  $gate=(Resolve-Path -LiteralPath $GateDirectory).Path
  $gateJson=Get-Content (Join-Path $gate 'gate-result.json') -Raw | ConvertFrom-Json
  if ($gateJson.overall -ne 'engineering_gate_passed_pending_deployment_and_mentor_review') {throw 'Selected engineering gate did not pass.'}
  $winBin=Join-Path $gate 'vulnora-windows-amd64.exe'
  $linBin=Join-Path $gate 'vulnora-linux-amd64'
  if (!(Test-Path $winBin) -or !(Test-Path $linBin)) {throw 'Packaged binaries missing from the passed gate.'}
  $stamp=Get-Date -Format 'yyyyMMdd-HHmmss'
  $out=Join-Path $root "release\p391-live-parity-$stamp"
  New-Item -ItemType Directory -Path $out | Out-Null
  $winReport=Join-Path $out 'windows-live-scan.json'
  $linuxReport=Join-Path $out 'linux-live-scan.json'
  Write-Host '== Windows passive scan (no active probes) =='
  & $winBin scan -u $Target -scope path -max-pages 5 -timeout 5s -auto-probes=false -output $winReport
  if ($LASTEXITCODE -ne 0) {throw "Windows scan failed ($LASTEXITCODE). Evidence: $out"}
  Write-Host '== WSL Ubuntu passive scan of identical target =='
  $linPath=((wsl.exe -d Ubuntu -e wslpath -a $linBin) | Out-String).Trim()
  $linOut=((wsl.exe -d Ubuntu -e wslpath -a $linuxReport) | Out-String).Trim()
  if (!$linPath -or !$linOut) {throw 'Could not translate Windows paths into Ubuntu WSL paths.'}
  wsl.exe -d Ubuntu -e chmod +x $linPath
  if ($LASTEXITCODE -ne 0) {throw 'Unable to set WSL executable permission on Linux binary.'}
  wsl.exe -d Ubuntu -e $linPath scan -u $Target -scope path -max-pages 5 -timeout 5s -auto-probes=false -output $linOut
  if ($LASTEXITCODE -ne 0) {throw "Linux scan failed ($LASTEXITCODE). Evidence: $out"}
  Write-Host '== Compare native live scan results =='
  $comparison=Join-Path $out 'native-live-parity.json'
  python (Join-Path $PSScriptRoot 'Compare-P391-LiveScans.py') $winReport $linuxReport --output $comparison
  $cmpExit=$LASTEXITCODE
  Write-Host "Evidence: $out"
  if ($cmpExit -ne 0) {throw 'Parity requires review. Inspect native-live-parity.json; do not label the deployment gate passed.'}
  Write-Host 'P14 live same-target passive parity PASS. P13/R2 deployment-specific and vendor applicability remain conditional.'
} finally { Pop-Location }
