param(
 [string]$ProjectRoot = (Get-Location).Path,
 [string]$PHP = 'C:\xampp\php\php.exe',
 [string]$FrozenArchive = '',
 [string]$ExpectedSHA256 = '20ec27fb0a776cb53df82579b80f065069f03de5abd7fc1bcbeea226e74d7b0b',
 [switch]$PrepareOnly
)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
$root=(Resolve-Path -LiteralPath $ProjectRoot).Path
Push-Location $root
try {
  if (!$FrozenArchive) { $FrozenArchive=Join-Path $root 'release\v1.0.0-engineering-frozen\Vulnora-v1.0.0-rc.engineering-windows-linux.zip' }
  if (!(Test-Path -LiteralPath $FrozenArchive -PathType Leaf)) { throw "Missing frozen archive: $FrozenArchive" }
  $hash=(Get-FileHash -LiteralPath $FrozenArchive -Algorithm SHA256).Hash.ToLowerInvariant()
  if ($hash -ne $ExpectedSHA256) { throw "Frozen ZIP hash mismatch: $hash" }
  $required=@('lab\vulnora-validation\verify_lab.py','lab\vulnora-validation\scan_lab.py','lab\r1-fi-positive.php','lab\r1-fi-canary.txt','workflows','checks','intelligence\php-advisories.json')
  foreach($r in $required) { if (!(Test-Path (Join-Path $root $r))) { throw "Missing repository fixture/workflow asset: $r" } }
  $py = Get-Command py -ErrorAction SilentlyContinue
  if (!$py) {throw 'Python launcher py.exe missing; install Python 3.'}
  if (!(Test-Path -LiteralPath $PHP -PathType Leaf)) {throw "PHP executable missing: $PHP"}
  $stamp=Get-Date -Format 'yyyyMMdd-HHmmss'
  $out=Join-Path $root "release\mentor-demo-$stamp"
  New-Item -ItemType Directory -Path $out | Out-Null
  $stage=Join-Path $out 'frozen-binaries'
  New-Item -ItemType Directory -Path $stage | Out-Null
  Expand-Archive -LiteralPath $FrozenArchive -DestinationPath $stage -Force
  $exe=Join-Path $stage 'vulnora-windows-amd64.exe'
  if (!(Test-Path -LiteralPath $exe -PathType Leaf)) { throw "Frozen ZIP does not contain expected Windows binary at its root: $exe" }
  $manifest=Join-Path $stage 'release-manifest.json'
  # The archive contains a manifest in its staging directory; separate outer metadata is also preserved on disk.
  $evidence=[ordered]@{schema=1; frozen_archive=$FrozenArchive; frozen_archive_sha256=$hash; frozen_executable=$exe; output_directory=$out; lab_scope='disposable 127.0.0.1 only'; source_of_workflows='local repository (not shipped in frozen ZIP)'; note='Fixture validation is distinct from scanner validation; R2 and certain exploitability claims require separate artifacts.'}
  $evidence | ConvertTo-Json -Depth 6 | Set-Content (Join-Path $out 'demo-provenance.json') -Encoding UTF8
  Write-Host "Frozen ZIP SHA256 verified: $hash"
  & $exe list -rules checks | Out-File -FilePath (Join-Path $out 'installed-rules.txt') -Encoding utf8
  if ($LASTEXITCODE -ne 0) {throw 'Frozen CLI list failed'}
  & $exe plan -workflows workflows | Out-File -FilePath (Join-Path $out 'installed-workflows.txt') -Encoding utf8
  if ($LASTEXITCODE -ne 0) {throw 'Frozen CLI workflow plan failed'}
  if ($PrepareOnly) { Write-Host "PREPARED: $out"; return }
  Write-Host '== Controlled PHP fixture verification (independent of scanner) =='
  & py -3 '.\lab\vulnora-validation\verify_lab.py' --php $PHP --output (Join-Path $out 'fixture-controls.json') 2>&1 | Tee-Object -FilePath (Join-Path $out 'fixture-controls-console.txt')
  if ($LASTEXITCODE -ne 0) {throw 'Fixture verification failed. Fix lab prerequisite before scanner run.'}
  Write-Host '== Frozen scanner automatic-first controlled lab run =='
  & py -3 '.\lab\vulnora-validation\scan_lab.py' --php $PHP --vulnora $exe --output-dir $out --max-requests 160 --max-active-requests 80 2>&1 | Tee-Object -FilePath (Join-Path $out 'scanner-harness-console.txt')
  if ($LASTEXITCODE -ne 0) {throw "Frozen scanner harness failed; preserve logs in $out"}
  Write-Host '== Evidence summary =='
  & py -3 (Join-Path $PSScriptRoot 'Summarize-FrozenMentorEvidence.py') $out
  if ($LASTEXITCODE -ne 0) {throw 'Evidence summary identified failed or incomplete scan.'}
  Write-Host "DEMO COMPLETE: $out"
  Write-Host 'Open p387-report.html for detailed findings; use evidence-summary.md as mentor checklist.'
} finally {Pop-Location}
