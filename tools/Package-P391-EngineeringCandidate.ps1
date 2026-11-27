param(
 [string]$GateDirectory = '',
 [string]$CandidateVersion = 'v1.0.0-rc.engineering'
)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
$ProjectRoot = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
function ProjectPath([string]$path) { Join-Path $ProjectRoot $path }
function LoadJsonFile([string]$path) {
 if (!(Test-Path -LiteralPath $path -PathType Leaf)) { throw "Required file missing: $path" }
 Get-Content -LiteralPath $path -Raw | ConvertFrom-Json
}
function FileSha([string]$path) { (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash.ToLowerInvariant() }
function Require([bool]$condition,[string]$message) { if (!$condition) { throw $message } }
$baselineHash='fb114c802536809cabf0e8623e410619ac473906b131b2db1e90023e1b9d9751'
$scopePath=ProjectPath 'release\v1-scope.json'
Require (Test-Path -LiteralPath $scopePath -PathType Leaf) 'Immutable baseline is missing.'
Require ((FileSha $scopePath) -eq $baselineHash) 'Immutable 31-requirement baseline hash differs; release blocked.'
$scope=LoadJsonFile $scopePath
$expectedIds=@($scope.entries | ForEach-Object {$_.id} | Sort-Object)
Require ($expectedIds.Count -eq 31) 'Original scope does not contain exactly 31 records.'
Require (@($expectedIds | Select-Object -Unique).Count -eq 31) 'Original scope has duplicate IDs.'
$auditPath=ProjectPath 'release\p389-reconciled\P389_31_requirement_audit.focused-gates.json'
$audit=LoadJsonFile $auditPath
$records=@($audit.records)
Require ($records.Count -eq 31) 'Reconciled audit must have 31 records.'
Require ($audit.baseline_sha256 -eq $baselineHash) 'Reconciled baseline hash mismatch.'
$actualIds=@($records | ForEach-Object {$_.id} | Sort-Object)
Require (($actualIds -join '|') -eq ($expectedIds -join '|')) 'Reconciled requirement IDs differ from immutable scope.'
$approvals=@($records | Where-Object {$_.formal_approval -eq $true}).Count
Require ($approvals -eq 0) 'Unexpected formal approvals; do not manufacture mentor signoff.'
if ([string]::IsNullOrWhiteSpace($GateDirectory)) {
 $dirs=@(Get-ChildItem -LiteralPath (ProjectPath 'release') -Directory -Filter 'p391-engineering-*' | Sort-Object Name -Descending)
 $selected=$null
 foreach ($candidate in $dirs) {
  $p=Join-Path $candidate.FullName 'gate-result.json'
  if (Test-Path -LiteralPath $p) {
   $g=LoadJsonFile $p
   if ($g.overall -eq 'engineering_gate_passed_pending_deployment_and_mentor_review') {$selected=$candidate.FullName;break}
  }
 }
 Require ($null -ne $selected) 'No previously passed P391 engineering gate found. Supply -GateDirectory explicitly.'
 $GateDirectory=$selected
}
$GateDirectory=(Resolve-Path -LiteralPath $GateDirectory).Path
$gateFile=Join-Path $GateDirectory 'gate-result.json'
$gate=LoadJsonFile $gateFile
Require ($gate.overall -eq 'engineering_gate_passed_pending_deployment_and_mentor_review') 'Gate does not report the exact passed engineering status.'
$passed=@('windows_tests','windows_vet','windows_build','windows_offline_report','linux_tests','linux_vet','linux_build','linux_offline_report','offline_parity')
foreach($key in $passed){
 $prop=$gate.PSObject.Properties[$key]
 Require ($null -ne $prop -and $prop.Value -eq 'passed') "Required P391 stage did not pass: $key"
}
$inputs=@(
 @{source=(Join-Path $GateDirectory 'vulnora-windows-amd64.exe');dest='vulnora-windows-amd64.exe';required=$true},
 @{source=(Join-Path $GateDirectory 'vulnora-linux-amd64');dest='vulnora-linux-amd64';required=$true},
 @{source=(Join-Path $GateDirectory 'windows-offline.json');dest='evidence/windows-offline.json';required=$true},
 @{source=(Join-Path $GateDirectory 'linux-offline.json');dest='evidence/linux-offline.json';required=$true},
 @{source=$gateFile;dest='evidence/gate-result.json';required=$true},
 @{source=$auditPath;dest='evidence/P389_31_requirement_audit.focused-gates.json';required=$true},
 @{source=$scopePath;dest='evidence/v1-scope.json';required=$true}
)
foreach($i in $inputs){ Require (Test-Path -LiteralPath $i.source -PathType Leaf) "Required packaging input missing: $($i.source)" }
$stamp=(Get-Date -Format 'yyyyMMdd-HHmmss')
$outRoot=ProjectPath "release\p391-candidate-$stamp"
New-Item -ItemType Directory -Path $outRoot -Force | Out-Null
$stage=Join-Path $outRoot 'candidate'
New-Item -ItemType Directory -Path $stage -Force | Out-Null
foreach($i in $inputs){
 $dest=Join-Path $stage $i.dest
 New-Item -ItemType Directory -Path (Split-Path -Parent $dest) -Force | Out-Null
 Copy-Item -LiteralPath $i.source -Destination $dest -ErrorAction Stop
}
# Verify source and staged binary identity; this step does not compile or retest.
foreach($i in $inputs){ Require ((FileSha $i.source) -eq (FileSha (Join-Path $stage $i.dest))) "Copied artifact hash differs: $($i.dest)" }
$files=@(Get-ChildItem -LiteralPath $stage -File -Recurse | Sort-Object FullName | ForEach-Object {
 [pscustomobject]@{path=$_.FullName.Substring($stage.Length+1).Replace('\','/');sha256=(FileSha $_.FullName);bytes=$_.Length}
})
$manifest=[ordered]@{
 schema_version=1;release_type='engineering_release_candidate_not_final_v1';candidate_version=$CandidateVersion
 assembled_utc=(Get-Date).ToUniversalTime().ToString('o')
 original_scope_sha256=$baselineHash;requirements=31;formal_mentor_approvals=0
 engineering_gate='passed';passed_stages=$passed;gate_directory=$GateDirectory
 deployment_compatibility_status='conditional_not_universally_accepted'
 release_blockers=@('R2: native UAF is allocator/ASan diagnostic, not default deployment exploitation or code execution proof', 'P13: real PHP CGI/FPM/multipart/session coverage is scoped; deployment-specific settings and vendor backports remain unverified', 'P14: native Windows/Linux build and offline report parity passed; equivalent live PHP deployments across operating systems not established','M2: vendor backport/provenance review not established','M5/P08: broader impact/exploitability and complete CVSS metrics not established','Mentor signoff deferred; 0/31 formal approvals')
 files=$files
}
$manifestPath=Join-Path $outRoot 'release-manifest.json'
$manifest | ConvertTo-Json -Depth 20 | Set-Content -LiteralPath $manifestPath -Encoding UTF8
$shaFile=Join-Path $outRoot 'SHA256SUMS.txt'
$checksumLines=@($files | ForEach-Object { "$($_.sha256)  candidate/$($_.path)" })
$checksumLines+= "$(FileSha $manifestPath)  release-manifest.json"
[System.IO.File]::WriteAllLines($shaFile, [string[]]$checksumLines, (New-Object System.Text.UTF8Encoding($false)))
$readme=@'
# Vulnora engineering release candidate — not final v1.0.0

The preexisting P391 gate passed on Windows and WSL Linux. This archive contains the two binaries copied from that gate, assessment parity evidence, the immutable 31-requirement scope and P389 audit. It does not contain new tests or claims of live PHP deployment equivalence.

Formal mentor approval: 0/31 (deferred). The acceptance and deployment limitations are listed in release-manifest.json. This is not a fully approved v1.0.0 release.

Linux: `chmod +x ./vulnora-linux-amd64` after extraction if needed. Windows: run the `.exe` on an approved test target only. SHA256SUMS.txt verifies extracted files relative to the archive root.
'@
Set-Content -LiteralPath (Join-Path $outRoot 'README.md') -Value $readme -Encoding UTF8
$zipPath=Join-Path $outRoot "Vulnora-$CandidateVersion-windows-linux.zip"
Compress-Archive -Path (Join-Path $stage '*'),$manifestPath,$shaFile,(Join-Path $outRoot 'README.md') -DestinationPath $zipPath -CompressionLevel Optimal -ErrorAction Stop
# Inspect the finished ZIP for all required entries (Compress-Archive gives top-level stage contents, not candidate/ wrapper).
Add-Type -AssemblyName System.IO.Compression.FileSystem
$archive=[IO.Compression.ZipFile]::OpenRead($zipPath)
try {
 $names=@($archive.Entries | ForEach-Object {$_.FullName.Replace('\','/')})
 foreach($required in @('vulnora-windows-amd64.exe','vulnora-linux-amd64','release-manifest.json','SHA256SUMS.txt','README.md','evidence/gate-result.json')) {
  Require ($names -contains $required) "ZIP verification failed: $required"
 }
} finally {$archive.Dispose()}
Write-Host 'P391 PACKAGE PASS: engineering candidate created; deployment acceptance remains conditional.'
Write-Host "Gate: $GateDirectory"
Write-Host "Archive: $zipPath"
Write-Host "SHA256: $(FileSha $zipPath)"
Write-Host 'Formal mentor approvals remain 0/31 (deferred).'
