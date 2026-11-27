# Place this file at the Vulnora repo root. Place the bundled PHP folder under lab/.
# Run the lab separately: php -S 127.0.0.1:8080 -t .\lab
[CmdletBinding()]
param(
  [string]$Base = 'http://127.0.0.1:8080',
  [string]$Results = '.\p368-automatic-results',
  [switch]$IncludeCGI,
  [string]$CGITarget = '',
  [string]$CGICheckURL = '',
  [switch]$IncludeMutillidae,
  [string]$MutillidaeURL = ''
)
$ErrorActionPreference = 'Stop'
if ($Base -ne 'http://127.0.0.1:8080') { throw 'This lab fixture runner accepts only the fixed loopback base URL.' }
if (-not (Test-Path '.\vulnora.exe')) { throw 'Missing vulnora.exe. Run go build -o vulnora.exe ./cmd/vulnora' }
if (-not (Test-Path '.\sql-post-p368.json')) { throw 'Missing sql-post-p368.json in repository root.' }
foreach($f in @('sql','error','auth')) {
  if (-not (Test-Path ".\lab\p368-coverage\$f\index.php")) { throw "Missing lab PHP fixture for $f" }
}
New-Item -ItemType Directory -Force -Path $Results | Out-Null
function RunScan([string]$Name, [string[]]$Arguments, [string]$ID) {
  Write-Host "`n===== $Name =====" -ForegroundColor Cyan
  $out = Join-Path $Results "$Name.json"
  & .\vulnora.exe scan @Arguments -output $out | Out-Host
  if ($LASTEXITCODE -ne 0) { throw "Scan command failed for $Name" }
  $scan = Get-Content $out -Raw | ConvertFrom-Json
  if ($scan.status -ne 'completed' -or @($scan.errors | Where-Object { $_ }).Count -gt 0) { throw "$Name incomplete or has scanner errors" }
  $item = @($scan.workflow_outcomes | Where-Object { $_.id -eq $ID }) | Select-Object -First 1
  if ($null -eq $item) { throw "$ID absent in $out" }
  if ($item.outcome -in @('not_assessed','skipped','inapplicable','')) { throw "$ID not assessed: $($item.reason)" }
  [pscustomobject]@{Workflow=$ID;Outcome=$item.outcome;Reason=$item.reason;Report=$out}
}
$summaryRows = @()
$summaryRows += RunScan 'p368-sql-post' @('-u', "$Base/p368-coverage/sql/", '-scope','path','-active','-authorize-lab','-auto-probes=false','-sql-form-values','.\sql-post-p368.json','-max-pages','2','-max-requests','45','-max-active-requests','16') 'generic-sql-post'
$summaryRows += RunScan 'p368-php-error' @('-u', "$Base/p368-coverage/error/", '-scope','path','-active','-auto-probes=false','-max-pages','2','-max-requests','30','-max-active-requests','12') 'php-runtime-error'
$summaryRows += RunScan 'p368-auth-form' @('-u', "$Base/p368-coverage/auth/", '-scope','path','-active','-auto-probes=false','-max-pages','2','-max-requests','30','-max-active-requests','12') 'r8-authentication-form-surface'
if ($IncludeCGI) {
  if (-not $CGITarget -or -not $CGICheckURL) { throw 'Supply both -CGITarget and -CGICheckURL for an authorized same-host CGI endpoint.' }
  $summaryRows += RunScan 'p368-cgi' @('-u',$CGITarget,'-scope','host','-active','-authorize-lab','-auto-probes=false','-cgi-check-url',$CGICheckURL,'-max-pages','2','-max-requests','40','-max-active-requests','12') 'r2-cgi-prerequisite'
}
if ($IncludeMutillidae) {
  if (-not $MutillidaeURL) { throw 'Supply -MutillidaeURL ending in /mutillidae/ on an authorized private IPv4 host.' }
  if (-not $env:VULNORA_SESSION_COOKIE) { throw 'Set VULNORA_SESSION_COOKIE with your fresh authorized Mutillidae session.' }
  if ($env:VULNORA_R3_UPLOAD_APPROVED -ne 'YES') { throw 'Set VULNORA_R3_UPLOAD_APPROVED=YES explicitly after checking the fixture and cleanup requirements.' }
  $summaryRows += RunScan 'p368-mutillidae-upload' @('-u',$MutillidaeURL,'-scope','path','-active','-authorize-lab','-auto-probes=false','-session-cookie-env','VULNORA_SESSION_COOKIE','-max-pages','2','-max-requests','65','-max-active-requests','20') 'r3-mutillidae-upload-bounded'
}
$summaryRows | Format-Table Workflow,Outcome,Report -AutoSize
$summaryRows | Export-Csv (Join-Path $Results 'p368-five-targeted-results.csv') -NoTypeInformation
Write-Host 'Scans used the default installed workflow folder without -workflow-ids.' -ForegroundColor Green
Write-Host 'Next: run Measure-VulnoraWorkflowCoverage.ps1 to update coverage.'
