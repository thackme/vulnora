param(
 [string]$InputReport = 'release/v09948-p189-auto-r4.json',
 [switch]$SkipLinux
)
$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
$root=(Get-Location).Path
if (!(Test-Path './go.mod')) {throw 'Run from Vulnora project root (go.mod missing).'}
if (!(Test-Path $InputReport)) {throw "Input report missing: $InputReport"}
$stamp=(Get-Date -Format 'yyyyMMdd-HHmmss')
$out=Join-Path $root "release/p391-engineering-$stamp"
New-Item -ItemType Directory -Path $out -Force | Out-Null
$results=[ordered]@{schema_version=1;gate='P391_engineering_only';started_at=(Get-Date).ToUniversalTime().ToString('o');input_report=$InputReport;windows_tests='pending';windows_vet='pending';windows_build='pending';windows_offline_report='pending';linux_tests='not_run';linux_vet='not_run';linux_build='not_run';linux_offline_report='not_run';offline_parity='not_run';overall='incomplete';mentor_approvals_claimed=0;notes=@('Engineering gate only. Original 31 requirements and approval statuses untouched.','No real-PHP live assessment performed; P13 deployment-specific conditions remain separate.')}
function Save-Result { $results | ConvertTo-Json -Depth 12 | Set-Content -Encoding UTF8 (Join-Path $out 'gate-result.json') }
function Run-Logged([string]$name,[scriptblock]$action){
 Write-Host "== $name =="
 $log=Join-Path $out ($name+'.log')
 try { & $action 2>&1 | Out-File -Encoding UTF8 $log; if($LASTEXITCODE -ne 0){throw "exit code $LASTEXITCODE"}; $results[$name]='passed'; Save-Result }
 catch { $results[$name]='failed'; $results.overall='failed'; $results.notes+= "$name`: $($_.Exception.Message)"; Save-Result; Write-Host "FAILED $name; log: $log"; throw }
}
try {
 Run-Logged 'windows_tests' { go test ./... -count=1 }
 Run-Logged 'windows_vet' { go vet ./... }
 $winBinary=Join-Path $out 'vulnora-windows-amd64.exe'
 Run-Logged 'windows_build' { go build -o $winBinary ./cmd/vulnora }
 $winReport=Join-Path $out 'windows-offline.json'
 Run-Logged 'windows_offline_report' { & $winBinary evidence-report -inputs $InputReport -output $winReport }
 if($SkipLinux){ $results.notes+='Linux explicitly skipped: P14/P391 must remain incomplete.'; Save-Result; Write-Host 'Windows gate complete; Linux explicitly skipped. Gate incomplete.'; exit 2 }
 if(!(Get-Command wsl.exe -ErrorAction SilentlyContinue)){ throw 'WSL not installed. Linux parity unverified.' }
 $distro=(wsl.exe -e sh -lc 'printf ok' 2>&1 | Out-String).Trim()
 if($LASTEXITCODE -ne 0 -or $distro -ne 'ok'){throw 'WSL Linux shell unavailable. Linux parity unverified.'}
 $linuxRoot=(wsl.exe -e wslpath -a $root 2>&1 | Out-String).Trim()
 $linuxOut=(wsl.exe -e wslpath -a $out 2>&1 | Out-String).Trim()
 $linuxInput=(wsl.exe -e wslpath -a (Resolve-Path $InputReport).Path 2>&1 | Out-String).Trim()
 if(!$linuxRoot -or !$linuxOut -or !$linuxInput){throw 'Could not translate Windows paths to WSL.'}
 # Paths are quoted for POSIX shell; reject single quotes to avoid shell interpolation.
 foreach($p in @($linuxRoot,$linuxOut,$linuxInput)){if($p.Contains("'")){throw 'A path contains a shell quote; cannot run safely.'}}
 function Wsl-Execute([string]$name,[string]$command){
   Run-Logged $name { wsl.exe -e sh -lc "cd '$linuxRoot' && $command" }
 }
 Wsl-Execute 'linux_tests' 'go test ./... -count=1'
 Wsl-Execute 'linux_vet' 'go vet ./...'
 Wsl-Execute 'linux_build' "CGO_ENABLED=0 go build -o '$linuxOut/vulnora-linux-amd64' ./cmd/vulnora"
 Wsl-Execute 'linux_offline_report' "'$linuxOut/vulnora-linux-amd64' evidence-report -inputs '$linuxInput' -output '$linuxOut/linux-offline.json'"
 $windows=Get-Content $winReport -Raw | ConvertFrom-Json
 $linux=Get-Content (Join-Path $out 'linux-offline.json') -Raw | ConvertFrom-Json
 # Compare material security semantics, not timestamps, host paths, or formatting.
 $fields=@('confirmed','potential','negative_controls','assessment_matrix','advisory_review','workflow_outcomes')
 $diffs=@()
 foreach($field in $fields){
   $a=$windows.PSObject.Properties[$field]; $b=$linux.PSObject.Properties[$field]
   if(($null -eq $a) -xor ($null -eq $b)){ $diffs+="Missing field: $field"; continue }
   if($null -eq $a){continue}
   $left=ConvertTo-Json -InputObject $a.Value -Depth 100 -Compress
   $right=ConvertTo-Json -InputObject $b.Value -Depth 100 -Compress
   if($left -cne $right){$diffs+="Semantic difference: $field"}
 }
 if($diffs.Count -gt 0){$results.offline_parity='failed';$results.notes+=$diffs;$results.overall='failed'} else {$results.offline_parity='passed';$results.overall='engineering_gate_passed_pending_deployment_and_mentor_review'}
 Save-Result
 Write-Host "Engineering gate: $($results.overall)"
 Write-Host "Evidence: $out"
 if($diffs.Count -gt 0){Write-Host ($diffs -join '; ');exit 1}
} catch {
 $results.overall='failed_or_blocked';$results.notes+=$_.Exception.Message;Save-Result
 Write-Host "Gate failed/blocked: $($_.Exception.Message)";Write-Host "Evidence: $out";exit 1
}
