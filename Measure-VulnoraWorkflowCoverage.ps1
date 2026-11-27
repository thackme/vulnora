# Offline coverage of ALL installed default YAML/JSON workflow definitions across saved scan reports.
# No HTTP, no credentials, no acceptance-status modifications.
[CmdletBinding()]
param(
  [string]$WorkflowDir = '.\workflows',
  [string]$ResultsDir = '.\p368-automatic-results',
  [string]$OutputCsv = '.\p368-automatic-results\workflow-coverage.csv'
)
$ErrorActionPreference = 'Stop'
if (-not (Test-Path $WorkflowDir -PathType Container)) { throw "Missing workflow folder: $WorkflowDir" }
if (-not (Test-Path $ResultsDir -PathType Container)) { throw "Missing scan results: $ResultsDir" }

$definitions = New-Object 'System.Collections.Generic.Dictionary[string,string]' ([StringComparer]::Ordinal)
foreach ($f in (Get-ChildItem $WorkflowDir -File | Where-Object { $_.Extension -in @('.yaml','.yml','.json') })) {
  if ($f.Extension -eq '.json') {
    $raw = Get-Content $f.FullName -Raw | ConvertFrom-Json
    $id = [string]$raw.id
  } else {
    $raw = Get-Content $f.FullName -Raw
    $match = [regex]::Match($raw, '(?m)^\s*id\s*:\s*["'']?([A-Za-z0-9_.-]+)')
    $id = if ($match.Success) { $match.Groups[1].Value } else { '' }
  }
  if ([string]::IsNullOrWhiteSpace($id)) { throw "Missing id in $($f.FullName)" }
  if ($definitions.ContainsKey($id)) { throw "Duplicate workflow id '$id'" }
  $definitions.Add($id,$f.Name)
}
$observed = @{}
$scanCount=0
foreach ($file in (Get-ChildItem $ResultsDir -Filter '*.json' -File)) {
  $d = Get-Content $file.FullName -Raw | ConvertFrom-Json
  if ($d.status -ne 'completed' -or $null -eq $d.workflow_outcomes -or $null -eq $d.target) { continue }
  $scanCount++
  foreach ($o in @($d.workflow_outcomes)) {
    $id=[string]$o.id
    if (-not $observed.ContainsKey($id)) { $observed[$id] = New-Object System.Collections.ArrayList }
    [void]$observed[$id].Add([pscustomobject]@{Scan=$file.BaseName;Outcome=[string]$o.outcome;Reason=[string]$o.reason})
  }
}
if ($scanCount -eq 0) { throw 'No completed raw scanner reports with workflow_outcomes found. Supply original scan JSON, not evidence-summary.json.' }
$rows = foreach ($id in ($definitions.Keys | Sort-Object)) {
  $entries=if ($observed.ContainsKey($id)) {@($observed[$id])} else {@()}
  $assessed=@($entries | Where-Object { $_.Outcome -notin @('not_assessed','skipped','inapplicable','') })
  $notAssessed=@($entries | Where-Object { $_.Outcome -in @('not_assessed','skipped','inapplicable','') })
  $coverage=if ($assessed.Count -gt 0) {'assessed_on_at_least_one_target'} elseif ($entries.Count -gt 0) {'only_skipped_or_inapplicable'} else {'missing_from_scan_reports'}
  $best=if ($assessed.Count -gt 0) {$assessed | Select-Object -First 1} elseif ($notAssessed.Count -gt 0) {$notAssessed | Select-Object -First 1} else {$null}
  [pscustomobject]@{
    WorkflowID=$id; Definition=$definitions[$id]; Coverage=$coverage;
    AssessedScans=$assessed.Count; TotalScanOutcomes=$entries.Count;
    SampleOutcome=if ($null -ne $best) {$best.Outcome} else {''};
    SampleScan=if ($null -ne $best) {$best.Scan} else {''};
    Reason=if ($null -ne $best) {$best.Reason} else {'Definition not present in any completed scan result'}
  }
}
$parent=Split-Path -Parent $OutputCsv
if ($parent -and -not (Test-Path $parent)) { New-Item -ItemType Directory -Force -Path $parent | Out-Null }
$rows | Export-Csv $OutputCsv -NoTypeInformation
$rows | Format-Table WorkflowID,Coverage,SampleOutcome,SampleScan -AutoSize
$covered=@($rows | Where-Object { $_.Coverage -eq 'assessed_on_at_least_one_target' }).Count
Write-Host "Default installed workflows: $($rows.Count); assessed on >=1 target: $covered; not yet assessed: $($rows.Count - $covered); raw completed reports: $scanCount" -ForegroundColor Cyan
Write-Host "Workflow coverage saved: $OutputCsv"
Write-Host 'Skipped or inapplicable does not mean broken. Inspect Reason and add authorized fixtures only where the workflow is intended to apply.'
