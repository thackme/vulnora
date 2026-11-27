param(
    [string]$ProjectDirectory = $PSScriptRoot,
    [string]$OutputPrefix = 'evidence-consolidated-v09916'
)
$ErrorActionPreference = 'Stop'
if ($OutputPrefix -notmatch '^[a-zA-Z0-9_-]+$') { throw 'Use a simple output prefix.' }
$project = (Resolve-Path -LiteralPath $ProjectDirectory).Path
$acceptance = Join-Path $project "$OutputPrefix-acceptance.json"
foreach ($suffix in @('.json','.md','.html','-manifest.json','-acceptance.json')) {
    if (Test-Path -LiteralPath (Join-Path $project "$OutputPrefix$suffix")) { throw 'Output exists; choose another OutputPrefix.' }
}
Push-Location -LiteralPath $project
try {
    & go test ./... -count=1
    if ($LASTEXITCODE -ne 0) { throw 'Go tests failed.' }
    & go vet ./...
    if ($LASTEXITCODE -ne 0) { throw 'Go vet failed.' }
    & go build -o vulnora.exe ./cmd/vulnora
    if ($LASTEXITCODE -ne 0) { throw 'Go build failed.' }
    & (Join-Path $project 'Consolidate-VulnoraEvidence-v0996.ps1') -ProjectDirectory $project -RuntimeReport 'runtime-v09915.json' -AdditionalReports @('upload-form-vulnerable-v09912.json','upload-form-secure-v09912.json') -OutputPrefix $OutputPrefix
    $r = Get-Content -LiteralPath "$OutputPrefix.json" -Raw | ConvertFrom-Json
    $m = Get-Content -LiteralPath "$OutputPrefix-manifest.json" -Raw | ConvertFrom-Json
    if ($r.generator_version -ne '0.99.16') { throw 'Wrong report generator version.' }
    if ($r.mode -ne 'offline_aggregation_no_network' -or @($r.sources).Count -ne 36 -or @($m.included).Count -ne 36 -or @($m.missing).Count -ne 0 -or $r.summary.sources -ne 36) { throw 'Strict evidence checks failed.' }
    foreach ($key in @('confirmed_findings','potential_findings','observations','negative_controls','manual_evidence')) {
        if (@($r.$key | Where-Object { $null -ne $_ }).Count -ne $r.summary.$key) { throw "Summary mismatch: $key" }
    }
    $sources = @($m.included | ForEach-Object { [pscustomobject]@{file=$_; sha256=(Get-FileHash -LiteralPath $_ -Algorithm SHA256).Hash} })
    $outputs = @(@("$OutputPrefix.json","$OutputPrefix.md","$OutputPrefix.html","$OutputPrefix-manifest.json") | ForEach-Object { [pscustomobject]@{file=$_;sha256=(Get-FileHash -LiteralPath $_ -Algorithm SHA256).Hash} })
    [pscustomobject]@{
        version='0.99.16'; status='pending_requirement_review'; regression='passed'; mode=$r.mode
        source_count=36; missing_count=0; summary=$r.summary; source_hashes=$sources; output_hashes=$outputs
        executable_sha256=(Get-FileHash -LiteralPath 'vulnora.exe' -Algorithm SHA256).Hash
        pending=@('R2 operational runtime validation','R3 upload enforcement review','R7 filesystem boundary evidence','R8 identity and administrative coverage','R4 scoped deserialization controls','Advisory applicability review','Risk and PDF review','Mentor acceptance of scope and limitations')
    } | ConvertTo-Json -Depth 10 | Set-Content -LiteralPath $acceptance -Encoding UTF8
    Write-Host "Integration checks passed. Acceptance review remains pending: $acceptance"
} finally { Pop-Location }
