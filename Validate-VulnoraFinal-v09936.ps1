# Final audit: deterministic, offline evidence collection and requirements review.
param([string]$OutputPrefix = 'evidence-consolidated-v09936')
$ErrorActionPreference = 'Stop'
if ($OutputPrefix -notmatch '^[A-Za-z0-9_-]+$') { throw 'Invalid OutputPrefix' }
& go run ./tools/releasecheck
if ($LASTEXITCODE -ne 0) { throw 'Native releasecheck failed' }
& go build -o vulnora.exe ./cmd/vulnora
if ($LASTEXITCODE -ne 0) { throw 'Build failed' }
$extra = @(
 'upload-form-vulnerable-v09912.json', 'upload-form-secure-v09912.json',
 'runtime-local-v09917.json','runtime-multipart-v09918.json',
 'runtime-upload-v09919-retest.json','runtime-path-v09920.json',
 'runtime-data-v09921.json','runtime-session-v09922.json'
)
& ./Consolidate-VulnoraEvidence-v0996.ps1 -RuntimeReport 'runtime-v09917.json' -AdditionalReports $extra -OutputPrefix $OutputPrefix
if ($LASTEXITCODE -ne 0) { throw 'Consolidation failed' }
& go run ./tools/finalacceptance -report "$OutputPrefix.json" -manifest "$OutputPrefix-manifest.json" -root . -output 'final-acceptance-v09936.json'
if ($LASTEXITCODE -ne 0) { throw 'Audit integrity checks failed' }
Write-Host 'Review final-acceptance-v09936.json. review_required is not approval for v1.0.0.'
