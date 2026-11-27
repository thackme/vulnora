param(
    [string]$ProjectRoot = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
$utf8 = New-Object System.Text.UTF8Encoding($false)
$baselinePath = Join-Path $ProjectRoot 'release\v1-scope.json'
$seedPath = Join-Path $ProjectRoot 'release\P389_31_requirement_audit.pre-r2.json'
$r2Path = Join-Path $ProjectRoot 'release\p389-r2-native-uaf\r2-native-uaf-acceptance.json'
$outDir = Join-Path $ProjectRoot 'release\p389-reconciled'
foreach ($file in @($baselinePath,$seedPath,$r2Path)) {
    if (-not (Test-Path -LiteralPath $file -PathType Leaf)) { throw "Missing required evidence: $file" }
}
$expectedBaselineHash = 'fb114c802536809cabf0e8623e410619ac473906b131b2db1e90023e1b9d9751'
$actualBaselineHash = (Get-FileHash -LiteralPath $baselinePath -Algorithm SHA256).Hash.ToLowerInvariant()
if ($actualBaselineHash -ne $expectedBaselineHash) { throw 'Original 31-entry scope SHA-256 mismatch. No reconciliation generated.' }
$scope = Get-Content -LiteralPath $baselinePath -Raw | ConvertFrom-Json
$seed = Get-Content -LiteralPath $seedPath -Raw | ConvertFrom-Json
$r2 = Get-Content -LiteralPath $r2Path -Raw | ConvertFrom-Json
if (@($scope.entries).Count -ne 31 -or @($seed.records).Count -ne 31) { throw 'Expected exactly 31 baseline and audit records.' }
$baselineIds = @($scope.entries | ForEach-Object { $_.id })
$auditIds = @($seed.records | ForEach-Object { $_.id })
if (@($baselineIds | Sort-Object -Unique).Count -ne 31 -or @($auditIds | Sort-Object -Unique).Count -ne 31) { throw 'Duplicate scope/audit identifiers.' }
if ((@($baselineIds | Sort-Object) -join '|') -ne (@($auditIds | Sort-Object) -join '|')) { throw 'Audit IDs do not match immutable baseline.' }
if ($seed.baseline_sha256 -ne $actualBaselineHash) { throw 'Audit references a different scope hash.' }
if ($r2.requirement -ne 'R2' -or $r2.diagnostic_criterion_pass -ne $true -or $r2.decision -ne 'diagnostic_native_uaf_affected_fixed_comparison_passed') { throw 'R2 diagnostic acceptance record is not passed.' }
if (@($r2.checks.PSObject.Properties).Count -ne 14 -or @($r2.failed_checks).Count -ne 0) { throw 'R2 did not pass all 14 expected checks.' }
foreach ($check in $r2.checks.PSObject.Properties) { if ($check.Value -ne $true) { throw "R2 check failed: $($check.Name)" } }
if ($r2.allocator_configuration -ne 'USE_ZEND_ALLOC=0 USE_TRACKED_ALLOC=1') { throw 'R2 diagnostic allocator configuration mismatch.' }
if ($r2.affected_php -ne '8.3.36' -or $r2.fixed_php -ne '8.3.37') { throw 'R2 affected/fixed PHP versions mismatch.' }
$verifiedFiles = @()
foreach ($artifact in $r2.artifacts) {
    if (-not (Test-Path -LiteralPath $artifact.path -PathType Leaf)) { throw "Missing original R2 artifact: $($artifact.path)" }
    $sha = (Get-FileHash -LiteralPath $artifact.path -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($sha -ne $artifact.sha256.ToLowerInvariant()) { throw "R2 artifact hash mismatch: $($artifact.path)" }
    $verifiedFiles += [ordered]@{ path = $artifact.path; sha256 = $sha }
}
if ($verifiedFiles.Count -lt 8) { throw 'Expected at least eight hashed R2 source artifacts.' }
# Clone: keep original audit untouched. Do not imply mentor signoff or complete R2 closure.
$records = @($seed.records | ConvertTo-Json -Depth 25 | ConvertFrom-Json)
$r2Record = @($records | Where-Object { $_.id -eq 'R2' })
if ($r2Record.Count -ne 1) { throw 'R2 audit record must occur exactly once.' }
$r2Record[0] | Add-Member -NotePropertyName "engineering_readiness" -NotePropertyValue "diagnostic_native_uaf_verified_remaining_r2_scope_conditional" -Force
$r2Record[0] | Add-Member -NotePropertyName "acceptance_limit" -NotePropertyValue "Native UAF verified under tracked allocator; PHP 8.3.37 fixed control passed. Remaining R2 scope and formal approval pending." -Force
$r2Record[0] | Add-Member -NotePropertyName 'r2_diagnostic_evidence' -NotePropertyValue ([ordered]@{
    decision = $r2.decision
    checks_passed = 14
    checks_total = 14
    evidence_record = 'release/p389-r2-native-uaf/r2-native-uaf-acceptance.json'
    evidence_record_sha256 = (Get-FileHash -LiteralPath $r2Path -Algorithm SHA256).Hash.ToLowerInvariant()
    original_source_artifacts_verified = $verifiedFiles.Count
    allocator_scope = 'tracked_system_allocator_only'
}) -Force
foreach ($record in $records) {
    if ($record.original_formal_status -ne 'pending' -or $record.formal_approval -eq $true) { throw "Unexpected formal approval state on $($record.id)" }
}
$output = [ordered]@{
    schema_version = 1
    phase = 'P389'
    baseline_file = 'release/v1-scope.json'
    baseline_sha256 = $actualBaselineHash
    original_entry_count = 31
    formal_approvals = 0
    review_status = 'engineering_r2_diagnostic_verified_formal_acceptance_pending'
    provenance = 'Derived from prior P389 immutable audit plus independently rehashed R2 local artifacts. Does not modify original scope, assert mentor approval, or resolve other R2 criteria.'
    records = $records
    unresolved_groups = @('R2_multipart_session_and_cgi_argument_handling','M2_advisory_vendor_applicability','M5_CVSS_impact_adjudication','P08_exploitability_scope','P13_real_PHP_dual_track_review','P14_cross_platform_review','mentor_31_requirement_signoff')
}
New-Item -ItemType Directory -Path $outDir -Force | Out-Null
$outJson = Join-Path $outDir 'P389_31_requirement_audit.updated.json'
$outMd = Join-Path $outDir 'P389_next_actions.md'
[IO.File]::WriteAllText($outJson, ($output | ConvertTo-Json -Depth 35), $utf8)
$md = @(
 '# P389 updated acceptance - after R2 native UAF',
 '',
 '- Immutable original scope: 31 entries; SHA-256 ' + $actualBaselineHash,
 '- R2 diagnostic native UAF: PASSED, 14/14 checks, eight or more original artifacts SHA-256 verified',
 '- PHP 8.3.36 affected, PHP 8.3.37 fixed control; tracked allocator only',
 '- R2 overall: CONDITIONAL (multipart/session, CGI argument behavior and scanner integration still require review)',
 '- Other original conditional areas: M2, M5, P08 remain conditional; R3, R4, M3, P13, P14 have scoped engineering evidence but no formal signoff',
 '- Formal approvals: 0/31; not a release certificate',
 '',
 '## Next targeted gate',
 '',
 '1. Reuse the saved CGI 10/10, FPM 12/12 and dual 10/10 artifacts to resolve the precise remaining R2 semantics. Do not repeat native UAF experiments.',
 '2. Review M2 advisory provenance and vendor backports; do not promote version-range matches into confirmed exploitation.',
 '3. Check M5/P08 severity and CVSS against observed evidence and prerequisites, keeping unproved impacts potential/inconclusive.',
 '4. Resolve P13 dual-track review, P14 cross-platform scope, and any unresolved R3/R4/M3 reviewer-specific conditions.',
 '5. Only after functional closure: final full Go regression, 31/31 mentor review, P390 and P391.',
 '',
 '## Evidence',
 '',
 '- R2 acceptance: release/p389-r2-native-uaf/r2-native-uaf-acceptance.json',
 '- Updated audit: release/p389-reconciled/P389_31_requirement_audit.updated.json'
)
[IO.File]::WriteAllLines($outMd,[string[]]$md,$utf8)
Write-Host 'Reconciliation PASS: 31/31 baseline IDs; 14/14 R2 checks; source artifact hashes verified.'
Write-Host "R2 diagnostic: verified; R2 overall: conditional; formal approvals: 0/31"
Write-Host "Updated audit: $outJson"
Write-Host "Next actions: $outMd"
