param([string]$ProjectRoot = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
$expectedHash = 'fb114c802536809cabf0e8623e410619ac473906b131b2db1e90023e1b9d9751'
$utf8 = New-Object System.Text.UTF8Encoding($false)
function P([string]$relative) { Join-Path $ProjectRoot $relative }
function LoadJson([string]$relative) {
    $path = P $relative
    if (-not (Test-Path -LiteralPath $path -PathType Leaf)) { throw "Missing file: $path" }
    Get-Content -LiteralPath $path -Raw | ConvertFrom-Json
}
function Put([object]$obj,[string]$key,[object]$value) {
    $obj | Add-Member -NotePropertyName $key -NotePropertyValue $value -Force
}
function Evidence([string]$relative,[string]$description) {
    $path = P $relative
    $result = [ordered]@{path=$relative; description=$description; presence='not_present'; sha256=$null}
    if (Test-Path -LiteralPath $path -PathType Leaf) {
        $result.presence = 'present_and_hashed'
        $result.sha256 = (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash.ToLowerInvariant()
    }
    [pscustomobject]$result
}
$scopeFile = P 'release\v1-scope.json'
if (-not (Test-Path -LiteralPath $scopeFile -PathType Leaf)) { throw 'Immutable v1 scope missing.' }
$actualHash = (Get-FileHash -LiteralPath $scopeFile -Algorithm SHA256).Hash.ToLowerInvariant()
if ($actualHash -ne $expectedHash) { throw "Original scope hash mismatch: $actualHash" }
$scope = LoadJson 'release\v1-scope.json'
$seed = LoadJson 'release\P389_31_requirement_audit.original-seed.json'
if ($seed.baseline_sha256 -ne $expectedHash) { throw 'Seed audit baseline mismatch.' }
if (@($scope.entries).Count -ne 31 -or @($seed.records).Count -ne 31) { throw 'Expected 31 requirements in both sources.' }
$expectedIds = @($scope.entries | ForEach-Object { $_.id } | Sort-Object)
$records = @($seed.records)
$actualIds = @($records | ForEach-Object { $_.id } | Sort-Object)
if ((@($expectedIds | Select-Object -Unique).Count -ne 31) -or (($expectedIds -join '|') -ne ($actualIds -join '|'))) { throw 'Original 31 requirement IDs mismatch.' }
foreach ($rec in $records) {
    if ($rec.original_formal_status -ne 'pending' -or $rec.formal_approval -ne $false -or $null -ne $rec.reviewer) { throw "Unexpected approval in $($rec.id)" }
}
$r2 = LoadJson 'release\p389-r2-native-uaf\r2-native-uaf-acceptance.json'
if ($r2.requirement -ne 'R2' -or $r2.decision -ne 'diagnostic_native_uaf_affected_fixed_comparison_passed' -or $r2.diagnostic_criterion_pass -ne $true) { throw 'R2 diagnostic record did not pass.' }
if (@($r2.checks.PSObject.Properties).Count -ne 14 -or @($r2.failed_checks).Count -ne 0) { throw 'R2 14-check verification failed.' }
foreach ($c in $r2.checks.PSObject.Properties) { if ($c.Value -ne $true) { throw "R2 failed check: $($c.Name)" } }
if ($r2.affected_php -ne '8.3.36' -or $r2.fixed_php -ne '8.3.37' -or $r2.allocator_configuration -ne 'USE_ZEND_ALLOC=0 USE_TRACKED_ALLOC=1') { throw 'R2 environment mismatch.' }
$r2Artifacts = 0
foreach ($a in $r2.artifacts) {
    if (-not (Test-Path -LiteralPath $a.path -PathType Leaf)) { throw "Missing R2 original evidence: $($a.path)" }
    if ((Get-FileHash -LiteralPath $a.path -Algorithm SHA256).Hash.ToLowerInvariant() -ne $a.sha256.ToLowerInvariant()) { throw "R2 source hash mismatch: $($a.path)" }
    $r2Artifacts++
}
if ($r2Artifacts -lt 8) { throw 'Fewer than 8 R2 original evidence artifacts.' }
# Optional current evidence: missing files do not become passing proof.
$e = @(
    (Evidence 'release\r2-cgi-option-control.json' 'Opt-in two-request Linux CGI benign -v observation; application response, no observed interpreter-option execution'),
    (Evidence 'release\p389-m2-current.json' '3 curated, 20 discovered; four version ranges; exploitability not established'),
    (Evidence 'release\p389-m5-p08-wording-fixed.json' 'Offline finding classifications, preceding v2 wording correction'),
    (Evidence 'release\p389-m5-p08-current.json' 'Offline report from v0.99.50 reporting engine'),
    (Evidence 'release\v09948-p194-unified.json' 'Historical v0.99.36 unified source report'),
    (Evidence 'release\p389-reconciled\P389_31_requirement_audit.corrected.json' 'Optional previous audit (not used as baseline)')
)
$report = @($e | Where-Object { $_.path -eq 'release\p389-m2-current.json' -and $_.presence -eq 'present_and_hashed' })
if ($report.Count -eq 1) {
    $m2 = LoadJson 'release\p389-m2-current.json'
    if ($m2.curated -ne 3 -or $m2.discovered -ne 20 -or $m2.exploitability -ne 'not_established' -or @($m2.assessments).Count -ne 4) { throw 'Current M2 report does not match reported scoped gate.' }
}
$gate = [ordered]@{
 R2=@{readiness='diagnostic_verified_scope_conditional'; report='14/14 diagnostic native UAF, 10/10 CGI, 12/12 FPM, 10/10 dual, benign CGI option diagnostic 2/2'; limitations='Tracked allocator ASan result does not establish production exploitation; multipart/session and cross-platform CGI behavior / automatic scanner review remain conditional.'}
 M2=@{readiness='focused_engineering_gate_passed_vendor_review_pending'; report='3/3 relevant Go package suites passed; curated=3 discovered=20, versions=4; CVE exploitation not established'; limitations='NVD catalog refresh is local provenance metadata; vendor backports/deployment-specific applicability require vendor confirmation.'}
 M5=@{readiness='focused_engineering_gate_passed_impact_review_pending'; report='Assessment suite passed after v2 wording repair. 2 confirmed, 1 potential, 2 negatives in offline report; no unsupported numeric CVSS assigned'; limitations='Business impacts and required scoring metrics unverified; not-scored means insufficient evidence, not zero risk.'}
 P08_exploitability=@{readiness='focused_engineering_gate_passed_bounded_effect_only'; report='Controlled __wakeup marker source-described; phpinfo disclosure observed; no gadget chain or arbitrary code execution'; limitations='Only source-described bounded effect, no broad exploitability proof.'}
 P13_real_php_compatibility=@{readiness='scoped_platform_evidence_review_required'; report='CGI 10/10, FPM 12/12, dual 10/10 user-reported prior'; limitations='Dual-track review_required; no universal PHP/runtime/CVE coverage or verified vendor backport claim.'}
 P14_windows_linux=@{readiness='scoped_cross_platform_evidence_review_required'; report='Prior Windows/Linux bounded runs and same-input offline report parity user-reported'; limitations='Different PHP versions and settings mean live target equivalence not established. Formal reviewer approval pending.'}
}
foreach ($rec in $records) {
    if ($gate.Contains($rec.id)) {
        $g = $gate[$rec.id]
        Put $rec 'engineering_readiness' $g.readiness
        Put $rec 'acceptance_limit' $g.limitations
        Put $rec 'focused_gate_summary' $g.report
        if ($rec.id -eq 'R2') { Put $rec 'r2_diagnostic' ([ordered]@{checks='14/14'; affected_php='8.3.36'; fixed_php='8.3.37'; allocator='tracked_system_allocator_only'; source_artifacts_sha256_verified=$r2Artifacts; record='release/p389-r2-native-uaf/r2-native-uaf-acceptance.json'}) }
    }
}
$outside = @($records | Where-Object { $_.id -ne 'R2' -and $null -ne $_.PSObject.Properties['r2_diagnostic'] })
if ($outside.Count -ne 0) { throw 'R2 diagnostic incorrectly attached to other records.' }
$approvals = @($records | Where-Object { $_.formal_approval -eq $true }).Count
if ($approvals -ne 0) { throw 'Unexpected formal approvals.' }
$output = [ordered]@{
 schema_version=2; phase='P389'; baseline_file='release/v1-scope.json'; baseline_sha256=$actualHash;
 original_entry_count=31; formal_approvals=0; review_status='focused_engineering_gates_reconciled_formal_mentor_signoff_pending';
 provenance='Fresh from original P389 seed; original immutable scope SHA-256 and R2 native artifacts independently verified. Other prior runs are user-reported unless an existing local artifact is present and hashed. No new live tests or formal approvals.';
 records=$records; optional_gate_evidence=$e;
 remaining_acceptance=@('R2 multipart/session and platform CGI review','M2 vendor backports and advisory provenance','M5/P08 deployment impact and exploitability scope review','P13 dual-track deployment review','P14 native Windows/Linux parity and differing PHP settings','31/31 mentor signoff','P390/P391 release decision')
}
$outDir = P 'release\p389-reconciled'
New-Item -ItemType Directory -Force -Path $outDir | Out-Null
$outJson = Join-Path $outDir 'P389_31_requirement_audit.focused-gates.json'
$outMd = Join-Path $outDir 'P389_focused_gate_summary.md'
[IO.File]::WriteAllText($outJson, ($output | ConvertTo-Json -Depth 45), $utf8)
$md=@(
 '# P389 focused gate reconciliation', '',
 '- Original 31/31 identifiers match immutable scope SHA-256 '+$actualHash,
 '- R2 tracked-allocator diagnostic 14/14; source artifact hashes verified; R2 overall conditional',
 '- M2 3 curated / 20 discovered and bounded applicability: focused gate passed; vendor backports pending',
 '- M5/P08 assessment package passed after wording repair; measured impact and CVSS boundaries preserved',
 '- P13 CGI 10/10, FPM 12/12, dual 10/10 as reported; scoped review required',
 '- P14 Windows/Linux bounded evidence and offline parity as previously reported; differing deployments remain unverified',
 '- Formal mentor approvals: 0/31', '',
 '## Unresolved reviewer decisions',
 '1. R2 multipart/session CGI and scanner scope, production-default exploitability and platform-specific behavior',
 '2. Vendor-patch/backport applicability for M2 and risk impact for M5/P08',
 '3. P13/P14 deployment-version differences, dual-track semantics and cross-platform breadth',
 '4. Original 31/31 mentor signoff, then P390 review and P391 release', '',
 'This is an engineering reconciliation, not a 31/31 acceptance certificate.'
)
[IO.File]::WriteAllLines($outMd, [string[]]$md, $utf8)
# Post-write integrity verification catches the previous accidental records[0].value wrapper.
$check = Get-Content -LiteralPath $outJson -Raw | ConvertFrom-Json
if (@($check.records).Count -ne 31 -or @($check.records | Where-Object { $_.id -eq 'R2' -and $_.r2_diagnostic }).Count -ne 1 -or @($check.records | Where-Object { $_.formal_approval -eq $true }).Count -ne 0) { throw 'Output audit failed structural verification.' }
Write-Host 'P389 reconciliation PASS: 31 records; R2 diagnostic 14/14 hash-verified; focused M2/M5/P08 recorded.'
Write-Host 'P13/P14: scoped review pending. Formal approvals: 0/31.'
Write-Host "Audit: $outJson"
Write-Host "Summary: $outMd"
