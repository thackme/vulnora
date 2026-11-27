# Run from the Vulnora repository root. No Git actions.
$ErrorActionPreference = 'Stop'
$root = (Get-Location).Path
$src = Split-Path -Parent $MyInvocation.MyCommand.Path
$scanner = Join-Path $root 'internal\scanner\scanner.go'
$workflow = Join-Path $root 'internal\workflow\workflow.go'
$register = Join-Path $root 'internal\operations\verification\register.go'
$live = Join-Path $root 'tools\v09948full\live.go'
foreach ($file in @($scanner,$workflow,$register,$live)) { if (!(Test-Path $file)) { throw "Expected file not found: $file" } }
$ss = [IO.File]::ReadAllText($scanner)
$ws = [IO.File]::ReadAllText($workflow)
$rs = [IO.File]::ReadAllText($register)
$ls = [IO.File]::ReadAllText($live)
if ($ls.Contains('"r8-controlled-session-lifecycle": "R8"')) { throw 'R8 workflow mapping already installed' }
if ($ss.Contains('r8lifecycle.Run(') -or $ws.Contains('case "verify.r8_lifecycle_fixture":') -or $rs.Contains('reg["verify.r8_lifecycle_fixture"]')) { throw 'Patch 20 appears installed; refusing duplicate modifications' }
$scannerAnchor = 'if def.ForEach == "session_evidence" {'
$workflowAnchor = 'case "advisory.upstream_affected":'
$registerAnchor = 'func Register(reg contract.Registry) {'
if (!$ss.Contains($scannerAnchor) -or !$ws.Contains($workflowAnchor) -or !$rs.Contains($registerAnchor) -or !$ls.Contains('"r8-session-access-evidence": "R8"')) { throw 'Unexpected code version; no files changed. Do not force patch.' }
if (!$ss.Contains('"github.com/YOUR_USERNAME/php-assessment/internal/workflow"')) { throw 'Expected scanner imports differ; no files changed.' }
$branch = @'
if def.ID == "r8-controlled-session-lifecycle" && len(def.Steps) == 1 && def.Steps[0].Use == "verify.r8_lifecycle_fixture" {
    // Never reuse or terminate a scanner-supplied authenticated session.
    reason := ""
    switch {
    case !cfg.Active || !cfg.AuthorizeLab || os.Getenv("VULNORA_R8_LIFECYCLE_APPROVED") != "YES":
        reason = "requires -active -authorize-lab and VULNORA_R8_LIFECYCLE_APPROVED=YES"
    case cfg.Scope != "path" || !r8lifecycle.Eligible(target.String()):
        reason = "only exact loopback /r8-session-fixture.php target in path scope is permitted"
    case cfg.Cookie != "" || cfg.SessionCookieEnv != "" || cfg.AuthContextsFile != "":
        reason = "existing scanner authentication contexts cannot be used for isolated lifecycle test"
    case cfg.MaxRequests == 0 || report.Stats.RequestsTotal+6 > cfg.MaxRequests || report.Stats.ActiveRequests+6 > 20:
        reason = "finite remaining request budget of six required"
    }
    if reason != "" {
        report.Stats.WorkflowsSkipped++
        report.SkippedWorkflows = append(report.SkippedWorkflows, WorkflowSkip{ID: def.ID, Reason: reason})
        continue
    }
    diagnostic, runErr := r8lifecycle.Run(ctx, target.String(), cfg.Timeout)
    report.Stats.RequestsTotal += diagnostic.Requests
    report.Stats.WorkflowRequests += diagnostic.Requests
    report.Stats.ActiveRequests += diagnostic.Requests
    item := ParameterAssessment{Workflow: def.ID, Method: "POST", URL: target.String(), Parameter: "session_lifecycle", Outcome: diagnostic.Outcome, Reason: diagnostic.Reason}
    if runErr != nil {
        item.Outcome = "inconclusive"
        item.Reason = "bounded isolated PHP session lifecycle failed"
    }
    report.ParameterAssessments = append(report.ParameterAssessments, item)
    if item.Outcome == "controls_observed" {
        report.Observations = append(report.Observations, Finding{
            Kind: "observation", RuleID: def.ID, Name: def.Name,
            Severity: "info", Status: "observed", URL: target.String(),
            Evidence: "Disposable PHP session rotation, logout and old-session replay-denial controls observed; no vulnerability demonstrated",
        })
    }
    report.Stats.WorkflowsExecuted++
    continue
}
'@
$validator = @'
case "verify.r8_lifecycle_fixture":
    if d.ID != "r8-controlled-session-lifecycle" || d.Kind != "observation" || d.Result.Status != "observed" || d.Result.ConfirmedWhen != s.SaveAs || len(d.Steps) != 1 || d.ForEach != "" || d.Requires != "" || d.Provides != "" || d.VulnerabilityID != "" || s.Path != "" || s.Method != "" || s.Body != "" || s.Input != "" || s.Value != "" || s.AuthContext != "" || s.Baseline != "" || s.TestedProof != "" || s.Header != "" || s.BodyInput != "" || s.Parameter != "" || s.DenyMarker != "" || s.ReferenceProof != "" || s.ExpectedAccess != "" || s.Seconds != 0 || s.Status != 0 || s.Mode != "" {
        return fmt.Errorf("step %d: restricted R8 lifecycle fixture definition invalid", i)
    }
'@
$ss = $ss.Replace('"github.com/YOUR_USERNAME/php-assessment/internal/workflow"', '"github.com/YOUR_USERNAME/php-assessment/internal/workflow"' + "`n" + '"github.com/YOUR_USERNAME/php-assessment/internal/r8lifecycle"')
$ss = $ss.Replace($scannerAnchor, $branch + "`n" + $scannerAnchor)
$ws = $ws.Replace($workflowAnchor, $validator + "`n" + $workflowAnchor)
$rs = $rs.Replace($registerAnchor, $registerAnchor + "`n" + 'reg["verify.r8_lifecycle_fixture"] = R8LifecycleFixture')
$ls = $ls.Replace('"r8-session-access-evidence": "R8"', '"r8-session-access-evidence": "R8", "r8-controlled-session-lifecycle": "R8"')
$stamp = (Get-Date -Format 'yyyyMMdd-HHmmss')
foreach ($f in @($scanner,$workflow,$register,$live)) { Copy-Item $f "$f.bak-p20-$stamp" }
$utf8 = New-Object System.Text.UTF8Encoding($false)
[IO.File]::WriteAllText($scanner, $ss, $utf8)
[IO.File]::WriteAllText($workflow, $ws, $utf8)
[IO.File]::WriteAllText($register, $rs, $utf8)
[IO.File]::WriteAllText($live, $ls, $utf8)
Copy-Item (Join-Path $src 'internal\r8lifecycle') (Join-Path $root 'internal') -Recurse -Force
Copy-Item (Join-Path $src 'internal\operations\verification\r8_lifecycle.go') (Join-Path $root 'internal\operations\verification\r8_lifecycle.go') -Force
Copy-Item (Join-Path $src 'internal\scanner\r8_patch20_test.go') (Join-Path $root 'internal\scanner\r8_patch20_test.go') -Force
Copy-Item (Join-Path $src 'tools\v09948full\live_patch20_test.go') (Join-Path $root 'tools\v09948full\live_patch20_test.go') -Force
Copy-Item (Join-Path $src 'workflows\r8-controlled-session-lifecycle.json') (Join-Path $root 'workflows\r8-controlled-session-lifecycle.json') -Force
# Catalog accounting regression tests should not assume a fixed number of YAML/JSON files.
$ledger = Join-Path $root 'internal\scanner\v09948_outcome_reconciliation_test.go'
if (Test-Path $ledger) {
    $lt = [IO.File]::ReadAllText($ledger)
    if ($lt.Contains('func TestV09948OutcomeLedgerAccountsForEveryInstalledWorkflow') -and $lt.Contains('if len(r.WorkflowOutcomes) != 9 {') -and $lt.Contains('if r.Stats.WorkflowsExecuted+r.Stats.WorkflowsSkipped != 9 {')) {
        Copy-Item $ledger "$ledger.bak-p20-$stamp"
        $lt = $lt.Replace('"testing"', '"testing"' + "`n" + '"github.com/YOUR_USERNAME/php-assessment/internal/workflow"')
        $lt = $lt.Replace('if len(r.WorkflowOutcomes) != 9 {', 'definitions, loadErr := workflow.Load(filepath.Join("..", "..", "workflows"), workflow.DefaultRegistry())' + "`n" + 'if loadErr != nil { t.Fatal(loadErr) }' + "`n" + 'if len(r.WorkflowOutcomes) != len(definitions) {')
        $lt = $lt.Replace('if r.Stats.WorkflowsExecuted+r.Stats.WorkflowsSkipped != 9 {', 'if r.Stats.WorkflowsExecuted+r.Stats.WorkflowsSkipped != len(definitions) {')
        [IO.File]::WriteAllText($ledger, $lt, $utf8)
    }
}

& gofmt -w $scanner $workflow $register $live (Join-Path $root 'tools\v09948full\live_patch20_test.go') (Join-Path $root 'internal\r8lifecycle\lifecycle.go') (Join-Path $root 'internal\r8lifecycle\lifecycle_test.go') (Join-Path $root 'internal\operations\verification\r8_lifecycle.go') (Join-Path $root 'internal\scanner\r8_patch20_test.go')
if ($LASTEXITCODE -ne 0) { throw 'gofmt failed; restore backed-up source files' }
if (Test-Path $ledger) { & gofmt -w $ledger; if ($LASTEXITCODE -ne 0) { throw 'gofmt ledger failed' } }
Write-Host 'Patch 20 installed locally; no Git operations performed.'
Write-Host 'Run: go test ./internal/r8lifecycle ./internal/workflow ./internal/scanner ./internal/operations/verification -count=1'
