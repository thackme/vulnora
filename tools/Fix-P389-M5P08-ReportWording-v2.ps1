$ErrorActionPreference = 'Stop'
$base = (Resolve-Path '.').Path
$htmlPath = Join-Path $base 'internal\assessment\unified_html.go'
$mdPath = Join-Path $base 'internal\assessment\unified_markdown.go'

$replacements = @(
    @{
        Path = $htmlPath
        Old = '<p class="field-text">Not established beyond the source-described bounded effect; no broader exploitability is demonstrated.</p>'
        New = '<p class="field-text">{{if eq $f.ExploitabilityStatus "not_established"}}Not established beyond the approved bounded test{{else}}Not established beyond the source-described bounded effect; no broader exploitability is demonstrated{{end}}.</p>'
    },
    @{
        Path = $mdPath
        Old = 'fmt.Fprintf(&b, "**Verified bounded effect:** %s\n\n**Broader exploitability:** not established beyond the source-described bounded effect; no broader exploitability is demonstrated.\n\n", cleanCell(m.VerifiedEffect))'
        New = 'broader := "not established beyond the source-described bounded effect; no broader exploitability is demonstrated"' + "`n" + "`t`t`t" + 'if m.ExploitabilityStatus == "not_established" {' + "`n" + "`t`t`t`t" + 'broader = "not_established beyond the authorized bounded test"' + "`n" + "`t`t`t" + '}' + "`n" + "`t`t`t" + 'fmt.Fprintf(&b, "**Verified bounded effect:** %s\n\n**Broader exploitability:** %s\n\n", cleanCell(m.VerifiedEffect), broader)'
    }
)

$pending = @()
foreach ($r in $replacements) {
    if (-not (Test-Path $r.Path)) { throw "Missing source: $($r.Path)" }
    $source = [System.IO.File]::ReadAllText($r.Path)
    $matches = ([regex]::Matches($source, [regex]::Escape($r.Old))).Count
    if ($matches -ne 1) { throw "Expected one patched snippet in $($r.Path), found $matches. No files changed." }
    $pending += @{ Path=$r.Path; Text=$source.Replace($r.Old, $r.New) }
}
foreach ($change in $pending) {
    [System.IO.File]::WriteAllText($change.Path, $change.Text, (New-Object System.Text.UTF8Encoding($false)))
}
Write-Host 'P389 M5/P08 v2: evidence-scoped labels repaired in HTML and Markdown.'
Write-Host 'Run: go test ./internal/assessment -run TestV09950ExploitabilitySummaryMatchesBoundedEvidence -count=1'
