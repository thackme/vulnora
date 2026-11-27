param()
$ErrorActionPreference = "Stop"
$root = (Resolve-Path ".").Path
$htmlPath = Join-Path $root "internal\assessment\unified_html.go"
$mdPath = Join-Path $root "internal\assessment\unified_markdown.go"

function Update-Exact([string]$path, [object[]]$changes) {
    if (-not (Test-Path $path)) { throw "Missing source: $path" }
    $original = [System.IO.File]::ReadAllText($path)
    $updated = $original
    foreach ($change in $changes) {
        $old = [string]$change[0]
        $new = [string]$change[1]
        $count = ([regex]::Matches($updated, [regex]::Escape($old))).Count
        if ($count -ne 1) {
            throw "Expected exactly one matching snippet in $path; found $count. No files will be modified."
        }
        $updated = $updated.Replace($old, $new)
    }
    return @{ Path = $path; Original = $original; Updated = $updated }
}

$edits = @(
    (Update-Exact $htmlPath @(
        @('{{human $f.ExploitabilityStatus}} beyond the approved bounded test.', 'Not established beyond the source-described bounded effect; no broader exploitability is demonstrated.'),
        @('{{human $f.SourceExploitability}}', '{{$f.SourceExploitability}}')
    )),
    (Update-Exact $mdPath @(
        @('%s beyond the authorized bounded test.', 'not established beyond the source-described bounded effect; no broader exploitability is demonstrated.'),
        @('cleanCell(m.VerifiedEffect), cleanCell(m.ExploitabilityStatus)', 'cleanCell(m.VerifiedEffect)')
    ))
)

foreach ($e in $edits) {
    $backup = $e.Path + ".p389-m5p08.bak"
    if (Test-Path $backup) { throw "Backup already exists: $backup. No changes applied." }
}
foreach ($e in $edits) {
    [System.IO.File]::WriteAllText($e.Path + ".p389-m5p08.bak", $e.Original, (New-Object System.Text.UTF8Encoding($false)))
    [System.IO.File]::WriteAllText($e.Path, $e.Updated, (New-Object System.Text.UTF8Encoding($false)))
}

Write-Host "Patched report wording in 2 Go files; backups retained."
Write-Host "Run focused test: go test ./internal/assessment -count=1"
