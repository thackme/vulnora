$ErrorActionPreference = 'Stop'
$root = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
$source = Join-Path $root 'internal\scanner\scanner.go'
$test = Join-Path $root 'internal\scanner\p391_workflow_directory_equivalence_test.go'
if (!(Test-Path -LiteralPath $source) -or !(Test-Path -LiteralPath $test)) { throw 'Expected scanner source and test file are missing; extract ZIP preserving directories.' }
$before = [System.IO.File]::ReadAllText($source)
$old = "`t`t// Relative paths are anchored to the supplied target directory, not the server root.`n`t`treturn normalizeURL(target.ResolveReference(ref))"
$new = @'
		// Treat an extensionless, path-scoped start URL as its directory,
		// even when the user omits the trailing slash. Path-scope enforcement
		// remains unchanged: sibling paths and other origins are forbidden.
		base := target
		if cfg.Scope == "path" && !strings.HasSuffix(target.Path, "/") &&
			!strings.HasSuffix(strings.ToLower(target.Path), ".php") {
			copyTarget := *target
			copyTarget.Path += "/"
			copyTarget.RawPath = ""
			base = &copyTarget
		}
		return normalizeURL(base.ResolveReference(ref))
'@
$new = $new.TrimEnd("`r", "`n")
# Support CRLF checkout as well as LF checkout.
$norm = $before.Replace("`r`n", "`n")
if ($norm.Contains($new)) { Write-Host 'P391 workflow-directory fix already applied.'; exit 0 }
$count = ([regex]::Matches($norm,[regex]::Escape($old))).Count
if ($count -ne 1) { throw "Expected exactly one resolver expression, found $count. Source unchanged." }
$updated = $norm.Replace($old,$new)
$backup = "$source.p391-workflow.bak"
if (Test-Path $backup) { throw "Existing backup $backup; aborting to avoid overwriting." }
[System.IO.File]::WriteAllText($backup,$before,(New-Object System.Text.UTF8Encoding($false)))
if ($before.Contains("`r`n")) { $updated = $updated.Replace("`n", "`r`n") }
[System.IO.File]::WriteAllText($source,$updated,(New-Object System.Text.UTF8Encoding($false)))
Write-Host 'P391 workflow directory-base repair applied; previous source backed up.'
