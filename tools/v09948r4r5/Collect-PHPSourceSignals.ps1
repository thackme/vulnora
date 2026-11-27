# Collect read-only PHP deserialization and command-API source signals from
# explicitly named local XAMPP lab installations. No files or source lines exported.
param(
  [string]$XamppRoot = 'C:\xampp\htdocs',
  [string]$Output = '.\v09948-r4-r5-source-signals.json'
)
$ErrorActionPreference = 'Stop'
$roots = @('mutillidae','dvwa')
$signals = [System.Collections.Generic.List[object]]::new()
$scanned = 0
$errors = 0
$successful = 0
$errorSamples = [System.Collections.Generic.List[string]]::new()
$patterns = @(
  @{ area='R4'; kind='unserialize'; regex='(?i)\b(?:unserialize|igbinary_unserialize|yaml_parse|msgpack_unpack)\s*\(' },
  @{ area='R4'; kind='phar_wrapper'; regex='(?i)phar\s*:\s*//'},
  @{ area='R5'; kind='command_api'; regex='(?i)\b(?:shell_exec|system|passthru|proc_open|popen|exec)\s*\(' },
  @{ area='R5'; kind='backtick_operator'; regex='`[^`\r\n]+`' }
)
foreach ($root in $roots) {
  $full = Join-Path $XamppRoot $root
  if (-not (Test-Path -LiteralPath $full -PathType Container)) { $errors++; continue }
  foreach ($file in Get-ChildItem -LiteralPath $full -Filter '*.php' -File -Recurse -ErrorAction SilentlyContinue) {
    $scanned++
    try {
      $lines = [System.IO.File]::ReadAllLines($file.FullName)
      $relative = $file.FullName.Substring($XamppRoot.TrimEnd('\').Length).TrimStart('\').Replace('\', '/')
      for ($i=0; $i -lt $lines.Length; $i++) {
        foreach ($p in $patterns) {
          if ($lines[$i] -match $p.regex) {
            $signals.Add([pscustomobject]@{area=$p.area;file=$relative;line=$i+1;kind=$p.kind})
          }
        }
      }
      $successful++
    } catch {
      $errors++
      if ($errorSamples.Count -lt 3) {
        $errorSamples.Add(('{0}: {1}' -f $file.Name, $_.Exception.Message))
      }
    }
  }
}
$result = [ordered]@{ schema='v09948-r4r5-source-signals-v1'; scanned_files=$scanned; errors=$errors; signals=@($signals.ToArray()) }
$json = $result | ConvertTo-Json -Depth 5
# Windows PowerShell 5.1 Set-Content -Encoding UTF8 writes a BOM. Use BOM-free UTF-8.
$absoluteOutput = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Output)
[System.IO.File]::WriteAllText($absoluteOutput, $json + [Environment]::NewLine, (New-Object System.Text.UTF8Encoding($false)))
Write-Host "Scanned $scanned PHP files; $successful successfully read; $($signals.Count) source candidates; $errors scan errors. Output: $Output"
foreach ($sample in $errorSamples) { Write-Warning "Scan error sample: $sample" }
if ($errors -gt 0) {
  Write-Warning 'Incomplete source inventory: do not use zero candidates as evidence of absence.'
}
Write-Host 'Source candidates do not establish reachable endpoints or vulnerabilities.'
