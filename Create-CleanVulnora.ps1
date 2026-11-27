[CmdletBinding()]
param(
  [string]$Source = 'D:\EST_Test\EST_3\vulnora',
  [string]$Destination = 'D:\EST_Test\EST_3\vulnora-clean',
  [switch]$SkipTests
)
$ErrorActionPreference = 'Stop'
$sourcePath = (Resolve-Path -LiteralPath $Source).Path.TrimEnd('\')
$destPath = [IO.Path]::GetFullPath($Destination).TrimEnd('\')
if ($destPath.Equals($sourcePath,[StringComparison]::OrdinalIgnoreCase) -or $destPath.StartsWith($sourcePath+'\',[StringComparison]::OrdinalIgnoreCase)) { throw 'Destination must be outside the original project.' }
if (Test-Path -LiteralPath $destPath) { throw "Destination already exists. Refusing overwrite: $destPath" }
foreach ($f in @('go.mod','cmd','internal','workflows')) { if (!(Test-Path (Join-Path $sourcePath $f))) {throw "Missing required source item: $f"} }
# Explicit source allowlist. No release/evidence folders or historical root JSON reports.
$dirs = @('cmd','internal','workflows','rules','operations','lab','fixtures','examples','profiles','intelligence','checks','tools')
$rootFiles = @('go.mod','go.sum','README.md','LICENSE','LICENSE.md','LICENSE.txt','.gitignore')
$extensions = @('.go','.mod','.sum','.yaml','.yml','.json','.jsonl','.toml','.xml','.md','.txt','.ps1','.psm1','.py','.sh','.php','.sql','.html','.css','.js','.ts','.ini','.conf','.config','.env.example','.example','.dockerignore','.gitignore','.lock','.pem.example','.crt.example')
$blockedExtensions = @('.exe','.dll','.so','.a','.o','.obj','.pdb','.zip','.7z','.rar','.pdf','.docx','.xlsx','.pptx','.db','.sqlite','.sqlite3','.log','.bak','.tmp','.pyc','.key','.pem','.p12','.pfx','.crt')
$blockedDirNames = @('.git','node_modules','vendor','dist','build','bin','obj','__pycache__','.venv','venv','.idea','.vscode','coverage','reports','evidence','results','output','outputs','artifacts','.cache','tmp','temp')
$blockedBaseName = '(?i)(^\.env$|^id_rsa|^id_ed25519|cookie|session-token|private[-_]?key|credentials|secrets|passwords|api[-_]?key)'
$copied = New-Object 'System.Collections.Generic.List[string]'
$skipped = New-Object 'System.Collections.Generic.List[string]'
try {
  New-Item -ItemType Directory -Path $destPath -Force | Out-Null
  foreach ($f in $rootFiles) {
    $p=Join-Path $sourcePath $f
    if (Test-Path -LiteralPath $p -PathType Leaf) {
      Copy-Item -LiteralPath $p -Destination (Join-Path $destPath $f)
      $copied.Add($f)
    }
  }
  foreach ($dir in $dirs) {
    $srcDir=Join-Path $sourcePath $dir
    if (!(Test-Path -LiteralPath $srcDir -PathType Container)) { continue }
    foreach ($f in (Get-ChildItem -LiteralPath $srcDir -File -Recurse -Force)) {
      $rel=$f.FullName.Substring($sourcePath.Length+1)
      $pieces=$rel -split '[\\/]'
      if (@($pieces | Where-Object { $blockedDirNames -contains $_ }).Count -gt 0) { $skipped.Add($rel); continue }
      if ($blockedExtensions -contains $f.Extension.ToLowerInvariant()) { $skipped.Add($rel); continue }
      if ($f.Name -match $blockedBaseName) { $skipped.Add($rel); continue }
      if (!($extensions -contains $f.Extension.ToLowerInvariant()) -and $f.Name -notmatch '^(?i:Dockerfile(?:\..*)?|Makefile|\.dockerignore|\.gitignore|\.env\.example)$')) { $skipped.Add($rel); continue }
      if ($f.Length -gt 10MB) { $skipped.Add($rel); continue }
      if ($rel -match '(?i)(^|[\\/])(release|evidence|p\d{3}[-_](?:results|evidence)|acceptance-v|node_modules)([\\/]|$)') { $skipped.Add($rel); continue }
      $dst=Join-Path $destPath $rel
      $parent=Split-Path $dst -Parent
      if (!(Test-Path -LiteralPath $parent)) { New-Item -ItemType Directory -Path $parent -Force | Out-Null }
      Copy-Item -LiteralPath $f.FullName -Destination $dst
      $copied.Add($rel)
    }
  }
  # Strict ignore file: generated state is not suitable for public Git.
  @'
# Generated test results and local state
/release/
/evidence/
/reports/
/results/
/artifacts/
*.log
*.exe
*.dll
*.so
*.test
*.prof
*.cover
*.zip
*.db
*.sqlite*
*.bak
.env
.env.*
!.env.example
**/node_modules/
**/vendor/
**/__pycache__/
**/.venv/
**/dist/
**/build/
**/.cache/
**/uploads/
**/sessions/
**/tmp/
**/temp/
*credentials*
*secrets*
*session-token*
*cookie*
*private-key*
'@ | Set-Content -LiteralPath (Join-Path $destPath '.gitignore') -Encoding UTF8
  # Never execute arbitrary scripts while copying. Compile only with the Go toolchain.
  Push-Location $destPath
  try {
    if (-not $SkipTests) {
      Write-Host '== Testing clean copy =='
      & go test ./... -count=1
      if ($LASTEXITCODE -ne 0) { throw 'Clean-copy Go tests failed. Original source untouched.' }
    }
    Write-Host '== Building clean copy =='
    New-Item -ItemType Directory -Path '.\dist' -Force | Out-Null
    & go build -o '.\dist\vulnora.exe' './cmd/vulnora'
    if ($LASTEXITCODE -ne 0) {throw 'Clean-copy build failed. Inspect source dependencies or skipped files.'}
  } finally { Pop-Location }
  $metadata=[ordered]@{
    source=$sourcePath; destination=$destPath; generated_utc=[DateTime]::UtcNow.ToString('o'); copied_files=$copied.Count; omitted_files=$skipped.Count;
    status='clean_build_passed'; frozen_release='NOT INCLUDED — preserved unchanged in original source';
    note='Review entire directory before public Git push. Lab fixtures may deliberately contain vulnerable code.'
  }
  $metadata | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath (Join-Path $destPath 'CLEAN_COPY_MANIFEST.json') -Encoding UTF8
  Write-Host "CLEAN COPY BUILD PASS: $destPath"
  Write-Host "Files copied: $($copied.Count) | excluded: $($skipped.Count)"
  Write-Host "Build: $(Join-Path $destPath 'dist\vulnora.exe')"
  Write-Host 'Original and frozen release were not changed.'
} catch { throw }
