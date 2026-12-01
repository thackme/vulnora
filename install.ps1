#Requires -Version 5.1
[CmdletBinding()]
param(
 [ValidateSet("Full")][string]$Mode = "Full",
 [string]$InstallDir = (Join-Path $env:LOCALAPPDATA "Programs\Vulnora"),
 [switch]$Update,
 [switch]$AllUsers,
 [switch]$Yes,
 [int]$WaitForPid = 0
)
$ErrorActionPreference = "Stop"
Set-StrictMode -Version Latest
$repo = "https://github.com/thackme/vulnora.git"
$systemRoot = Join-Path $env:ProgramFiles "Vulnora"
if ($AllUsers) { $InstallDir = $systemRoot }
$InstallDir = [IO.Path]::GetFullPath($InstallDir)
$systemInstall = $AllUsers -or ($InstallDir.TrimEnd('\') -ieq $systemRoot.TrimEnd('\'))
if ($systemInstall) {
 $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
 $principal = New-Object Security.Principal.WindowsPrincipal($identity)
 if (!$principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
  throw "System-wide installation requires an elevated PowerShell window (Run as administrator)."
 }
}
$source = Join-Path $InstallDir "source"
$assets = @("workflows","intelligence","checks","rules","profiles","lab","examples","fixtures","tools","lab-tools","config")
$missing = @()
function Require-Tool([string]$Name, [string]$WinGetId) {
 $cmd = Get-Command $Name -ErrorAction SilentlyContinue
 if ($cmd) { Write-Host "[OK] $Name"; return }
 if ($Name -eq "php" -and $env:PHP_EXE -and (Test-Path $env:PHP_EXE)) {
  $env:PATH = "$(Split-Path -Parent $env:PHP_EXE);$env:PATH"
  Write-Host "[OK] PHP from PHP_EXE"
  return
 }
 if ($Name -eq "php" -and (Test-Path "C:\php\php.exe")) {
  $env:PATH = "C:\php;$env:PATH"
  Write-Host "[OK] PHP from C:\php"
  return
 }
 if ($Name -eq "python" -and (Get-Command py -ErrorAction SilentlyContinue)) {
  Write-Host "[OK] Python launcher"
  return
 }
 if (!$WinGetId) { throw "Missing $Name. Install PHP CLI or set PHP_EXE / PATH before continuing." }
 if (!(Get-Command winget -ErrorAction SilentlyContinue)) { throw "Missing $Name and winget. Install $Name manually, then rerun." }
 if (!$Yes) {
  $answer = Read-Host "Install missing $Name via winget ($WinGetId)? [y/N]"
  if ($answer -notin @("y","Y","yes","YES")) { throw "Dependency $Name is required; installation declined." }
 }
 & winget install --id $WinGetId --exact --accept-package-agreements --accept-source-agreements
 if ($LASTEXITCODE -ne 0) { throw "winget installation of $Name failed" }
 $env:PATH = [Environment]::GetEnvironmentVariable("PATH","Machine") + ";" + [Environment]::GetEnvironmentVariable("PATH","User") + ";" + $env:PATH
 if (!(Get-Command $Name -ErrorAction SilentlyContinue)) {
  throw "$Name installed but not visible in this session. Reopen PowerShell and run installer again."
 }
}
Write-Host "Vulnora $Mode installer -> $InstallDir"
if (!$env:LOCALAPPDATA) { throw "LOCALAPPDATA must be set for a Windows installation" }
Require-Tool "git" "Git.Git"
Require-Tool "go" "GoLang.Go"
Require-Tool "node" "OpenJS.NodeJS.LTS"
Require-Tool "npm" "OpenJS.NodeJS.LTS"
Require-Tool "npx" "OpenJS.NodeJS.LTS"
Require-Tool "python" "Python.Python.3.12"
Require-Tool "php" "PHP.PHP.8.5"
$nodeMajor = [int]((& node -p "process.versions.node.split('.')[0]").Trim())
if ($nodeMajor -lt 22) {
 if (!$Yes) {
  $answer = Read-Host "Node.js 22+ required for Playwright. Upgrade the Node.js LTS installation via winget? [y/N]"
  if ($answer -notin @("y","Y","yes","YES")) { throw "Node.js 22+ is required; upgrade declined." }
 }
 & winget upgrade --id OpenJS.NodeJS.LTS --exact --accept-package-agreements --accept-source-agreements
 if ($LASTEXITCODE -ne 0) { throw "Node.js LTS upgrade failed" }
 $env:PATH = [Environment]::GetEnvironmentVariable("PATH","Machine") + ";" + [Environment]::GetEnvironmentVariable("PATH","User") + ";" + $env:PATH
 $nodeMajor = [int]((& node -p "process.versions.node.split('.')[0]").Trim())
 if ($nodeMajor -lt 22) { throw "Node.js 22+ still unavailable; reopen PowerShell and rerun." }
}
if ((& go version) -notmatch 'go1\.(2[3-9]|[3-9][0-9])') {
 if (!$Yes) {
  $answer = Read-Host "Go 1.23+ required. Upgrade Go via winget? [y/N]"
  if ($answer -notin @("y","Y","yes","YES")) { throw "Go toolchain upgrade declined" }
 }
 & winget upgrade --id GoLang.Go --exact --accept-package-agreements --accept-source-agreements
 if ($LASTEXITCODE -ne 0) { throw "Go upgrade failed" }
 $env:PATH = [Environment]::GetEnvironmentVariable("PATH","Machine") + ";" + [Environment]::GetEnvironmentVariable("PATH","User") + ";" + $env:PATH
 if ((& go version) -notmatch 'go1\.(2[3-9]|[3-9][0-9])') { throw "Go 1.23+ still unavailable; reopen shell and rerun" }
}
New-Item -ItemType Directory -Force $InstallDir | Out-Null
if (Test-Path (Join-Path $source ".git")) {
 Push-Location $source
 try {
  $origin = (& git remote get-url origin).Trim()
  if ($LASTEXITCODE -ne 0 -or $origin -notmatch '(^|[:/])thackme/vulnora(\.git)?$') { throw "Existing source is not the expected Vulnora GitHub repository" }
  if ((& git status --porcelain).Count -gt 0) { throw "Source checkout contains local modifications; commit/stash them before update." }
  & git switch main
  if ($LASTEXITCODE -ne 0) { throw "Cannot switch managed source to main" }
  & git pull --ff-only origin main
  if ($LASTEXITCODE -ne 0) { throw "Fast-forward-only source update failed" }
 } finally { Pop-Location }
} elseif (Test-Path $source) {
 throw "Source directory already exists and is not a Git checkout: $source"
} else {
 & git clone --branch main --single-branch $repo $source
 if ($LASTEXITCODE -ne 0) { throw "Clone failed; private GitHub repository access may be required" }
}
Push-Location $source
try {
 # The package.json pins Playwright. npm and npx are supplied by Node.js.
 & npm.cmd install --no-audit --no-fund --package-lock=false
 if ($LASTEXITCODE -ne 0) { throw "Playwright package installation failed" }
 & npx.cmd --no-install playwright install chromium
 if ($LASTEXITCODE -ne 0) { throw "Playwright Chromium installation failed" }
 Write-Host "Running Go regression tests"
 & go test ./... -count=1
 if ($LASTEXITCODE -ne 0) { throw "Go tests failed; existing installation has not been replaced" }
 $staging = Join-Path $InstallDir (".stage-" + [Guid]::NewGuid().ToString("N"))
 New-Item -ItemType Directory -Force $staging | Out-Null
 & go build -o (Join-Path $staging "vulnora.exe") ./cmd/vulnora
 if ($LASTEXITCODE -ne 0) { throw "Go build failed; existing installation has not been replaced" }
 foreach ($name in $assets) {
  $from = Join-Path $source $name
  if (!(Test-Path $from)) { throw "Missing required asset directory: $name" }
  Copy-Item $from (Join-Path $staging $name) -Recurse -Force
 }
 $commit = (& git rev-parse HEAD).Trim()
 $manifest = [ordered]@{version="dev";commit=$commit;branch="main";mode="full";scope=$(if ($systemInstall) {"system"} else {"user"});installed_at=(Get-Date).ToUniversalTime().ToString("o")}
 [IO.File]::WriteAllText((Join-Path $staging "manifest.json"), ($manifest | ConvertTo-Json), (New-Object System.Text.UTF8Encoding($false)))
 Copy-Item (Join-Path $source "install.ps1") (Join-Path $staging "install.ps1")
 Copy-Item (Join-Path $source "install.sh") (Join-Path $staging "install.sh")
 Copy-Item (Join-Path $source "uninstall.ps1") (Join-Path $staging "uninstall.ps1")
 Copy-Item (Join-Path $source "uninstall.sh") (Join-Path $staging "uninstall.sh")
 Copy-Item (Join-Path $source "r7-outside-root-proof.txt") (Join-Path $staging "r7-outside-root-proof.txt")
} finally { Pop-Location }
# Stage-and-swap assets without overwriting user settings, reports, or source.
$backup = Join-Path $InstallDir (".backup-" + [Guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Force $backup | Out-Null
$moved = @()
try {
 foreach ($name in ($assets + @("manifest.json","install.ps1","install.sh","uninstall.ps1","uninstall.sh","r7-outside-root-proof.txt"))) {
  $old = Join-Path $InstallDir $name
  if (Test-Path $old) { Move-Item $old (Join-Path $backup $name); $moved += $name }
  Move-Item (Join-Path $staging $name) $old
 }
 $current = Join-Path $InstallDir "vulnora.exe"
 if (Test-Path $current) {
  # A running Windows EXE cannot be replaced safely. Defer just the executable swap.
  $next = Join-Path $InstallDir "vulnora.next.exe"
  Copy-Item (Join-Path $staging "vulnora.exe") $next -Force
  try {
   Move-Item $current (Join-Path $backup "vulnora.exe") -ErrorAction Stop
   Move-Item $next $current -ErrorAction Stop
  } catch {
   $pending = Join-Path $InstallDir "complete-update.ps1"
   @'
param([int]$ParentPid)
$ErrorActionPreference = "Stop"
while (Get-Process -Id $ParentPid -ErrorAction SilentlyContinue) { Start-Sleep -Milliseconds 300 }
$root = Split-Path -Parent $MyInvocation.MyCommand.Path
$old = Join-Path $root "vulnora.exe"
$next = Join-Path $root "vulnora.next.exe"
if (Test-Path $next) { Move-Item $next $old -Force }
Remove-Item $MyInvocation.MyCommand.Path -Force
'@ | Set-Content $pending
   Start-Process powershell.exe -WindowStyle Hidden -ArgumentList @("-NoProfile","-ExecutionPolicy","Bypass","-File",('"' + $pending + '"'),"-ParentPid",$(if ($WaitForPid -gt 0) { $WaitForPid } else { $PID }))
   Write-Warning "The running executable will be replaced after Vulnora exits. Reopen the terminal before checking the new version."
  }
 } else { Copy-Item (Join-Path $staging "vulnora.exe") $current }
} catch {
 Write-Warning "Deployment failed. Backup retained at $backup. Inspect before retrying."
 throw
} finally {
 if (Test-Path $staging) { Remove-Item $staging -Recurse -Force }
}
$pathScope = if ($systemInstall) {"Machine"} else {"User"}
$path=[Environment]::GetEnvironmentVariable("PATH",$pathScope)
if ($null -eq $path) { $path = "" }
if (($path -split ';') -notcontains $InstallDir) {
 [Environment]::SetEnvironmentVariable("PATH",($path.TrimEnd(';') + ";" + $InstallDir).TrimStart(';'),$pathScope)
}
$env:PATH="$InstallDir;$env:PATH"
$reg=if ($systemInstall) {"HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall\Vulnora"} else {"HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\Vulnora"}
New-Item -Path $reg -Force | Out-Null
Set-ItemProperty -Path $reg -Name DisplayName -Value "Vulnora"
Set-ItemProperty -Path $reg -Name DisplayVersion -Value "Development"
Set-ItemProperty -Path $reg -Name Publisher -Value "Vulnora"
Set-ItemProperty -Path $reg -Name InstallLocation -Value $InstallDir
Set-ItemProperty -Path $reg -Name NoModify -Type DWord -Value 1
Set-ItemProperty -Path $reg -Name UninstallString -Value ('powershell.exe -NoProfile -ExecutionPolicy Bypass -File "' + (Join-Path $InstallDir "uninstall.ps1") + '" -InstallDir "' + $InstallDir + '"')
Write-Host "Installed Vulnora at $InstallDir. Restart your shell for PATH changes."
& (Join-Path $InstallDir "vulnora.exe") version
& (Join-Path $InstallDir "vulnora.exe") doctor -full
if ($LASTEXITCODE -ne 0) { throw "Post-install doctor verification failed. Backup retained at $backup" }
if (Test-Path $backup) { Remove-Item $backup -Recurse -Force -ErrorAction SilentlyContinue }
