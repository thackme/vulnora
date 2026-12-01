#Requires -Version 5.1
[CmdletBinding()]
param(
 [ValidateSet('Check','Update','Apply')][string]$Action = 'Check',
 [switch]$Yes,
 [int]$WaitForPid = 0,
 [string]$ApplyFile = '',
 [string]$ExpectedSHA256 = '',
 [string]$ExpectedVersion = ''
)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

$root = $PSScriptRoot
$manifestPath = Join-Path $root 'manifest.json'
$trustPath = Join-Path $root 'update-trust.json'
$upgradeCode = '{EAFB47CB-13B7-4B33-944D-0BC55C7B1852}'
$repoAPI = 'https://api.github.com/repos/thackme/vulnora/releases/latest'
$cacheRoot = Join-Path $env:LOCALAPPDATA 'Vulnora\updates'
$logRoot = Join-Path $env:LOCALAPPDATA 'Vulnora\logs'

function Read-Json([string]$path) {
 if (-not (Test-Path -LiteralPath $path -PathType Leaf)) { throw "Missing installed update metadata: $path" }
 return Get-Content -LiteralPath $path -Raw | ConvertFrom-Json
}
function Read-Thumbprint {
 $config = Read-Json $trustPath
 $pin = [string]$config.publisher_thumbprint
 $pin = ($pin -replace '\s','').ToUpperInvariant()
 if ($pin -notmatch '^[0-9A-F]{40}$') {
   throw 'Automatic MSI upgrade is disabled: no release publisher certificate thumbprint is configured in this build. Use a manually verified release installer until official signing is configured.'
 }
 return $pin
}
function Parse-Version([string]$text) {
 if ($text -notmatch '^v?(\d+)\.(\d+)\.(\d+)$') { throw "Unrecognized release version: $text" }
 return [version]::new([int]$Matches[1], [int]$Matches[2], [int]$Matches[3])
}
function Verify-Package([string]$path, [string]$expectedHash) {
 if (-not (Test-Path -LiteralPath $path -PathType Leaf)) { throw "MSI file not found: $path" }
 if ($expectedHash -notmatch '^[0-9a-fA-F]{64}$') { throw 'Missing valid expected SHA-256 digest' }
 $actual = (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash
 if ($actual -ine $expectedHash) { throw 'Downloaded MSI SHA-256 does not match the release asset digest' }
 $pin = Read-Thumbprint
 $signature = Get-AuthenticodeSignature -LiteralPath $path
 if ($signature.Status -ne 'Valid' -or !$signature.SignerCertificate) {
   throw "Downloaded MSI has no trusted valid Authenticode signature: $($signature.Status)"
 }
 if ($signature.SignerCertificate.Thumbprint -ine $pin) {
   throw 'Downloaded MSI publisher certificate does not match the trusted, installer-pinned certificate'
 }
 # Verify MSI metadata: prevent substitutions and unintended product updates.
 $installer = New-Object -ComObject WindowsInstaller.Installer
 $db = $installer.OpenDatabase($path, 0)
 foreach ($property in @('ProductName','UpgradeCode')) {
   $view = $db.OpenView("SELECT Value FROM Property WHERE Property='$property'")
   $view.Execute()
   $record = $view.Fetch()
   if (!$record) { throw "MSI is missing $property" }
   $value = [string]$record.StringData(1)
   if ($property -eq 'ProductName' -and $value -ne 'Vulnora') { throw 'Downloaded MSI has an unexpected ProductName' }
   if ($property -eq 'UpgradeCode' -and $value -ine $upgradeCode) { throw 'Downloaded MSI has an unexpected UpgradeCode' }
   $view.Close()
 }
}
function Latest-Release {
 try {
   $release = Invoke-RestMethod -Uri $repoAPI -Headers @{ 'User-Agent'='Vulnora-Updater';'Accept'='application/vnd.github+json' } -TimeoutSec 25
 } catch {
   $status = 0
   if ($_.Exception.Response) { $status = [int]$_.Exception.Response.StatusCode }
   if ($status -eq 404) { return $null }
   throw "Unable to query official GitHub Releases: $($_.Exception.Message)"
 }
 if ($release.draft -or $release.prerelease) { throw 'Latest release is not a stable published release' }
 $version = Parse-Version ([string]$release.tag_name)
 $filename = "Vulnora-Setup-$($version.ToString())-x64.msi"
 $assets = @($release.assets | Where-Object { $_.name -ceq $filename })
 if ($assets.Count -ne 1) { throw "Release $($release.tag_name) is missing one exact Windows x64 installer asset: $filename" }
 $asset = $assets[0]
 if ([string]$asset.digest -notmatch '^sha256:([0-9a-fA-F]{64})$') { throw 'Release MSI asset has no SHA-256 digest' }
 $digest = $Matches[1]
 $address = [uri]([string]$asset.browser_download_url)
 if ($address.Scheme -ne 'https' -or $address.Host -ne 'github.com' -or
     -not $address.AbsolutePath.StartsWith('/thackme/vulnora/releases/download/',[StringComparison]::Ordinal)) {
   throw 'Release URL is not an official Vulnora GitHub release asset'
 }
 return @{version=$version;asset=$asset;digest=$digest;name=$filename}
}

if ($Action -eq 'Apply') {
 if ($WaitForPid -le 0 -or $ApplyFile -eq '' -or $ExpectedSHA256 -eq '' -or $ExpectedVersion -eq '') {
   throw 'Incomplete hand-off arguments for MSI upgrade'
 }
 New-Item -ItemType Directory -Force $logRoot | Out-Null
 $log = Join-Path $logRoot ("msi-upgrade-$(Get-Date -Format yyyyMMdd-HHmmss).log")
 # Exit of the parent is required so Windows Installer can replace vulnora.exe.
 $deadline = (Get-Date).AddSeconds(120)
 while ((Get-Process -Id $WaitForPid -ErrorAction SilentlyContinue) -and (Get-Date) -lt $deadline) {
   Start-Sleep -Milliseconds 300
 }
 if (Get-Process -Id $WaitForPid -ErrorAction SilentlyContinue) {
   throw 'Vulnora did not exit; upgrade was not launched'
 }
 Verify-Package $ApplyFile $ExpectedSHA256
 Write-Host 'Vulnora package verified. Windows will request administrator approval for the MSI upgrade.'
 # The new MSI owns all application files. Never perform manual file replacement.
 $arguments = '/i "' + $ApplyFile + '" /norestart /l*v "' + $log + '"'
 $process = Start-Process -FilePath 'msiexec.exe' -Verb RunAs -ArgumentList $arguments -Wait -PassThru
 if ($process.ExitCode -notin @(0,3010)) { throw "Windows Installer returned $($process.ExitCode). Log: $log" }
 $after = Read-Json $manifestPath
 if ([string]$after.version -ne $ExpectedVersion) {
   throw "MSI returned success but installed version is $($after.version), expected $ExpectedVersion. Review log: $log"
 }
 Write-Host "Vulnora MSI upgrade completed to $ExpectedVersion. Installer log: $log"
 if ($process.ExitCode -eq 3010) { Write-Warning 'Windows Installer requested a restart to finish applying the update.' }
 # Full-profile installs can need new browser versions after an MSI upgrade.
 # Check runtime dependencies and offer the existing privilege-aware repair.
 $fullSetup = Join-Path $root 'setup-full.ps1'
 if (Test-Path -LiteralPath $fullSetup -PathType Leaf) {
   & (Join-Path $root 'vulnora.exe') doctor -full
   if ($LASTEXITCODE -ne 0) {
     Write-Warning 'Full developer dependencies need repair; requesting approval to run Full Setup.'
     $repairArgs = '-NoProfile -ExecutionPolicy Bypass -File "' + $fullSetup + '"'
     $repair = Start-Process -FilePath 'powershell.exe' -ArgumentList $repairArgs -Wait -PassThru
     if ($repair.ExitCode -ne 0) {
       Write-Warning "MSI upgraded successfully, but dependency repair returned $($repair.ExitCode). Run setup-full.cmd after reviewing its logs."
     }
   }
 }
 exit 0
}

$manifest = Read-Json $manifestPath
if ($manifest.package_manager -ne 'msi') { throw 'MSI upgrade command only supports an MSI-managed Vulnora installation' }
$installed = Parse-Version ([string]$manifest.version)
$latest = Latest-Release
if ($null -eq $latest) {
  Write-Host 'No stable Vulnora GitHub Release is published yet. Development Actions artifacts are not release updates.'
  if ($Action -eq 'Check') { exit 0 }
  throw 'No verified MSI release available to install'
}
if ($latest.version -le $installed) {
 Write-Host "Vulnora is up to date. Installed: $installed | Latest stable release: $($latest.version)"
 exit 0
}
Write-Host "Vulnora update available: $installed -> $($latest.version)"
if ($Action -eq 'Check') {
 Write-Host 'Run vulnora update to download and verify the release installer.'
 exit 0
}
# Never download or execute untrusted release assets without an installed publisher pin.
$null = Read-Thumbprint
if (-not $Yes) {
 $answer = Read-Host "Download and install signed Vulnora MSI $($latest.version)? Administrator approval required [y/N]"
 if ($answer -notin @('y','Y','yes','YES')) { Write-Host 'Update cancelled.';exit 0 }
}
New-Item -ItemType Directory -Force $cacheRoot | Out-Null
$downloadPath = Join-Path $cacheRoot $latest.name
$tempPath = $downloadPath + '.partial'
try {
 Invoke-WebRequest -UseBasicParsing -Uri ([string]$latest.asset.browser_download_url) -OutFile $tempPath -TimeoutSec 300 -Headers @{'User-Agent'='Vulnora-Updater'}
 if ((Get-Item -LiteralPath $tempPath).Length -gt 200MB) { throw 'MSI exceeds the 200 MB download limit' }
 Verify-Package $tempPath $latest.digest
 Move-Item -LiteralPath $tempPath -Destination $downloadPath -Force
 Verify-Package $downloadPath $latest.digest
} finally {
 Remove-Item -LiteralPath $tempPath -Force -ErrorAction SilentlyContinue
}
# Start a separate updater process. The CLI returns before Windows Installer
# replaces its currently running executable.
$script = $PSCommandPath
$scriptArgs = '-NoProfile -ExecutionPolicy Bypass -File "' + $script + '" -Action Apply -WaitForPid ' + $WaitForPid +
              ' -ApplyFile "' + $downloadPath + '" -ExpectedSHA256 ' + $latest.digest + ' -ExpectedVersion ' + $latest.version.ToString()
if ($WaitForPid -le 0) { throw 'Missing Vulnora process ID; refusing upgrade handoff' }
Start-Process -FilePath 'powershell.exe' -ArgumentList $scriptArgs | Out-Null
Write-Host 'Verified MSI upgrade handed to a separate process. Close this terminal command if it remains open; Windows may request UAC approval.'
Write-Host "Package cache: $downloadPath"
