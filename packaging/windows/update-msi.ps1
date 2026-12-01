#Requires -Version 5.1
[CmdletBinding()]
param(
 [ValidateSet('Check','Update','Apply','VerifyMetadata')][string]$Action = 'Check',
 [switch]$Yes,
 [int]$WaitForPid = 0,
 [string]$ApplyFile = '',
 [string]$ExpectedVersion = '',
 [string]$MetadataFile = '',
 [string]$SignatureFile = ''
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
$metaName = 'vulnora-release.json'
$sigName = 'vulnora-release.p7s'

function Read-Json([string]$path) {
 if (!(Test-Path -LiteralPath $path -PathType Leaf)) { throw "Missing update metadata: $path" }
 return Get-Content -LiteralPath $path -Raw | ConvertFrom-Json
}
function Parse-Version([string]$v) {
 if ($v -cnotmatch '^(\d+)\.(\d+)\.(\d+)$') { throw "Invalid stable version: $v" }
 return [version]::new([int]$Matches[1],[int]$Matches[2],[int]$Matches[3])
}
function TrustedSigner {
 $config = Read-Json $trustPath
 $pin = [string]$config.release_signer_thumbprint
 $pin = ($pin -replace '\s','').ToUpperInvariant()
 if ($pin -cnotmatch '^[A-F0-9]{40}$') {
  throw 'Free signed-metadata updates are not enabled in this MSI: install a release with an independently verified publisher key first.'
 }
 return $pin
}
function Verify-ReleaseMetadata([string]$jsonPath,[string]$cmsPath) {
 $pin = TrustedSigner
 if ((Get-Item -LiteralPath $jsonPath).Length -gt 8192) { throw 'Release metadata exceeds limit' }
 if ((Get-Item -LiteralPath $cmsPath).Length -gt 65536) { throw 'Release signature exceeds limit' }
 Add-Type -AssemblyName System.Security
 $bytes = [IO.File]::ReadAllBytes($jsonPath)
 $signed = [System.Security.Cryptography.Pkcs.SignedCms]::new(
   [System.Security.Cryptography.Pkcs.ContentInfo]::new($bytes),$true)
 $signed.Decode([IO.File]::ReadAllBytes($cmsPath))
 if ($signed.SignerInfos.Count -ne 1) { throw 'Release metadata must have exactly one signer' }
 # true means check signature cryptographically without requiring a public CA.
 # Pinning the fingerprint of the offline-controlled release key is the trust basis.
 $signed.CheckSignature($true)
 $cert = $signed.SignerInfos[0].Certificate
 if (!$cert -or $cert.Thumbprint -ine $pin) { throw 'Release signature does not match the publisher key pinned in Vulnora' }
 $data = [Text.Encoding]::UTF8.GetString($bytes) | ConvertFrom-Json
 if ($data.repository -cne 'thackme/vulnora') { throw 'Signed metadata does not identify the Vulnora repository' }
 $version = Parse-Version ([string]$data.version)
 $file = "Vulnora-Setup-$($version.ToString())-x64.msi"
 if ([string]$data.filename -cne $file) { throw 'Unexpected MSI filename in signed metadata' }
 if ([string]$data.sha256 -cnotmatch '^[a-fA-F0-9]{64}$') { throw 'Invalid signed MSI SHA-256' }
 return @{version=$version;filename=$file;sha256=([string]$data.sha256).ToUpperInvariant()}
}
function Verify-MSI([string]$path,[string]$digest) {
 if (!(Test-Path -LiteralPath $path -PathType Leaf)) { throw "Missing downloaded MSI: $path" }
 if ((Get-Item -LiteralPath $path).Length -gt 300MB) { throw 'MSI exceeds download limit' }
 $actual = (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash
 if ($actual -ine $digest) { throw 'MSI digest does not match the cryptographically signed release manifest' }
 # Retain structural checks independently of the signed metadata.
 $installer = New-Object -ComObject WindowsInstaller.Installer
 $db = $installer.OpenDatabase($path,0)
 foreach ($name in @('ProductName','UpgradeCode')) {
  $view = $db.OpenView("SELECT Value FROM Property WHERE Property='$name'")
  $view.Execute()
  $record = $view.Fetch()
  if (!$record) { throw "MSI is missing required property $name" }
  $value = [string]$record.StringData(1)
  if ($name -eq 'ProductName' -and $value -cne 'Vulnora') { throw 'MSI ProductName mismatch' }
  if ($name -eq 'UpgradeCode' -and $value -ine $upgradeCode) { throw 'MSI UpgradeCode mismatch' }
  $view.Close()
 }
}
function Fetch-Asset([object]$release,[string]$name,[string]$destination) {
 $matched = @($release.assets | Where-Object { $_.name -ceq $name })
 if ($matched.Count -ne 1) { throw "GitHub Release must contain exactly one $name asset" }
 $uri = [uri]([string]$matched[0].browser_download_url)
 $prefix = '/thackme/vulnora/releases/download/'
 if ($uri.Scheme -ne 'https' -or $uri.Host -ne 'github.com' -or
     !$uri.AbsolutePath.StartsWith($prefix,[StringComparison]::Ordinal) -or
     !$uri.AbsolutePath.EndsWith('/'+$name,[StringComparison]::Ordinal)) {
  throw "Untrusted release asset URL for $name"
 }
 Invoke-WebRequest -UseBasicParsing -Uri $uri.AbsoluteUri -OutFile $destination -TimeoutSec 300 -Headers @{'User-Agent'='Vulnora-Updater'}
}
function Latest-Release {
 try {
  return Invoke-RestMethod -Uri $repoAPI -Headers @{'User-Agent'='Vulnora-Updater';'Accept'='application/vnd.github+json'} -TimeoutSec 25
 } catch {
  $code = 0
  if ($_.Exception.Response) { $code = [int]$_.Exception.Response.StatusCode }
  if ($code -eq 404) { return $null }
  throw "GitHub release check failed: $($_.Exception.Message)"
 }
}
if ($Action -eq 'VerifyMetadata') {
 if (!$MetadataFile -or !$SignatureFile) { throw 'Both metadata and signature paths are required' }
 $check = Verify-ReleaseMetadata $MetadataFile $SignatureFile
 Write-Host "Verified release metadata $($check.version), SHA-256 $($check.sha256)"
 exit 0
}
if ($Action -eq 'Apply') {
 if ($WaitForPid -le 0 -or !$ApplyFile -or !$ExpectedVersion -or !$MetadataFile -or !$SignatureFile) {
  throw 'Incomplete signed update handoff'
 }
 $deadline = (Get-Date).AddSeconds(120)
 while ((Get-Process -Id $WaitForPid -ErrorAction SilentlyContinue) -and (Get-Date) -lt $deadline) {
  Start-Sleep -Milliseconds 250
 }
 if (Get-Process -Id $WaitForPid -ErrorAction SilentlyContinue) { throw 'Vulnora is still running' }
 $verified = Verify-ReleaseMetadata $MetadataFile $SignatureFile
 if ([string]$verified.version -ne $ExpectedVersion) { throw 'Release version changed after CLI verification' }
 if ((Split-Path -Leaf $ApplyFile) -cne $verified.filename) { throw 'MSI filename changed after CLI verification' }
 $installed = Read-Json $manifestPath
 if ($verified.version -le (Parse-Version ([string]$installed.version))) { throw 'Refusing an MSI downgrade or reinstall' }
 Verify-MSI $ApplyFile $verified.sha256
 # Apply is elevated. Stage into an administrators-only directory, then verify
 # again to avoid installing a mutable, user-writable cache copy.
 $stageRoot = Join-Path $env:ProgramData 'Vulnora\protected-updates'
 New-Item -ItemType Directory -Force $stageRoot | Out-Null
 & icacls.exe $stageRoot /inheritance:r /grant:r '*S-1-5-32-544:(OI)(CI)F' '*S-1-5-18:(OI)(CI)F' | Out-Null
 if ($LASTEXITCODE -ne 0) { throw 'Unable to lock down privileged staging root' }
 $staging = Join-Path $stageRoot ([guid]::NewGuid().ToString('N'))
 New-Item -ItemType Directory -Force $staging | Out-Null
 & icacls.exe $staging /inheritance:r /grant:r '*S-1-5-32-544:(OI)(CI)F' '*S-1-5-18:(OI)(CI)F' | Out-Null
 if ($LASTEXITCODE -ne 0) { throw 'Unable to secure administrator-only installer staging directory' }
 $stagedMSI = Join-Path $staging $verified.filename
 try {
  Copy-Item -LiteralPath $ApplyFile -Destination $stagedMSI -Force
  Verify-MSI $stagedMSI $verified.sha256
  New-Item -ItemType Directory -Force $logRoot | Out-Null
  $log = Join-Path $logRoot ("msi-upgrade-$(Get-Date -Format yyyyMMdd-HHmmss).log")
  Write-Host 'Signed metadata and protected MSI verified. Windows may display Unknown Publisher because Authenticode is optional.'
  $arguments = '/i "' + $stagedMSI + '" /norestart /l*v "' + $log + '"'
  $process = Start-Process -FilePath msiexec.exe -ArgumentList $arguments -Wait -PassThru
  if ($process.ExitCode -notin @(0,3010)) { throw "Windows Installer returned $($process.ExitCode). Log: $log" }
 } finally {
  Remove-Item -LiteralPath $staging -Force -Recurse -ErrorAction SilentlyContinue
 }
 $after = Read-Json $manifestPath
 if ([string]$after.version -ne $ExpectedVersion) { throw "MSI returned success but installed version differs. Review log: $log" }
 Write-Host "Vulnora upgraded successfully to $ExpectedVersion. Log: $log"
 if ($process.ExitCode -eq 3010) { Write-Warning 'Restart required to finish installation' }
 & (Join-Path $root 'vulnora.exe') doctor
 if ($LASTEXITCODE -ne 0) { Write-Warning 'Vulnora installed, but doctor found missing assets.' }
 # Full install remains the default. Check test dependencies and attempt the
 # existing guided repair when the Full setup launcher is present.
 $fullSetup = Join-Path $root 'setup-full.cmd'
 if (Test-Path -LiteralPath $fullSetup -PathType Leaf) {
  & (Join-Path $root 'vulnora.exe') doctor -full
  if ($LASTEXITCODE -ne 0) {
   Write-Warning 'Full dependencies need repair; running installed dependency setup.'
   $repair = Start-Process -FilePath $fullSetup -Wait -PassThru
   if ($repair.ExitCode -ne 0) {
    Write-Warning "Core MSI upgrade succeeded, but dependency repair returned $($repair.ExitCode). Run setup-full.cmd to retry."
   }
  }
 }
 exit 0
}
$installed = Read-Json $manifestPath
if ($installed.package_manager -ne 'msi') { throw 'CLI MSI updater requires an MSI-managed Vulnora installation' }
$old = Parse-Version ([string]$installed.version)
$release = Latest-Release
if ($null -eq $release) {
 Write-Host 'No stable Vulnora GitHub Release is published yet. Your installation is unchanged.'
 exit 0
}
if ($release.draft -or $release.prerelease) { throw 'GitHub latest release is not stable' }
$tag = [string]$release.tag_name
if ($tag -cnotmatch '^v\d+\.\d+\.\d+$') { throw 'Latest release tag is not stable semver' }
$new = Parse-Version ($tag.Substring(1))
if ($new -le $old) { Write-Host "Vulnora is current. Installed: $old | Latest stable: $new";exit 0 }
# A legitimate update must contain metadata authenticated with the pinned key.
$null = TrustedSigner
New-Item -ItemType Directory -Force $cacheRoot | Out-Null
$work = Join-Path $cacheRoot ("release-" + $new.ToString())
New-Item -ItemType Directory -Force $work | Out-Null
$meta = Join-Path $work $metaName
$sig = Join-Path $work $sigName
Fetch-Asset $release $metaName $meta
Fetch-Asset $release $sigName $sig
$verified = Verify-ReleaseMetadata $meta $sig
if ($verified.version -ne $new) { throw 'Signed version does not match published release tag' }
Write-Host "Vulnora verified update available: $old -> $new"
if ($Action -eq 'Check') {
 Write-Host 'Run vulnora update to install the verified GitHub Release.'
 exit 0
}
if (!$Yes) {
 $answer = Read-Host "Download and install Vulnora $new? Windows administrator approval will be required [y/N]"
 if ($answer -notin @('y','Y','yes','YES')) { Write-Host 'Update cancelled';exit 0 }
}
$msi = Join-Path $work $verified.filename
$partial = $msi + '.partial'
try {
 Fetch-Asset $release $verified.filename $partial
 if ((Get-Item -LiteralPath $partial).Length -gt 300MB) { throw 'MSI exceeds download limit' }
 # Check only hash here; MSI COM validation is repeated after CLI exit.
 if ((Get-FileHash -LiteralPath $partial -Algorithm SHA256).Hash -ine $verified.sha256) {
  throw 'MSI hash does not match signed release metadata'
 }
 Move-Item -LiteralPath $partial -Destination $msi -Force
 Verify-MSI $msi $verified.sha256
} finally {
 Remove-Item -LiteralPath $partial -ErrorAction SilentlyContinue -Force
}
if ($WaitForPid -le 0) { throw 'Missing CLI PID, refusing updater handoff' }
$arguments = '-NoProfile -ExecutionPolicy Bypass -File "' + $PSCommandPath + '" -Action Apply -WaitForPid ' +
 $WaitForPid + ' -ApplyFile "' + $msi + '" -ExpectedVersion ' + $new.ToString() +
 ' -MetadataFile "' + $meta + '" -SignatureFile "' + $sig + '"'
# Elevate the independent verifier (not a mutable downloaded installer).
# Windows UAC prompts here; the verifier waits until vulnora.exe has exited.
Start-Process -FilePath powershell.exe -Verb RunAs -ArgumentList $arguments | Out-Null
Write-Host 'Verified update handed to elevated verifier and Windows Installer launcher.'
