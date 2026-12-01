#Requires -Version 5.1
[CmdletBinding()]
param(
 [string]$InstallDir = (Join-Path $env:LOCALAPPDATA "Programs\Vulnora"),
 [switch]$Yes
)
$ErrorActionPreference = "Stop"
$InstallDir = [IO.Path]::GetFullPath($InstallDir)
$programs = [IO.Path]::GetFullPath((Join-Path $env:LOCALAPPDATA "Programs"))
if (!$InstallDir.StartsWith($programs + [IO.Path]::DirectorySeparatorChar,[StringComparison]::OrdinalIgnoreCase)) {
 throw "For safety, this uninstaller only automatically removes installations under $programs"
}
$exe=Join-Path $InstallDir "vulnora.exe"
$source=Join-Path $InstallDir "source"
if (!(Test-Path $exe) -or !(Test-Path (Join-Path $source ".git"))) {throw "No managed Vulnora installation found at $InstallDir"}
if (!$Yes) {
 $answer=Read-Host "Uninstall Vulnora application and managed source at $InstallDir? User data outside this directory is preserved. [y/N]"
 if ($answer -notin @("y","Y","yes","YES")) { Write-Host "Cancelled.";exit 0 }
}
$reg="HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\Vulnora"
if (Test-Path $reg) { Remove-Item $reg -Recurse -Force }
$userPath=[Environment]::GetEnvironmentVariable("PATH","User")
if ($userPath) {
 $newPath=(($userPath -split ';') | Where-Object {$_ -and $_ -ne $InstallDir}) -join ';'
 [Environment]::SetEnvironmentVariable("PATH",$newPath,"User")
}
# The executing shell script is read by the parent PowerShell process.
Remove-Item $InstallDir -Recurse -Force
Write-Host "Vulnora uninstalled. Reopen your terminal to refresh PATH."
