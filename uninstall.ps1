#Requires -Version 5.1
[CmdletBinding()]
param(
 [string]$InstallDir = (Join-Path $env:LOCALAPPDATA "Programs\Vulnora"),
 [switch]$Yes
)
$ErrorActionPreference = "Stop"
$InstallDir = [IO.Path]::GetFullPath($InstallDir)
$programs = [IO.Path]::GetFullPath((Join-Path $env:LOCALAPPDATA "Programs"))
$systemRoot = [IO.Path]::GetFullPath((Join-Path $env:ProgramFiles "Vulnora"))
$systemInstall = $InstallDir -ieq $systemRoot
if (!$systemInstall -and !$InstallDir.StartsWith($programs + [IO.Path]::DirectorySeparatorChar,[StringComparison]::OrdinalIgnoreCase)) {
 throw "Refusing to remove an unrecognized installation path: $InstallDir"
}
if ($systemInstall) {
 $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
 $principal = New-Object Security.Principal.WindowsPrincipal($identity)
 if (!$principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
  throw "System-wide uninstall requires Run as administrator."
 }
}
$exe=Join-Path $InstallDir "vulnora.exe"
$source=Join-Path $InstallDir "source"
if (!(Test-Path $exe) -or !(Test-Path (Join-Path $source ".git"))) {throw "No managed Vulnora installation found at $InstallDir"}
if (!$Yes) {
 $answer=Read-Host "Uninstall Vulnora application and managed source at $InstallDir? User data outside this directory is preserved. [y/N]"
 if ($answer -notin @("y","Y","yes","YES")) { Write-Host "Cancelled.";exit 0 }
}
$reg=if ($systemInstall) {"HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall\Vulnora"} else {"HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\Vulnora"}
if (Test-Path $reg) { Remove-Item $reg -Recurse -Force }
$pathScope = if ($systemInstall) {"Machine"} else {"User"}
$originalPath=[Environment]::GetEnvironmentVariable("PATH",$pathScope)
if ($originalPath) {
 $newPath=(($originalPath -split ';') | Where-Object {$_ -and $_ -ne $InstallDir}) -join ';'
 [Environment]::SetEnvironmentVariable("PATH",$newPath,$pathScope)
}
# The executing shell script is read by the parent PowerShell process.
Remove-Item $InstallDir -Recurse -Force
Write-Host "Vulnora uninstalled. Reopen your terminal to refresh PATH."
