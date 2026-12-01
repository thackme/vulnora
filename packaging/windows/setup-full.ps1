#Requires -Version 5.1
[CmdletBinding()]
param([switch]$NoElevation)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

function Assert-Administrator {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object Security.Principal.WindowsPrincipal($identity)
    return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}
if (-not (Assert-Administrator)) {
    if ($NoElevation) { throw 'Administrator rights are required for system-level dependencies.' }
    $args = '-NoProfile -ExecutionPolicy Bypass -File "' + $PSCommandPath + '" -NoElevation'
    $process = Start-Process powershell.exe -Verb RunAs -Wait -PassThru -ArgumentList $args
    if ($process.ExitCode -ne 0) {
        $logRoot = Join-Path $env:ProgramData 'Vulnora\logs'
        $latestLog = Get-ChildItem -LiteralPath $logRoot -Filter 'full-setup-*.log' -File -ErrorAction SilentlyContinue |
            Sort-Object LastWriteTime -Descending | Select-Object -First 1
        if ($latestLog) {
            Write-Host ('[FAILED] Full dependency setup log: ' + $latestLog.FullName)
            Write-Host '--- Last 60 lines of the elevated setup ---'
            Get-Content -LiteralPath $latestLog.FullName -Tail 60
        } else {
            Write-Warning ('No full-setup log found under ' + $logRoot + '. The elevated process may have failed before initialization.')
        }
        throw "Elevated dependency installation failed (exit $($process.ExitCode)); see the log and error above."
    }
    exit 0
}

$root = $PSScriptRoot
$browserHome = Join-Path $env:ProgramData 'Vulnora\browser'
$browserCache = Join-Path $env:ProgramData 'Vulnora\ms-playwright'
$logRoot = Join-Path $env:ProgramData 'Vulnora\logs'
New-Item -ItemType Directory -Force $browserHome,$browserCache,$logRoot | Out-Null
$logFile = Join-Path $logRoot ('full-setup-' + (Get-Date -Format yyyyMMdd-HHmmss) + '.log')
Start-Transcript -Path $logFile | Out-Null

function Refresh-Path {
    $env:PATH = [Environment]::GetEnvironmentVariable('PATH','Machine') + ';' +
                 [Environment]::GetEnvironmentVariable('PATH','User') + ';' + $env:PATH
}
function Test-Command([string]$name) {
    return $null -ne (Get-Command $name -ErrorAction SilentlyContinue)
}
function Invoke-Checked([string]$exe,[string[]]$arguments) {
    & $exe @arguments
    if ($LASTEXITCODE -ne 0) { throw "$exe returned exit code $LASTEXITCODE" }
}
function Ensure-Package([string]$command,[string]$wingetId) {
    if (Test-Command $command) { Write-Host "[OK] $command"; return }
    Write-Host "[INSTALL] $wingetId"
    if (-not (Test-Command 'winget')) {
        throw "Windows Package Manager (winget) is required to install $wingetId. Install App Installer and rerun Full Setup."
    }
    Invoke-Checked 'winget.exe' @('install','--exact','--id',$wingetId,'--source','winget',
            '--accept-package-agreements','--accept-source-agreements','--disable-interactivity')
    Refresh-Path
    if (-not (Test-Command $command)) { throw "$command is not visible after installing $wingetId. Sign out/in and rerun Full Setup." }
}
try {
    Write-Host 'Vulnora Full Installation: configuring external developer and browser tools.'
    Write-Host 'Third-party applications may be installed system-wide and governed by their own licenses.'
    if (-not (Test-Path (Join-Path $root 'vulnora.exe'))) { throw 'Run this setup only from an installed Vulnora MSI.' }
    if (-not (Test-Path (Join-Path $root 'package.json'))) { throw 'Full feature is missing package.json; repair the MSI installation.' }

    Ensure-Package 'git' 'Git.Git'
    Ensure-Package 'go' 'GoLang.Go'
    Ensure-Package 'node' 'OpenJS.NodeJS.LTS'
    Ensure-Package 'python' 'Python.Python.3.12'
    if (-not (Test-Command 'php') -and (Test-Path 'C:\php\php.exe')) {
        $env:PATH = "C:\php;$env:PATH"
    }
    if (-not (Test-Command 'php') -and -not ($env:PHP_EXE -and (Test-Path $env:PHP_EXE))) {
        Ensure-Package 'php' 'PHP.PHP.8.5'
    }

    Refresh-Path
    if (-not (Test-Command 'npm.cmd') -or -not (Test-Command 'npx.cmd')) { throw 'npm/npx are missing; repair Node.js installation.' }
    $nodeMajor = [int]((& node -p "process.versions.node.split('.')[0]").Trim())
    if ($nodeMajor -lt 22) {
        Write-Host 'Upgrading Node.js to a Playwright-compatible version.'
        Invoke-Checked 'winget.exe' @('upgrade','--exact','--id','OpenJS.NodeJS.LTS',
            '--accept-package-agreements','--accept-source-agreements','--disable-interactivity')
        Refresh-Path
        $nodeMajor = [int]((& node -p "process.versions.node.split('.')[0]").Trim())
        if ($nodeMajor -lt 22) { throw 'Node.js 22+ is required. Repair Node.js and rerun setup.' }
    }
    $goOutput = (& go version) -join ''
    if ($goOutput -notmatch 'go(\d+)\.(\d+)') { throw "Cannot determine Go version: $goOutput" }
    if ([int]$Matches[1] -lt 1 -or ([int]$Matches[1] -eq 1 -and [int]$Matches[2] -lt 23)) {
        Invoke-Checked 'winget.exe' @('upgrade','--exact','--id','GoLang.Go',
            '--accept-package-agreements','--accept-source-agreements','--disable-interactivity')
        Refresh-Path
    }

    Copy-Item (Join-Path $root 'package.json') (Join-Path $browserHome 'package.json') -Force
    Copy-Item (Join-Path $root 'tools\dvwa-xss-browser.mjs') (Join-Path $browserHome 'dvwa-xss-browser.mjs') -Force
    $env:PLAYWRIGHT_BROWSERS_PATH = $browserCache
    [Environment]::SetEnvironmentVariable('PLAYWRIGHT_BROWSERS_PATH',$browserCache,'Machine')
    [Environment]::SetEnvironmentVariable('VULNORA_BROWSER_HOME',$browserHome,'Machine')
    # npm on Windows can fall back to the elevated process working directory
    # (often C:\Windows\System32). Always enter our managed package directory.
    Push-Location -LiteralPath $browserHome
    try {
        if (-not (Test-Path -LiteralPath '.\package.json' -PathType Leaf)) {
            throw "Managed Playwright package.json missing in $browserHome"
        }
        Invoke-Checked 'npm.cmd' @('install','--no-audit','--no-fund','--package-lock=true')
        $playwrightCLI = Join-Path $browserHome 'node_modules\.bin\playwright.cmd'
        if (-not (Test-Path -LiteralPath $playwrightCLI -PathType Leaf)) {
            throw "Playwright CLI was not installed in $browserHome"
        }
        Invoke-Checked $playwrightCLI @('install','chromium')
    } finally {
        Pop-Location
    }

    $env:VULNORA_BROWSER_HOME = $browserHome
    & (Join-Path $root 'vulnora.exe') doctor -full
    if ($LASTEXITCODE -ne 0) { throw 'Vulnora doctor -full detected missing or incompatible dependencies.' }

    Write-Host "[SUCCESS] Full installation dependencies verified. Log: $logFile"
    exit 0
} catch {
    Write-Error $_
    Write-Host "The Vulnora MSI remains installed. Fix the reported dependency and rerun $root\setup-full.cmd."
    exit 1
} finally {
    Stop-Transcript | Out-Null
}
