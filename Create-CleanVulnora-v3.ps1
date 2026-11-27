
param(
    [string]$Source = "D:\EST_Test\EST_3\vulnora",
    [string]$Destination = "D:\EST_Test\EST_3\vulnora-clean"
)

$ErrorActionPreference = "Stop"
Set-StrictMode -Version Latest

$sourcePath = (Resolve-Path -LiteralPath $Source).Path
$destinationPath = [IO.Path]::GetFullPath($Destination)

if ($destinationPath -eq $sourcePath -or
    $destinationPath.StartsWith(
        $sourcePath + [IO.Path]::DirectorySeparatorChar,
        [StringComparison]::OrdinalIgnoreCase
    )) {
    throw "Destination cannot be inside the source directory."
}

if (Test-Path -LiteralPath $destinationPath) {
    throw "Destination already exists. Refusing to overwrite: $destinationPath"
}

# Source directories needed for the project and labs.
$directories = @(
    "cmd", "internal", "operations", "pkg",
    "workflows", "rules", "intelligence",
    "lab", "fixtures", "configs", "config",
    "tools", "scripts", "templates", "testdata"
)

# Extensions used by source code, configuration and lab fixtures.
$allowedExtensions = @(
    ".go", ".mod", ".sum",
    ".yaml", ".yml", ".json", ".jsonl",
    ".php", ".inc", ".html", ".css", ".js",
    ".sql", ".xml", ".txt", ".md",
    ".toml", ".ini", ".conf", ".cfg",
    ".sh", ".ps1", ".py", ".bat", ".cmd",
    ".dockerignore", ".gitignore",
    ".pem.example", ".env.example"
)

$specialNames = @(
    "Dockerfile", "Makefile", "LICENSE",
    ".gitignore", ".dockerignore",
    ".env.example", "go.mod", "go.sum"
)

# Never copy these runtime or evidence directories.
$excludedDirectories = @(
    ".git", ".github-cache", ".idea", ".vscode",
    "release", "dist", "build", "bin",
    "node_modules", "vendor", "__pycache__",
    ".cache", "coverage", "logs", "output",
    "outputs", "tmp", "temp", "backups",
    ".venv", "venv"
)

$secretPattern = '(?i)(^\.env$|\.env\.(?!example$)|credential|secret|password|private[-_]?key|id_rsa|id_ed25519|\.key$|\.p12$|\.pfx$|\.sqlite$|\.db$|\.bak$|\.log$)'

function Copy-SafeFile {
    param([IO.FileInfo]$File)

    $relative = $File.FullName.Substring(
        $sourcePath.TrimEnd('\').Length + 1
    )

    $parts = $relative -split '[\\/]'

    foreach ($part in $parts) {
        if ($part -in $excludedDirectories) {
            return
        }
    }

    if ($File.Name -match $secretPattern) {
        return
    }

    if ($File.Extension -notin $allowedExtensions -and
        $File.Name -notin $specialNames) {
        return
    }

    if (($File.Attributes -band
        [IO.FileAttributes]::ReparsePoint) -ne 0) {
        return
    }

    $output = Join-Path $destinationPath $relative
    $parent = Split-Path $output -Parent

    [IO.Directory]::CreateDirectory($parent) | Out-Null
    Copy-Item -LiteralPath $File.FullName -Destination $output

    $script:copied++
}

Write-Host "Creating clean Vulnora source copy..."
Write-Host "Source: $sourcePath"
Write-Host "Destination: $destinationPath"

[IO.Directory]::CreateDirectory($destinationPath) | Out-Null

$script:copied = 0

foreach ($file in Get-ChildItem -LiteralPath $sourcePath -File) {
    Copy-SafeFile $file
}

foreach ($directory in $directories) {
    $path = Join-Path $sourcePath $directory

    if (-not (Test-Path -LiteralPath $path -PathType Container)) {
        continue
    }

    Get-ChildItem -LiteralPath $path -File -Recurse |
        ForEach-Object {
            Copy-SafeFile $_
        }
}

$goMod = Join-Path $destinationPath "go.mod"

if (-not (Test-Path -LiteralPath $goMod)) {
    throw "go.mod missing from clean copy."
}

# Preserve dependencies and source files but exclude generated content.
$gitignore = @'
/dist/
/release/
/build/
/bin/
/coverage/
/logs/
/output/
/outputs/
/tmp/
/temp/
/vendor/
*.exe
*.test
*.out
*.log
*.bak
*.db
*.sqlite
.env
.env.*
!.env.example
*.key
*.p12
*.pfx
*.pem
'@

Set-Content `
    -LiteralPath (Join-Path $destinationPath ".gitignore") `
    -Value $gitignore `
    -Encoding utf8

Write-Host "Copied $copied source/config/lab files."

Push-Location $destinationPath
try {
    Write-Host "Running clean Go build..."
    New-Item -ItemType Directory -Path "dist" -Force |
        Out-Null

    & go build -o ".\dist\vulnora.exe" "./cmd/vulnora"

    if ($LASTEXITCODE -ne 0) {
        throw "Clean Go build FAILED."
    }

    Write-Host "Running clean Go tests..."
    & go test ./... -count=1

    if ($LASTEXITCODE -ne 0) {
        throw "Clean Go tests FAILED. Review missing fixture dependencies."
    }

    Write-Host "CLEAN VULNORA BUILD AND TEST PASS"
    Write-Host "Directory: $destinationPath"
    Write-Host "Executable: $destinationPath\dist\vulnora.exe"
}
finally {
    Pop-Location
}

