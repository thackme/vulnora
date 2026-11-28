# Reset ONLY two known generated R3 proof files in an explicitly selected Vulnora PHP lab.
# Stop the PHP lab first. Never use this script on a production web root.
[CmdletBinding(SupportsShouldProcess = $true)]
param(
    [Parameter(Mandatory = $true)]
    [ValidateNotNullOrEmpty()]
    [string]$LabRoot
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$root = (Resolve-Path -LiteralPath $LabRoot -ErrorAction Stop).ProviderPath
$upload = Join-Path $root 'upload-vulnerable\upload.php'
$proof = Join-Path $root 'r3-proof.php'
foreach ($path in @($upload, $proof)) {
    if (-not [System.IO.File]::Exists($path)) {
        throw "Not a recognized Vulnora PHP fixture: missing $path"
    }
    $item = Get-Item -LiteralPath $path
    if (($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
        throw "Refusing fixture symlink: $path"
    }
}
$uploadCode = [System.IO.File]::ReadAllText($upload)
$proofCode = [System.IO.File]::ReadAllText($proof)
if (-not $uploadCode.Contains('VULNORA_UPLOAD_ACCEPTED') -or
    -not $uploadCode.Contains('vulnora-r3-exec.php') -or
    -not $uploadCode.Contains('VULNORA_R3_FIXED_PHP_EXECUTED') -or
    -not $proofCode.Contains('vulnora-r3-allowed.txt')) {
    throw 'The selected directory does not contain the expected Vulnora R3 disposable fixture.'
}
$received = Join-Path $root 'upload-vulnerable\received'
if (-not (Test-Path -LiteralPath $received -PathType Container)) {
    Write-Output 'R3 fixture is already clear (no received directory).'
    return
}
if (((Get-Item -LiteralPath $received).Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
    throw "Refusing received-directory symlink: $received"
}
$expected = @(
    @{ Name = 'vulnora-r3-allowed.txt'; Content = ('VULNORA_R3_INERT_ALLOWED' + [char]10) },
    @{ Name = 'vulnora-r3-exec.php'; Content = ("<?php echo 'VULNORA_R3_FIXED_PHP_EXECUTED';" + [char]10) }
)
$removed = 0
foreach ($entry in $expected) {
    $path = Join-Path $received $entry.Name
    if (-not (Test-Path -LiteralPath $path)) { continue }
    $item = Get-Item -LiteralPath $path -Force
    if ($item.PSIsContainer -or (($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0)) {
        throw "Refusing non-file or symlink: $path"
    }
    if ([System.IO.File]::ReadAllText($path) -cne [string]$entry.Content) {
        throw "Refusing to delete unexpected content: $path"
    }
    if ($PSCmdlet.ShouldProcess($path, 'Delete only the known disposable R3 proof file')) {
        Remove-Item -LiteralPath $path -Force
        $removed++
        Write-Output "Removed generated R3 proof: $($entry.Name)"
    }
}
Write-Output "R3 fixture reset complete. Removed $removed known proof file(s). Restart PHP and rerun the authorized scan."
