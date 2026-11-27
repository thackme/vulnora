param(
    [ValidateSet('Install','Status','Remove')][string]$Action = 'Status',
    [string]$ProjectDirectory = $PSScriptRoot
)
$ErrorActionPreference = 'Stop'
$name = 'Vulnora-PHP-AdvisoryRefresh'
$root = (Resolve-Path -LiteralPath $ProjectDirectory).Path
$exe = Join-Path $root 'vulnora.exe'
$db = Join-Path $root 'intelligence\php-advisories.json'
$existing = Get-ScheduledTask -TaskName $name -ErrorAction SilentlyContinue
if ($Action -eq 'Install') {
    if ($existing) { throw 'Task already exists; inspect Status before removing or reinstalling.' }
    if (!(Test-Path -LiteralPath $exe -PathType Leaf) -or !(Test-Path -LiteralPath $db -PathType Leaf)) { throw 'Build Vulnora and verify advisory database first.' }
    $run = New-ScheduledTaskAction -Execute $exe -Argument ('advisory-update -advisories "' + $db + '"') -WorkingDirectory $root
    $trigger = New-ScheduledTaskTrigger -Daily -At 9am
    $principal = New-ScheduledTaskPrincipal -UserId ([System.Security.Principal.WindowsIdentity]::GetCurrent().Name) -LogonType Interactive -RunLevel Limited
    $settings = New-ScheduledTaskSettingsSet -StartWhenAvailable -MultipleInstances IgnoreNew -ExecutionTimeLimit (New-TimeSpan -Minutes 5)
    Register-ScheduledTask -TaskName $name -Action $run -Trigger $trigger -Principal $principal -Settings $settings -Description 'Refresh public PHP advisory metadata only; no target scanning.' | Out-Null
} elseif ($Action -eq 'Remove') {
    if ($existing) { Unregister-ScheduledTask -TaskName $name -Confirm }
}
$task = Get-ScheduledTask -TaskName $name -ErrorAction SilentlyContinue
if ($task) {
    $task | Select-Object TaskName,State,Actions,Triggers
    Get-ScheduledTaskInfo -TaskName $name | Select-Object LastRunTime,LastTaskResult,NextRunTime
} else { Write-Host 'Advisory refresh task not registered.' }
if (Test-Path -LiteralPath $db) {
    Get-Content -LiteralPath $db -Raw | ConvertFrom-Json | Select-Object last_successful_refresh
}
