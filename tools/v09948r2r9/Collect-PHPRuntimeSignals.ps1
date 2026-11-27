# Read-only Windows XAMPP PHP/Apache environment census. No web requests.
[CmdletBinding()]
param(
  [string]$XamppRoot = 'C:\xampp',
  [string]$Output = '.\v09948-r2-r9-runtime-signals.json'
)
$ErrorActionPreference = 'Stop'
$php = Join-Path $XamppRoot 'php\php.exe'
$apacheConf = Join-Path $XamppRoot 'apache\conf\httpd.conf'
$extraDir = Join-Path $XamppRoot 'apache\conf\extra'
if (-not (Test-Path -LiteralPath $php -PathType Leaf)) { throw 'XAMPP PHP CLI executable not found' }
$phpProbe = @'
$names=['expose_php','display_errors','allow_url_include','allow_url_fopen','file_uploads','open_basedir','disable_functions','session.cookie_httponly','session.cookie_secure','session.use_strict_mode'];
$o=['version'=>PHP_VERSION,'sapi'=>PHP_SAPI,'os'=>PHP_OS_FAMILY,'settings'=>[]];
foreach($names as $n){$v=ini_get($n); if($n==='disable_functions'){$o['settings'][$n]=($v===''?'empty':'nonempty');} elseif($n==='open_basedir'){$o['settings'][$n]=($v===''?'empty':'set');} else {$o['settings'][$n]=(string)$v;}}
echo json_encode($o,JSON_UNESCAPED_SLASHES);
'@
$raw = & $php '-r' $phpProbe 2>&1
if ($LASTEXITCODE -ne 0) { throw 'PHP CLI probe failed' }
try { $cli = ($raw -join "`n") | ConvertFrom-Json } catch { throw 'PHP CLI probe did not return valid JSON' }
$cfg = @()
if (Test-Path -LiteralPath $apacheConf -PathType Leaf) { $cfg += $apacheConf }
if (Test-Path -LiteralPath $extraDir -PathType Container) {
  $cfg += @(Get-ChildItem -LiteralPath $extraDir -File -Filter '*.conf' | Select-Object -ExpandProperty FullName)
}
$apache = [ordered]@{config_files_checked=$cfg.Count; php_module_directive_found=$false; php_cgi_directive_found=$false; apache_processes_detected=0}
foreach($file in $cfg){
  foreach($line in [System.IO.File]::ReadLines($file)) {
    $line = $line.Trim()
    if ($line -eq '' -or $line.StartsWith('#')) { continue }
    if ($line -match '(?i)^LoadModule\s+php_module\b|php[0-9]?apache[0-9]?_.*\.dll') { $apache.php_module_directive_found = $true }
    if ($line -match '(?i)php-cgi(?:\.exe)?\b|^\s*(?:ScriptAlias|Action)\s+.*php') { $apache.php_cgi_directive_found = $true }
  }
}
try { $apache.apache_processes_detected = @(Get-Process -Name httpd -ErrorAction SilentlyContinue).Count } catch { }
$report = [ordered]@{
  schema='v09948-r2-r9-runtime-signals-v1'
  provenance='windows_xampp_php_cli_and_apache_config_indicators'
  cli=$cli
  apache=$apache
  limitations=@('CLI PHP settings are not Apache runtime settings','Module/CGI directives indicate configuration text, not effective SAPI or reachability','No native memory exploitation or CGI argument handling is tested')
}
$json = $report | ConvertTo-Json -Depth 8
$out = [System.IO.Path]::GetFullPath($Output)
[System.IO.File]::WriteAllText($out, $json + "`n", (New-Object System.Text.UTF8Encoding($false)))
Write-Host "PHP CLI $($cli.version), $($cli.sapi), OS $($cli.os); Apache config files $($apache.config_files_checked); wrote $out"
