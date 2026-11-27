param([string]$Output='runtime-upload-v09919.json')
$ErrorActionPreference='Stop'
if (Test-Path -LiteralPath $Output) { throw 'Output exists; choose another filename.' }
$url='http://127.0.0.1:8080/runtime-upload-review.php'
$boundary='VulnoraUpload019Boundary'
function Send-Sample($name,$type) {
    $body="--$boundary`r`nContent-Disposition: form-data; name=`"sample`"; filename=`"$name`"`r`nContent-Type: $type`r`n`r`nVULNORA_UPLOAD_019`r`n--$boundary--`r`n"
    $res=Invoke-WebRequest -Uri $url -Method POST -ContentType "multipart/form-data; boundary=$boundary" -Body $body -UseBasicParsing -MaximumRedirection 0 -TimeoutSec 5
    if ($res.StatusCode -ne 200 -or $res.Content.Length -gt 4096) { throw 'Unexpected fixture response.' }
    $r=$res.Content | ConvertFrom-Json
    if ($r.fixture -cne 'vulnora-upload-019') { throw 'Unexpected fixture identity.' }
    foreach ($key in @('bytes_match','filename_allowed','declared_type_allowed','content_type_allowed','content_type_available','strict_policy_accepts','content_only_policy_accepts','temp_removed')) { if ($r.$key -isnot [bool]) { throw "Invalid control: $key" } }
    return $r
}
$good=Send-Sample 'review.txt' 'text/plain'
$name=Send-Sample 'review.dat' 'text/plain'
$mime=Send-Sample 'review.txt' 'application/octet-stream'
$all=@($good,$name,$mime)
$parsed=(@($all | Where-Object { -not $_.bytes_match }).Count -eq 0)
$removed=(@($all | Where-Object { -not $_.temp_removed }).Count -eq 0)
$types=(@($all | Where-Object { -not $_.content_type_available -or -not $_.content_type_allowed }).Count -eq 0)
$strict=$parsed -and $types -and $good.strict_policy_accepts -and -not $name.strict_policy_accepts -and -not $mime.strict_policy_accepts -and -not $name.filename_allowed -and -not $mime.declared_type_allowed
$permissive=$parsed -and $types -and $good.content_only_policy_accepts -and $name.content_only_policy_accepts -and $mime.content_only_policy_accepts
function Review($area,$ok,$evidence,$limitations,$remediation) { @{area=$area;status=$(if($ok){'observed'}else{'inconclusive'});evidence=$evidence;limitations=$limitations;remediation=$remediation} }
$reviews=@(
    (Review 'Benign file receipt' $parsed "Three fixed text uploads matched digest=$parsed" 'No arbitrary content or executable file tested.' 'Validate upload size and content policy.'),
    (Review 'Strict filename and MIME policy controls' $strict "Correct sample accepted and two disallowed metadata controls rejected=$strict" 'Fixture policy only; no execution or storage tested.' 'Use server-side content checks and generated filenames.'),
    (Review 'Content-only policy comparison' $permissive "All three harmless samples accepted by content-only policy=$permissive" 'Policy comparison only; not a vulnerability confirmation.' 'Review whether filename and declared MIME restrictions are required.'),
    (Review 'Explicit temporary-file cleanup' $removed "All three PHP upload temporary files removed=$removed" 'Explicit fixture cleanup only; automatic session progress cleanup not assessed.' 'Keep uploaded files outside public roots and remove transient files.')
)
$report=@{target=$url;status='completed';assessment='local_upload_policy_fixture';findings=@();php_runtime_evidence=@(@{endpoint=$url;sapi='built-in http server';evidence='Three fixed benign multipart file controls';reviews=$reviews})}
$json=$report | ConvertTo-Json -Depth 10
[IO.File]::WriteAllText([IO.Path]::GetFullPath($Output),$json,(New-Object System.Text.UTF8Encoding($false)))
Write-Host "Receipt=$parsed StrictPolicy=$strict ContentOnly=$permissive Cleanup=$removed; $Output"
