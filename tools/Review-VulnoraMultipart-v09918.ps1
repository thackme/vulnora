param([string]$Output = 'runtime-multipart-v09918.json')
$ErrorActionPreference = 'Stop'
if (Test-Path -LiteralPath $Output) { throw 'Output exists; choose another filename.' }
$url = 'http://127.0.0.1:8080/runtime-multipart-review.php'
$boundary = 'VulnoraReview018Boundary'
$body = "--$boundary`r`nContent-Disposition: form-data; name=`"vulnora_review`"`r`n`r`nVULNORA_REVIEW_018`r`n--$boundary--`r`n"
function Request($method) {
    $argsMap = @{ Uri=$url; Method=$method; UseBasicParsing=$true; MaximumRedirection=0; TimeoutSec=5 }
    if ($method -eq 'POST') { $argsMap.ContentType="multipart/form-data; boundary=$boundary"; $argsMap.Body=$body }
    $response = Invoke-WebRequest @argsMap
    if ($response.StatusCode -ne 200 -or $response.Content.Length -gt 4096) { throw 'Unexpected fixture response.' }
    $result = $response.Content | ConvertFrom-Json
    if ($result.fixture -cne 'vulnora-runtime-018' -or $result.method -cne $method -or $result.marker_present -isnot [bool] -or $result.marker_matched -isnot [bool]) { throw 'Fixture identity or control invalid.' }
    return $result
}
$before = Request GET
$post = Request POST
$after = Request GET
$clean = (-not $before.marker_present -and -not $before.marker_matched -and -not $after.marker_present -and -not $after.marker_matched)
$parsed = ($post.marker_present -and $post.marker_matched)
$status = if ($clean -and $parsed) { 'observed' } else { 'inconclusive' }
$policy = 'not_assessed'; $policyEvidence = 'Policy values missing or inconsistent.'
if ($post.progress_enabled -in @('on','off') -and $post.progress_cleanup -in @('on','off') -and $before.progress_enabled -ceq $post.progress_enabled -and $after.progress_enabled -ceq $post.progress_enabled -and $before.progress_cleanup -ceq $post.progress_cleanup -and $after.progress_cleanup -ceq $post.progress_cleanup) { $policy='observed'; $policyEvidence="upload progress enabled=$($post.progress_enabled); cleanup=$($post.progress_cleanup)" }
$report = @{target=$url; status='completed'; assessment='local_multipart_fixture'; findings=@(); php_runtime_evidence=@(@{endpoint=$url; sapi='built-in http server'; evidence='Dedicated loopback PHP fixture'; reviews=@(
    @{area='Benign multipart and request input lifecycle';status=$status;evidence="Baseline and follow-up clean=$clean; fixed multipart field matched=$parsed";limitations='Three sequential requests to one fixture. No actual file upload, worker identity, stale engine state, or allocator behavior assessed.';remediation='Review request handling and isolation in the real deployment.'},
    @{area='Session upload progress policy';status=$policy;evidence=$policyEvidence;limitations='Configuration only; progress storage and cleanup during file uploads not tested.';remediation='Review session progress lifecycle and vendor security guidance.'}
)})}
$json = $report | ConvertTo-Json -Depth 10
[IO.File]::WriteAllText([IO.Path]::GetFullPath($Output),$json,(New-Object System.Text.UTF8Encoding($false)))
Write-Host "Fixture review: $status; policy: $policy; $Output"
