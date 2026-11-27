<?php
// Run from the CLI only on an operator-owned PHP installation.
if (PHP_SAPI !== 'cli') { http_response_code(404); exit; }
$reviews = [];
function review($area, $status, $evidence, $limitations, $remediation) {
    return compact('area', 'status', 'evidence', 'limitations', 'remediation');
}
$limit = ini_get('memory_limit');
$valid = is_string($limit) && preg_match('/^(?:-1|[0-9]{1,12}[KMG]?)$/iD', $limit);
$reviews[] = review('Local CLI memory policy', $valid ? 'observed' : 'not_assessed', $valid ? 'CLI memory_limit: '.$limit : 'CLI memory limit unavailable', 'CLI configuration only; web worker limits and memory safety not established.', 'Review web worker resource limits and installed vendor updates.');
$before = memory_get_usage();
$sample = str_repeat('A', 4096);
$ok = strlen($sample) === 4096 && memory_get_usage() >= $before;
unset($sample);
$reviews[] = review('Local bounded allocation diagnostic', $ok ? 'observed' : 'inconclusive', $ok ? 'Ordinary 4096-byte allocation and release completed.' : 'Ordinary allocation diagnostic did not satisfy expected controls.', 'No allocator pressure, failure path, corruption or web-worker state tested. Not a vulnerability or negative control.', 'Use vendor-supported diagnostics in an isolated test environment.');
$reviews[] = review('Local CGI deployment review', 'not_assessed', 'CLI cannot establish CGI deployment or effective argument handling.', 'No CGI invocation or network request performed.', 'Review actual web-server handler configuration and vendor patch evidence.');
$report = ['target'=>'local PHP CLI (operator-owned)', 'status'=>'completed', 'assessment'=>'local_runtime_diagnostic', 'php_runtime_evidence'=>[['endpoint'=>'local PHP CLI', 'sapi'=>PHP_SAPI, 'evidence'=>'Local CLI reports PHP '.PHP_VERSION, 'prerequisite_review'=>'Not evidence of remote web SAPI or web patch state.', 'reviews'=>$reviews]], 'findings'=>[]];
echo json_encode($report, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR), PHP_EOL;
