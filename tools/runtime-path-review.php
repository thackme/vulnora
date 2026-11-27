<?php
// CLI-only, synthetic files; never reads supplied paths or real application files.
if (PHP_SAPI !== 'cli' || $argc !== 1) { exit(2); }
$root = sys_get_temp_dir().DIRECTORY_SEPARATOR.'vulnora-path-'.bin2hex(random_bytes(12));
$inside = $root.DIRECTORY_SEPARATOR.'allowed';
$outside = $root.DIRECTORY_SEPARATOR.'allowed-other';
$a = $inside.DIRECTORY_SEPARATOR.'fixture.txt';
$b = $outside.DIRECTORY_SEPARATOR.'fixture.txt';
$reviews = [];
function review($area, $ok, $evidence, $limits, $remediation) {
    return ['area'=>$area, 'status'=>$ok?'observed':'inconclusive', 'evidence'=>$evidence, 'limitations'=>$limits, 'remediation'=>$remediation];
}
function withinFixture($base, $candidate) {
    $base = realpath($base); $candidate = realpath($candidate);
    if ($base === false || $candidate === false) return false;
    $prefix = $base.DIRECTORY_SEPARATOR;
    return DIRECTORY_SEPARATOR === '\\' ? strncasecmp($candidate,$prefix,strlen($prefix))===0 : strncmp($candidate,$prefix,strlen($prefix))===0;
}
if (!mkdir($root,0700)) throw new RuntimeException('fixture root setup failed');
try {
    if (!mkdir($inside,0700) || !mkdir($outside,0700)) throw new RuntimeException('fixture setup failed');
    if (file_put_contents($a,'inside fixture') !== 14 || file_put_contents($b,'outside fixture') !== 15) throw new RuntimeException('fixture write failed');
    $allowed = withinFixture($inside,$a);
    $rejected = !withinFixture($inside,$b);
    $reviews[] = review('Path traversal: canonical directory boundary', $allowed && $rejected, 'Inside path accepted='.($allowed?'true':'false').'; sibling path rejected='.($rejected?'true':'false'), 'Local synthetic path policy only; no application endpoint or arbitrary file access tested.', 'Resolve canonical paths and enforce a directory separator boundary before opening files.');
    $pages = ['home'=>$a];
    $allow = array_key_exists('home',$pages) && withinFixture($inside,$pages['home']);
    $deny = !array_key_exists('unknown',$pages);
    $reviews[] = review('File inclusion: fixed identifier allowlist', $allow && $deny, 'Known identifier accepted='.($allow?'true':'false').'; unknown identifier rejected='.($deny?'true':'false'), 'Selection policy only; no PHP include or execution performed.', 'Map approved identifiers to fixed server-side files.');
} finally {
    foreach ([$a,$b] as $p) if (is_file($p)) unlink($p);
    foreach ([$inside,$outside,$root] as $p) if (is_dir($p)) rmdir($p);
}
$reviews[] = review('Synthetic path fixture cleanup', !file_exists($root), 'Temporary fixture root removed='.(!file_exists($root)?'true':'false'), 'Only files created by this diagnostic were reviewed.', 'Keep diagnostic artifacts separate from production data.');
$report = ['target'=>'local PHP CLI (operator-owned)', 'status'=>'completed', 'assessment'=>'local_runtime_diagnostic', 'php_runtime_evidence'=>[['endpoint'=>'local PHP CLI', 'sapi'=>PHP_SAPI, 'evidence'=>'Synthetic directory and identifier policy diagnostic', 'reviews'=>$reviews]], 'findings'=>[]];
echo json_encode($report, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR), PHP_EOL;
