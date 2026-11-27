<?php
// CLI-only synthetic policy diagnostic. No network, supplied paths, or executable files.
if (PHP_SAPI !== 'cli' || $argc !== 1) { exit(2); }
function review31($area, $ok, $evidence, $limits, $remediation) {
    return ['area'=>$area,'status'=>$ok?'observed':'inconclusive','evidence'=>$evidence,'limitations'=>$limits,'remediation'=>$remediation];
}
function inside31($base,$candidate) {
    $b=realpath($base); $c=realpath($candidate);
    if ($b===false || $c===false) return false;
    $prefix=$b.DIRECTORY_SEPARATOR;
    return DIRECTORY_SEPARATOR==='\\' ? strncasecmp($c,$prefix,strlen($prefix))===0 : strncmp($c,$prefix,strlen($prefix))===0;
}
$reviews=[];
$root=sys_get_temp_dir().DIRECTORY_SEPARATOR.'vulnora-storage-'.bin2hex(random_bytes(12));
$web=$root.DIRECTORY_SEPARATOR.'public';
$store=$root.DIRECTORY_SEPARATOR.'private';
$sibling=$root.DIRECTORY_SEPARATOR.'private-other';
$file=$store.DIRECTORY_SEPARATOR.'generated.txt';
$control=$sibling.DIRECTORY_SEPARATOR.'control.txt';
if (!mkdir($root,0700)) throw new RuntimeException('Fixture setup failed');
try {
    foreach ([$web,$store,$sibling] as $dir) if (!mkdir($dir,0700)) throw new RuntimeException('Fixture directory failed');
    $sample='VULNORA_SYNTHETIC_STORAGE_31';
    if (file_put_contents($file,$sample)!==strlen($sample) || file_put_contents($control,'control')!==7) throw new RuntimeException('Fixture write failed');
    $receipt=hash_file('sha256',$file)===hash('sha256',$sample);
    $separate=inside31($store,$file) && !inside31($web,$file);
    $boundary=inside31($store,$file) && !inside31($store,$control) && !inside31($store,$store.DIRECTORY_SEPARATOR.'missing.txt');
    $reviews[]=review31('Upload storage isolation fixture',$receipt && $separate,'Generated inert text digest and separate synthetic public-directory boundary matched='.($receipt && $separate?'true':'false'),'Synthetic filesystem only; actual web aliases, handler mappings and execution permissions not assessed.','Store uploads outside served directories and disable script execution in upload locations.');
    $reviews[]=review31('Canonical path boundary fixture',$boundary,'Inside file accepted; sibling and unresolved path rejected='.($boundary?'true':'false'),'No remote endpoint or real application files assessed.','Resolve canonical paths and reject paths outside the approved directory.');
} finally {
    foreach ([$file,$control] as $p) if (is_file($p)) unlink($p);
    foreach ([$web,$store,$sibling,$root] as $p) if (is_dir($p)) rmdir($p);
}
$reviews[]=review31('Storage fixture cleanup',!file_exists($root),'Temporary root removed='.(!file_exists($root)?'true':'false'),'Only diagnostic-owned files.','Remove temporary diagnostic material.');
$policies=['memory_limit','max_execution_time','post_max_size','upload_max_filesize','session.upload_progress.enabled','session.upload_progress.cleanup','cgi.force_redirect','cgi.fix_pathinfo'];
foreach ($policies as $name) {
    $value=ini_get($name);
    $available=is_string($value) && preg_match('/^[a-zA-Z0-9.+ -]{0,32}$/D',$value)===1;
    $reviews[]=['area'=>'Local CLI policy: '.$name,'status'=>$available?'observed':'not_assessed','evidence'=>$available?($value===''?'Empty setting':$value):'Unavailable or nonstandard value','limitations'=>'CLI settings do not establish effective web deployment settings or vulnerability behavior.','remediation'=>'Compare with effective web SAPI settings and vendor guidance.'];
}
echo json_encode(['target'=>'local PHP CLI (operator-owned)','status'=>'completed','assessment'=>'local_runtime_diagnostic','php_runtime_evidence'=>[['endpoint'=>'local PHP CLI','sapi'=>PHP_SAPI,'evidence'=>'Synthetic storage isolation and runtime policy inventory','reviews'=>$reviews]],'findings'=>[]],JSON_PRETTY_PRINT|JSON_UNESCAPED_SLASHES|JSON_THROW_ON_ERROR),PHP_EOL;
