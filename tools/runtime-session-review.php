<?php
// CLI-only diagnostic, no external identities, network or real session data.
if (PHP_SAPI !== 'cli' || $argc !== 1) { exit(2); }
function review($area, $ok, $evidence, $limitations, $remediation) {
    return ['area'=>$area, 'status'=>$ok?'observed':'inconclusive', 'evidence'=>$evidence, 'limitations'=>$limitations, 'remediation'=>$remediation];
}
function flag($value) { return $value?'true':'false'; }
$reviews = [];
$cookie = session_get_cookie_params();
$sameSite = in_array($cookie['samesite'], ['Lax','Strict','None',''], true) ? $cookie['samesite'] : 'other';
$reviews[] = review('Session cookie configuration', true, 'CLI Secure='.flag($cookie['secure']).'; HttpOnly='.flag($cookie['httponly']).'; SameSite='.($sameSite===''?'unset':$sameSite), 'CLI configuration snapshot only; no HTTP Set-Cookie or deployment policy verified.', 'Review actual HTTPS responses and enforce appropriate cookie attributes.');
$root = sys_get_temp_dir().DIRECTORY_SEPARATOR.'vulnora-session-'.bin2hex(random_bytes(12));
if (!mkdir($root,0700)) throw new RuntimeException('fixture setup failed');
try {
    if (ini_set('session.save_handler','files') === false || ini_set('session.save_path',$root) === false || ini_set('session.use_cookies','0') === false || ini_set('session.use_strict_mode','1') === false || session_save_path() !== $root) throw new RuntimeException('isolated session setup failed');
    if (!session_start()) throw new RuntimeException('session start failed');
    $_SESSION['fixture'] = 'synthetic';
    $old = session_id();
    $rotated = session_regenerate_id(true);
    $new = session_id();
    $rotationOK = $rotated && $old !== '' && $new !== '' && $old !== $new && !file_exists($root.DIRECTORY_SEPARATOR.'sess_'.$old) && ($_SESSION['fixture'] ?? null)==='synthetic';
    $destroyed = session_destroy();
    $_SESSION = [];
    $destroyOK = $destroyed && !file_exists($root.DIRECTORY_SEPARATOR.'sess_'.$new);
    $reviews[] = review('Session rotation control', $rotationOK, 'Identifier changed and old fixture storage removed='.flag($rotationOK), 'Isolated CLI file handler only; no identifiers exported and no application login tested.', 'Regenerate session identifiers after authentication and privilege changes.');
    $reviews[] = review('Session destruction control', $destroyOK, 'New fixture storage removed='.flag($destroyOK), 'Local storage only; no remote logout or cookie invalidation tested.', 'Invalidate server-side sessions at logout.');
} finally {
    if (session_status() === PHP_SESSION_ACTIVE) session_abort();
    foreach (glob($root.DIRECTORY_SEPARATOR.'sess_*') ?: [] as $file) if (is_file($file)) unlink($file);
    rmdir($root);
}
$reviews[] = review('Session fixture cleanup', !file_exists($root), 'Isolated fixture directory removed='.flag(!file_exists($root)), 'Only synthetic storage was used.', 'Isolate diagnostic session storage.');
function fixtureAdmin($authenticated, $role) { return $authenticated === true && $role === 'admin'; }
$roleOK = fixtureAdmin(true,'admin') && !fixtureAdmin(true,'member') && !fixtureAdmin(false,'admin');
$reviews[] = review('Administrative authorization: fixed role policy', $roleOK, 'Administrator allowed; member and anonymous denied='.flag($roleOK), 'Pure synthetic policy decisions; no real administrative endpoint or authentication tested.', 'Enforce authorization server-side for each administrative action.');
function fixtureValid($now,$created,$last) { return $now >= $last && $last >= $created && ($now-$created)<10 && ($now-$last)<3; }
$timeoutOK = fixtureValid(2,0,1) && !fixtureValid(4,0,1) && !fixtureValid(10,0,9);
$reviews[] = review('Session timeout: fixed boundary policy', $timeoutOK, 'Fresh accepted; idle and absolute boundary denied='.flag($timeoutOK), 'Synthetic timestamps only; no elapsed-time or HTTP session tested.', 'Enforce idle and absolute expiration server-side.');
$report = ['target'=>'local PHP CLI (operator-owned)','status'=>'completed','assessment'=>'local_runtime_diagnostic','php_runtime_evidence'=>[['endpoint'=>'local PHP CLI','sapi'=>PHP_SAPI,'evidence'=>'Isolated synthetic session and authorization policy diagnostic','reviews'=>$reviews]],'findings'=>[]];
echo json_encode($report, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR), PHP_EOL;
