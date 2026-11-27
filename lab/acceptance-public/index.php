<?php
// Purpose-built localhost-only fixture. Must never be deployed publicly.
if (PHP_SAPI !== 'cli-server' || ($_SERVER['REMOTE_ADDR'] ?? '') !== '127.0.0.1') {
    http_response_code(404); exit;
}
header('Cache-Control: no-store');
$area = $_GET['area'] ?? '';
$mode = $_GET['mode'] ?? '';
function result($v, $code=200) { http_response_code($code); header('Content-Type: text/plain; charset=utf-8'); echo $v; exit; }
if ($area === 'runtime') {
    header('Content-Type: application/json');
    echo json_encode(['sapi'=>PHP_SAPI,'php_version'=>PHP_VERSION,'file_uploads'=>(bool) ini_get('file_uploads'),
       'allow_url_include'=>(bool) ini_get('allow_url_include'),'session_upload_progress_enabled'=>(bool) ini_get('session.upload_progress.enabled'),
       'cgi_fix_pathinfo'=>ini_get('cgi.fix_pathinfo') === false ? null : ini_get('cgi.fix_pathinfo')], JSON_THROW_ON_ERROR);
    exit;
}
if ($area === 'deser') {
    class VulnoraAcceptanceCanary { public function __wakeup(): void { echo 'VULNORA_WAKEUP_09938'; } }
    $data = $_GET['data'] ?? '';
    if (!is_string($data) || strlen($data) > 100) result('INVALID', 400);
    if ($mode === 'vulnerable') { @unserialize($data, ['allowed_classes' => true]); result('DONE'); }
    if ($mode === 'secure') { @unserialize($data, ['allowed_classes' => false]); result('DONE'); }
    result('UNKNOWN', 400);
}
if ($area === 'traversal') {
    $file = $_GET['file'] ?? '';
    if ($mode === 'vulnerable' && $file === '../canary.txt') {
        // Actual filesystem read outside the public directory; path is fixed, not arbitrary.
        result(file_get_contents(__DIR__ . '/../acceptance-private/canary.txt'));
    }
    if ($file === '../canary.txt') result('BLOCKED', 403);
    result('INVALID', 400);
}
if ($area === 'script-upload') {
    if ($_SERVER['REQUEST_METHOD'] !== 'POST') result('METHOD', 405);
    $f = $_FILES['file'] ?? null;
    $fixed = '<?php echo "VULNORA_SCRIPT_EXEC_09938"; ?>';
    if (!is_array($f) || $f['error'] !== UPLOAD_ERR_OK || !is_uploaded_file($f['tmp_name']) ||
        $f['name'] !== 'vulnora-script.php' || file_get_contents($f['tmp_name']) !== $fixed) result('REJECTED', 400);
    if ($mode === 'secure') result('PHP_UPLOAD_REJECTED', 415);
    if ($mode !== 'vulnerable') result('UNKNOWN', 400);
    $dir = __DIR__ . '/acceptance-temporary';
    if (!is_dir($dir) && !mkdir($dir, 0700, true)) result('ERROR', 500);
    if (!move_uploaded_file($f['tmp_name'], $dir . '/vulnora-script.php')) result('ERROR', 500);
    result('SCRIPT_STORED');
}
if ($area === 'script-cleanup') {
    $p = __DIR__ . '/acceptance-temporary/vulnora-script.php';
    if (is_file($p)) unlink($p);
    result('CLEANED');
}
if ($area === 'upload') {
    if ($_SERVER['REQUEST_METHOD'] !== 'POST') result('METHOD', 405);
    $f = $_FILES['file'] ?? null;
    $expected = 'VULNORA_BENIGN_UPLOAD_09938';
    if (!is_array($f) || $f['error'] !== UPLOAD_ERR_OK || !is_uploaded_file($f['tmp_name']) || $f['name'] !== 'vulnora-proof.txt'
        || file_get_contents($f['tmp_name']) !== $expected) result('REJECTED', 400);
    if ($mode === 'secure') result('UPLOAD_PRIVATE_ONLY', 200);
    if ($mode !== 'vulnerable') result('UNKNOWN', 400);
    // Only this immutable inert marker is accepted and stored for a single test.
    $dir = __DIR__ . '/acceptance-temporary';
    if (!is_dir($dir) && !mkdir($dir, 0700, true)) result('ERROR', 500);
    if (!move_uploaded_file($f['tmp_name'], $dir . '/vulnora-proof.txt')) result('ERROR', 500);
    result('UPLOAD_PUBLIC', 200);
}
if ($area === 'upload-check') {
    $p = __DIR__ . '/acceptance-temporary/vulnora-proof.txt';
    if ($mode === 'cleanup') { if (is_file($p)) unlink($p); result('CLEANED'); }
    if ($mode === 'vulnerable' && is_file($p)) result(file_get_contents($p));
    result('NOT_PUBLIC', 404);
}
if ($area === 'session') {
    if ($mode === 'login') {
        session_set_cookie_params(['path'=>'/','httponly'=>true,'samesite'=>'Lax']);
        session_start(); session_regenerate_id(true);
        $_SESSION['role'] = 'viewer';
        result('SESSION_VIEWER');
    }
    session_start();
    if ($mode === 'admin') {
        if (($_SESSION['role'] ?? '') !== 'admin') result('DENIED', 403);
        result('ADMIN_GRANTED');
    }
    if ($mode === 'viewer') result(($_SESSION['role'] ?? '') === 'viewer' ? 'VIEWER_GRANTED' : 'DENIED', ($_SESSION['role'] ?? '') === 'viewer' ? 200 : 403);
    result('UNKNOWN', 400);
}
result('UNKNOWN_AREA', 404);
