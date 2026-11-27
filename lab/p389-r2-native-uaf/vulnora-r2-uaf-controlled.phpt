--TEST--
Vulnora R2: controlled PHP-FPM session shutdown stale-state ASan probe
--EXTENSIONS--
session
--SKIPIF--
<?php include 'skipif.inc'; ?>
--FILE--
<?php
require_once 'tester.inc';
$sessionDir = __DIR__ . '/vulnora-r2-uaf.sessions';
@mkdir($sessionDir, 0700);
$cfg = <<<EOT
[global]
error_log = {{FILE:LOG}}
log_level = notice
[isolated]
listen = {{ADDR:UDS}}
pm = static
pm.max_children = 1
php_admin_value[session.save_path] = $sessionDir
php_admin_flag[opcache.enable] = off
php_admin_flag[display_errors] = off
php_admin_flag[log_errors] = off
EOT;
$code = <<<'PHP'
<?php
$mode = $_SERVER['QUERY_STRING'] ?? '';
if ($mode === 'consumer') {
    session_id('consumer' . getmypid());
    session_start();
    echo 'consumer';
    return;
}
if ($mode !== 'producer') {
    echo getmypid();
    return;
}
class VulnoraShutdownStream {
    public $context;
    private $fp;
    public function stream_open($path, $mode, $options, &$openedPath) {
        $this->fp = fopen('/dev/null', 'w');
        return true;
    }
    public function stream_write($data) { return strlen($data); }
    public function stream_close() {
        trigger_error('controlled session shutdown bailout', E_USER_ERROR);
    }
}
stream_wrapper_register('vulnora-shutdown', VulnoraShutdownStream::class);
session_id('vulnora' . getmypid());
session_start();
$_SESSION['stream'] = fopen('vulnora-shutdown://session', 'w');
unset($_SESSION);
echo 'producer';
fastcgi_finish_request();
PHP;
$tester = new FPM\Tester($cfg, $code);
try {
    $tester->start(extensions: ['session']);
    $tester->expectLogStartNotices();
    $before = (int)$tester->request(address: '{{ADDR:UDS}}')->getBody();
    echo 'worker_before=' . $before . "\n";
    $tester->request(query: 'producer', address: '{{ADDR:UDS}}')->expectBody('producer');
    echo "producer_response_seen\n";
    // No host network traffic; one further request to this single-worker local FPM process.
    // An ASan heap-use-after-free attributable to session cleanup is the only native-UAF proof.
    try {
        $result = $tester->request(query: 'consumer', address: '{{ADDR:UDS}}')->getBody();
        echo 'consumer_response=' . $result . "\n";
    } catch (Throwable $e) {
        echo 'consumer_request_interrupted=' . get_class($e) . "\n";
    }
} finally {
    try { $tester->terminate(); } catch (Throwable $e) { /* bounded container will clean up */ }
    try { $tester->close(); } catch (Throwable $e) {}
}
?>
Done
--EXPECTREGEX--
(?s).*worker_before=\d+.*producer_response_seen.*Done
--CLEAN--
<?php
require_once 'tester.inc';
FPM\Tester::clean();
$sessionDir = __DIR__ . '/vulnora-r2-uaf.sessions';
foreach (glob($sessionDir . '/sess_*') as $file) { @unlink($file); }
@rmdir($sessionDir);
?>
