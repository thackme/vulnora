<?php
$mode = $_GET['mode'] ?? '';
function r2stage(string $stage): void {
    // Lab-only lifecycle markers; no cookies, payload data or HTTP bodies stored.
    file_put_contents('/opt/php/r2direct/sessions/lifecycle.log', $stage . "\n", FILE_APPEND | LOCK_EX);
}
if ($mode === 'identity') { r2stage('allocator_identity_zend=' . (getenv('USE_ZEND_ALLOC') === false ? 'unset' : getenv('USE_ZEND_ALLOC')) . ' tracked=' . (getenv('USE_TRACKED_ALLOC') === false ? 'unset' : getenv('USE_TRACKED_ALLOC'))); echo 'worker=' . getmypid(); return; }
if ($mode === 'consumer') {
    // Source-supported alternate path: do NOT call any session API here.
    // Observe the session module's ordinary request shutdown instead.
    r2stage('consumer_no_session_api');
    r2stage('allocator_consumer_zend=' . (getenv('USE_ZEND_ALLOC') === false ? 'unset' : getenv('USE_ZEND_ALLOC')) . ' tracked=' . (getenv('USE_TRACKED_ALLOC') === false ? 'unset' : getenv('USE_TRACKED_ALLOC')));
    echo 'consumer_worker=' . getmypid();
    return;
}
if ($mode !== 'producer') { echo 'not_requested'; return; }
r2stage('producer_enter');
class R2ShutdownStream {
    public $context;
    private $file;
    public function stream_open($path, $mode, $options, &$opened_path) {
        r2stage('stream_open');
        $this->file = fopen('/dev/null', 'w');
        return true;
    }
    public function stream_write($data) { return strlen($data); }
    public function stream_close() {
        r2stage('stream_close_enter');
        trigger_error('controlled session shutdown bailout', E_USER_ERROR);
    }
}
stream_wrapper_register('r2-shutdown', R2ShutdownStream::class);
session_id('r2producer' . getmypid());
session_start();
r2stage('producer_session_started');
register_shutdown_function(static function (): void { r2stage('producer_shutdown_callback'); });
$_SESSION['stream'] = fopen('r2-shutdown://session', 'w');
unset($_SESSION);
r2stage('producer_unset_session');
echo 'producer_worker=' . getmypid();
fastcgi_finish_request();
r2stage('producer_after_fastcgi_finish');
