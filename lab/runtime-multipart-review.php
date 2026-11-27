<?php
// Dedicated loopback development fixture. Never deploy publicly.
if (PHP_SAPI !== 'cli-server' || ($_SERVER['REMOTE_ADDR'] ?? '') !== '127.0.0.1') { http_response_code(404); exit; }
header('Content-Type: application/json');
header('Cache-Control: no-store');
$method = $_SERVER['REQUEST_METHOD'] ?? '';
if ($method !== 'GET' && $method !== 'POST') { http_response_code(405); exit; }
$marker = $_POST['vulnora_review'] ?? null;
function policy($name) {
    $v = ini_get($name);
    if ($v === false) return 'unknown';
    if (in_array(strtolower($v), ['1','on','true'], true)) return 'on';
    if (in_array(strtolower($v), ['','0','off','false'], true)) return 'off';
    return 'unknown';
}
echo json_encode(['fixture'=>'vulnora-runtime-018','method'=>$method,'marker_present'=>array_key_exists('vulnora_review', $_POST),'marker_matched'=>is_string($marker) && hash_equals('VULNORA_REVIEW_018', $marker),'progress_enabled'=>policy('session.upload_progress.enabled'),'progress_cleanup'=>policy('session.upload_progress.cleanup')], JSON_THROW_ON_ERROR);
