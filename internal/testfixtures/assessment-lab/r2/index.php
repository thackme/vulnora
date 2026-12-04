<?php
// Local-only R2 configuration and multipart fixture. Never stores uploaded files.
header('Content-Type: application/json; charset=utf-8');
header('Cache-Control: no-store');
$path = parse_url($_SERVER['REQUEST_URI'], PHP_URL_PATH);
if ($path === '/runtime') {
    echo json_encode([
        'sapi' => PHP_SAPI,
        'file_uploads' => filter_var(ini_get('file_uploads'), FILTER_VALIDATE_BOOLEAN),
        'progress_enabled' => ini_get('session.upload_progress.enabled') === '1',
        'progress_cleanup' => ini_get('session.upload_progress.cleanup') === '1',
        'force_redirect' => ini_get('cgi.force_redirect') === '1',
    ]);
    exit;
}
if ($path === '/multipart' && $_SERVER['REQUEST_METHOD'] === 'POST') {
    $f = $_FILES['probe'] ?? null;
    // Only names/counts; do not echo file bodies, cookies, or identifying headers.
    echo json_encode([
        'received' => is_array($f) && ($f['error'] ?? -1) === UPLOAD_ERR_OK,
        'error' => is_array($f) ? (int)$f['error'] : null,
        'file_count' => count($_FILES),
    ]);
    exit;
}
http_response_code(404);
echo json_encode(['error' => 'unknown_fixture_path']);
