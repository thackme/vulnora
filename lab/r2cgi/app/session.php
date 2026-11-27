<?php
header('Content-Type: application/json');
header('Cache-Control: no-store');
ini_set('session.use_strict_mode', '1');
ini_set('session.use_only_cookies', '1');
ini_set('session.cookie_httponly', '1');
ini_set('session.cookie_samesite', 'Strict');
if (!session_start()) {
    http_response_code(500);
    echo json_encode(['error' => 'session_start_failed']);
    exit;
}
$prior = isset($_SESSION['count']) ? (int) $_SESSION['count'] : 0;
$_SESSION['count'] = $prior + 1;
echo json_encode([
    'fixture_id' => 'vulnora-r2-cgi-v09942',
    'sapi' => PHP_SAPI,
    'session_count' => $_SESSION['count'],
]);
