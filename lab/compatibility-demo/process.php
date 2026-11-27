<?php
header('Content-Type: text/plain; charset=utf-8');
header('Cache-Control: no-store');
session_start();
if ($_SERVER['REQUEST_METHOD'] !== 'POST') { http_response_code(405); exit; }
if (!isset($_POST['csrf_token'], $_SESSION['compat_csrf']) || !is_string($_POST['csrf_token']) || !hash_equals($_SESSION['compat_csrf'], $_POST['csrf_token'])) {
 http_response_code(403); echo 'CSRF token rejected'; exit;
}
$value = $_POST['message'] ?? null;
if (!is_string($value) || !preg_match('/^VULNORA_POST_(BASE|MARKER_2026)$/D', $value)) {
 http_response_code(422); echo 'Unsupported demonstration input'; exit;
}
$_SESSION['compat_csrf'] = bin2hex(random_bytes(16));
echo 'Accepted demonstration: ' . $value;
