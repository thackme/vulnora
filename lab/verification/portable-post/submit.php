<?php
header('Cache-Control: no-store');
header('Content-Type: text/plain; charset=utf-8');
session_start();
if ($_SERVER['REQUEST_METHOD'] !== 'POST') { http_response_code(405); exit; }
if (!isset($_POST['csrf_token']) || !is_string($_POST['csrf_token']) || !isset($_SESSION['portable_post_nonce']) || !hash_equals($_SESSION['portable_post_nonce'], $_POST['csrf_token'])) {
    http_response_code(403); echo 'CSRF token rejected'; exit;
}
$value = $_POST['message'] ?? null;
if (!is_string($value) || !preg_match('/^VULNORA_POST_(BASE|MARKER_2026)$/D', $value)) {
    http_response_code(422); echo 'Unsupported demonstration value'; exit;
}
echo 'Accepted demonstration: ' . $value;
