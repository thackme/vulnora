<?php
// R6 local-only source attestation: read-only, no SQL query or secret material.
declare(strict_types=1);
header('Content-Type: application/json; charset=utf-8');
header('Cache-Control: no-store');
$remote = $_SERVER['REMOTE_ADDR'] ?? '';
if (!in_array($remote, ['127.0.0.1', '::1'], true)) {
    http_response_code(403);
    echo '{"error":"local_only"}';
    exit;
}
if (($_SERVER['REQUEST_METHOD'] ?? '') !== 'GET') {
    http_response_code(405);
    echo '{"error":"method_denied"}';
    exit;
}
if (!in_array('sqlite', PDO::getAvailableDrivers(), true)) {
    http_response_code(503);
    echo '{"error":"pdo_sqlite_missing"}';
    exit;
}
$vulnerable = __DIR__ . '/sql-vulnerable.php';
$secure = __DIR__ . '/sql-secure.php';
if (!is_file($vulnerable) || !is_file($secure)) {
    http_response_code(503);
    echo '{"error":"fixture_source_missing"}';
    exit;
}
echo json_encode([
    'fixture' => 'vulnora-r6-sqlite-bounded-v1',
    'pdo_sqlite' => true,
    'vulnerable_sha256' => hash_file('sha256', $vulnerable),
    'secure_sha256' => hash_file('sha256', $secure),
], JSON_UNESCAPED_SLASHES);
