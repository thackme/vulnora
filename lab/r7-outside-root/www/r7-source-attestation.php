<?php
// Read-only attestation for the disposable, loopback-only R7 fixture.
// Paths and file contents are never returned to the caller.
header('Content-Type: application/json; charset=utf-8');
header('Cache-Control: no-store');

$files = [
    'vulnerable_sha256' => __DIR__ . '/traversal-vulnerable.php',
    'secure_sha256' => __DIR__ . '/traversal-secure.php',
    'inside_canary_sha256' => __DIR__ . '/canary.txt',
    'outside_canary_sha256' => dirname(__DIR__) . '/canary.txt',
];

$evidence = [
    'fixture' => 'vulnora-r7-outside-root-v1',
    'sapi' => PHP_SAPI,
    'document_root_verified' => realpath($_SERVER['DOCUMENT_ROOT'] ?? '') === realpath(__DIR__),
];
foreach ($files as $name => $path) {
    $evidence[$name] = is_file($path) ? hash_file('sha256', $path) : null;
}
echo json_encode($evidence, JSON_THROW_ON_ERROR);
