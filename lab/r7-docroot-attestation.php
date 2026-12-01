<?php
// Read-only attestation for the owned 127.0.0.1:8080 PHP document root.
header('Content-Type: application/json; charset=utf-8');
header('Cache-Control: no-store');
$files = [
    'vulnerable_sha256' => __DIR__ . '/r7-docroot-vulnerable.php',
    'secure_sha256' => __DIR__ . '/r7-docroot-secure.php',
    'inside_canary_sha256' => __DIR__ . '/r7-inside-root-proof.txt',
    'outside_canary_sha256' => dirname(__DIR__) . '/r7-outside-root-proof.txt',
];
$root = realpath($_SERVER['DOCUMENT_ROOT'] ?? '');
$outside = realpath(dirname(__DIR__) . '/r7-outside-root-proof.txt');
$evidence = [
    'fixture' => 'vulnora-r7-8080-docroot-v1',
    'sapi' => PHP_SAPI,
    'document_root_verified' => $root !== false && $root === realpath(__DIR__) &&
        $outside !== false && !str_starts_with($outside, $root . DIRECTORY_SEPARATOR),
];
foreach ($files as $name => $path) {
    $evidence[$name] = is_file($path) ? hash_file('sha256', $path) : null;
}
echo json_encode($evidence, JSON_THROW_ON_ERROR);
