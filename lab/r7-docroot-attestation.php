<?php
// Owned loopback R7 laboratory attestation. Provision only the exact inert
// outside-root canary when the PHP CLI server runs in the intended writable lab.
header('Content-Type: application/json; charset=utf-8');
header('Cache-Control: no-store');

$documentRoot = realpath($_SERVER['DOCUMENT_ROOT'] ?? '');
$labRoot = realpath(__DIR__);
$parent = realpath(dirname(__DIR__));
$outsidePath = dirname(__DIR__) . '/r7-outside-root-proof.txt';
$marker = "VULNORA_R7_OUTSIDE_ROOT_P229\n";
$ownedLoopbackLab = PHP_SAPI === 'cli-server'
    && ($_SERVER['SERVER_NAME'] ?? '') === '127.0.0.1'
    && (string) ($_SERVER['SERVER_PORT'] ?? '') === '8080'
    && ($_SERVER['REMOTE_ADDR'] ?? '') === '127.0.0.1'
    && $documentRoot !== false
    && $documentRoot === $labRoot
    && $parent !== false
    && $parent !== $labRoot
    && !str_starts_with($parent, $labRoot . DIRECTORY_SEPARATOR)
    && is_file(__DIR__ . '/r7-inside-root-proof.txt')
    && in_array(
        file_get_contents(__DIR__ . '/r7-inside-root-proof.txt'),
        ["VULNORA_R7_INSIDE_ROOT_P229\n", "VULNORA_R7_INSIDE_ROOT_P229\r\n"],
        true
    )
    && is_file(__DIR__ . '/r7-docroot-vulnerable.php')
    && is_file(__DIR__ . '/r7-docroot-secure.php');

// Exclusive create: never overwrite an existing proof, follow an existing
// symlink, or create anything when not serving the exact owned loopback lab.
// Missing permissions or unexpected content must fail source attestation.
if ($ownedLoopbackLab && !file_exists($outsidePath) && !is_link($outsidePath)) {
    $handle = @fopen($outsidePath, 'x');
    if ($handle !== false) {
        $written = fwrite($handle, $marker);
        fclose($handle);
        // A partial write fails SHA-256 verification; do not silently repair it.
    }
}

$outside = realpath($outsidePath);
$outsideValid = $ownedLoopbackLab && !is_link($outsidePath)
    && $outside !== false
    && dirname($outside) === $parent
    && !str_starts_with($outside, $documentRoot . DIRECTORY_SEPARATOR)
    && is_file($outsidePath)
    && file_get_contents($outsidePath) === $marker;
$files = [
    'vulnerable_sha256' => __DIR__ . '/r7-docroot-vulnerable.php',
    'secure_sha256' => __DIR__ . '/r7-docroot-secure.php',
    'inside_canary_sha256' => __DIR__ . '/r7-inside-root-proof.txt',
    'outside_canary_sha256' => $outsidePath,
];
$evidence = [
    'fixture' => 'vulnora-r7-8080-docroot-v1',
    'sapi' => PHP_SAPI,
    'document_root_verified' => $outsideValid,
];
foreach ($files as $name => $path) {
    $evidence[$name] = is_file($path) ? hash_file('sha256', $path) : null;
}
echo json_encode($evidence, JSON_THROW_ON_ERROR);
