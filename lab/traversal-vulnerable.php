<?php
header('Content-Type: text/plain');
header('Cache-Control: no-store');
$file = $_GET['file'] ?? '';
if ($file === '' || $file === 'default') { echo 'VULNORA_R7_BASELINE'; exit; }
// Owned disposable fixture: direct and parent-directory canaries only.
if (!in_array($file, ['r1-fi-canary.txt', '../r1-fi-canary.txt', '../../r1-fi-canary.txt'], true)) {
    http_response_code(403); exit('Control outside approved lab allowlist');
}
$base = __DIR__ . '/r7-allowed';
$resolved = realpath($base . '/' . $file);
$direct = realpath($base . '/r1-fi-canary.txt');
$outside = realpath(__DIR__ . '/r1-fi-canary.txt');
if (!$resolved || !in_array($resolved, [$direct, $outside], true)) {
    http_response_code(403); exit('Unapproved path');
}
readfile($resolved);

