<?php
// Secure comparison: explicit file allowlist.
header('Content-Type: text/plain; charset=utf-8');
header('Cache-Control: no-store');

$file = $_GET['file'] ?? 'readme.txt';

$allowed = [
    'readme.txt' => __DIR__ . '/readme.txt',
    'canary.txt' => __DIR__ . '/canary.txt'
];

if (!is_string($file) || !array_key_exists($file, $allowed)) {
    http_response_code(400);
    exit('Invalid file identifier');
}

readfile($allowed[$file]);