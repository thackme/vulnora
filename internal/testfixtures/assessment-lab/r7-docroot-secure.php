<?php
// Secure negative control: allowlist only two known files within the document root.
header('Content-Type: text/plain; charset=utf-8');
header('Cache-Control: no-store');
$file = $_GET['file'] ?? 'r7-readme.txt';
$allowed = [
    'r7-readme.txt' => __DIR__ . '/r7-readme.txt',
    'r7-inside-root-proof.txt' => __DIR__ . '/r7-inside-root-proof.txt',
];
if (!is_string($file) || !array_key_exists($file, $allowed)) {
    http_response_code(400);
    exit('Invalid file identifier');
}
readfile($allowed[$file]);
