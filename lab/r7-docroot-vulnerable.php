<?php
// Fixed, read-only document-root escape fixture; run only in the owned loopback lab.
header('Content-Type: text/plain; charset=utf-8');
header('Cache-Control: no-store');
$file = $_GET['file'] ?? 'r7-readme.txt';
$allowed = ['r7-readme.txt', 'r7-inside-root-proof.txt', '../r7-outside-root-proof.txt', '../r7-nonexistent-proof.txt'];
if (!is_string($file) || !in_array($file, $allowed, true)) {
    http_response_code(400);
    exit('Invalid file identifier');
}
$path = __DIR__ . DIRECTORY_SEPARATOR . $file;
if (!is_file($path)) {
    http_response_code(404);
    exit('File not found');
}
readfile($path);
