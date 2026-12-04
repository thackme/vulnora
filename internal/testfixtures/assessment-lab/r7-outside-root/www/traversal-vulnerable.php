<?php
// Deliberately vulnerable, loopback-only laboratory fixture.
header('Content-Type: text/plain; charset=utf-8');
header('Cache-Control: no-store');

$file = $_GET['file'] ?? 'readme.txt';

if (!is_string($file)) {
    http_response_code(400);
    exit('Invalid input');
}

$path = __DIR__ . DIRECTORY_SEPARATOR . $file;

if (!is_file($path)) {
    http_response_code(404);
    exit('File not found');
}

readfile($path);