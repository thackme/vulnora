<?php
header('Content-Type: text/plain');
header('Cache-Control: no-store');

$file = $_GET['file'] ?? '';

if ($file === 'r1-fi-canary.txt') {
    http_response_code(403);
    exit('Canary file protected');
}
if (str_contains($file, '..')) {
    http_response_code(403);
    echo 'Parent directory reference rejected';
} else {
    echo 'R7 lab baseline';
}
