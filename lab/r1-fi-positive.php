<?php
header('Content-Type: text/plain; charset=utf-8');
header('Cache-Control: no-store');

if ($_SERVER['REQUEST_METHOD'] !== 'GET') {
    http_response_code(405);
    exit('METHOD_DENIED');
}

$page = $_GET['page'] ?? 'default';

if ($page === 'default') {
    exit('VULNORA_R1_BASELINE');
}

// Deliberately permissive only for this controlled laboratory file.
if ($page === 'r1-fi-canary.txt') {
    readfile(__DIR__ . '/r1-fi-canary.txt');
    exit;
}

http_response_code(403);
exit('PATH_NOT_ALLOWED');