<?php
header('Content-Type: text/plain; charset=utf-8');
header('Cache-Control: no-store');

if ($_SERVER['REQUEST_METHOD'] !== 'GET') {
    http_response_code(405);
    exit('METHOD_DENIED');
}

$page = $_GET['page'] ?? 'default';

if ($page !== 'default') {
    http_response_code(403);
    exit('PATH_NOT_ALLOWED');
}

echo 'VULNORA_R1_BASELINE';