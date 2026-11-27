<?php
// Deliberately benign local fixture: a deterministic input echo.
header('Content-Type: text/plain; charset=utf-8');
header('Cache-Control: no-store');
$value = $_GET['value'] ?? '';
if ($value !== 'ALPHA48' && $value !== 'BETA48') {
    http_response_code(400);
    echo 'invalid fixture value';
    exit;
}
echo 'VULNORA_CHAIN_' . $value;
