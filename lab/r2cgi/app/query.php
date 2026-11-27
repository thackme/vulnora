<?php
header('Content-Type: application/json');
header('Cache-Control: no-store');
$token = $_GET['token'] ?? '';
$valid = is_string($token) && preg_match('/^[a-zA-Z0-9]{1,32}$/D', $token) === 1;
echo json_encode([
    'fixture_id' => 'vulnora-r2-cgi-v09942',
    'token_accepted' => $valid,
    'token' => $valid ? $token : null,
    'sapi' => PHP_SAPI,
]);
