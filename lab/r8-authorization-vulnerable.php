<?php
// Disposable, loopback-only lab positive control: deliberately missing ownership check.
header('Content-Type: text/plain');
header('Cache-Control: no-store');
if (!in_array($_SERVER['REMOTE_ADDR'] ?? '', ['127.0.0.1', '::1'], true)) {
    http_response_code(403); exit('LOOPBACK_ONLY');
}
session_name('VULNORA_R8_AUTHZ');
session_set_cookie_params(['lifetime' => 0, 'path' => '/', 'httponly' => true, 'samesite' => 'Lax']);
session_start();
$action = $_GET['action'] ?? 'document';
if ($action === 'login' && $_SERVER['REQUEST_METHOD'] === 'POST') {
    if (($_POST['account'] ?? '') !== 'alice') { http_response_code(403); exit('INVALID_LAB_ACCOUNT'); }
    session_regenerate_id(true);
    $_SESSION['account'] = 'alice';
    exit('VULNORA_R8_ALICE_LOGGED_IN');
}
if (empty($_SESSION['account'])) { http_response_code(401); exit('AUTH_REQUIRED'); }
$owner = $_GET['owner'] ?? 'alice';
if (!in_array($owner, ['alice', 'bob'], true)) { http_response_code(400); exit('UNKNOWN_LAB_DOCUMENT'); }
// Vulnerability: authenticated Alice can read Bob's dummy document.
echo $owner === 'bob' ? 'VULNORA_R8_BOB_PRIVATE_DUMMY_MARKER' : 'VULNORA_R8_ALICE_PRIVATE_DUMMY_MARKER';
