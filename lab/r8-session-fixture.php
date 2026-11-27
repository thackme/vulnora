<?php
header('Content-Type: text/plain');
header('Cache-Control: no-store');

session_name('VULNORA_R8_SID');
session_set_cookie_params([
    'lifetime' => 0,
    'path' => '/',
    'httponly' => true,
    'samesite' => 'Lax'
]);
session_start();

$action = $_GET['action'] ?? 'protected';

if ($action === 'login' && $_SERVER['REQUEST_METHOD'] === 'POST') {
    session_regenerate_id(true);
    $_SESSION['vulnora_r8_authenticated'] = true;
    echo 'VULNORA_R8_LOGIN_SUCCESS';
    exit;
}

if ($action === 'logout' && $_SERVER['REQUEST_METHOD'] === 'POST') {
    $_SESSION = [];
    session_destroy();

    setcookie(session_name(), '', [
        'expires' => time() - 3600,
        'path' => '/',
        'httponly' => true,
        'samesite' => 'Lax'
    ]);

    echo 'VULNORA_R8_LOGOUT_SUCCESS';
    exit;
}

if ($action === 'protected') {
    if (empty($_SESSION['vulnora_r8_authenticated'])) {
        http_response_code(401);
        exit('VULNORA_R8_ACCESS_DENIED');
    }

    echo 'VULNORA_R8_AUTHORIZED_MARKER';
    exit;
}

http_response_code(404);
echo 'Unknown action';
