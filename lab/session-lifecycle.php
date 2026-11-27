<?php
// Dedicated localhost fixture. Uses PHP's server-side session store; no client-supplied roles.
ini_set('session.use_strict_mode', '1');
ini_set('session.use_cookies', '1');
ini_set('session.cookie_httponly', '1');
ini_set('session.cookie_samesite', 'Lax');
ini_set('session.cookie_secure', isset($_SERVER['HTTPS']) && $_SERVER['HTTPS'] === 'on' ? '1' : '0');
session_start();
header('Content-Type: text/plain; charset=utf-8');
if ($_SERVER['REQUEST_METHOD'] === 'POST' && ($_POST['action'] ?? '') === 'login') {
    session_regenerate_id(true);
    $_SESSION['lab_auth'] = true;
    echo 'session_issued:LAB_ONLY';
    exit;
}
if ($_SERVER['REQUEST_METHOD'] === 'POST' && ($_POST['action'] ?? '') === 'logout') {
    $_SESSION = [];
    session_destroy();
    echo 'session_invalidated:LAB_ONLY';
    exit;
}
if (!empty($_SESSION['lab_auth'])) {
    echo 'server_session_authenticated:LAB_ONLY';
    exit;
}
http_response_code(401);
echo 'ACCESS_DENIED';
