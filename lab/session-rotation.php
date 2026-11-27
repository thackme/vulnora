<?php
// Diagnostic fixture only: intentionally re-emits the existing session ID for
// a safe before/after comparison. Do NOT use this pattern in production.
ini_set('session.use_strict_mode', '1');
ini_set('session.cookie_httponly', '1');
ini_set('session.cookie_samesite', 'Lax');
session_start();
header('Content-Type: text/plain; charset=utf-8');
if ($_SERVER['REQUEST_METHOD'] === 'POST' && ($_POST['action'] ?? '') === 'login') {
    session_regenerate_id(true);
    $_SESSION['lab_auth'] = true;
    echo 'LOGIN_OK';
    exit;
}
setcookie(session_name(), session_id(), ['path'=>'/', 'httponly'=>true, 'samesite'=>'Lax']);
echo 'PRE_LOGIN_SESSION';
