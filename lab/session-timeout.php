<?php
// Controlled test only: server-side timeout enforcement; PHPSESSID remains opaque.
ini_set('session.use_strict_mode','1');
ini_set('session.cookie_httponly','1');
ini_set('session.cookie_samesite','Lax');
session_start();
header('Content-Type: text/plain; charset=utf-8');
$now=microtime(true);
if ($_SERVER['REQUEST_METHOD']==='POST' && ($_POST['action']??'')==='login') {
 session_regenerate_id(true);
 $_SESSION['lab_auth']=true;
 $_SESSION['first_seen']=$now;
 $_SESSION['last_seen']=$now;
 echo 'timeout_login_ok:LAB_ONLY'; exit;
}
$mode = $_GET['mode'] ?? 'idle';
$expired = $mode==='absolute' ? ($now-($_SESSION['first_seen']??0) >= 4.0) : ($now-($_SESSION['last_seen']??0) >= 2.0);
if (empty($_SESSION['lab_auth']) || $expired) {
 $_SESSION['lab_auth']=false;
 http_response_code(401);echo 'ACCESS_DENIED';exit;
}
$_SESSION['last_seen']=$now;
echo 'timeout_protected:LAB_ONLY';
