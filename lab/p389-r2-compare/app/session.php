<?php
header('Content-Type: application/json');
header('Cache-Control: no-store');
if ($_SERVER['REQUEST_METHOD'] !== 'GET') { http_response_code(405); echo json_encode(['error'=>'method_not_allowed']); exit; }
// Independent, locally generated session IDs; no user-supplied session identifiers.
ini_set('session.use_cookies', '0');
ini_set('session.use_only_cookies', '0');
ini_set('session.use_strict_mode', '1');
if (!session_start()) { http_response_code(500); echo json_encode(['error'=>'session_start_failed']); exit; }
$_SESSION['p389_count'] = ($_SESSION['p389_count'] ?? 0) + 1;
$count = $_SESSION['p389_count'];
session_write_close();
echo json_encode(['fixture'=>'p389-r2-session','php_version'=>PHP_VERSION,'sapi'=>PHP_SAPI,'pid'=>getmypid(),'session_started'=>true,'counter'=>$count]);
