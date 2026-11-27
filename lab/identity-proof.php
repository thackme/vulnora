<?php
header('Content-Type: text/plain; charset=utf-8');
$role = $_COOKIE['vulnora_role'] ?? '';
if ($role === 'viewer') { echo 'identity_marker:viewer:LAB_ONLY'; }
elseif ($role === 'analyst') { echo 'identity_marker:analyst:LAB_ONLY'; }
else { http_response_code(401); echo 'ACCESS_DENIED'; }
