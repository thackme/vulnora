<?php
header('Content-Type: text/plain; charset=utf-8');
$role = $_COOKIE['vulnora_role'] ?? '';
if ($role === 'analyst') { echo "role_marker:analyst"; }
elseif ($role === 'viewer') { echo "role_marker:viewer"; }
else { http_response_code(401); echo "not authenticated"; }
