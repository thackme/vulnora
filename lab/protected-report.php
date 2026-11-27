<?php
header('Content-Type: text/plain; charset=utf-8');
$role = $_COOKIE['vulnora_role'] ?? '';
if ($role === 'analyst') { echo "protected_record:LAB_2026_SAFE"; }
elseif ($role === 'viewer') { http_response_code(403); echo "ACCESS_DENIED: protected report"; }
else { http_response_code(401); echo "ACCESS_DENIED: login required"; }
