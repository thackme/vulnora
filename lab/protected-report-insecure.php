<?php
header('Content-Type: text/plain; charset=utf-8');
$role = $_COOKIE['vulnora_role'] ?? '';
if ($role === 'analyst' || $role === 'viewer') { echo "protected_record:LAB_2026_SAFE"; }
else { http_response_code(401); echo "ACCESS_DENIED: login required"; }
