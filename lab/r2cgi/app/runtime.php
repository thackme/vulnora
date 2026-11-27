<?php
header('Content-Type: application/json');
header('Cache-Control: no-store');
echo json_encode([
    'fixture_id' => 'vulnora-r2-cgi-v09942',
    'sapi' => PHP_SAPI,
    'php_version' => PHP_VERSION,
    'cgi_force_redirect' => (string) ini_get('cgi.force_redirect'),
    'cgi_fix_pathinfo' => (string) ini_get('cgi.fix_pathinfo'),
]);
