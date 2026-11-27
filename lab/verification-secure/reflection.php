<?php
header('Content-Type: text/html; charset=utf-8');
header('Cache-Control: no-store');
$search = $_GET['search'] ?? '';
if (!is_string($search) || strlen($search) > 160) { http_response_code(422); exit('INVALID_INPUT'); }
echo '<!doctype html><html><body><div class="result">' . htmlspecialchars($search, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8') . '</div></body></html>';
