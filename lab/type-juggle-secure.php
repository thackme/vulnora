<?php
// Secure reference: no coercive comparison.
header('Content-Type: text/plain; charset=utf-8');
header('Cache-Control: no-store');
if ($_SERVER['REQUEST_METHOD'] !== 'GET') {http_response_code(405); exit('METHOD_DENIED');}
$reference = '0e123456789012';
$provided = $_GET['token'] ?? '';
if (!is_string($provided) || strlen($provided)>32) {http_response_code(403); exit('VULNORA_ACCESS_DENIED');}
if (hash_equals($reference,$provided)) {echo 'VULNORA_ACCESS_GRANTED_LAB_ONLY';}
else {http_response_code(403); echo 'VULNORA_ACCESS_DENIED';}
