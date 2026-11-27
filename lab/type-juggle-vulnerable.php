<?php
// Lab-only equality demonstration. No production credentials or persistent state.
header('Content-Type: text/plain; charset=utf-8');
header('Cache-Control: no-store');
if ($_SERVER['REQUEST_METHOD'] !== 'GET') {http_response_code(405); exit('METHOD_DENIED');}
$reference = '0e123456789012';
$provided = $_GET['token'] ?? '';
if (!is_string($provided) || strlen($provided)>32) {http_response_code(403); exit('VULNORA_ACCESS_DENIED');}
// Deliberate vulnerability: non-strict string comparison performs numeric coercion.
if ($provided == $reference) {echo 'VULNORA_ACCESS_GRANTED_LAB_ONLY';}
else {http_response_code(403); echo 'VULNORA_ACCESS_DENIED';}
