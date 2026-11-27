<?php
header('Content-Type: application/json');
header('Cache-Control: no-store');
if ($_SERVER['REQUEST_METHOD'] !== 'POST') { http_response_code(405); exit; }
$f = $_FILES['probe'] ?? null;
echo json_encode([
  'fixture_id' => 'vulnora-r2-fpm-v09941',
  'received' => is_array($f) && ($f['error'] ?? -1) === UPLOAD_ERR_OK,
]);
// Never move or retain uploads.
