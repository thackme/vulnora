<?php
header('Content-Type: application/json');
header('Cache-Control: no-store');
if ($_SERVER['REQUEST_METHOD'] !== 'POST') { http_response_code(405); echo json_encode(['received'=>false]); exit; }
$f = $_FILES['probe'] ?? null;
$ok = is_array($f) && ($f['error'] ?? -1) === UPLOAD_ERR_OK
    && ($f['name'] ?? '') === 'marker.txt'
    && is_uploaded_file($f['tmp_name'] ?? '')
    && file_get_contents($f['tmp_name']) === 'VULNORA_P389_SAFE_MARKER';
echo json_encode(['fixture'=>'p389-r2-multipart','received'=>$ok,'php_version'=>PHP_VERSION,'pid'=>getmypid()]);
// Do not move or retain upload.
