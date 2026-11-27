<?php
// Fixed inert upload is inspected in memory only; no persisted files or execution.
header('Content-Type: application/json');
header('Cache-Control: no-store');
$ok = isset($_FILES['sample']) && is_array($_FILES['sample'])
    && $_FILES['sample']['error'] === UPLOAD_ERR_OK
    && $_FILES['sample']['name'] === 'marker.txt'
    && $_FILES['sample']['size'] === strlen('VULNORA_R2_MULTIPART_MARKER')
    && is_uploaded_file($_FILES['sample']['tmp_name'])
    && file_get_contents($_FILES['sample']['tmp_name']) === 'VULNORA_R2_MULTIPART_MARKER';
http_response_code($ok ? 200 : 400);
echo json_encode(['fixture_id' => 'vulnora-r2-fpm-multipart-v1',
    'sapi' => PHP_SAPI, 'accepted' => $ok, 'marker_matched' => $ok]);
