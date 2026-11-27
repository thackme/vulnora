<?php
// P33 laboratory fixture only: no session_start(), no session IDs, no file movement.
header('Content-Type: text/plain; charset=utf-8');
header('Cache-Control: no-store');
header('X-Vulnora-R2-Fixture: 1');
header('X-Vulnora-R2-Progress-Enabled: ' . ((bool)ini_get('session.upload_progress.enabled') ? '1' : '0'));
if ($_SERVER['REQUEST_METHOD'] !== 'POST' ||
    !isset($_POST['probe']) || $_POST['probe'] !== 'vulnora-r2' ||
    !isset($_FILES['file']) || $_FILES['file']['name'] !== 'vulnora-r2.txt' ||
    $_FILES['file']['error'] !== UPLOAD_ERR_OK ||
    $_FILES['file']['size'] !== strlen('VULNORA_R2_INERT')) {
    http_response_code(400);
    exit('invalid lab request');
}
header('X-Vulnora-R2-Multipart: received');
echo 'R2 fixture processed inert multipart input';
