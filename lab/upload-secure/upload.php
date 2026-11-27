<?php
header('Content-Type: text/plain; charset=UTF-8');
if ($_SERVER['REQUEST_METHOD'] !== 'POST' || !isset($_FILES['file'])) { http_response_code(405); exit('Not allowed'); }
$f = $_FILES['file'];
if ($f['error'] !== UPLOAD_ERR_OK || $f['name'] !== 'vulnora-r3-allowed.txt' || $f['size'] > 128 || $f['size'] < 12 || !is_uploaded_file($f['tmp_name'])) { http_response_code(400); exit('Rejected'); }
$data = file_get_contents($f['tmp_name']);
if ($data !== "VULNORA_R3_INERT_ALLOWED\n") { http_response_code(400); exit('Rejected marker'); }
// Secure lab: uploads must not be directly web-accessible.
http_response_code(415);
echo 'Public upload storage is not permitted';
