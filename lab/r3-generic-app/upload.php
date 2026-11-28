<?php
// Disposable PHP fixture for real-application mode demonstrations.
// No scanner code refers to this path or any of these response markers.
header('Content-Type: text/plain; charset=UTF-8');
if (!in_array($_SERVER['REMOTE_ADDR'] ?? '', ['127.0.0.1', '::1'], true)) {
    http_response_code(403); exit('Loopback fixture only');
}
if ($_SERVER['REQUEST_METHOD'] !== 'POST' || !isset($_FILES['document'])) {
    http_response_code(405); exit('Method not allowed');
}
$f = $_FILES['document'];
if ($f['error'] !== UPLOAD_ERR_OK || $f['size'] > 128 || !is_uploaded_file($f['tmp_name'])) {
    http_response_code(400); exit('Invalid upload');
}
$name = $f['name'];
if (!preg_match('/^vulnora-r3-([a-f0-9]{32})\.txt$/D', $name, $matches)) {
    http_response_code(415); exit('Unsupported extension');
}
$content = file_get_contents($f['tmp_name']);
if ($content !== 'VULNORA_R3_' . $matches[1] . "\n") {
    http_response_code(400); exit('Invalid benign marker');
}
$directory = __DIR__ . '/received';
if (!is_dir($directory)) { mkdir($directory, 0700, true); }
$path = $directory . DIRECTORY_SEPARATOR . $name;
// Fail if already present; the scanner uses a cryptographically random name.
if (file_exists($path)) { http_response_code(409); exit('Duplicate'); }
if (!move_uploaded_file($f['tmp_name'], $path)) {
    http_response_code(500); exit('Storage failed');
}
echo 'VULNORA_R3_GENERIC_ACCEPTED';
