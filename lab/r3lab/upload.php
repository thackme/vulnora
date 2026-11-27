<?php
// Fixed inert files only. Stored content is never executed or served as PHP.
header('Content-Type: text/plain; charset=UTF-8');
if ($_SERVER['REQUEST_METHOD'] !== 'POST') {
    header('Content-Type: text/html; charset=UTF-8');
    echo '<form method="POST" action="upload.php" enctype="multipart/form-data"><input type="file" name="file"></form>';
    exit;
}
if (!isset($_FILES['file']) || !is_uploaded_file($_FILES['file']['tmp_name'])) {
    http_response_code(400); echo 'missing upload'; exit;
}
$f = $_FILES['file'];
if ($f['size'] > 128 || $f['error'] !== UPLOAD_ERR_OK) {
    http_response_code(413); echo 'invalid upload'; exit;
}
$contents = file_get_contents($f['tmp_name']);
if ($f['name'] === 'vulnora-r3-allowed.txt' && $contents === "VULNORA_R3_INERT_ALLOWED\n") {
    $file = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'vulnora-r3-' . substr(hash('sha256', __DIR__), 0, 16) . '.txt';
    if (file_put_contents($file, $contents, LOCK_EX) === false) { http_response_code(500); echo 'storage failed'; exit; }
    @chmod($file, 0600);
    echo 'R3_TEXT_UPLOAD_ACCEPTED'; exit;
}
if ($f['name'] === 'vulnora-r3-denied.php' && $contents === "VULNORA_R3_INERT_PHP_EXTENSION_TEST\n") {
    http_response_code(415); echo 'R3_UNSUPPORTED_EXTENSION_REJECTED'; exit;
}
if ($f['name'] === 'vulnora-r3-disallowed.invalid' && $contents === "VULNORA_R3_INERT_DISALLOWED\n") {
    http_response_code(415); echo 'R3_UNSUPPORTED_EXTENSION_REJECTED'; exit;
}
http_response_code(400); echo 'unexpected control';
