<?php
// Local teaching fixture. POST only, inert samples, response markers only.
header('Content-Type: text/html; charset=UTF-8');
if ($_SERVER['REQUEST_METHOD'] !== 'POST') {
    echo '<form method="POST" action="upload.php" enctype="multipart/form-data"><input type="file" name="file"><button type="submit">Submit</button></form>';
    exit;
}
if (empty($_FILES['file']) || !is_uploaded_file($_FILES['file']['tmp_name'])) { http_response_code(400); echo 'missing upload'; exit; }
$f = $_FILES['file'];
if ($f['size'] > 256) { http_response_code(413); echo 'too large'; exit; }
if ($f['name'] === 'vulnora-r3-allowed.txt' && file_get_contents($f['tmp_name']) === "VULNORA_R3_INERT_ALLOWED\n") {
    // Intentionally no persistence: tests application upload policy handling only.
    echo 'R3_TEXT_UPLOAD_ACCEPTED'; exit;
}
if ($f['name'] === 'vulnora-r3-disallowed.invalid' && file_get_contents($f['tmp_name']) === "VULNORA_R3_INERT_DISALLOWED\n") {
    http_response_code(415); echo 'R3_UNSUPPORTED_EXTENSION_REJECTED'; exit;
}
http_response_code(400); echo 'unapproved upload control';
