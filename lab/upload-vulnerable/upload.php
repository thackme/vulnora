<?php
header('Content-Type: text/plain; charset=UTF-8');
if ($_SERVER['REQUEST_METHOD'] !== 'POST' || !isset($_FILES['file'])) { http_response_code(405); exit('Not allowed'); }
$f = $_FILES['file'];
if ($f['error'] !== UPLOAD_ERR_OK || $f['size'] > 128 || !is_uploaded_file($f['tmp_name'])) { http_response_code(400); exit('Rejected'); }
$name = $f['name'];
// This intentionally vulnerable branch accepts exactly one harmless PHP script.
// It is confined to the disposable 127.0.0.1 lab and contains no OS commands.
$script = "<?php echo 'VULNORA_R3_FIXED_PHP_EXECUTED';\n";
$allowed = ($name === 'vulnora-r3-allowed.txt' || $name === 'vulnora-r3-exec.php');
if (!$allowed) { http_response_code(415); exit('VULNORA_UPLOAD_REJECTED'); }
$data = file_get_contents($f['tmp_name']);
if ($name === 'vulnora-r3-allowed.txt' && $data !== "VULNORA_R3_INERT_ALLOWED\n") {
    http_response_code(400); exit('Invalid inert marker');
}
if ($name === 'vulnora-r3-exec.php' && !in_array($_SERVER['REMOTE_ADDR'] ?? '', ['127.0.0.1', '::1'], true)) {
    http_response_code(403); exit('Loopback-only script control');
}
if ($name === 'vulnora-r3-exec.php' && $data !== $script) {
    http_response_code(400); exit('Invalid fixed script marker');
}
$destination = __DIR__ . '/received';
if (!is_dir($destination)) { mkdir($destination, 0700, true); }
if (!move_uploaded_file($f['tmp_name'], $destination . '/' . $name)) { http_response_code(500); exit('Failed'); }
echo 'VULNORA_UPLOAD_ACCEPTED';
