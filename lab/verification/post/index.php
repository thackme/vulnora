<?php
// v0.53: local, session-bound, read-only form fixture. No persistence or authentication bypass.
header('Cache-Control: no-store');
header('X-Content-Type-Options: nosniff');
session_start();
if (!isset($_SESSION['vulnora_post_nonce'])) {
    $_SESSION['vulnora_post_nonce'] = bin2hex(random_bytes(16));
}
if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    header('Content-Type: text/plain; charset=utf-8');
    if (!isset($_POST['csrf_token']) || !is_string($_POST['csrf_token']) || !hash_equals($_SESSION['vulnora_post_nonce'], $_POST['csrf_token'])) {
        http_response_code(403);
        echo 'CSRF token rejected';
        exit;
    }
    $value = $_POST['message'] ?? null;
    if (!is_string($value) || !preg_match('/^VULNORA_POST_(BASE|MARKER_2026)$/D', $value)) {
        http_response_code(422);
        echo 'Unsupported demonstration value';
        exit;
    }
    echo 'Accepted demonstration: ' . $value;
    exit;
}
if ($_SERVER['REQUEST_METHOD'] !== 'GET') {
    header('Allow: GET, POST');
    http_response_code(405);
    exit;
}
header('Content-Type: text/html; charset=utf-8');
?>
<!doctype html><html lang="en"><title>Session-bound POST demonstration</title>
<body><form method="POST" action="./">
<input type="hidden" name="csrf_token" value="<?=htmlspecialchars($_SESSION['vulnora_post_nonce'], ENT_QUOTES)?>">
<input type="text" name="message" value="VULNORA_POST_BASE">
<button type="submit">Submit demonstration</button>
</form></body></html>
