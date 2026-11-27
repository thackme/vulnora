<?php
// Controlled fixture: one-time CSRF tokens bound to PHP server sessions.
// No persistent writes or side effects beyond a session token rotation.
session_start();
header('Cache-Control: no-store');
if ($_SERVER['REQUEST_METHOD'] === 'GET') {
    $_SESSION['csrf'] = bin2hex(random_bytes(16));
    header('Content-Type: text/html; charset=utf-8');
    $token = htmlspecialchars($_SESSION['csrf'], ENT_QUOTES, 'UTF-8');
    echo '<!doctype html><html><body><form method="POST" action="/dynamic-token-form.php">';
    echo '<input type="hidden" name="csrf" value="'.$token.'">';
    echo '<input type="hidden" name="mode" value="preview">';
    echo '<input type="text" name="note" value="VULNORA_BASELINE_SAFE_2026">';
    echo '</form></body></html>';
    exit;
}
header('Content-Type: text/plain; charset=utf-8');
if ($_SERVER['REQUEST_METHOD'] !== 'POST') { http_response_code(405); exit('Method denied'); }
if (empty($_SESSION['csrf']) || !hash_equals($_SESSION['csrf'], $_POST['csrf'] ?? '')) { http_response_code(403); exit('Token mismatch'); }
unset($_SESSION['csrf']); // one-time: a new GET is required for the next submission
if (($_POST['mode'] ?? '') !== 'preview') { http_response_code(403); exit('Invalid mode'); }
$note = $_POST['note'] ?? '';
if (!preg_match('/^VULNORA_[A-Z0-9_]{8,64}$/D', $note)) { http_response_code(400); exit('Invalid marker'); }
echo 'Preview: '.$note;
