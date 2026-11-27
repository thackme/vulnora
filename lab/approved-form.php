<?php
// A local-only, non-persistent form fixture. This fixed CSRF token demonstrates
// preservation, NOT automatic CSRF negotiation with an arbitrary application.
header('Content-Type: text/plain; charset=utf-8');
if ($_SERVER['REQUEST_METHOD'] !== 'POST') { http_response_code(405); exit('POST required'); }
if (($_POST['csrf'] ?? '') !== 'LAB_TOKEN_ONLY_2026' || ($_POST['mode'] ?? '') !== 'preview') {
    http_response_code(403); exit('Form approval/token check failed');
}
$note = $_POST['note'] ?? '';
if (!preg_match('/^VULNORA_[A-Z0-9_]{8,64}$/D', $note)) { http_response_code(400); exit('Invalid safe marker'); }
echo 'Preview: ' . $note;
