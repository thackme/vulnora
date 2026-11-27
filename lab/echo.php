<?php
// Local-only harmless form request fixture. It does not persist any submitted data.
header('Content-Type: text/plain; charset=utf-8');
if ($_SERVER['REQUEST_METHOD'] !== 'POST') { http_response_code(405); exit('POST required'); }
$message = $_POST['message'] ?? '';
if (preg_match('/^VULNORA_[A-Z0-9_]{5,64}$/D', $message)) { echo 'Received ' . $message; } else { http_response_code(400); echo 'Unexpected input'; }
