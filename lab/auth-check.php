<?php
// Lab-only deterministic HTTP status transition; not a real login or security boundary.
header('Content-Type: text/plain; charset=utf-8');
if ($_SERVER['REQUEST_METHOD'] === 'POST' && ($_POST['action'] ?? '') === 'demo') {
    echo 'VULNORA_STATUS_TRANSITION';
} else {
    http_response_code(401);
    echo 'VULNORA_DEMO_DENIED';
}
