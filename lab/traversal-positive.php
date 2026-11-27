<?php
// Fixed, synthetic localhost fixture for validating traversal observations.
// No arbitrary path supplied by a request is ever opened.
header('Content-Type: text/plain; charset=utf-8');
$file = $_GET['file'] ?? 'readme.txt';
if ($file === 'readme.txt') { echo 'Traversal baseline'; exit; }
if ($file === 'canary.txt' || $file === '../canary.txt') {
    echo 'VULNORA_TRAVERSAL_LAB_0993'; exit;
}
http_response_code(400);
echo 'Invalid fixture identifier';
