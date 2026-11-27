<?php
// Exactly one read of the inert uploaded text, then remove the temporary file.
header('Content-Type: text/plain; charset=UTF-8');
if ($_SERVER['REQUEST_METHOD'] !== 'GET') { http_response_code(405); exit; }
$file = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'vulnora-r3-' . substr(hash('sha256', __DIR__), 0, 16) . '.txt';
if (!is_file($file)) { http_response_code(404); echo 'no test file'; exit; }
$content = file_get_contents($file);
@unlink($file);
if ($content !== "VULNORA_R3_INERT_ALLOWED\n") { http_response_code(422); echo 'invalid stored marker'; exit; }
echo $content;
