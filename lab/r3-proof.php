<?php
header('Content-Type: text/plain; charset=UTF-8');
$proof = __DIR__ . '/upload-vulnerable/received/vulnora-r3-allowed.txt';
if (!is_file($proof)) { http_response_code(404); exit('Not found'); }
readfile($proof);
