<?php
header('Content-Type: text/plain; charset=utf-8');
header('Cache-Control: no-store');
if ($_SERVER['REQUEST_METHOD']!=='GET') { http_response_code(405);exit('METHOD_DENIED'); }
$page=$_GET['page']??'default';
if ($page==='default'){ echo 'VULNORA_CHAIN_DEFAULT';exit; }
// Deliberately vulnerable lab-only path handling. A fixed probe path is the
// only accepted non-default value, keeping the fixture bounded and harmless.
if ($page!=='../../chain-private/chain-key.txt'){http_response_code(422);exit('INVALID_LAB_PATH');}
$file=__DIR__.'/'. $page;
if (!is_file($file)){http_response_code(404);exit('MISSING_LAB_FILE');}
readfile($file);
