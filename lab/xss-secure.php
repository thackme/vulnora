<?php
header('Content-Type: text/html; charset=UTF-8');
$q = (string) ($_GET['q'] ?? '');
if (strlen($q) > 512) { http_response_code(400); exit('Input too long'); }
?>
<!doctype html><html><head><title>Vulnora XSS Lab</title></head><body><main><h1>XSS test</h1><div id="result"><?= htmlspecialchars($q, ENT_QUOTES | ENT_SUBSTITUTE, "UTF-8") ?></div></main></body></html>
