<?php
// Intentional localhost-only training fixture. Fixed harmless echo commands only.
header('Content-Type: text/plain; charset=utf-8');
header('Cache-Control: no-store');
$host = $_SERVER['REMOTE_ADDR'] ?? '';
if (!in_array($host, ['127.0.0.1', '::1'], true)) { http_response_code(403); exit('LOCAL_ONLY'); }
if ($_SERVER['REQUEST_METHOD'] !== 'GET') { http_response_code(405); exit('METHOD_DENIED'); }
$input = $_GET['input'] ?? '';
$allowed = ['VULNORA_CMD_BASE', 'VULNORA_CMD_UNRELATED', 'VULNORA_CMD_BASE && echo VULNORA_CMD_EXEC_2026'];
if (!is_string($input) || !in_array($input, $allowed, true)) { http_response_code(422); exit('INVALID_LAB_INPUT'); }
// Deliberate weakness: shell metacharacters in a fixed lab input are interpreted.
$out = shell_exec('echo ' . $input);
if ($out === null || $out === false) { http_response_code(503); exit('SHELL_UNAVAILABLE'); }
echo trim($out);
