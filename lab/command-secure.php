<?php
/*
 * SECURE CONTROL for the command-execution lab.
 *
 * Same shape as command-vulnerable.php, but the request input is passed through
 * escapeshellarg(), so shell metacharacters are treated as literal data and no
 * second command runs. Vulnora should report this endpoint as NOT confirmed,
 * which demonstrates the check does not false-positive on safe code.
 */
header('Content-Type: text/plain; charset=utf-8');
header('Cache-Control: no-store');

$input = isset($_GET['input']) ? $_GET['input'] : '';

// SAFE: the argument is quoted/escaped, so `&&` is inert literal text.
echo shell_exec('echo ' . escapeshellarg($input));
