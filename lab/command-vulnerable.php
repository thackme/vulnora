<?php
/*
 * INTENTIONALLY VULNERABLE — authorized local lab only.
 *
 * Requirement R2 / php2shell (web-level): command execution.
 * CWE-78 OS Command Injection.
 *
 * This endpoint concatenates untrusted request input directly into a shell
 * command with NO sanitisation. A shell metacharacter in `input` (e.g. `&&`)
 * therefore runs an attacker-chosen command. This is deliberately insecure and
 * exists ONLY so Vulnora can demonstrate, on a disposable loopback target, that
 * it detects and CONFIRMS command execution. Never deploy this file.
 */
header('Content-Type: text/plain; charset=utf-8');
header('Cache-Control: no-store');

$input = isset($_GET['input']) ? $_GET['input'] : '';

// VULNERABLE SINK: raw user input flows into the system shell.
// `echo <input>` lets a `&&` separator chain a second command whose output is
// returned to the client, proving the shell executed attacker-controlled input.
echo shell_exec('echo ' . $input);
