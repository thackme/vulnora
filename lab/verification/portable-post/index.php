<?php
// Local non-mutating form fixture: independent approved form action and a rotated CSRF token.
header('Cache-Control: no-store');
header('Content-Type: text/html; charset=utf-8');
session_start();
$_SESSION['portable_post_nonce'] = bin2hex(random_bytes(16));
?>
<!doctype html><html lang="en"><title>Portable POST demonstration</title><body>
<form method="POST" action="./unrelated.php"><input type="text" name="unused" value="UNRELATED"></form>
<form method="POST" action="./submit.php" enctype="application/x-www-form-urlencoded">
<input type="hidden" name="csrf_token" value="<?=htmlspecialchars($_SESSION['portable_post_nonce'], ENT_QUOTES)?>">
<input type="text" name="message" value="VULNORA_POST_BASE">
<button type="submit">Submit harmless test</button>
</form></body></html>
