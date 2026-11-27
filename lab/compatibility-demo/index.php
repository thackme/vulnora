<?php
// Alternative application layout: a harmless session-backed form that rotates its token per accepted POST.
header('Content-Type: text/html; charset=utf-8');
header('Cache-Control: no-store');
session_start();
$_SESSION['compat_csrf'] = bin2hex(random_bytes(16));
?>
<!doctype html><html><head><title>Compatibility form</title></head><body>
<form method="POST" action="./other.php"><input name="unused" value="ignored"></form>
<form method="POST" action="./process.php" enctype="application/x-www-form-urlencoded">
<input type="hidden" name="csrf_token" value="<?=htmlspecialchars($_SESSION['compat_csrf'], ENT_QUOTES)?>">
<input type="text" name="message" value="VULNORA_POST_BASE">
<button type="submit">Submit harmless verification</button></form>
</body></html>
