<?php
// Discovery landing page for the approved, loopback-only R7 PHP fixture.
header('Content-Type: text/html; charset=utf-8');
header('Cache-Control: no-store');
?>
<!doctype html>
<html lang="en">
<head><meta charset="utf-8"><title>Vulnora R7 Controlled Lab</title></head>
<body>
<h1>Vulnora R7 Controlled Directory Traversal Lab</h1>
<p>Synthetic canaries only. No sensitive operating-system files.</p>
<a href="/traversal-vulnerable.php?file=readme.txt">Vulnerable controlled reader</a>
<a href="/traversal-secure.php?file=readme.txt">Secure allowlist comparison</a>
</body>
</html>
