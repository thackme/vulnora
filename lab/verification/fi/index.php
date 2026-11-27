<?php
// Intentionally insecure lab ONLY. Do not deploy publicly.
$page = isset($_GET['page']) ? $_GET['page'] : 'default.php';
?>
<!doctype html><html><body>
<h1>Local file inclusion training fixture</h1>
<a href="/verification/fi/?page=default.php">Sample page</a>
<form method="GET" action="/verification/fi/"><input name="page" value="default.php"><button type="submit">View</button></form>
<div class="content"><?php include $page; ?></div>
</body></html>
