<?php header('Content-Type: text/html; charset=utf-8'); ?>
<!doctype html><html><body><h1>Vulnora approved verification lab</h1>
<a href="fi/?page=default.php">File selector</a>
<form method="GET" action="fi/"><input name="page" value="default.php"></form>
<a href="sql.php?item=1">Record lookup</a>
<form method="GET" action="sql.php"><input name="item" value="1"></form>
<a href="reflection.php?search=hello">Search demonstration</a>
<form method="GET" action="reflection.php"><input name="search" value="hello"></form>
</body></html>