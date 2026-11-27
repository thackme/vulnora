<?php
header('Content-Type: text/html; charset=UTF-8');
$q = htmlspecialchars($_GET['search'] ?? '', ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
echo '<!doctype html><html><body><p>Search: ' . $q . '</p>';
echo '<form method="GET" action="/dynamic-parameters.php"><input name="search"><button>Search</button></form>';
echo '<form method="POST" action="/echo.php"><input name="message"><button>Send</button></form>';
echo '</body></html>';
