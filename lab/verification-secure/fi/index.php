<?php
// Safe comparison fixture: maps identifiers instead of including raw paths.
$allowed = ['default' => __DIR__ . '/default.php'];
$key = $_GET['page'] ?? 'default';
if (!array_key_exists($key, $allowed)) {
    http_response_code(400);
    echo "Invalid page identifier";
    exit;
}
?><!doctype html><html><body>
<a href="/verification-secure/fi/?page=default">Allowed page</a>
<form method="GET" action="/verification-secure/fi/"><input name="page" value="default"></form>
<?php include $allowed[$key]; ?>
</body></html>
