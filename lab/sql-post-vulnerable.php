<?php
// VULNORA LAB ONLY: in-memory SQLite, read-only lookup.
header('Content-Type: text/html; charset=utf-8');

if ($_SERVER['REQUEST_METHOD'] !== 'POST') {
    echo '<form method="POST">
        <input name="id" value="1">
        <input type="submit" name="Submit" value="Submit">
        </form>';
    exit;
}

if (!extension_loaded('pdo_sqlite')) {
    http_response_code(503);
    exit('PDO_SQLITE_MISSING');
}

$id = $_POST['id'] ?? '1';

try {
    $db = new PDO('sqlite::memory:');
    $db->setAttribute(PDO::ATTR_ERRMODE, PDO::ERRMODE_EXCEPTION);
    $db->exec("CREATE TABLE items (id INTEGER PRIMARY KEY, label TEXT)");
    $db->exec("INSERT INTO items VALUES (1, 'VULNORA_SQL_POST_MARKER')");

    // Intentionally vulnerable SQL construction for controlled testing.
    $stmt = $db->query("SELECT label FROM items WHERE id = " . $id);
    $row = $stmt->fetch(PDO::FETCH_ASSOC);

    echo $row ? 'First name: ' . $row['label'] : 'NO_RESULT';
} catch (PDOException $e) {
    echo 'LAB_SQL_ERROR';
}
