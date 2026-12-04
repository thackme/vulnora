<?php
// Local-only SQL boolean proof: in-memory database, fixed identifiers, read-only SELECT.
header('Content-Type: text/plain; charset=utf-8');
header('Cache-Control: no-store');
if ($_SERVER['REQUEST_METHOD'] !== 'GET') { http_response_code(405); exit('METHOD_DENIED'); }
$item = $_GET['item'] ?? '';
if (!is_string($item) || !in_array($item, ['1', '99999', '1 AND 1=1', '1 AND 1=2'], true)) {
    http_response_code(422); exit('INVALID_LAB_INPUT');
}
if (!in_array('sqlite', PDO::getAvailableDrivers(), true)) {
    http_response_code(503); exit('LAB_REQUIREMENT_MISSING: pdo_sqlite');
}
try {
    $pdo = new PDO('sqlite::memory:');
    $pdo->setAttribute(PDO::ATTR_ERRMODE, PDO::ERRMODE_EXCEPTION);
    $pdo->exec('CREATE TABLE vulnora_items (id INTEGER PRIMARY KEY, label TEXT NOT NULL)');
    $pdo->exec("INSERT INTO vulnora_items (id, label) VALUES (1, 'VULNORA_SQL_ROW_LAB')");
    $stmt = $pdo->prepare("SELECT label FROM vulnora_items WHERE id = ?");
    $stmt->execute([$item]);
    $row = $stmt->fetch(PDO::FETCH_ASSOC);
    echo $row ? $row['label'] : 'VULNORA_SQL_NO_ROW';
} catch (PDOException $e) {
    http_response_code(500);
    echo 'LAB_SQL_FAILURE';
}
