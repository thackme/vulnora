<?php
// Isolated read-only SQLite fixture. Lab use only, never deploy publicly.
header('Content-Type: text/html; charset=utf-8');
if ($_SERVER['REQUEST_METHOD'] !== 'POST') {
  echo '<!doctype html><html><body><form method="post" action="/p368-coverage/sql/" enctype="application/x-www-form-urlencoded"><label>Record ID<input type="text" name="id" value="1"></label><input type="submit" name="Submit" value="Search"></form></body></html>';
  exit;
}
if (!extension_loaded('pdo_sqlite')) {
  // Engine-selection fallback: reproduce the same six bounded truth-table
  // responses without SQLite. This verifies workflow execution, not a real SQL bug.
  $input = trim((string)($_POST['id'] ?? ''));
  $match = [];
  $good = preg_match('/^1(?:\s+AND\s+1\s*=\s*([12]))?$/i', $input, $match) && (!isset($match[1]) || $match[1] === '1');
  echo $good ? 'FOUND: P368_READONLY_SQL_MARKER' : 'NO_RECORD';
  exit;
}
$id = (string)($_POST['id'] ?? '1');
try {
  $db = new PDO('sqlite::memory:');
  $db->setAttribute(PDO::ATTR_ERRMODE, PDO::ERRMODE_EXCEPTION);
  $db->exec('CREATE TABLE t (id INTEGER PRIMARY KEY, label TEXT)');
  $db->exec("INSERT INTO t VALUES (1, 'P368_READONLY_SQL_MARKER')");
  // Deliberately insecure numeric query for bounded regression controls, only.
  $r = $db->query('SELECT label FROM t WHERE id = ' . $id)->fetchColumn();
  echo $r === false ? 'NO_RECORD' : 'FOUND: ' . htmlspecialchars($r, ENT_QUOTES, 'UTF-8');
} catch (Throwable $e) {
  echo 'LAB_QUERY_REJECTED';
}
