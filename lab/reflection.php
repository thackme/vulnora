<?php
// Harmless reflection fixture. HTML-encoding is applied intentionally.
header('Content-Type: text/html; charset=UTF-8');
$sample = isset($_GET['q']) && is_string($_GET['q']) ? $_GET['q'] : '';
echo '<!doctype html><title>Vulnora reflection lab</title><p>';
echo htmlspecialchars($sample, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
echo '</p>';
